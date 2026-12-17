//! The ExeUnit's data channel (`ya_data_channel`): gftp downloads go
//! straight to the requestor's yagna instead of through the provider's.
//!
//! The endpoint is started in the background when the ExeUnit starts; the
//! session (offer through the provider's yagna, then connect) is set up at
//! the first gftp download. Whatever fails before the requestor accepted a
//! download sends that download over GSB.

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use actix::prelude::*;
use futures::future::{LocalBoxFuture, Shared};
use futures::{FutureExt, StreamExt};
use tokio::sync::Mutex;

use ya_client_model::NodeId;
use ya_core_model::activity::local::{OpenDataChannel, OpenDataChannelResult};
use ya_core_model::net;
use ya_core_model::net::local::GetDataChannelConfig;
use ya_data_channel::client::{
    ClientConfig, DataEndpoint, DataError, GetStream, Grant, OpenError, RangeConfig, Session,
};
use ya_data_channel::golem_p2p::TransportMode;
use ya_service_bus::timeout::IntoTimeoutFuture;
use ya_service_bus::{typed as bus, RpcEndpoint};
use ya_transfer::{DataGet, DataPathError, GftpDataPath};

use crate::message::Shutdown;

/// `off` disables the data channel of this ExeUnit, for A/B runs.
const KILL_SWITCH: &str = "EXE_UNIT_DATA_CHANNEL";
/// Parallel streams of one download (1: a single stream).
const STREAMS_VAR: &str = "EXE_UNIT_DATA_CHANNEL_STREAMS";
/// Size of the byte ranges of a parallel download, in MiB; smaller files use
/// one stream.
const PIECE_VAR: &str = "EXE_UNIT_DATA_CHANNEL_PIECE_MIB";
const CONFIG_TIMEOUT: Duration = Duration::from_secs(5);
/// The ExeUnit's call to its yagna, which calls the requestor's (10 s).
const OPEN_TIMEOUT: Duration = Duration::from_secs(12);
/// Offer, connect and `ACCEPT` together; past it, GSB.
const SETUP_BUDGET: Duration = Duration::from_secs(15);
/// Offer again this long before the admission ends.
const RENEW_MARGIN: Duration = Duration::from_secs(60);
/// After this many failed sessions in a row, wait [`BACKOFF`].
const MAX_FAILURES: u32 = 2;
const BACKOFF: Duration = Duration::from_secs(60);

fn to_p2p(id: NodeId) -> ya_data_channel::NodeId {
    ya_data_channel::NodeId::from_bytes(id.into_array())
}

/// Streams and range size of downloads, from the environment.
fn range_config() -> RangeConfig {
    fn var<T: std::str::FromStr>(name: &str) -> Option<T> {
        let value = std::env::var(name).ok()?;
        let parsed = value.trim().parse().ok();
        if parsed.is_none() {
            log::warn!("Data channel: ignoring {name}={value:?}");
        }
        parsed
    }
    let default = RangeConfig::default();
    RangeConfig {
        streams: var::<usize>(STREAMS_VAR)
            .filter(|n| (1..=ya_data_channel::client::MAX_STREAMS).contains(n))
            .unwrap_or(default.streams),
        piece: var::<u64>(PIECE_VAR)
            .filter(|n| (1..=1024).contains(n))
            .map_or(default.piece, |mib| mib << 20),
    }
}

enum State {
    /// No session yet, or the last one ended.
    Idle,
    Ready(Session),
    Backoff(Instant),
    /// For the life of this ExeUnit.
    Disabled(String),
}

struct Inner {
    activity_id: String,
    report_url: String,
    requestor: NodeId,
    ranges: RangeConfig,
    endpoint: Shared<LocalBoxFuture<'static, Option<Rc<DataEndpoint>>>>,
    /// Set when the ExeUnit's own endpoint was registered: that takes
    /// precedence, and gftp then goes through the provider's yagna.
    calls_endpoint: Rc<Cell<bool>>,
    /// Held while a session is set up, so concurrent transfers make one offer.
    state: Mutex<(State, u32)>,
}

/// The gftp data path of `ya_transfer`, and the actor that closes the
/// endpoint on shutdown.
#[derive(Clone)]
pub struct DataChannel {
    inner: Rc<Inner>,
}

impl DataChannel {
    /// Starts the endpoint in the background, if the provider's yagna
    /// enables the data channel. `None` if this ExeUnit runs without one.
    pub fn start(
        activity_id: Option<String>,
        report_url: Option<String>,
        requestor: Option<NodeId>,
        calls_endpoint: Rc<Cell<bool>>,
    ) -> Option<DataChannel> {
        let (activity_id, report_url, requestor) = (activity_id?, report_url?, requestor?);
        if std::env::var(KILL_SWITCH).is_ok_and(|v| v.eq_ignore_ascii_case("off")) {
            log::info!("Data channel disabled by {KILL_SWITCH}");
            return None;
        }
        let endpoint = start_endpoint(requestor).boxed_local().shared();
        // Bind now, so the first transfer does not wait for relays.
        tokio::task::spawn_local(endpoint.clone());
        Some(DataChannel {
            inner: Rc::new(Inner {
                activity_id,
                report_url,
                requestor,
                ranges: range_config(),
                endpoint,
                calls_endpoint,
                state: Mutex::new((State::Idle, 0)),
            }),
        })
    }

    async fn close(&self) {
        if let Some(Some(ep)) = self.inner.endpoint.peek() {
            ep.close().await;
        }
    }
}

async fn start_endpoint(requestor: NodeId) -> Option<Rc<DataEndpoint>> {
    let config = bus::service(net::local::BUS_ID)
        .send(GetDataChannelConfig {})
        .timeout(Some(CONFIG_TIMEOUT))
        .await;
    let config = match config {
        Ok(Ok(Ok(config))) if config.enabled => config,
        Ok(Ok(Ok(_))) => {
            log::info!("Data channel disabled by the provider's yagna");
            return None;
        }
        Ok(Ok(Err(e))) => {
            log::info!("Data channel not available: {e}");
            return None;
        }
        // An older yagna, or another net backend.
        Ok(Err(e)) => {
            log::info!("Data channel not available: {e}");
            return None;
        }
        Err(_) => {
            log::info!("Data channel not available: no configuration in time");
            return None;
        }
    };
    if !config
        .versions
        .iter()
        .any(|v| ya_data_channel::VERSIONS.contains(v))
    {
        log::info!("Data channel not available: no common protocol version");
        return None;
    }
    let transport = match config.transport.as_str() {
        "relay-only" => TransportMode::RelayOnly,
        _ => TransportMode::DirectAndRelay,
    };
    let started = DataEndpoint::start(ClientConfig {
        relays: config.relay_urls,
        relay_ca_pem: config.relay_ca_pem,
        transport,
        bind_addr: None,
        peer: to_p2p(requestor),
    });
    match started {
        Ok(endpoint) => Some(Rc::new(endpoint)),
        Err(e) => {
            log::warn!("Data channel endpoint not started: {e}");
            None
        }
    }
}

impl Inner {
    /// The current session, or a new one.
    async fn session(&self) -> Result<Session, String> {
        if self.calls_endpoint.get() {
            return Err("the ExeUnit's own endpoint is registered".into());
        }
        let mut guard = self.state.lock().await;
        let (state, failures) = &mut *guard;
        match state {
            State::Disabled(reason) => return Err(reason.clone()),
            State::Backoff(until) if Instant::now() < *until => {
                return Err("backing off after failures".into())
            }
            State::Ready(session)
                if SystemTime::now() + RENEW_MARGIN < session.admitted_until() =>
            {
                return Ok(session.clone())
            }
            _ => {}
        }
        match self.offer().await {
            Ok(session) => {
                *state = State::Ready(session.clone());
                *failures = 0;
                Ok(session)
            }
            Err(Refusal::Final(reason)) => {
                log::info!("Data channel disabled for this activity: {reason}");
                *state = State::Disabled(reason.clone());
                Err(reason)
            }
            Err(Refusal::Retry(after, reason)) => {
                *state = State::Backoff(Instant::now() + after);
                Err(reason)
            }
            Err(Refusal::Failed(reason)) => {
                *failures += 1;
                *state = if *failures >= MAX_FAILURES {
                    State::Backoff(Instant::now() + BACKOFF)
                } else {
                    State::Idle
                };
                Err(reason)
            }
        }
    }

    /// Offers the endpoint to the requestor, through the provider's yagna,
    /// and connects.
    async fn offer(&self) -> Result<Session, Refusal> {
        let endpoint = match self.endpoint.clone().await {
            Some(endpoint) => endpoint,
            None => return Err(Refusal::Final("no data channel endpoint".into())),
        };
        let record = endpoint
            .local_record()
            .await
            .map_err(|e| Refusal::Failed(e.to_string()))?;
        let result = bus::service(&self.report_url)
            .send(OpenDataChannel {
                activity_id: self.activity_id.clone(),
                record,
                versions: ya_data_channel::VERSIONS.to_vec(),
            })
            .timeout(Some(OPEN_TIMEOUT))
            .await;
        let grant = match result {
            Ok(Ok(Ok(OpenDataChannelResult::Granted(grant)))) => grant,
            Ok(Ok(Ok(OpenDataChannelResult::Unavailable {
                reason,
                retry_after_secs: None,
            }))) => return Err(Refusal::Final(reason)),
            Ok(Ok(Ok(OpenDataChannelResult::Unavailable {
                reason,
                retry_after_secs: Some(secs),
            }))) => return Err(Refusal::Retry(Duration::from_secs(secs as u64), reason)),
            Ok(Ok(Err(e))) => return Err(Refusal::Final(e.to_string())),
            // The provider's yagna does not know the call.
            Ok(Err(e)) => return Err(Refusal::Final(e.to_string())),
            Err(_) => return Err(Refusal::Failed("no answer from yagna".into())),
        };
        if grant.requestor_id != self.requestor {
            return Err(Refusal::Final(format!(
                "granted by {}, not the requestor {}",
                grant.requestor_id, self.requestor
            )));
        }
        endpoint
            .connect_to(Grant {
                requestor: to_p2p(grant.requestor_id),
                record: grant.requestor_record,
                admitted_until: grant.admitted_until,
                max_streams: grant.max_streams,
            })
            .await
            .map_err(|e| Refusal::Failed(e.to_string()))
    }

    /// The requestor no longer knows the session (restart, expiry).
    async fn forget(&self) {
        let mut guard = self.state.lock().await;
        if matches!(guard.0, State::Ready(_)) {
            guard.0 = State::Idle;
        }
    }

    async fn failed(&self) {
        let mut guard = self.state.lock().await;
        guard.1 += 1;
        if guard.1 >= MAX_FAILURES {
            guard.0 = State::Backoff(Instant::now() + BACKOFF);
        }
    }

    async fn disable(&self, reason: String) {
        self.state.lock().await.0 = State::Disabled(reason);
    }

    async fn open(&self, node: NodeId, name: String, offset: u64) -> Result<GetStream, String> {
        let session = self.session().await?;
        let node = to_p2p(node);
        if !session.serves(node) {
            return Err(format!("{node} is not the requestor's"));
        }
        // gftp names published files by their SHA3-256.
        let url_hash =
            (name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())).then(|| name.clone());
        let first = self
            .get(&session, node, name.clone(), offset, url_hash.clone())
            .await;
        let opened = match first {
            Ok(get) => Ok((get, session)),
            Err(OpenError::NotAdmitted) => {
                self.forget().await;
                let session = self.session().await?;
                self.get(&session, node, name, offset, url_hash)
                    .await
                    .map(|get| (get, session))
                    .map_err(|e| e.to_string())
            }
            Err(OpenError::Unsupported) => {
                self.disable("not supported by the requestor".into()).await;
                Err(OpenError::Unsupported.to_string())
            }
            // The file or the request, not the channel.
            Err(e @ OpenError::Refused(_)) | Err(e @ OpenError::Busy) => Err(e.to_string()),
            Err(e) => {
                self.failed().await;
                Err(e.to_string())
            }
        };
        let (get, session) = opened?;
        let streams = if get.length > self.ranges.piece {
            self.ranges.streams
        } else {
            1
        };
        log::info!(
            "Data channel: receiving {} B from {} over the data channel ({:?} path, {} stream{})",
            get.length,
            self.requestor,
            session.path(),
            streams,
            if streams == 1 { "" } else { "s" }
        );
        Ok(get)
    }

    /// One stream, or ranges on parallel streams for a large file.
    async fn get(
        &self,
        session: &Session,
        node: ya_data_channel::NodeId,
        name: String,
        offset: u64,
        url_hash: Option<String>,
    ) -> Result<GetStream, OpenError> {
        if self.ranges.streams > 1 {
            session
                .get_ranges(node, name, offset, url_hash, self.ranges)
                .await
        } else {
            session.get(node, name, offset, url_hash).await
        }
    }
}

enum Refusal {
    /// Do not ask again during this activity.
    Final(String),
    Retry(Duration, String),
    /// Counts towards the backoff.
    Failed(String),
}

impl GftpDataPath for DataChannel {
    fn get(
        &self,
        node: NodeId,
        name: String,
        offset: u64,
    ) -> LocalBoxFuture<'static, Result<DataGet, DataPathError>> {
        let inner = self.inner.clone();
        async move {
            let get = match tokio::time::timeout(SETUP_BUDGET, inner.open(node, name, offset)).await
            {
                Ok(Ok(get)) => get,
                Ok(Err(reason)) => return Err(DataPathError::Unavailable(reason)),
                Err(_) => {
                    inner.failed().await;
                    return Err(DataPathError::Unavailable(format!(
                        "no data channel within {} s",
                        SETUP_BUDGET.as_secs()
                    )));
                }
            };
            let chunks = futures::stream::unfold(get.rx, |mut rx| async move {
                let item = rx.recv().await?;
                Some((item, rx))
            })
            .map(|item| {
                item.map_err(|e| match e {
                    DataError::Integrity(msg) => DataPathError::Integrity(msg),
                    DataError::Transfer(msg) => DataPathError::Transfer(msg),
                })
            });
            Ok(DataGet {
                size: get.size,
                chunks: chunks.boxed_local(),
            })
        }
        .boxed_local()
    }
}

/// Closes the endpoint when the ExeUnit shuts down, after its transfers
/// were aborted.
pub struct DataChannelService(pub DataChannel);

impl Actor for DataChannelService {
    type Context = Context<Self>;
}

impl Handler<Shutdown> for DataChannelService {
    type Result = ResponseFuture<crate::Result<()>>;

    fn handle(&mut self, _: Shutdown, ctx: &mut Self::Context) -> Self::Result {
        ctx.stop();
        let channel = self.0.clone();
        async move {
            channel.close().await;
            Ok(())
        }
        .boxed_local()
    }
}
