//! The requestor's end of ExeUnit endpoints.
//!
//! * The activity service hands over the endpoint of a `Create` answer
//!   (`AdmitExeUnitEndpoint`). [`admit`] checks the voucher against the
//!   agreement's parties and the record against the voucher; a [`Link`]
//!   for the activity then keeps a connection to the endpoint
//!   ([`keep_connected`]). `RevokeExeUnitEndpoint` (on destroy) drops it.
//! * The links of a requestor identity dial from a golem-p2p endpoint of
//!   that identity alone, signed through the identity service: an ExeUnit
//!   serves the agreement's requestor only. The endpoint is bound when the
//!   first offer for that identity is admitted, or when the activity
//!   service asks for its record for a `Create` (`GetExeUnitLinkRecord`),
//!   has no discovery, publishes nothing and serves nothing, and is closed
//!   [`LINGER`] after its last link ended (or after it was bound, if no
//!   link came). A node that never admits an offer nor is asked for a
//!   record binds nothing and starts nothing.
//! * The endpoints and the links run on a runtime of their own
//!   ([`Requestor`]); GSB calls are made on the net thread.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime};

use futures::future::LocalBoxFuture;
use tokio::runtime::Handle;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{mpsc, oneshot, watch};

use ya_client_model::market::agreement::State as AgreementState;
use ya_core_model::activity::{self, DataChannelOffer, GetEndpoint};
use ya_core_model::market;
use ya_core_model::net::local::{AdmitExeUnitEndpoint, DataChannelConfig, GetExeUnitLinkRecord};
use ya_core_model::net::{self, RemoteEndpoint};
use ya_core_model::NodeId;
use ya_data_channel::client::{
    excluded_interfaces, relay_configs, relay_tls, Addresses, CALLS_RECORD_TTL, CONNECT_TIMEOUT,
};
use ya_data_channel::exeunit::CALLS_VERSION;
use ya_data_channel::golem_p2p::iroh::endpoint::ConnectionError;
use ya_data_channel::golem_p2p::{
    Direction, Endpoint, Event, Identities, TransportMode, VerifiedRecord,
};
use ya_data_channel::voucher::{SignedVoucher, Voucher, VoucherRole};
use ya_service_bus::{typed, RpcEndpoint};

use ya_core_model::net::local::RevokeExeUnitEndpoint;
use ya_core_model::net::GenericNetError;

use super::{to_p2p, LinkCounters};
use link::{BusReceiver, Counters, Link, Links};
use signer::GsbSigner;

mod link;
mod signer;

/// Links at once, over all identities.
const MAX_LINKS: usize = 1024;
/// Redials of a link wait 1, 2, 4 … s, at most this long.
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A connection that lasted this long starts the backoff anew.
const STABLE: Duration = Duration::from_secs(60);
/// One dial.
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);
/// Failed dials in a row before the provider is asked for the current
/// offer.
const REFRESH_AFTER: u32 = 2;
/// `GetEndpoint` to the provider, over this net.
const GET_ENDPOINT_TIMEOUT: Duration = Duration::from_secs(30);
/// Calls to the services of this node.
const LOCAL_CALL: Duration = Duration::from_secs(5);
/// An endpoint without links is closed after this long.
const LINGER: Duration = Duration::from_secs(300);
/// How often endpoints without links are looked for.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// How long a `Create` waits for the record of an endpoint being bound.
/// Without relays a bind takes milliseconds; with relays golem-p2p waits up
/// to 3 s for one before it signs the first record.
const RECORD_WAIT: Duration = Duration::from_secs(2);

/// The links' endpoints and runtime, once an offer was admitted.
static REQUESTOR: Mutex<Option<Arc<Requestor>>> = Mutex::new(None);
/// Calls of linked activities, for the life of the process.
static COUNTERS: LazyLock<Arc<Counters>> = LazyLock::new(Default::default);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn counters() -> Arc<Counters> {
    COUNTERS.clone()
}

/// What the links' endpoints are built with: the settings of the
/// ExeUnits' endpoints.
#[derive(Clone, Debug)]
pub(super) struct Config {
    relays: Vec<String>,
    relay_ca_pem: Option<String>,
    transport: TransportMode,
    addresses: Addresses,
}

impl Config {
    pub(super) fn of(answer: &DataChannelConfig) -> Config {
        Config {
            relays: answer.relay_urls.clone(),
            relay_ca_pem: answer.relay_ca_pem.clone(),
            transport: match answer.transport.as_str() {
                "relay-only" => TransportMode::RelayOnly,
                _ => TransportMode::DirectAndRelay,
            },
            addresses: Addresses::named(&answer.addresses),
        }
    }
}

/// Whether the offer is one for this activity: the voucher signed by the
/// agreement's provider, in date, for the agreement's requestor, the
/// agreement and the activity; the record that of the vouched endpoint and
/// instance, with the vouched identity alone.
fn check_offer(
    msg: &AdmitExeUnitEndpoint,
    now: SystemTime,
) -> Result<(Voucher, VerifiedRecord), String> {
    if !msg.versions.contains(&CALLS_VERSION) {
        return Err("no common protocol version".into());
    }
    let voucher = SignedVoucher::verify(&msg.voucher, now).map_err(|e| format!("voucher: {e}"))?;
    if voucher.role != VoucherRole::ExeUnit {
        return Err("voucher is not for an ExeUnit".into());
    }
    if voucher.principal() != to_p2p(msg.provider_id) {
        return Err(format!(
            "voucher of {}, not of the provider",
            voucher.principal()
        ));
    }
    if voucher.counterparty() != to_p2p(msg.requestor_id) {
        return Err(format!(
            "voucher for {}, not for the requestor",
            voucher.counterparty()
        ));
    }
    if voucher.agreement_id != msg.agreement_id {
        return Err(format!("voucher of agreement {}", voucher.agreement_id));
    }
    if voucher.activity_id != msg.activity_id {
        return Err(format!("voucher of activity {}", voucher.activity_id));
    }
    let record = VerifiedRecord::verify_at(&msg.record, now).map_err(|e| format!("record: {e}"))?;
    if record.identities() != [voucher.subject()] {
        return Err(format!(
            "record lists {:?}, not only {}",
            record.identities(),
            voucher.subject()
        ));
    }
    if record.endpoint_id().as_bytes() != &voucher.subject_endpoint
        || record.instance_id() != voucher.subject_instance
    {
        return Err("record is not of the vouched endpoint".into());
    }
    Ok((voucher, record))
}

/// Answers `AdmitExeUnitEndpoint`, `RevokeExeUnitEndpoint` and
/// `GetExeUnitLinkRecord`. `config` is `Err` when ExeUnit endpoints are
/// off: every offer is refused, and no record given.
pub(super) fn bind(config: Result<Config, String>) {
    let records = config.clone().ok();
    let _ = typed::bind(net::local::BUS_ID, move |msg: GetExeUnitLinkRecord| {
        let config = records.clone();
        async move {
            Ok(match config {
                Some(config) => link_record(&config, msg.requestor_id).await,
                None => Vec::new(),
            })
        }
    });
    let _ = typed::bind(net::local::BUS_ID, move |msg: AdmitExeUnitEndpoint| {
        let admitted = admit(config.as_ref().map_err(String::as_str), &msg);
        if let Err(e) = &admitted {
            log::debug!(
                "Net: ExeUnit endpoint of activity {} not admitted: {e}",
                msg.activity_id
            );
        }
        futures::future::ready(admitted.map_err(GenericNetError))
    });
    let _ = typed::bind(net::local::BUS_ID, |msg: RevokeExeUnitEndpoint| {
        if revoke(&msg.activity_id) {
            log::info!(
                "Net: link to the ExeUnit of activity {} dropped",
                msg.activity_id
            );
        }
        futures::future::ok(())
    });
}

/// Requestor side, on the net thread: admits the ExeUnit endpoint of a
/// `Create` answer and starts its link. `config` is `Err` when ExeUnit
/// endpoints are off.
fn admit(config: Result<&Config, &str>, msg: &AdmitExeUnitEndpoint) -> Result<(), String> {
    let config = config?;
    let (voucher, record) = check_offer(msg, SystemTime::now())?;
    requestor(config)?.add_link(msg, &voucher, record, false)
}

/// Requestor side, on the net thread: the record of the endpoint of `r`'s
/// links for a `Create`, the endpoint bound now if it is not.
async fn link_record(config: &Config, r: NodeId) -> Vec<u8> {
    match requestor(config) {
        Ok(requestor) => requestor.record(r).await,
        Err(e) => {
            log::debug!("Net: no record of the ExeUnit links as {r}: {e}");
            Vec::new()
        }
    }
}

/// Requestor side: the activity is over. Whether it had a link.
fn revoke(activity_id: &str) -> bool {
    let requestor = lock(&REQUESTOR).clone();
    requestor.is_some_and(|r| r.links.revoke(activity_id))
}

/// The link a call from `caller` to `remote` may go on: an allowlisted call
/// of an activity with a link between the two. Calls of a node that never
/// admitted an offer return at once.
pub(super) fn link_for(caller: NodeId, remote: NodeId, address: &str) -> Option<LinkCall> {
    let requestor = lock(&REQUESTOR).clone()?;
    let activity_id = link::call_activity(address, remote)?;
    let link = requestor.links.get(&activity_id)?;
    if link.requestor != caller || link.provider != remote {
        return None;
    }
    Some(LinkCall {
        rt: requestor.rt.clone(),
        link,
    })
}

/// The counters, with the links and endpoints there are now.
pub(super) fn snapshot() -> LinkCounters {
    let mut counters = COUNTERS.snapshot();
    // Not one whose net thread is gone (in tests, each runs its own).
    let requestor = lock(&REQUESTOR).clone();
    if let Some(r) = requestor.filter(|r| !r.local.is_closed()) {
        counters.links = r.links.len();
        counters.connected = r.links.connected();
        let nodes = lock(&r.nodes);
        counters.endpoints = nodes.len();
        counters.refused_attempts = nodes
            .values()
            .map(|node| match &*node.state.borrow() {
                BindState::Bound(ep) => ep.stats().handshakes_failed,
                _ => 0,
            })
            .sum();
    }
    counters
}

/// A call of a linked activity.
pub(crate) struct LinkCall {
    rt: Handle,
    link: Arc<Link>,
}

impl LinkCall {
    /// Sends the call (on the net thread): on the link if it is up and the
    /// path rule allows, else with `old_path`.
    pub(crate) fn forward<P, O>(
        self,
        address: String,
        msg: &[u8],
        is_p2p: P,
        old_path: O,
    ) -> BusReceiver
    where
        P: FnOnce() -> LocalBoxFuture<'static, bool> + 'static,
        O: FnOnce() -> BusReceiver + 'static,
    {
        link::forward(
            self.rt,
            counters(),
            self.link,
            address,
            msg,
            is_p2p,
            old_path,
        )
    }
}

#[derive(Clone)]
enum BindState {
    Binding,
    Bound(Endpoint),
    Failed(String),
}

/// The endpoint of one requestor identity.
struct Node {
    state: watch::Receiver<BindState>,
    /// Since when it has had no link.
    idle: Option<Instant>,
}

/// Calls the links need from the services of this node, made on the net
/// thread.
enum LocalCall {
    /// `GetEndpoint` to the provider, over this net.
    Offer {
        requestor: NodeId,
        provider: NodeId,
        activity_id: String,
        reply: oneshot::Sender<Result<Option<DataChannelOffer>, String>>,
    },
    /// Whether the market still has the agreement approved; `None` if it
    /// cannot tell.
    Approved {
        agreement_id: String,
        reply: oneshot::Sender<Option<bool>>,
    },
}

/// The links, their endpoints and their runtime.
struct Requestor {
    rt: Handle,
    config: Config,
    signer: GsbSigner,
    local: mpsc::Sender<LocalCall>,
    nodes: Mutex<HashMap<NodeId, Node>>,
    links: Arc<Links>,
    stop: Mutex<Option<oneshot::Sender<()>>>,
}

/// The requestor side, started on the first call (on the net thread).
fn requestor(config: &Config) -> Result<Arc<Requestor>, String> {
    let mut slot = lock(&REQUESTOR);
    if let Some(r) = slot.as_ref().filter(|r| !r.local.is_closed()) {
        return Ok(r.clone());
    }
    // The net thread it was started on is gone (in tests, each runs its
    // own).
    if let Some(old) = slot.take() {
        old.shutdown();
    }
    let r = Requestor::start(config.clone())?;
    *slot = Some(r.clone());
    Ok(r)
}

/// A runtime on a thread of its own, until `stop` is sent.
fn runtime() -> Result<(Handle, oneshot::Sender<()>), String> {
    let (handle_tx, handle_rx) = std::sync::mpsc::sync_channel(1);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    std::thread::Builder::new()
        .name("exeunit-links".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("exeunit-links")
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = handle_tx.send(Err(e.to_string()));
                    return;
                }
            };
            let _ = handle_tx.send(Ok(rt.handle().clone()));
            rt.block_on(async {
                let _ = stop_rx.await;
            });
            // Not from an async context: dropping a runtime there panics.
            rt.shutdown_timeout(Duration::from_secs(2));
        })
        .map_err(|e| e.to_string())?;
    let rt = handle_rx.recv().map_err(|e| e.to_string())??;
    Ok((rt, stop_tx))
}

impl Requestor {
    fn start(config: Config) -> Result<Arc<Requestor>, String> {
        let (rt, stop) = runtime()?;
        let (sign_tx, sign_rx) = mpsc::channel(16);
        tokio::task::spawn_local(signer::serve(sign_rx));
        let (local, local_rx) = mpsc::channel(64);
        tokio::task::spawn_local(serve_local(local_rx));
        let requestor = Arc::new(Requestor {
            rt,
            config,
            signer: GsbSigner::new(sign_tx),
            local,
            nodes: Default::default(),
            links: Default::default(),
            stop: Mutex::new(Some(stop)),
        });
        requestor.rt.spawn(sweep(Arc::downgrade(&requestor)));
        log::info!("Net: ExeUnit links started");
        Ok(requestor)
    }

    /// Stops every link and the runtime.
    fn shutdown(&self) {
        self.links.stop_all();
        if let Some(stop) = lock(&self.stop).take() {
            let _ = stop.send(());
        }
    }

    fn add_link(
        self: &Arc<Self>,
        msg: &AdmitExeUnitEndpoint,
        voucher: &Voucher,
        record: VerifiedRecord,
        refreshed: bool,
    ) -> Result<(), String> {
        let link = Link::new(
            msg.activity_id.clone(),
            msg.agreement_id.clone(),
            msg.requestor_id,
            msg.provider_id,
            voucher.subject(),
            record.endpoint_id(),
            record.instance_id(),
        );
        if !self.links.insert(link.clone(), MAX_LINKS) {
            return Err(format!("{MAX_LINKS} links already"));
        }
        let node = self.node(msg.requestor_id);
        log::info!(
            "Net: ExeUnit endpoint {} admitted for activity {}",
            record.endpoint_id().fmt_short(),
            msg.activity_id
        );
        self.rt
            .spawn(keep_connected(self.clone(), node, link, record, refreshed));
        Ok(())
    }

    /// The endpoint of `r`, being bound if it is not yet. One that failed
    /// is bound again.
    fn node(&self, r: NodeId) -> watch::Receiver<BindState> {
        let mut nodes = lock(&self.nodes);
        if let Some(node) = nodes.get_mut(&r) {
            if !matches!(*node.state.borrow(), BindState::Failed(_)) {
                node.idle = None;
                return node.state.clone();
            }
        }
        let (tx, rx) = watch::channel(BindState::Binding);
        let (config, signer) = (self.config.clone(), self.signer.clone());
        self.rt.spawn(async move {
            let state = match bind_endpoint(&config, signer, r).await {
                Ok(ep) => {
                    log::info!(
                        "Net: endpoint {} of the ExeUnit links bound as {r}",
                        ep.endpoint_id().fmt_short()
                    );
                    BindState::Bound(ep)
                }
                Err(e) => {
                    log::warn!(
                        "Net: no endpoint for ExeUnit links as {r}: {e}; its calls go to the providers"
                    );
                    BindState::Failed(e)
                }
            };
            let _ = tx.send(state);
            // Keep the sender, so receivers see the final state.
            tx.closed().await;
        });
        nodes.insert(
            r,
            Node {
                state: rx.clone(),
                idle: None,
            },
        );
        rx
    }

    /// The record of the endpoint of `r`, for a `Create` to a provider whose
    /// ExeUnits open their NAT toward it. Empty if the endpoint is not bound
    /// within [`RECORD_WAIT`], or its record lists no direct address
    /// (nothing to open toward). One bound here that no link uses is closed
    /// [`LINGER`] later, as any other.
    async fn record(&self, r: NodeId) -> Vec<u8> {
        let ep = match tokio::time::timeout(RECORD_WAIT, bound(self.node(r))).await {
            Ok(Ok(ep)) => ep,
            Ok(Err(e)) => {
                log::debug!("Net: no record of the ExeUnit links as {r}: {e}");
                return Vec::new();
            }
            Err(_) => {
                log::debug!(
                    "Net: endpoint of the ExeUnit links as {r} not bound within {} s; `Create` goes without its record",
                    RECORD_WAIT.as_secs()
                );
                return Vec::new();
            }
        };
        let record = ep.local_record();
        if record.record().direct_addrs.is_empty() {
            log::debug!("Net: endpoint of the ExeUnit links as {r} has no direct address");
            return Vec::new();
        }
        record.to_bytes().to_vec()
    }

    /// Endpoints whose identity has had no link for [`LINGER`], taken out
    /// to be closed.
    fn idle_endpoints(&self, now: Instant) -> Vec<Endpoint> {
        let mut closing = Vec::new();
        lock(&self.nodes).retain(|r, node| {
            if self.links.any_of(*r) {
                node.idle = None;
                return true;
            }
            let since = *node.idle.get_or_insert(now);
            if now.duration_since(since) < LINGER {
                return true;
            }
            if let BindState::Bound(ep) = &*node.state.borrow() {
                closing.push(ep.clone());
            }
            false
        });
        closing
    }

    async fn local_call<T>(
        &self,
        call: impl FnOnce(oneshot::Sender<T>) -> LocalCall,
    ) -> Result<T, String> {
        let (reply, rx) = oneshot::channel();
        self.local
            .send(call(reply))
            .await
            .map_err(|_| "net service stopped".to_string())?;
        rx.await.map_err(|_| "net service stopped".to_string())
    }

    /// The provider's current offer for the link's activity, checked as
    /// the first one was.
    async fn current_offer(
        &self,
        link: &Link,
    ) -> Result<(AdmitExeUnitEndpoint, Voucher, VerifiedRecord), String> {
        let offer = self
            .local_call(|reply| LocalCall::Offer {
                requestor: link.requestor,
                provider: link.provider,
                activity_id: link.activity_id.clone(),
                reply,
            })
            .await??
            .ok_or("the provider has none")?;
        let msg = AdmitExeUnitEndpoint {
            activity_id: link.activity_id.clone(),
            agreement_id: link.agreement_id.clone(),
            requestor_id: link.requestor,
            provider_id: link.provider,
            voucher: offer.voucher,
            record: offer.record,
            versions: offer.versions,
        };
        let (voucher, record) = check_offer(&msg, SystemTime::now())?;
        Ok((msg, voucher, record))
    }

    /// Whether the agreement may still have activities. When the market
    /// cannot tell, it may.
    async fn approved(&self, agreement_id: &str) -> bool {
        let approved = self
            .local_call(|reply| LocalCall::Approved {
                agreement_id: agreement_id.to_string(),
                reply,
            })
            .await;
        approved.ok().flatten().unwrap_or(true)
    }
}

/// The endpoint of the links of `r`: only `r` in its record.
async fn bind_endpoint(config: &Config, signer: GsbSigner, r: NodeId) -> Result<Endpoint, String> {
    let mut builder = Endpoint::builder(signer, Identities::new(to_p2p(r)))
        .transport_mode(config.transport)
        // Never published: an ExeUnit gets it on our connection.
        .record_ttl(CALLS_RECORD_TTL)
        .max_connections(MAX_LINKS)
        .connect_timeout(CONNECT_TIMEOUT)
        .online_timeout(Duration::from_secs(3));
    for relay in relay_configs(&config.relays)? {
        builder = builder.relay_config(relay);
    }
    if let Some(pem) = &config.relay_ca_pem {
        builder = builder.relay_tls(relay_tls(pem)?);
    }
    for pattern in excluded_interfaces(config.addresses).await {
        builder = builder.exclude_interface(pattern);
    }
    let ep = builder.bind().await.map_err(|e| e.to_string())?;
    tokio::spawn(serve_nothing(ep.clone()));
    Ok(ep)
}

/// Nothing is served here: streams of peers are refused, and connections
/// they opened are closed. Only the links dial.
async fn serve_nothing(ep: Endpoint) {
    let close_incoming = |ep: &Endpoint| {
        for conn in ep.connections() {
            if conn.direction() == Direction::Incoming {
                conn.close();
            }
        }
    };
    let mut events = ep.subscribe();
    let refuse = async {
        while let Some(incoming) = ep.accept().await {
            drop(incoming);
        }
    };
    let close = async {
        loop {
            match events.recv().await {
                Ok(Event::Connected {
                    direction: Direction::Incoming,
                    ..
                })
                | Err(RecvError::Lagged(_)) => close_incoming(&ep),
                Ok(_) => {}
                Err(RecvError::Closed) => return,
            }
        }
    };
    futures::join!(refuse, close);
}

async fn bound(mut state: watch::Receiver<BindState>) -> Result<Endpoint, String> {
    let state = state
        .wait_for(|s| !matches!(s, BindState::Binding))
        .await
        .map_err(|_| "endpoint task ended".to_string())?;
    match &*state {
        BindState::Bound(ep) => Ok(ep.clone()),
        BindState::Failed(e) => Err(e.clone()),
        BindState::Binding => Err("not bound".into()),
    }
}

/// Runs a link until it is stopped or given up, then drops it.
async fn keep_connected(
    requestor: Arc<Requestor>,
    node: watch::Receiver<BindState>,
    link: Arc<Link>,
    record: VerifiedRecord,
    refreshed: bool,
) {
    let ep = tokio::select! {
        _ = link.stopped() => None,
        ep = bound(node) => match ep {
            Ok(ep) => Some(ep),
            Err(e) => {
                log::debug!(
                    "Net: ExeUnit of activity {} not dialed, no endpoint as {}: {e}",
                    link.activity_id,
                    link.requestor
                );
                None
            }
        },
    };
    if let Some(ep) = ep {
        dial(&requestor, &ep, &link, record, refreshed).await;
    }
    link.set_conn(None);
    requestor.links.remove_link(&link);
    log::info!(
        "Net: no longer dialing the ExeUnit of activity {}; calls of linked activities so far: {}",
        link.activity_id,
        counters()
    );
}

/// Keeps a connection to the link's endpoint until the link is stopped:
/// dials, and after a failure or a close redials after 1, 2, 4 … 60 s.
/// When the record we have has expired, dials keep failing or the ExeUnit
/// closed the connection, asks the provider for the current offer, once
/// per connection; without one, gives up, and the activity's calls go to
/// the provider. The only place that dials an ExeUnit endpoint.
async fn dial(
    requestor: &Arc<Requestor>,
    ep: &Endpoint,
    link: &Arc<Link>,
    record: VerifiedRecord,
    mut refreshed: bool,
) {
    // `E` is in no directory: the dial resolves it from here.
    ep.record_store().insert(&record);
    let mut backoff = Duration::from_secs(1);
    let mut failures = 0;
    let mut closed_by_peer = false;
    let mut first = true;
    loop {
        if link.is_stopped() {
            return;
        }
        let expired = ep.record_store().resolve(&link.subject).is_none();
        if expired || closed_by_peer || failures >= REFRESH_AFTER {
            if refreshed {
                log::info!(
                    "Net: ExeUnit of activity {} unreachable; its calls go to the provider",
                    link.activity_id
                );
                return;
            }
            refreshed = true;
            log::debug!(
                "Net: asking the provider for the endpoint of activity {} (expired {expired}, closed {closed_by_peer}, failed dials {failures})",
                link.activity_id
            );
            let offer = tokio::select! {
                _ = link.stopped() => return,
                offer = requestor.current_offer(link) => offer,
            };
            match offer {
                Ok((_, _, record))
                    if record.endpoint_id() == link.endpoint
                        && record.instance_id() == link.instance =>
                {
                    COUNTERS.refreshed();
                    ep.record_store().insert(&record);
                    (failures, closed_by_peer) = (0, false);
                }
                Ok((msg, voucher, record)) => {
                    // Another endpoint: a link of its own.
                    COUNTERS.refreshed();
                    if let Err(e) = requestor.add_link(&msg, &voucher, record, true) {
                        log::info!("Net: ExeUnit of activity {}: {e}", link.activity_id);
                    }
                    return;
                }
                Err(e) => {
                    log::info!(
                        "Net: no current endpoint of activity {} from the provider: {e}; its calls go to the provider",
                        link.activity_id
                    );
                    return;
                }
            }
        }
        if !std::mem::take(&mut first) {
            COUNTERS.redial();
        }
        let dialed = tokio::select! {
            _ = link.stopped() => return,
            dialed = tokio::time::timeout(DIAL_TIMEOUT, ep.connect(link.subject)) => dialed,
        };
        match dialed {
            Ok(Ok(conn)) if link.is_vouched(&conn) => {
                log::info!(
                    "Net: connected to the ExeUnit of activity {} ({:?} path)",
                    link.activity_id,
                    conn.path()
                );
                link.set_conn(Some(conn.clone()));
                (failures, refreshed) = (0, false);
                let since = Instant::now();
                tokio::select! {
                    _ = link.stopped() => {
                        conn.close();
                        return;
                    }
                    _ = conn.closed() => {}
                }
                link.set_conn(None);
                closed_by_peer = matches!(
                    conn.iroh_connection().close_reason(),
                    Some(ConnectionError::ApplicationClosed(_))
                );
                log::info!(
                    "Net: connection to the ExeUnit of activity {} closed{}",
                    link.activity_id,
                    if closed_by_peer {
                        " by the ExeUnit"
                    } else {
                        ""
                    }
                );
                if since.elapsed() >= STABLE {
                    backoff = Duration::from_secs(1);
                }
                if !requestor.approved(&link.agreement_id).await {
                    log::info!(
                        "Net: agreement of activity {} ended; its link is dropped",
                        link.activity_id
                    );
                    return;
                }
            }
            Ok(Ok(conn)) => {
                // `E` is throwaway: another endpoint or instance with it is
                // not what the provider vouched for.
                log::warn!(
                    "Net: ExeUnit of activity {} answered from an endpoint not vouched for",
                    link.activity_id
                );
                conn.close();
                failures += 1;
            }
            Ok(Err(e)) => {
                log::debug!(
                    "Net: dialing the ExeUnit of activity {} failed: {e}",
                    link.activity_id
                );
                failures += 1;
            }
            Err(_) => {
                log::debug!(
                    "Net: dialing the ExeUnit of activity {} timed out",
                    link.activity_id
                );
                failures += 1;
            }
        }
        tokio::select! {
            _ = link.stopped() => return,
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Closes the endpoints of identities without links for [`LINGER`].
async fn sweep(requestor: Weak<Requestor>) {
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tick.tick().await;
        let Some(requestor) = requestor.upgrade() else {
            return;
        };
        for ep in requestor.idle_endpoints(Instant::now()) {
            log::info!(
                "Net: endpoint {} of the ExeUnit links closed, no links for {}s",
                ep.endpoint_id().fmt_short(),
                LINGER.as_secs()
            );
            ep.close().await;
        }
    }
}

/// Answers the links' calls on the net thread, until the requestor side is
/// gone.
async fn serve_local(mut rx: mpsc::Receiver<LocalCall>) {
    while let Some(call) = rx.recv().await {
        tokio::task::spawn_local(answer(call));
    }
}

async fn answer(call: LocalCall) {
    match call {
        LocalCall::Offer {
            requestor,
            provider,
            activity_id,
            reply,
        } => {
            let ask = net::from(requestor)
                .to(provider)
                .service(activity::BUS_ID)
                .send(GetEndpoint { activity_id });
            let offer = match tokio::time::timeout(GET_ENDPOINT_TIMEOUT, ask).await {
                Ok(Ok(Ok(offer))) => Ok(offer),
                Ok(Ok(Err(e))) => Err(e.to_string()),
                // An older provider does not know the call.
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("no answer".into()),
            };
            let _ = reply.send(offer);
        }
        LocalCall::Approved {
            agreement_id,
            reply,
        } => {
            let get = typed::service(market::local::BUS_ID)
                .send(market::GetAgreement::as_requestor(agreement_id));
            let approved = match tokio::time::timeout(LOCAL_CALL, get).await {
                Ok(Ok(Ok(agreement))) => Some(agreement.state == AgreementState::Approved),
                _ => None,
            };
            let _ = reply.send(approved);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;
    use ya_data_channel::golem_p2p::iroh::SecretKey;
    use ya_data_channel::golem_p2p::record::{sign_record, NodeRecord, RECORD_VERSION};
    use ya_data_channel::golem_p2p::InMemorySigner;

    fn unix(t: SystemTime) -> u64 {
        t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
    }

    /// The provider `P`, the requestor `R` and an ExeUnit endpoint `E`.
    struct Parties {
        signer: InMemorySigner,
        p: NodeId,
        r: NodeId,
        e: ya_data_channel::NodeId,
        key: SecretKey,
    }

    impl Parties {
        fn new() -> Self {
            let signer = InMemorySigner::new();
            let p = super::super::from_p2p(signer.generate());
            let e = signer.generate();
            Parties {
                signer,
                p,
                r: NodeId::from([2u8; 20]),
                e,
                key: SecretKey::generate(),
            }
        }

        fn record(
            &self,
            instance_id: [u8; 16],
            identities: Vec<ya_data_channel::NodeId>,
        ) -> Vec<u8> {
            let record = NodeRecord {
                version: RECORD_VERSION,
                seq: 1,
                expires_at: unix(SystemTime::now() + Duration::from_secs(3600)),
                instance_id,
                endpoint_id: *self.key.public().as_bytes(),
                default_id: identities[0],
                identities,
                relay_urls: Vec::new(),
                direct_addrs: vec!["127.0.0.1:1234".parse().unwrap()],
            };
            let signed = futures::executor::block_on(sign_record(&record, &self.key, &self.signer));
            signed.unwrap().to_bytes().to_vec()
        }

        fn voucher(&self, edit: impl FnOnce(&mut Voucher)) -> Voucher {
            let mut v = Voucher::exe_unit(
                to_p2p(self.p),
                to_p2p(self.r),
                "agreement",
                "activity",
                self.e,
                *self.key.public().as_bytes(),
                [1; 16],
                SystemTime::now(),
            );
            edit(&mut v);
            v
        }

        fn signed(&self, v: &Voucher, by: ya_data_channel::NodeId) -> Vec<u8> {
            let payload = v.encode();
            let digest = Voucher::digest_of(&payload);
            let sig = self.signer.sign_blocking(by, &digest).unwrap();
            SignedVoucher::assemble(payload, sig.as_bytes().to_vec())
        }

        fn offer(&self) -> AdmitExeUnitEndpoint {
            AdmitExeUnitEndpoint {
                activity_id: "activity".into(),
                agreement_id: "agreement".into(),
                requestor_id: self.r,
                provider_id: self.p,
                voucher: self.signed(&self.voucher(|_| {}), to_p2p(self.p)),
                record: self.record([1; 16], vec![self.e]),
                versions: vec![CALLS_VERSION],
            }
        }
    }

    /// The voucher binds the endpoint to the agreement's parties, the
    /// agreement and the activity; the record must be the vouched one.
    #[test]
    fn offers_checked() {
        let k = Parties::new();
        let now = SystemTime::now();
        let (voucher, record) = check_offer(&k.offer(), now).unwrap();
        assert_eq!(voucher.subject(), k.e);
        assert_eq!(record.identities(), [k.e]);

        let other = k.signer.generate();
        let with_voucher = |edit: fn(&mut Voucher), by: Option<ya_data_channel::NodeId>| {
            let v = k.voucher(edit);
            AdmitExeUnitEndpoint {
                voucher: k.signed(&v, by.unwrap_or(to_p2p(k.p))),
                ..k.offer()
            }
        };
        let refused = [
            (
                "no common version",
                AdmitExeUnitEndpoint {
                    versions: vec![1],
                    ..k.offer()
                },
            ),
            (
                "not a voucher",
                AdmitExeUnitEndpoint {
                    voucher: vec![1, 2, 3],
                    ..k.offer()
                },
            ),
            ("signed by another node", with_voucher(|_| {}, Some(other))),
            (
                "not for an ExeUnit",
                with_voucher(|v| v.role = VoucherRole::RequestorAgent, None),
            ),
            (
                "of another provider",
                AdmitExeUnitEndpoint {
                    provider_id: super::super::from_p2p(other),
                    ..k.offer()
                },
            ),
            (
                "for another requestor",
                AdmitExeUnitEndpoint {
                    requestor_id: NodeId::from([3u8; 20]),
                    ..k.offer()
                },
            ),
            (
                "of another agreement",
                AdmitExeUnitEndpoint {
                    agreement_id: "other".into(),
                    ..k.offer()
                },
            ),
            (
                "of another activity",
                AdmitExeUnitEndpoint {
                    activity_id: "other".into(),
                    ..k.offer()
                },
            ),
            (
                "expired",
                with_voucher(
                    |v| {
                        v.issued_at -= 7200;
                        v.expires_at -= 7200;
                    },
                    None,
                ),
            ),
            (
                "a broken record",
                AdmitExeUnitEndpoint {
                    record: {
                        let mut r = k.offer().record;
                        r[10] ^= 1;
                        r
                    },
                    ..k.offer()
                },
            ),
            (
                "a record of more identities",
                AdmitExeUnitEndpoint {
                    record: k.record([1; 16], vec![k.e, other]),
                    ..k.offer()
                },
            ),
            (
                "a record of another instance",
                AdmitExeUnitEndpoint {
                    record: k.record([2; 16], vec![k.e]),
                    ..k.offer()
                },
            ),
        ];
        for (case, msg) in refused {
            assert!(check_offer(&msg, now).is_err(), "{}", case);
        }
        // Another endpoint with the vouched identity.
        let moved = Parties {
            signer: k.signer.clone(),
            key: SecretKey::generate(),
            ..Parties::new()
        };
        let msg = AdmitExeUnitEndpoint {
            record: Parties { e: k.e, ..moved }.record([1; 16], vec![k.e]),
            ..k.offer()
        };
        assert!(check_offer(&msg, now).is_err());
    }

    /// An endpoint that never had a link, as one bound for the record of a
    /// `Create` that got no endpoint, is closed once idle for [`LINGER`].
    #[tokio::test]
    async fn endpoint_without_links_closed() {
        let (sign, _) = mpsc::channel(1);
        let (local, _) = mpsc::channel(1);
        let requestor = Requestor {
            rt: Handle::current(),
            config: Config::of(&super::super::config_answer(&Default::default()).unwrap()),
            signer: GsbSigner::new(sign),
            local,
            nodes: Default::default(),
            links: Default::default(),
            stop: Mutex::new(None),
        };
        let signer = InMemorySigner::new();
        let r = signer.generate();
        let ep = Endpoint::builder(signer, Identities::new(r))
            .transport_mode(TransportMode::DirectOnly)
            .bind_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .bind()
            .await
            .unwrap();
        let (_tx, state) = watch::channel(BindState::Bound(ep.clone()));
        let node = Node { state, idle: None };
        lock(&requestor.nodes).insert(super::super::from_p2p(r), node);
        // The first sweep that sees it idle starts its time.
        let now = Instant::now();
        assert!(requestor.idle_endpoints(now).is_empty());
        let almost = now + LINGER - Duration::from_secs(1);
        assert!(requestor.idle_endpoints(almost).is_empty());
        let closing = requestor.idle_endpoints(now + LINGER);
        assert_eq!(closing.len(), 1);
        assert_eq!(closing[0].endpoint_id(), ep.endpoint_id());
        assert!(lock(&requestor.nodes).is_empty());
        ep.close().await;
    }

    /// The endpoints list the addresses the setting says; anything but
    /// `all` (an older answer has none) is `public`.
    #[test]
    fn addresses_of_the_answer() {
        let mut answer = super::super::config_answer(&Default::default()).unwrap();
        assert_eq!(Config::of(&answer).addresses, Addresses::Public);
        for (name, addresses) in [
            ("all", Addresses::All),
            ("", Addresses::Public),
            ("lan", Addresses::Public),
        ] {
            answer.addresses = name.into();
            assert_eq!(Config::of(&answer).addresses, addresses, "{name}");
        }
    }

    /// Switched off, or a bad offer: refused before anything is started.
    #[test]
    fn nothing_started_for_refused_offers() {
        let k = Parties::new();
        let config = Config::of(&super::super::config_answer(&Default::default()).unwrap());
        assert!(admit(Err("off"), &k.offer()).is_err());
        let bad = AdmitExeUnitEndpoint {
            activity_id: "other".into(),
            ..k.offer()
        };
        assert!(admit(Ok(&config), &bad).is_err());
        assert!(lock(&REQUESTOR).is_none());
        assert!(link_for(k.r, k.p, &format!("/net/{}/exeunit/activity/Exec", k.p)).is_none());
    }
}
