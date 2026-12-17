//! The ExeUnit side: a golem-p2p endpoint with a throwaway identity `E`, on
//! a runtime thread of its own (the ExeUnit's actix runtime is
//! single-threaded), and the opener of data streams to the requestor `R`.
//!
//! All golem-p2p work runs on the data runtime; callers on other runtimes
//! await join handles and bounded channels only.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::future::BoxFuture;
use futures::FutureExt;
use sha3::{Digest, Sha3_256};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::time::timeout;

use golem_p2p::iroh::endpoint::VarInt;
use golem_p2p::iroh::tls::CaTlsConfig;
use golem_p2p::iroh::{RelayConfig, RelayUrl};
use golem_p2p::{
    Connection, Endpoint, Event, Identities, InMemorySigner, NodeId, PathKind, RecvStream,
    SendStream, TransportMode, VerifiedRecord,
};

use crate::exeunit::CallServer;
use crate::proto::{
    codes, read_frame, write_frame, Accept, ErrorCode, ErrorFrame, Frame, FrameError, Open,
    PREAMBLE,
};
pub use crate::ranges::RangeConfig;
use crate::ranges::{get_ranges, OpenRange};

/// Streams one ExeUnit opens at once on its connection; transfers wait for
/// a slot.
pub const MAX_STREAMS: usize = 16;
/// The opener waits this long for `ACCEPT` on a live connection.
pub const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
/// QUIC connect, plus golem-p2p's own handshake limit.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// No frame while one is expected.
pub const PROGRESS_TIMEOUT: Duration = Duration::from_secs(60);
/// How long [`DataEndpoint`] calls wait for the background bind.
pub const BIND_WAIT: Duration = Duration::from_secs(10);
/// Lifetime of the file endpoint's record.
const RECORD_TTL: Duration = Duration::from_secs(3600);
/// Lifetime of an ExeUnit endpoint's record: the requestor redials with
/// it as long as the activity runs, and it is never republished.
pub const CALLS_RECORD_TTL: Duration = Duration::from_secs(24 * 3600);

pub struct ClientConfig {
    /// Relays, as the items of yagna's `YA_NET_RELAY_URLS`.
    pub relays: Vec<String>,
    /// Extra trusted certificates for the relays.
    pub relay_ca_pem: Option<String>,
    pub transport: TransportMode,
    pub bind_addr: Option<SocketAddr>,
    /// `R`: the only peer of this endpoint.
    pub peer: NodeId,
}

/// What the requestor granted, as relayed by the provider's yagna.
#[derive(Clone, Debug)]
pub struct Grant {
    pub requestor: NodeId,
    /// `record_R`, signed by every identity it lists.
    pub record: Vec<u8>,
    /// Unix seconds.
    pub admitted_until: u64,
    pub max_streams: u16,
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum ClientError {
    #[error("data endpoint: {0}")]
    Endpoint(String),
    #[error("invalid grant: {0}")]
    Grant(String),
    #[error("connecting to {0}: {1}")]
    Connect(NodeId, String),
    #[error("data endpoint closed")]
    Closed,
}

/// Why a stream did not get to `ACCEPT`. All of these mean: use GSB for this
/// transfer.
#[derive(Clone, Debug, thiserror::Error)]
pub enum OpenError {
    #[error("not admitted by the requestor")]
    NotAdmitted,
    #[error("requestor busy")]
    Busy,
    #[error("not supported by the requestor")]
    Unsupported,
    #[error("refused: {0}")]
    Refused(ErrorFrame),
    #[error("{0}")]
    Unavailable(String),
}

/// An error after `ACCEPT`: the transfer fails.
#[derive(Clone, Debug, thiserror::Error)]
pub enum DataError {
    #[error("{0}")]
    Integrity(String),
    #[error("{0}")]
    Transfer(String),
}

/// A download after `ACCEPT`: `rx` yields the bytes from `offset` on, and
/// ends without an error only after `END` matched.
pub struct GetStream {
    pub size: u64,
    pub offset: u64,
    pub length: u64,
    pub rx: mpsc::Receiver<Result<Bytes, DataError>>,
}

#[derive(Clone)]
enum BindState {
    Binding,
    Bound(Endpoint),
    Failed(String),
}

/// The runtime thread and the endpoint. Methods can be called from any
/// runtime.
pub struct DataEndpoint {
    rt: Handle,
    peer: NodeId,
    state: watch::Receiver<BindState>,
    stop: Mutex<Option<oneshot::Sender<()>>>,
    refused: Arc<AtomicU64>,
}

/// Parses relay items as yagna's `YA_NET_RELAY_URLS`: URLs, each optionally
/// followed by `quic=<port>` or `quic=off`.
pub fn relay_configs(items: &[String]) -> Result<Vec<RelayConfig>, String> {
    let mut relays: Vec<(RelayConfig, bool)> = Vec::new();
    for item in items {
        match item.split_once('=') {
            Some(("quic", v)) => {
                let (relay, set) = relays
                    .last_mut()
                    .ok_or_else(|| format!("{item:?} before any relay URL"))?;
                if std::mem::replace(set, true) {
                    return Err(format!("two quic options for {}", relay.url));
                }
                if v.eq_ignore_ascii_case("off") {
                    relay.quic = None;
                } else {
                    let port = v
                        .parse::<u16>()
                        .ok()
                        .filter(|p| *p > 0)
                        .ok_or_else(|| format!("invalid QUIC port {v:?}"))?;
                    // `RelayConfig::from` set iroh's default port.
                    relay.quic.iter_mut().for_each(|quic| quic.port = port);
                }
            }
            _ => {
                let url: RelayUrl = item.parse().map_err(|e| format!("{item:?}: {e}"))?;
                relays.push((RelayConfig::from(url), false));
            }
        }
    }
    Ok(relays.into_iter().map(|(relay, _)| relay).collect())
}

fn relay_tls(pem: &str) -> Result<CaTlsConfig, String> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::CertificateDer;

    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("relay CA: {e}"))?;
    if certs.is_empty() {
        return Err("relay CA: no PEM certificate".into());
    }
    Ok(CaTlsConfig::embedded().with_extra_roots(certs))
}

/// What the endpoint does with incoming streams.
enum Serve {
    /// Nothing is served (files: the ExeUnit opens the streams).
    Refuse(Arc<AtomicU64>),
    /// The requestor's calls.
    Calls(Arc<CallServer>),
}

async fn bind(cfg: ClientConfig, serve: Serve) -> Result<Endpoint, String> {
    let signer = InMemorySigner::new();
    let me = signer.generate();
    let ttl = match serve {
        Serve::Refuse(_) => RECORD_TTL,
        Serve::Calls(_) => CALLS_RECORD_TTL,
    };
    let mut builder = Endpoint::builder(signer, Identities::new(me))
        .transport_mode(cfg.transport)
        // Never published; the requestor gets it with the offer.
        .record_ttl(ttl)
        .max_connections(4)
        .connect_timeout(CONNECT_TIMEOUT)
        .online_timeout(Duration::from_secs(3));
    for relay in relay_configs(&cfg.relays)? {
        builder = builder.relay_config(relay);
    }
    if let Some(pem) = &cfg.relay_ca_pem {
        builder = builder.relay_tls(relay_tls(pem)?);
    }
    if let Some(addr) = cfg.bind_addr {
        builder = builder.bind_addr(addr);
    }
    let ep = builder.bind().await.map_err(|e| e.to_string())?;
    tokio::spawn(keep_to_peer(ep.clone(), cfg.peer));
    match serve {
        Serve::Refuse(refused) => tokio::spawn(refuse_incoming(ep.clone(), refused)),
        Serve::Calls(server) => tokio::spawn(server.serve(ep.clone())),
    };
    Ok(ep)
}

fn has_peer(ep: &Endpoint, peer: &NodeId) -> bool {
    ep.connections()
        .iter()
        .any(|c| !c.is_closed() && c.peer().contains(peer))
}

fn close_endpoint_of(ep: &Endpoint, record: &VerifiedRecord) {
    for conn in ep.connections() {
        if conn.remote_endpoint_id() == record.endpoint_id() {
            conn.close();
        }
    }
}

/// Closes every connection whose peer record does not list `peer`: the
/// endpoint is unpublished, but anyone who learns its address could dial it.
async fn keep_to_peer(ep: Endpoint, peer: NodeId) {
    use tokio::sync::broadcast::error::RecvError;
    let mut events = ep.subscribe();
    loop {
        match events.recv().await {
            Ok(Event::Connected { peer: record, .. })
            | Ok(Event::PeerUpdated {
                current: record, ..
            }) if !record.contains(&peer) => {
                log::debug!(
                    "Data channel: closing a connection of {:?}, not the requestor",
                    record.identities()
                );
                close_endpoint_of(&ep, &record);
            }
            Ok(_) => {}
            Err(RecvError::Lagged(_)) => {
                for conn in ep.connections() {
                    if !conn.peer().contains(&peer) {
                        conn.close();
                    }
                }
            }
            Err(RecvError::Closed) => return,
        }
    }
}

/// Polled often while hole punching usually completes, then rarely.
const PATH_POLL_FAST: Duration = Duration::from_millis(50);
const PATH_POLL_FAST_FOR: Duration = Duration::from_secs(15);
const PATH_POLL_SLOW: Duration = Duration::from_secs(1);

/// Logs when the connection's path changes (relay to direct and back), and
/// how long after connecting.
async fn log_path_changes(conn: Connection, peer: NodeId) {
    let connected = Instant::now();
    let mut last = conn.path();
    while !conn.is_closed() {
        let since = connected.elapsed();
        let poll = if since < PATH_POLL_FAST_FOR {
            PATH_POLL_FAST
        } else {
            PATH_POLL_SLOW
        };
        tokio::time::sleep(poll).await;
        let path = conn.path();
        if path != last && !conn.is_closed() {
            log::info!(
                "Data channel: path to {peer} is now {path:?}, {} ms after connecting",
                connected.elapsed().as_millis()
            );
            last = path;
        }
    }
}

/// Nothing is served on the ExeUnit's endpoint yet; dropping an incoming
/// stream resets it.
async fn refuse_incoming(ep: Endpoint, refused: Arc<AtomicU64>) {
    while let Some(incoming) = ep.accept().await {
        refused.fetch_add(1, Ordering::Relaxed);
        drop(incoming);
    }
}

impl DataEndpoint {
    /// Starts the runtime thread and binds in the background.
    pub fn start(cfg: ClientConfig) -> Result<Self, ClientError> {
        let refused = Arc::new(AtomicU64::new(0));
        Self::start_with(cfg, Serve::Refuse(refused.clone()), refused)
    }

    /// As [`DataEndpoint::start`], for an endpoint that serves the
    /// requestor's calls with `server` and opens nothing itself.
    pub fn start_serving(cfg: ClientConfig, server: Arc<CallServer>) -> Result<Self, ClientError> {
        Self::start_with(cfg, Serve::Calls(server), Default::default())
    }

    fn start_with(
        cfg: ClientConfig,
        serve: Serve,
        refused: Arc<AtomicU64>,
    ) -> Result<Self, ClientError> {
        let (handle_tx, handle_rx) = std::sync::mpsc::sync_channel(1);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        std::thread::Builder::new()
            .name("data-channel".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_name("data-channel")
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
            .map_err(|e| ClientError::Endpoint(e.to_string()))?;
        let rt = handle_rx
            .recv()
            .map_err(|e| ClientError::Endpoint(e.to_string()))?
            .map_err(ClientError::Endpoint)?;

        let peer = cfg.peer;
        let (state_tx, state) = watch::channel(BindState::Binding);
        rt.spawn(async move {
            let state = match bind(cfg, serve).await {
                Ok(ep) => {
                    log::info!(
                        "Data channel: endpoint {} bound as {}",
                        ep.endpoint_id(),
                        ep.node_id()
                    );
                    BindState::Bound(ep)
                }
                Err(e) => {
                    log::warn!("Data channel: binding the endpoint failed: {e}");
                    BindState::Failed(e)
                }
            };
            let _ = state_tx.send(state);
            // Keep the sender, so receivers see the final state.
            state_tx.closed().await;
        });
        Ok(DataEndpoint {
            rt,
            peer,
            state,
            stop: Mutex::new(Some(stop_tx)),
            refused,
        })
    }

    /// Incoming streams refused so far (nothing is served here yet).
    pub fn refused_streams(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    async fn endpoint(&self) -> Result<Endpoint, ClientError> {
        let mut state = self.state.clone();
        let wait = state.wait_for(|s| !matches!(s, BindState::Binding));
        let state = match timeout(BIND_WAIT, wait).await {
            Err(_) => return Err(ClientError::Endpoint("not bound in time".into())),
            Ok(Err(_)) => return Err(ClientError::Closed),
            Ok(Ok(state)) => state.clone(),
        };
        match state {
            BindState::Bound(ep) => Ok(ep),
            BindState::Failed(e) => Err(ClientError::Endpoint(e)),
            BindState::Binding => Err(ClientError::Closed),
        }
    }

    /// `record_E`, once bound.
    pub async fn local_record(&self) -> Result<Vec<u8>, ClientError> {
        Ok(self.endpoint().await?.local_record().to_bytes().to_vec())
    }

    /// Whether the peer has a connection open now (`false` while not bound).
    pub fn peer_connected(&self) -> bool {
        match &*self.state.borrow() {
            BindState::Bound(ep) => has_peer(ep, &self.peer),
            _ => false,
        }
    }

    /// Waits up to `within` for a connection of the peer.
    pub async fn wait_for_peer(&self, within: Duration) -> bool {
        let Ok(ep) = self.endpoint().await else {
            return false;
        };
        let peer = self.peer;
        let task = self.rt.spawn(async move {
            let mut events = ep.subscribe();
            if has_peer(&ep, &peer) {
                return true;
            }
            let connected = async {
                loop {
                    match events.recv().await {
                        Ok(Event::Connected { peer: record, .. }) if record.contains(&peer) => {
                            return true
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if has_peer(&ep, &peer) {
                                return true;
                            }
                        }
                        Err(_) => return false,
                    }
                }
            };
            timeout(within, connected).await.unwrap_or(false)
        });
        task.await.unwrap_or(false)
    }

    /// Behind a NAT, opens it toward the peer's `record` now and again
    /// whenever the peer's connection closes, so that its dial can reach
    /// us directly (see [`crate::nat`]). Returns the number of addresses
    /// opened now.
    pub async fn open_nat_to(&self, record: &[u8]) -> Result<usize, ClientError> {
        let ep = self.endpoint().await?;
        let record =
            VerifiedRecord::verify(record).map_err(|e| ClientError::Grant(e.to_string()))?;
        if !record.contains(&self.peer) {
            return Err(ClientError::Grant(format!(
                "the record does not list the requestor {}",
                self.peer
            )));
        }
        if !crate::nat::behind_nat(&ep.local_record()) {
            return Ok(0);
        }
        let peer = self.peer;
        let task = self.rt.spawn(async move {
            let opened = crate::nat::open_nat(&ep, &record).await;
            tokio::spawn(async move {
                use tokio::sync::broadcast::error::RecvError;
                let mut events = ep.subscribe();
                loop {
                    match events.recv().await {
                        Ok(Event::Disconnected { peer: gone, .. }) if gone.contains(&peer) => {
                            crate::nat::open_nat(&ep, &record).await;
                        }
                        Ok(_) | Err(RecvError::Lagged(_)) => {}
                        Err(RecvError::Closed) => return,
                    }
                }
            });
            opened
        });
        task.await.map_err(|_| ClientError::Closed)
    }

    /// Checks `record_R`, stores it, and connects to `R`.
    pub async fn connect_to(&self, grant: Grant) -> Result<Session, ClientError> {
        let ep = self.endpoint().await?;
        let peer = self.peer;
        let rt = self.rt.clone();
        let task = self.rt.spawn(async move {
            let record = VerifiedRecord::verify(&grant.record)
                .map_err(|e| ClientError::Grant(e.to_string()))?;
            if grant.requestor != peer || !record.contains(&peer) {
                return Err(ClientError::Grant(format!(
                    "the record does not list the requestor {peer}"
                )));
            }
            ep.record_store().insert(&record);
            let conn = match timeout(CONNECT_TIMEOUT, ep.connect(peer)).await {
                Err(_) => return Err(ClientError::Connect(peer, "timed out".into())),
                Ok(Err(e)) => return Err(ClientError::Connect(peer, e.to_string())),
                Ok(Ok(conn)) => conn,
            };
            log::info!("Data channel: connected to {} ({:?})", peer, conn.path());
            tokio::spawn(log_path_changes(conn, peer));
            let streams = (grant.max_streams as usize).clamp(1, MAX_STREAMS);
            Ok(Session {
                inner: Arc::new(SessionInner {
                    rt,
                    me: ep.node_id(),
                    ep,
                    requestor: peer,
                    record,
                    admitted_until: UNIX_EPOCH + Duration::from_secs(grant.admitted_until),
                    streams: Arc::new(Semaphore::new(streams)),
                }),
            })
        });
        task.await.map_err(|_| ClientError::Closed)?
    }

    /// Closes the endpoint (peers see a QUIC close at once) and stops the
    /// runtime thread.
    pub async fn close(&self) {
        if let BindState::Bound(ep) = self.state.borrow().clone() {
            let _ = timeout(
                Duration::from_secs(3),
                self.rt.spawn(async move { ep.close().await }),
            )
            .await;
        }
        self.stop_runtime();
    }

    fn stop_runtime(&self) {
        let stop = self.stop.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(stop) = stop {
            let _ = stop.send(());
        }
    }
}

impl Drop for DataEndpoint {
    fn drop(&mut self) {
        self.stop_runtime();
    }
}

struct SessionInner {
    rt: Handle,
    ep: Endpoint,
    me: NodeId,
    requestor: NodeId,
    record: VerifiedRecord,
    admitted_until: SystemTime,
    streams: Arc<Semaphore>,
}

/// An admission at the requestor and its record; cheap to clone.
#[derive(Clone)]
pub struct Session {
    inner: Arc<SessionInner>,
}

impl Session {
    /// Whether a gftp URL host is served by this requestor: any identity
    /// of its record (gftp URLs name the requestor's default identity, not
    /// necessarily the agreement's).
    pub fn serves(&self, node: NodeId) -> bool {
        self.inner.record.contains(&node)
    }

    pub fn requestor(&self) -> NodeId {
        self.inner.requestor
    }

    pub fn admitted_until(&self) -> SystemTime {
        self.inner.admitted_until
    }

    /// The path of the current connection to the requestor.
    pub fn path(&self) -> PathKind {
        self.inner
            .ep
            .connections()
            .into_iter()
            .filter(|c| !c.is_closed() && c.peer().contains(&self.inner.requestor))
            .map(|c| c.path())
            .min_by_key(|p| match p {
                PathKind::Direct => 0,
                PathKind::Relay => 1,
                PathKind::Unknown => 2,
            })
            .unwrap_or(PathKind::Unknown)
    }

    /// Opens a download of `name` of `node` from `offset`, on one stream.
    /// Resolves after `ACCEPT`. With `url_hash`, a download of the whole
    /// file must match it (hex SHA3-256, as in gftp URLs).
    pub async fn get(
        &self,
        node: NodeId,
        name: String,
        offset: u64,
        url_hash: Option<String>,
    ) -> Result<GetStream, OpenError> {
        let inner = self.inner.clone();
        let task = self
            .inner
            .rt
            .spawn(open_get(inner, node, name, offset, None, url_hash, 2));
        task.await
            .map_err(|_| OpenError::Unavailable("data endpoint closed".into()))?
    }

    /// As [`Session::get`], but a file larger than `ranges.piece` is read as
    /// pieces on up to `ranges.streams` parallel streams (see
    /// [`crate::ranges`]). Resolves after the first piece's `ACCEPT`.
    pub async fn get_ranges(
        &self,
        node: NodeId,
        name: String,
        offset: u64,
        url_hash: Option<String>,
        ranges: RangeConfig,
    ) -> Result<GetStream, OpenError> {
        let opener = RangeOpener {
            inner: self.inner.clone(),
            node,
            name,
        };
        let task = self
            .inner
            .rt
            .spawn(get_ranges(opener, offset, url_hash, ranges));
        task.await
            .map_err(|_| OpenError::Unavailable("data endpoint closed".into()))?
    }
}

/// Opens the pieces of [`Session::get_ranges`].
struct RangeOpener {
    inner: Arc<SessionInner>,
    node: NodeId,
    name: String,
}

impl OpenRange for RangeOpener {
    fn open(
        &self,
        offset: u64,
        length: u64,
        url_hash: Option<String>,
        buffer: usize,
    ) -> BoxFuture<'static, Result<GetStream, OpenError>> {
        open_get(
            self.inner.clone(),
            self.node,
            self.name.clone(),
            offset,
            Some(length),
            url_hash,
            buffer,
        )
        .boxed()
    }
}

fn abort(send: &mut SendStream, recv: &mut RecvStream, code: VarInt) {
    let _ = send.reset(code);
    let _ = recv.stop(code);
}

/// Opens a `Get` of `length` bytes (`None`: to the end) at `offset`; the
/// returned stream's channel holds `buffer` frames.
async fn open_get(
    inner: Arc<SessionInner>,
    node: NodeId,
    name: String,
    offset: u64,
    length: Option<u64>,
    url_hash: Option<String>,
    buffer: usize,
) -> Result<GetStream, OpenError> {
    let requested = length;
    let permit = inner
        .streams
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| OpenError::Unavailable("session closed".into()))?;
    let (mut send, mut recv) = match timeout(
        CONNECT_TIMEOUT,
        inner.ep.open_bi_from(inner.me, inner.requestor),
    )
    .await
    {
        Err(_) => return Err(OpenError::Unavailable("connect timed out".into())),
        Ok(Err(e)) => return Err(OpenError::Unavailable(format!("opening a stream: {e}"))),
        Ok(Ok(streams)) => streams,
    };
    let open = Frame::Open(Open::Get {
        node,
        name,
        offset,
        length: requested,
    });
    let written = async {
        tokio::io::AsyncWriteExt::write_all(&mut send, &PREAMBLE).await?;
        write_frame(&mut send, &open).await?;
        send.finish().map_err(std::io::Error::other)
    };
    if let Err(e) = written.await {
        abort(&mut send, &mut recv, codes::CANCELLED);
        return Err(OpenError::Unavailable(format!("sending OPEN: {e}")));
    }

    let accept = match timeout(ACCEPT_TIMEOUT, read_frame(&mut recv)).await {
        Err(_) => {
            abort(&mut send, &mut recv, codes::TIMED_OUT);
            return Err(OpenError::Unavailable("no ACCEPT in time".into()));
        }
        Ok(Ok(Some(Frame::Accept(accept)))) => accept,
        Ok(Ok(Some(Frame::Error(e)))) => {
            return Err(match e.code {
                ErrorCode::NotAdmitted => OpenError::NotAdmitted,
                ErrorCode::Busy => OpenError::Busy,
                ErrorCode::Unsupported => OpenError::Unsupported,
                _ => OpenError::Refused(e),
            })
        }
        Ok(Err(e)) => return Err(open_error(e)),
        Ok(Ok(_)) => {
            abort(&mut send, &mut recv, codes::PROTOCOL);
            return Err(OpenError::Unavailable("expected ACCEPT".into()));
        }
    };
    let (size, length) = match accept {
        Accept {
            size: Some(size),
            offset: o,
            length,
        } if o == offset && offset <= size => (size, length.unwrap_or(size - offset)),
        _ => {
            abort(&mut send, &mut recv, codes::PROTOCOL);
            return Err(OpenError::Unavailable(format!("bad ACCEPT {accept:?}")));
        }
    };
    // The acceptor clips a range at the end of the file, nothing else.
    let expected = requested.map_or(size - offset, |l| l.min(size - offset));
    if offset + length > size || length != expected {
        abort(&mut send, &mut recv, codes::PROTOCOL);
        return Err(OpenError::Unavailable(format!("bad ACCEPT {accept:?}")));
    }
    // The whole-file hash applies only to whole-file downloads.
    let url_hash = url_hash.filter(|_| offset == 0 && length == size);
    let (tx, rx) = mpsc::channel(buffer.max(1));
    tokio::spawn(async move {
        let _permit = permit;
        let result = receive(&mut recv, &tx, length, url_hash).await;
        if let Err((code, e)) = result {
            let _ = recv.stop(code);
            let _ = tx.send(Err(e)).await;
        }
    });
    Ok(GetStream {
        size,
        offset,
        length,
        rx,
    })
}

fn open_error(e: FrameError) -> OpenError {
    match e.reset_code() {
        Some(code) if code == codes::NOT_ADMITTED => OpenError::NotAdmitted,
        Some(code) if code == codes::BUSY => OpenError::Busy,
        _ => OpenError::Unavailable(format!("data stream: {e}")),
    }
}

/// Reads `DATA` frames into `tx` until `END`, checking count and hashes.
async fn receive(
    recv: &mut RecvStream,
    tx: &mpsc::Sender<Result<Bytes, DataError>>,
    length: u64,
    url_hash: Option<String>,
) -> Result<(), (VarInt, DataError)> {
    let transfer = |code, msg: String| (code, DataError::Transfer(msg));
    let mut hasher = Sha3_256::new();
    let mut got = 0u64;
    loop {
        let frame = tokio::select! {
            // The transfer was dropped.
            _ = tx.closed() => return Err(transfer(codes::CANCELLED, "cancelled".into())),
            frame = timeout(PROGRESS_TIMEOUT, read_frame(recv)) => frame,
        };
        let frame = match frame {
            Err(_) => return Err(transfer(codes::TIMED_OUT, "no data for 60 s".into())),
            Ok(Err(e)) => return Err(transfer(codes::CANCELLED, format!("data stream: {e}"))),
            Ok(Ok(None)) => {
                return Err(transfer(
                    codes::PROTOCOL,
                    format!("data stream ended after {got} of {length} B"),
                ))
            }
            Ok(Ok(Some(frame))) => frame,
        };
        match frame {
            Frame::Data(data) => {
                got += data.len() as u64;
                if got > length {
                    return Err(transfer(codes::PROTOCOL, "more data than announced".into()));
                }
                hasher.update(&data);
                if tx.send(Ok(data)).await.is_err() {
                    return Err(transfer(codes::CANCELLED, "cancelled".into()));
                }
            }
            Frame::End(end) => {
                let sha3 = crate::hex_sha3(hasher);
                if end.bytes != got || got != length {
                    return Err((
                        codes::PROTOCOL,
                        DataError::Integrity(format!(
                            "received {got} B of {length} B, the sender counted {} B",
                            end.bytes
                        )),
                    ));
                }
                if !end.sha3_256.eq_ignore_ascii_case(&sha3) {
                    return Err((
                        codes::PROTOCOL,
                        DataError::Integrity("the data does not match the sender's hash".into()),
                    ));
                }
                if let Some(expected) = url_hash {
                    if !expected.eq_ignore_ascii_case(&sha3) {
                        return Err((
                            codes::CANCELLED,
                            DataError::Integrity(format!(
                                "content hash {sha3} does not match the hash in the URL: \
                                 the file changed after it was published"
                            )),
                        ));
                    }
                }
                return match timeout(PROGRESS_TIMEOUT, read_frame(recv)).await {
                    Ok(Ok(None)) => Ok(()),
                    _ => Err(transfer(
                        codes::PROTOCOL,
                        "no end of stream after END".into(),
                    )),
                };
            }
            Frame::Error(e) => return Err(transfer(codes::CANCELLED, format!("requestor: {e}"))),
            _ => return Err(transfer(codes::PROTOCOL, "unexpected frame".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_items() {
        let items: Vec<String> = [
            "https://a.example:443/",
            "quic=7843",
            "https://b.example/",
            "https://c.example/",
            "quic=off",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let relays = relay_configs(&items).unwrap();
        assert_eq!(relays.len(), 3);
        assert_eq!(relays[0].quic.as_ref().unwrap().port, 7843);
        assert!(relays[1].quic.is_some());
        assert!(relays[2].quic.is_none());

        for bad in [
            vec!["quic=1"],
            vec!["https://a.example/", "quic=0"],
            vec!["https://a.example/", "quic=1", "quic=2"],
            vec!["not a url"],
        ] {
            let bad: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(relay_configs(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn relay_ca() {
        assert!(relay_tls("").is_err());
        assert!(
            relay_tls("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
                .is_err()
        );
    }
}
