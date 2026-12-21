//! The ExeUnit side: a golem-p2p endpoint with a throwaway identity `E`, on
//! a runtime thread of its own (the ExeUnit's actix runtime is
//! single-threaded), and the opener of data streams to the requestor `R`.
//!
//! All golem-p2p work runs on the data runtime; callers on other runtimes
//! await join handles and bounded channels only.

use std::net::{IpAddr, SocketAddr};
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
/// Lifetime of an ExeUnit endpoint's record. golem-p2p re-signs it a third
/// of the way through (and when the endpoint's addresses change) and sends
/// it to connected peers; the ExeUnit passes each one to the provider's
/// yagna ([`DataEndpoint::watch_record`]), which gives the current one to a
/// requestor that asks.
pub const CALLS_RECORD_TTL: Duration = Duration::from_secs(3600);

pub struct ClientConfig {
    /// Relays, as items of [`relay_configs`].
    pub relays: Vec<String>,
    /// Extra trusted certificates for the relays.
    pub relay_ca_pem: Option<String>,
    pub transport: TransportMode,
    pub bind_addr: Option<SocketAddr>,
    /// Which addresses the record lists.
    pub addresses: Addresses,
    /// `R`: the only peer of this endpoint.
    pub peer: NodeId,
}

/// Which addresses of this machine an endpoint lists in its record, which
/// the peer gets (and, for an ExeUnit's, the yagna of both sides).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Addresses {
    /// Those reachable from the internet. The interfaces with a private,
    /// link-local or loopback address when the endpoint binds are left out
    /// whole, also of their public addresses; so are VPN interfaces,
    /// whenever they come up. Addresses the relays saw, on no interface,
    /// stay.
    #[default]
    Public,
    /// All that golem-p2p lists: for nodes on one LAN, and tests on one
    /// machine.
    All,
}

impl Addresses {
    /// As `DataChannelConfig` names it: `all`; anything else, also nothing
    /// (an older yagna), is `public`.
    pub fn named(name: &str) -> Addresses {
        match name {
            "all" => Addresses::All,
            _ => Addresses::Public,
        }
    }
}

/// VPN interfaces: their networks span machines, but not the internet.
const VPN_INTERFACES: &[&str] = &["wg*", "tun*", "tap*", "tailscale*", "zt*", "utun*"];

/// Whether `ip` is reachable from the internet, as golem-p2p ranks
/// addresses (global unicast).
fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
                // Shared address space (carrier-grade NAT), 100.64.0.0/10.
                || (a == 100 && (b & 0xc0) == 64))
        }
        IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
    }
}

/// The interfaces among `(name, address)` pairs with an address that is
/// not public. IPv6 link-local addresses do not count: iroh never lists
/// them, and every IPv6 interface has one.
fn private_interfaces(pairs: impl IntoIterator<Item = (String, IpAddr)>) -> Vec<String> {
    let mut names: Vec<String> = pairs
        .into_iter()
        .filter(|(_, ip)| match ip.to_canonical() {
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
            IpAddr::V4(_) => true,
        })
        .filter(|(_, ip)| !is_public(*ip))
        .map(|(name, _)| name)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The interface patterns (`Builder::exclude_interface`) for `addresses`:
/// with `Public`, the interfaces with an address that is not public, as
/// they are now, and VPN interfaces.
pub async fn excluded_interfaces(addresses: Addresses) -> Vec<String> {
    match addresses {
        Addresses::All => Vec::new(),
        Addresses::Public => {
            // The interfaces as golem-p2p and iroh see them.
            let state = netwatch::interfaces::State::new().await;
            let pairs = state.interfaces.values().flat_map(|iface| {
                let name = iface.name().to_string();
                iface.addrs().map(move |net| (name.clone(), net.addr()))
            });
            let mut patterns = private_interfaces(pairs);
            patterns.extend(VPN_INTERFACES.iter().map(|p| p.to_string()));
            patterns
        }
    }
}

/// What the requestor granted to a file endpoint.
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

/// Parses relay items: URLs, each optionally followed by `quic=<port>` or
/// `quic=off`.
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

/// TLS roots for relays: the embedded ones and those of `pem`, for a relay
/// with a self-signed or private-CA certificate.
pub fn relay_tls(pem: &str) -> Result<CaTlsConfig, String> {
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

impl Serve {
    fn record_ttl(&self) -> Duration {
        match self {
            Serve::Refuse(_) => RECORD_TTL,
            Serve::Calls(_) => CALLS_RECORD_TTL,
        }
    }
}

async fn bind(cfg: ClientConfig, serve: Serve, ttl: Duration) -> Result<Endpoint, String> {
    let signer = InMemorySigner::new();
    let me = signer.generate();
    let mut builder = Endpoint::builder(signer, Identities::new(me))
        .transport_mode(cfg.transport)
        // Never published: the requestor gets it with the offer, and later
        // ones over its connection or from the provider's yagna.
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
    for pattern in excluded_interfaces(cfg.addresses).await {
        builder = builder.exclude_interface(pattern);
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
        let serve = Serve::Refuse(refused.clone());
        let ttl = serve.record_ttl();
        Self::start_with(cfg, serve, refused, ttl)
    }

    /// As [`DataEndpoint::start`], for an endpoint that serves the
    /// requestor's calls with `server` and opens nothing itself.
    pub fn start_serving(cfg: ClientConfig, server: Arc<CallServer>) -> Result<Self, ClientError> {
        let serve = Serve::Calls(server);
        let ttl = serve.record_ttl();
        Self::start_with(cfg, serve, Default::default(), ttl)
    }

    fn start_with(
        cfg: ClientConfig,
        serve: Serve,
        refused: Arc<AtomicU64>,
        ttl: Duration,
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
            let state = match bind(cfg, serve, ttl).await {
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

    /// `record_E` now and after each time golem-p2p re-signs it: a third of
    /// the way through its lifetime, and when the endpoint's addresses
    /// change. Only the latest is kept. Closed when the endpoint closes.
    pub async fn watch_record(&self) -> Result<watch::Receiver<Vec<u8>>, ClientError> {
        use tokio::sync::broadcast::error::RecvError;
        let ep = self.endpoint().await?;
        let task = self.rt.spawn(async move {
            // Subscribed first: no update is missed between the two.
            let mut events = ep.subscribe();
            let (tx, rx) = watch::channel(ep.local_record().to_bytes().to_vec());
            tokio::spawn(async move {
                loop {
                    let event = tokio::select! {
                        _ = tx.closed() => return,
                        event = events.recv() => event,
                    };
                    let record = match event {
                        Ok(Event::LocalRecordUpdated { record }) => record,
                        Ok(_) => continue,
                        // Some were missed; only the current one counts.
                        Err(RecvError::Lagged(_)) => ep.local_record(),
                        Err(RecvError::Closed) => return,
                    };
                    tx.send_if_modified(|current| {
                        let changed = current.as_slice() != record.to_bytes();
                        if changed {
                            *current = record.to_bytes().to_vec();
                        }
                        changed
                    });
                }
            });
            rx
        });
        task.await.map_err(|_| ClientError::Closed)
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
    use crate::exeunit::{CallScope, Limits};
    use crate::gsb::{self, Reply};
    use golem_p2p::record::MAX_CLOCK_SKEW;
    use golem_p2p::store::RecordStore;
    use ya_sb_proto::codec::GsbMessage;
    use ya_service_bus::ResponseChunk;

    fn loopback() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    /// The requestor: a plain golem-p2p endpoint with a test identity and
    /// no discovery.
    async fn requestor() -> (NodeId, Endpoint) {
        let signer = InMemorySigner::new();
        let r = signer.generate();
        let ep = Endpoint::builder(signer, Identities::new(r))
            .transport_mode(TransportMode::DirectOnly)
            .bind_addr(loopback())
            .bind()
            .await
            .unwrap();
        (r, ep)
    }

    /// An ExeUnit endpoint for the calls of `r` to `p`, without relays, as
    /// the ExeUnit starts it but with a record lifetime of `ttl`. Every
    /// call is answered with `[7]`.
    fn exe_unit_endpoint(
        r: NodeId,
        p: NodeId,
        transport: TransportMode,
        ttl: Duration,
    ) -> DataEndpoint {
        let scope = CallScope {
            requestor: r,
            provider: p,
            activity_id: "act".into(),
        };
        let (server, mut calls) = CallServer::new(scope, Limits::default());
        tokio::spawn(async move {
            while let Some(call) = calls.recv().await {
                let _ = call.replies.send(Ok(ResponseChunk::Full(vec![7]))).await;
            }
        });
        let cfg = ClientConfig {
            relays: Vec::new(),
            relay_ca_pem: None,
            transport,
            bind_addr: Some(loopback()),
            addresses: Addresses::All,
            peer: r,
        };
        DataEndpoint::start_with(cfg, Serve::Calls(server), Default::default(), ttl).unwrap()
    }

    /// One call of `r` on the endpoint `e`, as the requestor's yagna sends
    /// it; returns the replies.
    async fn call(ep: &Endpoint, r: NodeId, e: NodeId, p: NodeId) -> Vec<(Reply, bool)> {
        let (mut send, mut recv) = ep.open_bi(e).await.unwrap();
        let frame = gsb::encode_request(
            r,
            format!("/net/{p}/exeunit/act/GetRunningCommand"),
            "1".into(),
            Vec::new(),
            false,
        )
        .unwrap();
        send.write_all(&frame).await.unwrap();
        send.finish().unwrap();
        let buf = recv.read_to_end(1 << 20).await.unwrap();
        let mut replies = Vec::new();
        let mut at = 0;
        while let Ok(Some(GsbMessage::CallReply(reply))) = gsb::decode_message(&buf[at..]) {
            at += 4 + u32::from_be_bytes(buf[at..at + 4].try_into().unwrap()) as usize;
            replies.push(gsb::reply_item(reply));
        }
        replies
    }

    fn answered(replies: &[(Reply, bool)]) -> bool {
        matches!(replies, [(Ok(ResponseChunk::Full(d)), true)] if d == &[7])
    }

    /// Without relays the endpoint runs on direct paths only: the
    /// requestor dials it from its record alone and its call is answered.
    /// Relay-only without a relay does not bind, so the ExeUnit runs
    /// without its endpoint.
    #[tokio::test(flavor = "multi_thread")]
    async fn calls_without_relays() {
        let (r, requestor) = requestor().await;
        let p = NodeId::from_bytes([2; 20]);
        let endpoint = exe_unit_endpoint(r, p, TransportMode::DirectAndRelay, CALLS_RECORD_TTL);
        let record = VerifiedRecord::verify(&endpoint.local_record().await.unwrap()).unwrap();
        assert!(record.relay_urls().is_empty());
        assert!(record.has_addresses());
        let lifetime = record
            .expires_at()
            .duration_since(SystemTime::now())
            .unwrap();
        assert!(lifetime > CALLS_RECORD_TTL - Duration::from_secs(60));
        assert!(lifetime <= CALLS_RECORD_TTL);

        requestor.record_store().insert(&record);
        let replies = call(&requestor, r, record.default_id(), p).await;
        assert!(answered(&replies), "{} replies", replies.len());
        endpoint.close().await;

        let relay_only = exe_unit_endpoint(r, p, TransportMode::RelayOnly, CALLS_RECORD_TTL);
        match relay_only.local_record().await {
            Err(ClientError::Endpoint(e)) => assert!(e.contains("relay"), "{e}"),
            other => panic!("{:?}", other.map(|_| ())),
        }
        requestor.close().await;
    }

    /// A requestor connected to an ExeUnit endpoint whose record lives
    /// `ttl`, once the endpoint renewed its record and the requestor's
    /// store has the renewed one.
    struct Renewed {
        r: NodeId,
        p: NodeId,
        requestor: Endpoint,
        endpoint: DataEndpoint,
        conn: golem_p2p::Connection,
        first: VerifiedRecord,
    }

    async fn renewed(ttl: Duration) -> Renewed {
        let (r, requestor) = requestor().await;
        let p = NodeId::from_bytes([2; 20]);
        let endpoint = exe_unit_endpoint(r, p, TransportMode::DirectAndRelay, ttl);
        let mut records = endpoint.watch_record().await.unwrap();
        let first = VerifiedRecord::verify(&records.borrow_and_update()).unwrap();
        let e = first.default_id();
        requestor.record_store().insert(&first);
        let conn = requestor.connect(e).await.unwrap();

        // Re-signed a third of the way through its lifetime.
        timeout(ttl, records.changed()).await.unwrap().unwrap();
        let renewed = VerifiedRecord::verify(&records.borrow_and_update()).unwrap();
        assert!(renewed.seq() > first.seq());
        assert!(renewed.expires_at() > first.expires_at());
        // The same endpoint: a voucher for the first record covers it.
        assert_eq!(renewed.identities(), first.identities());
        assert_eq!(renewed.endpoint_id(), first.endpoint_id());
        assert_eq!(renewed.instance_id(), first.instance_id());

        // The connected requestor got it.
        let stored = async {
            loop {
                match requestor.record_store().resolve(&e) {
                    Some(rec) if rec.seq() >= renewed.seq() => return rec,
                    _ => tokio::time::sleep(Duration::from_millis(100)).await,
                }
            }
        };
        let stored = timeout(Duration::from_secs(10), stored).await.unwrap();
        assert!(stored.seq() > first.seq());
        Renewed {
            r,
            p,
            requestor,
            endpoint,
            conn,
            first,
        }
    }

    /// golem-p2p renews the record of an ExeUnit endpoint and sends it to
    /// the connected requestor, whose store keeps it. About 20 s: a third
    /// of golem-p2p's shortest record lifetime (60 s).
    #[tokio::test(flavor = "multi_thread")]
    async fn renewed_record_reaches_the_peer() {
        let renewed = renewed(Duration::from_secs(60)).await;
        renewed.endpoint.close().await;
        renewed.requestor.close().await;
    }

    /// Once the first record of an ExeUnit endpoint has expired, the
    /// requestor redials it with the renewed record its store got over the
    /// first connection.
    ///
    /// Ignored for its length, about 6 minutes: golem-p2p's shortest record
    /// lifetime is 60 s, and a record counts as expired only 5 minutes (its
    /// allowance for clock skew) after that. Run it with
    /// `cargo test -p ya-data-channel --lib -- --ignored client::tests::redial_after_the_first_record_expired`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "about 6 minutes: waits for a record to expire"]
    async fn redial_after_the_first_record_expired() {
        let Renewed {
            r,
            p,
            requestor,
            endpoint,
            conn,
            first,
        } = renewed(Duration::from_secs(60)).await;
        let e = first.default_id();

        // Until the first record has expired.
        let expired = first.expires_at() + MAX_CLOCK_SKEW + Duration::from_secs(1);
        if let Ok(left) = expired.duration_since(SystemTime::now()) {
            tokio::time::sleep(left).await;
        }
        assert!(VerifiedRecord::verify(first.to_bytes()).is_err());
        // With the first record alone there is nothing to dial.
        let old = RecordStore::new(16);
        old.insert(&first);
        assert!(old.resolve(&e).is_none());

        // A new connection, from the store.
        conn.close();
        conn.closed().await;
        let replies = call(&requestor, r, e, p).await;
        assert!(answered(&replies), "{} replies", replies.len());
        let redialed = requestor
            .connections()
            .into_iter()
            .find(|c| !c.is_closed() && c.peer().contains(&e))
            .unwrap();
        assert!(redialed.peer().seq() > first.seq());

        endpoint.close().await;
        requestor.close().await;
    }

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

    /// With `Public`, an interface with any address that is not public is
    /// left out, whatever else it has; IPv6 link-local addresses do not
    /// count.
    #[test]
    fn private_interfaces_left_out() {
        let pairs = [
            ("lo", "127.0.0.1"),
            ("lo", "::1"),
            ("eth0", "192.168.1.10"),
            ("eth0", "2001:db8::10"),
            ("eth0", "fe80::10"),
            ("eth1", "203.0.113.7"),
            ("eth1", "fe80::11"),
            ("eth2", "100.64.1.1"),
            ("eth3", "169.254.1.1"),
            ("eth4", "fd00::1"),
            ("eth5", "2001:db8::5"),
            ("eth6", "10.0.0.1"),
            ("eth6", "10.0.0.2"),
        ];
        let pairs = pairs.map(|(name, ip)| (name.to_string(), ip.parse().unwrap()));
        assert_eq!(
            private_interfaces(pairs),
            ["eth0", "eth2", "eth3", "eth4", "eth6", "lo"]
        );
        assert_eq!(Addresses::named("all"), Addresses::All);
        for name in ["public", "", "other"] {
            assert_eq!(Addresses::named(name), Addresses::Public, "{name:?}");
        }
    }

    /// The default record lists no private, link-local or loopback address
    /// (and here, without relays, none that a relay saw); `All` lists what
    /// golem-p2p does, at least one. Bound to 127.0.0.1, the default record
    /// lists nothing.
    #[tokio::test]
    async fn addresses_in_the_record() {
        let record_of = |bind_addr, addresses| async move {
            let ep = DataEndpoint::start(ClientConfig {
                relays: Vec::new(),
                relay_ca_pem: None,
                transport: TransportMode::DirectOnly,
                bind_addr,
                addresses,
                peer: InMemorySigner::new().generate(),
            })
            .unwrap();
            let record = ep.local_record().await.unwrap();
            ep.close().await;
            VerifiedRecord::verify(&record)
                .unwrap()
                .record()
                .direct_addrs
                .clone()
        };
        let public = record_of(None, Addresses::default()).await;
        assert!(public.iter().all(|a| is_public(a.ip())), "{public:?}");
        let all = record_of(None, Addresses::All).await;
        assert!(!all.is_empty());
        eprintln!("record addresses: public {public:?}, all {all:?}");

        let public = record_of(Some(loopback()), Addresses::default()).await;
        assert_eq!(public, []);
        let all = record_of(Some(loopback()), Addresses::All).await;
        assert!(all.iter().all(|a| a.ip().is_loopback()) && !all.is_empty());
    }
}
