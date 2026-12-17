//! The requestor's end of the data channel (`ya_data_channel`), and the
//! configuration a provider gives its ExeUnits.
//!
//! * `AdmitDataPeer` (from the activity service, after it checked a
//!   voucher) puts an ExeUnit endpoint into the admission table.
//! * The transport hands streams that start with the data preamble to
//!   [`serve`]; GSB streams from admitted endpoints are reset (they must
//!   not get `/public` GSB access with their throwaway identity).
//! * File reads go to gftp over the local bus, on the net thread, through a
//!   bounded channel.
//! * Admitted endpoints get no broadcasts and are not counted as peers.
//!
//! With `YA_DATA_CHANNEL=off` nothing here runs: the config answer says
//! disabled, admissions are refused, and every stream is GSB.
//!
//! `YA_EXEUNIT_ENDPOINT` (off by default) is the other user of the
//! admission table: ExeUnit endpoints for calls ([`super::exeunit`]). Its
//! admissions are of their own kind; file streams from them are refused,
//! as GSB streams are. With both switches off this module is as before.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::future::BoxFuture;
use futures::FutureExt;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};

use golem_p2p::iroh::endpoint::VarInt;
use golem_p2p::iroh::EndpointId;
use golem_p2p::wire::codes;
use golem_p2p::{Connection, Endpoint, Event, RecvStream, SendStream, VerifiedRecord};
use ya_core_model::gftp as model;
use ya_core_model::net::local::{
    AdmitDataPeer, AdmittedDataPeer, DataChannelConfig, GetDataChannelConfig, GetPeerRecord,
    PeerRecord, RevokeDataPeers,
};
use ya_core_model::net::{self, GenericNetError};
use ya_core_model::NodeId;
use ya_data_channel::admission::{Admission, AdmissionKind, Admissions, STREAMS_PER_ENDPOINT};
use ya_data_channel::exeunit::CALLS_VERSION;
use ya_data_channel::nat;
use ya_data_channel::proto::PREAMBLE;
use ya_data_channel::server::{serve_admitted, BackendError, FileBackend, Limits, Server};
use ya_service_bus::typed;

use super::exeunit::{self, Link, Links};
use super::service::{from_p2p, to_p2p};
use crate::config::{Config, DataChannelMode, RelayUrlItem};

/// How often admissions are checked for expiry.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// The answer to an offer waits at most this long for the NAT to be opened.
const OPEN_NAT_WAIT: Duration = Duration::from_millis(500);
/// File reads waiting for the net thread.
const BRIDGE_QUEUE: usize = 64;

/// Shared by the net thread and the p2p runtime.
pub(super) struct DataChannel {
    mode: DataChannelMode,
    /// `YA_EXEUNIT_ENDPOINT`.
    exeunit: bool,
    admissions: Arc<Admissions>,
    links: Arc<Links>,
    server: Server,
}

impl DataChannel {
    /// The file data channel (`YA_DATA_CHANNEL`).
    pub(super) fn enabled(&self) -> bool {
        self.mode != DataChannelMode::Off
    }

    /// ExeUnit endpoints (`YA_EXEUNIT_ENDPOINT`).
    pub(super) fn exeunit_enabled(&self) -> bool {
        self.exeunit
    }

    /// Whether endpoints can be admitted at all: then streams from them
    /// are told from other peers' streams.
    pub(super) fn gate_enabled(&self) -> bool {
        self.enabled() || self.exeunit
    }

    pub(super) fn admissions(&self) -> &Admissions {
        &self.admissions
    }

    pub(super) fn admissions_arc(&self) -> Arc<Admissions> {
        self.admissions.clone()
    }

    pub(super) fn links(&self) -> Arc<Links> {
        self.links.clone()
    }

    /// A data channel with nothing bound or started, for tests of the
    /// transport.
    #[cfg(test)]
    pub(super) fn for_tests(mode: DataChannelMode) -> Arc<Self> {
        Self::for_tests_with(mode, false)
    }

    #[cfg(test)]
    pub(super) fn for_tests_with(mode: DataChannelMode, exeunit: bool) -> Arc<Self> {
        let (bridge_tx, _) = mpsc::channel(1);
        Arc::new(DataChannel {
            mode,
            exeunit,
            admissions: Arc::new(Admissions::default()),
            links: Default::default(),
            server: Server::new(Arc::new(GftpBridge(bridge_tx)), Limits::default()),
        })
    }
}

/// What the transport does with an incoming stream, from its first 4 bytes.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Route {
    Gsb,
    Data,
    Reset(VarInt),
}

/// The stream gate. With the data channel and ExeUnit endpoints off every
/// stream is GSB, as before (a data preamble then fails as an oversized GSB
/// frame). With either on, data streams go to the data channel, which
/// checks the admission (files only), and GSB streams from admitted
/// endpoints are reset.
pub(super) fn route(enabled: bool, prefix: &[u8; 4], is_data_peer: impl FnOnce() -> bool) -> Route {
    if !enabled {
        Route::Gsb
    } else if prefix == &PREAMBLE {
        Route::Data
    } else if is_data_peer() {
        Route::Reset(codes::PROTOCOL)
    } else {
        Route::Gsb
    }
}

/// Serves a data stream after its preamble (p2p runtime).
pub(super) async fn serve(
    data: Arc<DataChannel>,
    ep: Endpoint,
    conn: Connection,
    peer: VerifiedRecord,
    send: SendStream,
    recv: RecvStream,
) {
    let local_ids = ep.identities();
    serve_admitted(
        &data.server,
        &data.admissions,
        &conn,
        &peer,
        send,
        recv,
        &local_ids,
    )
    .await;
}

/// Creates the data channel state and, when it is on, binds
/// `AdmitDataPeer` and starts the gftp bridge, the sweeper and the peer
/// watcher; with ExeUnit endpoints on, also `RevokeDataPeers` and
/// `GetPeerRecord`. Called on the net thread.
pub(super) fn start(config: &Arc<Config>, rt: &Handle, ep: &Endpoint) -> Arc<DataChannel> {
    let mode = config.data_channel;
    let (bridge_tx, bridge_rx) = mpsc::channel(BRIDGE_QUEUE);
    let data = Arc::new(DataChannel {
        mode,
        exeunit: config.exeunit_endpoint.is_on(),
        admissions: Arc::new(Admissions::default()),
        links: Default::default(),
        server: Server::new(Arc::new(GftpBridge(bridge_tx)), Limits::default()),
    });
    bind_config(config.clone());
    if data.enabled() {
        log::info!("Data channel enabled ({mode:?})");
        tokio::task::spawn_local(serve_bridge(bridge_rx));
    }
    if data.exeunit_enabled() {
        log::info!("ExeUnit endpoints enabled");
        bind_revoke(rt.clone(), ep.clone(), data.clone());
        bind_peer_record(ep.clone());
    }
    if data.gate_enabled() {
        bind_admit(rt.clone(), ep.clone(), data.clone());
        rt.spawn(sweep(ep.clone(), data.clone()));
        rt.spawn(watch_peers(ep.clone(), data.clone()));
    }
    data
}

fn relay_items(items: &[RelayUrlItem]) -> Vec<String> {
    items
        .iter()
        .map(|item| match item {
            RelayUrlItem::Url(url) => url.to_string(),
            RelayUrlItem::QuicPort(Some(port)) => format!("quic={port}"),
            RelayUrlItem::QuicPort(None) => "quic=off".to_string(),
        })
        .collect()
}

pub(super) fn config_answer(config: &Config) -> Result<DataChannelConfig, GenericNetError> {
    let disabled = DataChannelConfig {
        enabled: false,
        relay_urls: Vec::new(),
        relay_ca_pem: None,
        transport: "auto".into(),
        versions: Vec::new(),
        exeunit_endpoint: false,
    };
    let files = config.data_channel != DataChannelMode::Off;
    if !files && !config.exeunit_endpoint.is_on() {
        return Ok(disabled);
    }
    let transport = match config.data_channel {
        DataChannelMode::RelayOnly => "relay-only",
        DataChannelMode::On | DataChannelMode::Off => "auto",
    };
    let mut versions = Vec::new();
    if files {
        versions.extend_from_slice(ya_data_channel::VERSIONS);
    }
    if config.exeunit_endpoint.is_on() {
        versions.push(CALLS_VERSION);
    }
    // The ExeUnit may not share our filesystem: the CA goes as text.
    let relay_ca_pem =
        match &config.relay_ca {
            Some(path) => Some(std::fs::read_to_string(path).map_err(|e| {
                GenericNetError(format!("reading relay CA {}: {e}", path.display()))
            })?),
            None => None,
        };
    Ok(DataChannelConfig {
        enabled: files,
        relay_urls: relay_items(&config.relay_urls),
        relay_ca_pem,
        transport: transport.into(),
        versions,
        exeunit_endpoint: config.exeunit_endpoint.is_on(),
    })
}

/// Provider side: what ExeUnits ask before they start their endpoint.
fn bind_config(config: Arc<Config>) {
    let _ = typed::bind(net::local::BUS_ID, move |_: GetDataChannelConfig| {
        futures::future::ready(config_answer(&config))
    });
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// The one kind of use `msg` asks for, if it may be admitted here: calls
/// for an endpoint that speaks [`CALLS_VERSION`] and nothing else, files
/// for the others.
pub(super) fn kind_of(
    msg: &AdmitDataPeer,
    files: bool,
    exeunit: bool,
) -> Result<AdmissionKind, String> {
    let calls = msg.versions.contains(&CALLS_VERSION);
    if calls && msg.versions.iter().any(|v| *v != CALLS_VERSION) {
        return Err("one endpoint is admitted for one kind of use".into());
    }
    match calls {
        true if exeunit => Ok(AdmissionKind::ExeUnit),
        true => Err("ExeUnit endpoints disabled".into()),
        false if msg.dial => Err("only ExeUnit endpoints are dialed".into()),
        false if files => Ok(AdmissionKind::Files),
        false => Err("data channel disabled".into()),
    }
}

/// Checks `record` against what the voucher said and admits it. Returns the
/// admission, the endpoints it evicted and the admitted endpoint's record.
pub(super) fn admit(
    admissions: &Admissions,
    msg: &AdmitDataPeer,
    kind: AdmissionKind,
    now: SystemTime,
) -> Result<(Arc<Admission>, Vec<EndpointId>, VerifiedRecord), String> {
    let record = VerifiedRecord::verify_at(&msg.record, now).map_err(|e| e.to_string())?;
    if record.identities() != [to_p2p(msg.subject)] {
        return Err(format!(
            "record lists {:?}, not only {}",
            record.identities(),
            msg.subject
        ));
    }
    if record.endpoint_id().as_bytes() != &msg.subject_endpoint
        || record.instance_id() != msg.subject_instance
    {
        return Err("record is not of the vouched endpoint".into());
    }
    let (admission, evicted) = admissions
        .admit(
            Admission {
                kind,
                activity_id: msg.activity_id.clone(),
                requestor: to_p2p(msg.requestor_id),
                provider: to_p2p(msg.provider_id),
                subject: to_p2p(msg.subject),
                endpoint: record.endpoint_id(),
                until: UNIX_EPOCH + Duration::from_secs(msg.until),
            },
            now,
            Instant::now(),
        )
        .map_err(|e| e.to_string())?;
    Ok((admission, evicted, record))
}

/// Requestor side, called by the activity service after it checked an
/// offer, or an ExeUnit endpoint in the `Create` answer.
fn bind_admit(rt: Handle, ep: Endpoint, data: Arc<DataChannel>) {
    let _ = typed::bind(net::local::BUS_ID, move |msg: AdmitDataPeer| {
        let result = kind_of(&msg, data.enabled(), data.exeunit_enabled()).and_then(|kind| {
            admit(&data.admissions, &msg, kind, SystemTime::now()).map(|a| (kind, a))
        });
        let (rt, ep, data) = (rt.clone(), ep.clone(), data.clone());
        async move {
            let (kind, (admission, evicted, peer)) = result.map_err(|e| {
                log::info!(
                    "Data channel: endpoint of {} (activity {}) not admitted: {e}",
                    msg.subject,
                    msg.activity_id
                );
                GenericNetError(e)
            })?;
            if kind == AdmissionKind::ExeUnit {
                return Ok(admit_exeunit(
                    &rt, ep, &data, &msg, admission, evicted, peer,
                ));
            }
            log::info!(
                "Data channel: admitted endpoint {} of {} for activity {} until {}",
                admission.endpoint.fmt_short(),
                msg.subject,
                msg.activity_id,
                unix(admission.until),
            );
            let local = ep.local_record();
            // Behind a NAT, open it toward the ExeUnit before it dials (see
            // `ya_data_channel::nat`), i.e. before this answer goes out. A
            // relay-only ExeUnit lists no addresses: nothing is sent.
            if nat::behind_nat(&local) {
                let ep = ep.clone();
                let opened = rt.spawn(async move { nat::open_nat(&ep, &peer).await });
                let opened = tokio::time::timeout(OPEN_NAT_WAIT, opened).await;
                log::info!(
                    "Data channel: behind a NAT; opened it toward {} address(es) of endpoint {}",
                    opened.ok().and_then(Result::ok).unwrap_or(0),
                    admission.endpoint.fmt_short()
                );
            }
            let record = local.to_bytes().to_vec();
            if !evicted.is_empty() {
                rt.spawn(async move { close_endpoints(&ep, &evicted) });
            }
            Ok(AdmittedDataPeer {
                record,
                max_streams: STREAMS_PER_ENDPOINT as u16,
                until: unix(admission.until),
            })
        }
    });
}

/// An ExeUnit endpoint was admitted: we dial it (so a requestor behind a
/// NAT sends first, and nothing needs opening), from the background.
fn admit_exeunit(
    rt: &Handle,
    ep: Endpoint,
    data: &Arc<DataChannel>,
    msg: &AdmitDataPeer,
    admission: Arc<Admission>,
    evicted: Vec<EndpointId>,
    peer: VerifiedRecord,
) -> AdmittedDataPeer {
    log::info!(
        "ExeUnit endpoint {} of {} admitted for activity {}",
        admission.endpoint.fmt_short(),
        msg.subject,
        msg.activity_id,
    );
    let link = Link::new(
        msg.activity_id.clone(),
        msg.requestor_id,
        msg.provider_id,
        admission.subject,
        admission.endpoint,
        peer.instance_id(),
    );
    let record = ep.local_record().to_bytes().to_vec();
    if msg.dial {
        data.links.insert(link.clone());
        let (admissions, links) = (data.admissions.clone(), data.links.clone());
        rt.spawn(async move {
            // E is not in the directory: the dial resolves it from here.
            ep.record_store().insert(&peer);
            if !evicted.is_empty() {
                links.remove_endpoints(&evicted);
                close_endpoints(&ep, &evicted);
            }
            exeunit::keep_connected(ep, admissions, links, link).await;
        });
    }
    AdmittedDataPeer {
        record,
        max_streams: 0,
        until: unix(admission.until),
    }
}

/// Requestor side, after the activity was destroyed.
fn bind_revoke(rt: Handle, ep: Endpoint, data: Arc<DataChannel>) {
    let _ = typed::bind(net::local::BUS_ID, move |msg: RevokeDataPeers| {
        let removed = data.admissions.revoke_activity(&msg.activity_id);
        let had_link = data.links.revoke(&msg.activity_id);
        if !removed.is_empty() || had_link {
            log::info!(
                "Data channel: endpoints of activity {} revoked",
                msg.activity_id
            );
            let ep = ep.clone();
            rt.spawn(async move { close_endpoints(&ep, &removed) });
        }
        futures::future::ok(())
    });
}

/// Provider side: the requestor's record, for the ExeUnit that opens its
/// NAT toward it. The store has it from the requestor's connection.
fn bind_peer_record(ep: Endpoint) {
    let _ = typed::bind(net::local::BUS_ID, move |msg: GetPeerRecord| {
        let record = ep
            .record_store()
            .resolve(&to_p2p(msg.node))
            .map(|r| PeerRecord(r.to_bytes().to_vec()));
        futures::future::ok(record)
    });
}

fn close_endpoints(ep: &Endpoint, eps: &[EndpointId]) {
    for conn in ep.connections() {
        if eps.contains(&conn.remote_endpoint_id()) {
            conn.close();
        }
    }
}

/// Drops expired and idle admissions and closes their connections.
async fn sweep(ep: Endpoint, data: Arc<DataChannel>) {
    let mut interval = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        interval.tick().await;
        if data.admissions.is_empty() {
            continue;
        }
        let now = Instant::now();
        let connected = ep.connections().into_iter().map(|c| c.remote_endpoint_id());
        data.admissions.mark_connected(connected, now);
        let removed = data.admissions.sweep(now);
        if !removed.is_empty() {
            log::info!("Data channel: {} admissions expired", removed.len());
            data.links.remove_endpoints(&removed);
            close_endpoints(&ep, &removed);
        }
    }
}

/// A data endpoint whose record comes to list other identities is no
/// longer what was vouched for: golem-p2p would route our own calls to
/// those identities over its connection.
async fn watch_peers(ep: Endpoint, data: Arc<DataChannel>) {
    use tokio::sync::broadcast::error::RecvError;
    let mut events = ep.subscribe();
    loop {
        let record = match events.recv().await {
            Ok(Event::Connected { peer, .. }) => peer,
            Ok(Event::PeerUpdated { current, .. }) => current,
            Ok(_) | Err(RecvError::Lagged(_)) => continue,
            Err(RecvError::Closed) => return,
        };
        let endpoint = record.endpoint_id();
        let subject = match data.admissions.get(&endpoint, Instant::now()) {
            Some(a) => a.admission.subject,
            None => continue,
        };
        if record.identities() != [subject] {
            log::warn!(
                "Data channel: endpoint of {subject} now lists {:?}; admission dropped",
                record.identities()
            );
            data.admissions.remove(&endpoint);
            data.links.remove_endpoints(&[endpoint]);
            close_endpoints(&ep, &[endpoint]);
        }
    }
}

enum BridgeCall {
    Metadata {
        caller: NodeId,
        name: String,
        reply: oneshot::Sender<Result<u64, BackendError>>,
    },
    Read {
        caller: NodeId,
        name: String,
        offset: u64,
        len: u32,
        reply: oneshot::Sender<Result<Bytes, BackendError>>,
    },
}

/// gftp's files, read on the net thread (the GSB client is there).
struct GftpBridge(mpsc::Sender<BridgeCall>);

fn bridge_closed() -> BackendError {
    BackendError::Internal("net service stopped".into())
}

impl FileBackend for GftpBridge {
    fn metadata(
        &self,
        caller: golem_p2p::NodeId,
        name: &str,
    ) -> BoxFuture<'static, Result<u64, BackendError>> {
        let tx = self.0.clone();
        let (reply, rx) = oneshot::channel();
        let call = BridgeCall::Metadata {
            caller: from_p2p(caller),
            name: name.to_string(),
            reply,
        };
        async move {
            tx.send(call).await.map_err(|_| bridge_closed())?;
            rx.await.map_err(|_| bridge_closed())?
        }
        .boxed()
    }

    fn read(
        &self,
        caller: golem_p2p::NodeId,
        name: &str,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'static, Result<Bytes, BackendError>> {
        let tx = self.0.clone();
        let (reply, rx) = oneshot::channel();
        let call = BridgeCall::Read {
            caller: from_p2p(caller),
            name: name.to_string(),
            offset,
            len,
            reply,
        };
        async move {
            tx.send(call).await.map_err(|_| bridge_closed())?;
            rx.await.map_err(|_| bridge_closed())?
        }
        .boxed()
    }
}

fn bus_error(e: ya_service_bus::Error) -> BackendError {
    use ya_service_bus::Error;
    match e {
        // No gftp handler for the name: not published, or no longer.
        Error::NoEndpoint(_) | Error::GsbBadRequest(_) => BackendError::NotFound,
        e => BackendError::Internal(e.to_string()),
    }
}

fn gftp_error(e: model::Error) -> BackendError {
    match e {
        model::Error::ReadError(msg) => BackendError::Io(msg),
        e => BackendError::Internal(e.to_string()),
    }
}

/// Runs the bridge's calls on the net thread, each in a task of its own;
/// the stream tasks bound how many there are.
async fn serve_bridge(mut rx: mpsc::Receiver<BridgeCall>) {
    while let Some(call) = rx.recv().await {
        tokio::task::spawn_local(async move {
            match call {
                BridgeCall::Metadata {
                    caller,
                    name,
                    reply,
                } => {
                    let result = typed::service(model::file_bus_id(&name))
                        .call_as(caller, model::GetMetadata {})
                        .await;
                    let result = match result {
                        Ok(Ok(meta)) => Ok(meta.file_size),
                        Ok(Err(e)) => Err(gftp_error(e)),
                        Err(e) => Err(bus_error(e)),
                    };
                    let _ = reply.send(result);
                }
                BridgeCall::Read {
                    caller,
                    name,
                    offset,
                    len,
                    mut reply,
                } => {
                    let call = typed::service(model::file_bus_id(&name)).call_as(
                        caller,
                        model::GetChunk {
                            offset,
                            size: len as u64,
                        },
                    );
                    // The stream gave up (reset, timeout): drop the call.
                    let result = tokio::select! {
                        _ = reply.closed() => return,
                        result = call => result,
                    };
                    let result = match result {
                        Ok(Ok(chunk)) => Ok(Bytes::from(chunk.content)),
                        Ok(Err(e)) => Err(gftp_error(e)),
                        Err(e) => Err(bus_error(e)),
                    };
                    let _ = reply.send(result);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use golem_p2p::{Identities, InMemorySigner, TransportMode};
    use std::net::{Ipv4Addr, SocketAddr};

    #[test]
    fn stream_gate() {
        let gsb = [0, 0, 1, 0];
        let peer = || false;
        let data_peer = || true;
        // Off: everything is GSB, as before.
        assert_eq!(route(false, &PREAMBLE, data_peer), Route::Gsb);
        assert_eq!(route(false, &gsb, data_peer), Route::Gsb);
        // On: GSB from others still works.
        assert_eq!(route(true, &gsb, peer), Route::Gsb);
        // A data stream goes to the data channel, which checks the
        // admission (not admitted: reset NOT_ADMITTED, see loopback tests).
        assert_eq!(route(true, &PREAMBLE, peer), Route::Data);
        assert_eq!(route(true, &PREAMBLE, data_peer), Route::Data);
        // GSB from an admitted data endpoint is reset.
        assert_eq!(route(true, &gsb, data_peer), Route::Reset(codes::PROTOCOL));
    }

    #[test]
    fn config_is_disabled_by_default() {
        let config = Config::from_env().unwrap();
        let answer = config_answer(&config).unwrap();
        assert!(!answer.enabled);
        assert!(!answer.exeunit_endpoint);
        assert!(answer.relay_urls.is_empty());
    }

    #[test]
    fn config_of_exeunit_endpoints() {
        use structopt::StructOpt;
        let config = |args: &[&str]| {
            let args = [&["", "--relay-urls", "https://a.example"], args].concat();
            config_answer(&Config::from_iter_safe(args).unwrap()).unwrap()
        };
        // ExeUnit endpoints alone: relays, no files.
        let answer = config(&["--exeunit-endpoint", "on"]);
        assert!(!answer.enabled && answer.exeunit_endpoint);
        assert_eq!(answer.versions, vec![CALLS_VERSION]);
        assert_eq!(answer.relay_urls.len(), 1);
        let answer = config(&["--exeunit-endpoint", "on", "--data-channel", "on"]);
        assert!(answer.enabled && answer.exeunit_endpoint);
        assert_eq!(answer.versions, vec![1, CALLS_VERSION]);
        let answer = config(&["--data-channel", "on"]);
        assert!(answer.enabled && !answer.exeunit_endpoint);
        assert_eq!(answer.versions, vec![1]);
    }

    #[test]
    fn admission_kinds() {
        let msg = |versions: Vec<u16>, dial| AdmitDataPeer {
            activity_id: "a".into(),
            requestor_id: NodeId::from([1u8; 20]),
            provider_id: NodeId::from([2u8; 20]),
            subject: NodeId::from([3u8; 20]),
            subject_endpoint: [0; 32],
            subject_instance: [0; 16],
            record: vec![],
            until: 0,
            dial,
            versions,
        };
        use AdmissionKind::*;
        // (versions, dial, files on, ExeUnit endpoints on) -> kind
        type Case = (Vec<u16>, bool, bool, bool, Option<AdmissionKind>);
        let cases: [Case; 9] = [
            (vec![], false, true, false, Some(Files)),
            (vec![1], false, true, true, Some(Files)),
            (vec![], false, false, true, None),
            (vec![], true, true, true, None),
            (vec![2], true, false, true, Some(ExeUnit)),
            (vec![2], false, true, true, Some(ExeUnit)),
            (vec![2], true, true, false, None),
            (vec![1, 2], true, true, true, None),
            (vec![2], true, false, false, None),
        ];
        for (versions, dial, files, exeunit, kind) in cases {
            let m = msg(versions.clone(), dial);
            assert_eq!(
                kind_of(&m, files, exeunit).ok(),
                kind,
                "{versions:?} {dial} {files} {exeunit}"
            );
        }
    }

    #[test]
    fn config_relays_as_given() {
        use structopt::StructOpt;
        let config = Config::from_iter_safe([
            "",
            "--relay-urls",
            "https://a.example:56002,quic=56003,https://b.example,quic=off",
            "--data-channel",
            "relay-only",
        ])
        .unwrap();
        let answer = config_answer(&config).unwrap();
        assert!(answer.enabled);
        assert_eq!(answer.transport, "relay-only");
        assert_eq!(answer.versions, vec![1]);
        let relays = ya_data_channel::client::relay_configs(&answer.relay_urls).unwrap();
        assert_eq!(relays.len(), 2);
        assert_eq!(relays[0].quic.as_ref().unwrap().port, 56003);
        assert!(relays[1].quic.is_none());
    }

    async fn record_of(ids: Identities, signer: InMemorySigner) -> (Endpoint, Vec<u8>) {
        let ep = Endpoint::builder(signer, ids)
            .transport_mode(TransportMode::DirectOnly)
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .bind()
            .await
            .unwrap();
        let record = ep.local_record().to_bytes().to_vec();
        (ep, record)
    }

    #[tokio::test]
    async fn admission_checks_the_record() {
        let signer = InMemorySigner::new();
        let (e, other) = (signer.generate(), signer.generate());
        let (ep, record) = record_of(Identities::new(e), signer.clone()).await;
        let local = ep.local_record();
        let msg = AdmitDataPeer {
            activity_id: "a".into(),
            requestor_id: NodeId::from([1u8; 20]),
            provider_id: NodeId::from([2u8; 20]),
            subject: from_p2p(e),
            subject_endpoint: *local.endpoint_id().as_bytes(),
            subject_instance: local.instance_id(),
            record: record.clone(),
            until: unix(SystemTime::now()) + 600,
            dial: false,
            versions: vec![],
        };
        let admissions = Admissions::default();
        admit(&admissions, &msg, AdmissionKind::Files, SystemTime::now()).unwrap();
        assert!(admissions.is_data_peer(&local.endpoint_id()));

        let refused = |m: AdmitDataPeer| {
            let t = Admissions::default();
            assert!(admit(&t, &m, AdmissionKind::Files, SystemTime::now()).is_err());
            assert!(t.is_empty());
        };
        refused(AdmitDataPeer {
            subject: from_p2p(other),
            ..msg.clone()
        });
        refused(AdmitDataPeer {
            subject_endpoint: [0; 32],
            ..msg.clone()
        });
        refused(AdmitDataPeer {
            subject_instance: [0; 16],
            ..msg.clone()
        });
        let mut bad = msg.clone();
        bad.record[10] ^= 1;
        refused(bad);
        refused(AdmitDataPeer {
            until: unix(SystemTime::now()) - 1,
            ..msg.clone()
        });

        // A record with two identities is never admitted.
        let (ep2, record2) = record_of(Identities::with_aliases(e, [other]), signer.clone()).await;
        let local2 = ep2.local_record();
        refused(AdmitDataPeer {
            subject_endpoint: *local2.endpoint_id().as_bytes(),
            subject_instance: local2.instance_id(),
            record: record2,
            ..msg
        });
        ep.close().await;
        ep2.close().await;
    }
}
