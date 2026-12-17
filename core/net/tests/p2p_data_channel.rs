//! The data channel (`ya_data_channel`) between two `p2p` nodes, through a
//! relay and a directory on 127.0.0.1, no market.
//!
//! * The requestor node runs the p2p net with `YA_DATA_CHANNEL=on`, the gftp
//!   library publishing two files, and a stand-in for the activity
//!   service's `DataChannelOffer` that accepts offers from one provider
//!   identity for this requestor.
//! * The provider node plays its own yagna and an ExeUnit: it gets the data
//!   channel configuration from its net, starts a `DataEndpoint`, signs
//!   vouchers with its identity service and offers them through its net.
//!
//! Checked: offers of the wrong principal, caller or requestor are refused;
//! downloads of 1 MiB and 64 MiB with their URL hashes; a data stream from an
//! endpoint that is not admitted is reset; a GSB stream from an admitted
//! data endpoint is reset, while GSB from other peers works; the requestor's
//! broadcast does not go to data endpoints, nor do they count as neighbours;
//! a provider killed in the middle of a download: the requestor's stream
//! ends.
//!
//! Needs what `p2p_two_nodes.rs` needs (see there):
//!
//! ```sh
//! YA_NET_TEST_IROH_RELAY=.../iroh-relay YA_NET_TEST_GOLEM_P2P=.../golem-p2p \
//!     cargo test -p ya-net --features ya-net/p2p-net --test p2p_data_channel -- --ignored
//! ```

#![cfg(feature = "p2p-net")]

use std::collections::HashMap;
use std::convert::TryInto;
use std::future::Future;
use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use tokio_util::codec::Encoder;

use ya_core_model::activity::{DataChannelAccept, DataChannelOffer, RpcMessageError};
use ya_core_model::identity;
use ya_core_model::net::local::{
    self as net_local, AdmitDataPeer, BroadcastMessage, GetDataChannelConfig, SendBroadcastMessage,
};
use ya_core_model::NodeId;
use ya_data_channel::client::{ClientConfig, DataEndpoint, Grant, OpenError, Session};
use ya_data_channel::golem_p2p::iroh::endpoint::{ReadError, ReadExactError, VarInt};
use ya_data_channel::golem_p2p::{
    self as p2p, Endpoint, Identities, InMemorySigner, TransportMode, VerifiedRecord,
};
use ya_data_channel::proto::{self, codes, Frame, Open, PREAMBLE};
use ya_data_channel::voucher::{SignedVoucher, Voucher};
use ya_net::RemoteEndpoint;
use ya_service_bus::{typed as bus, RpcEndpoint, RpcMessage};

const TEST_SERVICE: &str = "/public/test";
const ACTIVITY: &str = "/public/activity";
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const SMALL: usize = 1024 * 1024;
const BIG: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Echo(Vec<u8>);

impl RpcMessage for Echo {
    const ID: &'static str = "Echo";
    type Item = (String, Vec<u8>);
    type Error = String;
}

/// The requestor's neighbours as its net lists them.
#[derive(Serialize, Deserialize)]
struct Neighbours;

impl RpcMessage for Neighbours {
    const ID: &'static str = "Neighbours";
    type Item = Vec<NodeId>;
    type Error = String;
}

/// Makes the requestor broadcast `Hello`.
#[derive(Serialize, Deserialize)]
struct Shout;

impl RpcMessage for Shout {
    const ID: &'static str = "Shout";
    type Item = ();
    type Error = String;
}

#[derive(Clone, Serialize, Deserialize)]
struct Hello(String);

impl BroadcastMessage for Hello {
    const TOPIC: &'static str = "ya-net-data-channel-test-hello";
}

fn to_p2p(id: NodeId) -> p2p::NodeId {
    p2p::NodeId::from_bytes(id.into_array())
}

fn from_p2p(id: p2p::NodeId) -> NodeId {
    NodeId::from(*id.as_bytes())
}

fn ids_of(keys: &str) -> Vec<NodeId> {
    keys.split_whitespace()
        .map(|k| {
            let raw: [u8; 32] = hex::decode(k).unwrap().try_into().unwrap();
            NodeId::from(
                *ethsign::SecretKey::from_raw(&raw)
                    .unwrap()
                    .public()
                    .address(),
            )
        })
        .collect()
}

fn ids_env(var: &str) -> Vec<NodeId> {
    std::env::var(var)
        .unwrap_or_else(|_| panic!("{} is not set", var))
        .split_whitespace()
        .map(|id| id.parse().unwrap())
        .collect()
}

/// An identity service with the keys of `YA_NET_TEST_KEYS` (default first),
/// signing as yagna's does: ethsign over the payload, `v || r || s`.
fn bind_identity_service() -> Vec<NodeId> {
    let keys = std::env::var("YA_NET_TEST_KEYS").expect("YA_NET_TEST_KEYS");
    let secrets: Vec<ethsign::SecretKey> = keys
        .split_whitespace()
        .map(|k| {
            let raw: [u8; 32] = hex::decode(k).unwrap().try_into().unwrap();
            ethsign::SecretKey::from_raw(&raw).unwrap()
        })
        .collect();
    let ids: Vec<NodeId> = secrets
        .iter()
        .map(|k| NodeId::from(*k.public().address()))
        .collect();
    let infos: Vec<identity::IdentityInfo> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| identity::IdentityInfo {
            alias: None,
            node_id: *id,
            is_locked: false,
            is_default: i == 0,
            deleted: false,
        })
        .collect();
    let secrets: Arc<HashMap<NodeId, ethsign::SecretKey>> =
        Arc::new(ids.iter().cloned().zip(secrets).collect());

    let list = infos.clone();
    let _ = bus::bind(identity::BUS_ID, move |_: identity::List| {
        futures::future::ok(list.clone())
    });
    let default = infos[0].clone();
    let _ = bus::bind(identity::BUS_ID, move |_: identity::Get| {
        futures::future::ok(Some(default.clone()))
    });
    let _ = bus::bind(identity::BUS_ID, move |msg: identity::Sign| {
        let result = match secrets.get(&msg.node_id) {
            Some(key) => key
                .sign(&msg.payload)
                .map(|s| {
                    let mut v = vec![s.v];
                    v.extend_from_slice(&s.r[..]);
                    v.extend_from_slice(&s.s[..]);
                    v
                })
                .map_err(|e| identity::Error::InternalErr(e.to_string())),
            None => Err(identity::Error::NodeNotFound(Box::new(msg.node_id))),
        };
        futures::future::ready(result)
    });
    let _ = bus::bind(identity::BUS_ID, |_: identity::Subscribe| {
        futures::future::ok(identity::Ack {})
    });
    ids
}

/// One node; run by the test below, does nothing otherwise.
#[test]
#[ignore = "a node process of the test below"]
fn data_channel_node() {
    let role = match std::env::var("YA_NET_TEST_ROLE") {
        Ok(role) => role,
        Err(_) => return,
    };
    let _ = env_logger::builder().format_timestamp_millis().try_init();

    actix::System::new().block_on(async move {
        ya_sb_router::bind_gsb_router(None)
            .await
            .expect("GSB router");
        let ids = bind_identity_service();
        ya_net::Net::gsb(()).await.expect("starting the p2p net");

        match role.as_str() {
            "requestor" => {
                run_requestor(ids).await;
                futures::future::pending::<()>().await;
            }
            "provider" => {
                run_provider(ids).await;
                println!("PROVIDER DONE");
            }
            "killed" => {
                run_killed(ids).await;
                futures::future::pending::<()>().await;
            }
            role => panic!("unknown role {}", role),
        }
    });
}

// ---- requestor ----

async fn run_requestor(ids: Vec<NodeId>) {
    let (r0, r) = (ids[0], ids[1]);
    let provider = ids_env("YA_NET_TEST_PROVIDER")[0];

    let _ = bus::bind_with_caller(TEST_SERVICE, |caller: String, msg: Echo| async move {
        Ok((caller, msg.0))
    });
    let _ = bus::bind(TEST_SERVICE, |_: Neighbours| async move {
        bus::service(net_local::BUS_ID)
            .send(net_local::ListNeighbours { size: 16 })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    });
    let _ = bus::bind(TEST_SERVICE, move |_: Shout| async move {
        ya_net::broadcast(r0, Hello("data peers".into()))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|()| "broadcast failed".to_string())
    });
    // The activity service's checks, reduced to one agreement: provider
    // `provider`, requestor `r`, activities `activity-*`.
    let _ = bus::bind_with_caller(ACTIVITY, move |caller: String, msg: DataChannelOffer| {
        accept_offer(caller, msg, provider, r)
    });

    let dir = PathBuf::from(std::env::var("YA_NET_TEST_DIR").unwrap());
    let mut urls = Vec::new();
    for (name, len) in [("small", SMALL), ("big", BIG)] {
        let path = dir.join(name);
        let mut data = vec![0u8; len];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut data);
        std::fs::write(&path, data).unwrap();
        urls.push(gftp::publish(&path).await.unwrap().to_string());
    }
    println!("READY {}", urls.join(" "));
}

async fn accept_offer(
    caller: String,
    msg: DataChannelOffer,
    provider: NodeId,
    requestor: NodeId,
) -> Result<DataChannelAccept, RpcMessageError> {
    let forbidden = |e: String| {
        println!("OFFER REFUSED {e}");
        RpcMessageError::Forbidden(e)
    };
    let v = SignedVoucher::verify(&msg.voucher, SystemTime::now())
        .map_err(|e| forbidden(e.to_string()))?;
    if caller != from_p2p(v.principal()).to_string() {
        return Err(forbidden(format!("caller {caller}")));
    }
    if from_p2p(v.principal()) != provider || from_p2p(v.counterparty()) != requestor {
        return Err(forbidden("no such agreement".into()));
    }
    if !v.activity_id.starts_with("activity-") {
        return Err(RpcMessageError::NotFound(v.activity_id));
    }
    let admitted = bus::service(net_local::BUS_ID)
        .send(AdmitDataPeer {
            activity_id: v.activity_id.clone(),
            requestor_id: requestor,
            provider_id: provider,
            subject: from_p2p(v.subject()),
            subject_endpoint: v.subject_endpoint,
            subject_instance: v.subject_instance,
            record: msg.record,
            until: v.expires_at + 3600,
            dial: false,
            versions: vec![],
        })
        .await
        .map_err(|e| forbidden(e.to_string()))?
        .map_err(|e| forbidden(e.to_string()))?;
    println!("OFFER ACCEPTED {}", v.subject());
    Ok(DataChannelAccept {
        version: 1,
        record: admitted.record,
        admitted_until: admitted.until,
        max_streams: admitted.max_streams,
    })
}

// ---- provider ----

async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
    let start = Instant::now();
    let result = tokio::time::timeout(CALL_TIMEOUT, f)
        .await
        .unwrap_or_else(|_| panic!("{}: no answer in {:?}", what, CALL_TIMEOUT));
    println!("ok: {what} ({} ms)", start.elapsed().as_millis());
    result
}

/// A voucher for `subject`'s record, signed by `signer` through the
/// identity service (as the activity service does).
async fn voucher(
    signer: NodeId,
    principal: NodeId,
    requestor: NodeId,
    activity: &str,
    record: &VerifiedRecord,
) -> Vec<u8> {
    let v = Voucher::exe_unit(
        to_p2p(principal),
        to_p2p(requestor),
        "agreement",
        activity,
        record.default_id(),
        *record.endpoint_id().as_bytes(),
        record.instance_id(),
        SystemTime::now(),
    );
    let payload = v.encode();
    let sig = bus::service(identity::BUS_ID)
        .send(identity::Sign {
            node_id: signer,
            payload: Voucher::digest_of(&payload).to_vec(),
        })
        .await
        .unwrap()
        .unwrap();
    SignedVoucher::assemble(payload, sig)
}

async fn offer(
    from: NodeId,
    to: NodeId,
    voucher: Vec<u8>,
    record: &VerifiedRecord,
) -> Result<DataChannelAccept, RpcMessageError> {
    let offer = DataChannelOffer {
        voucher,
        record: record.to_bytes().to_vec(),
        versions: vec![1],
    };
    within(
        "offer",
        ya_net::from(from).to(to).service(ACTIVITY).send(offer),
    )
    .await
    .expect("offer not delivered")
}

/// What an ExeUnit gets from its yagna.
async fn data_endpoint(requestor: NodeId) -> DataEndpoint {
    let config = within(
        "GetDataChannelConfig",
        bus::service(net_local::BUS_ID).send(GetDataChannelConfig {}),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(config.enabled);
    assert!(config.relay_ca_pem.is_some());
    DataEndpoint::start(ClientConfig {
        relays: config.relay_urls,
        relay_ca_pem: config.relay_ca_pem,
        transport: TransportMode::DirectAndRelay,
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        peer: to_p2p(requestor),
    })
    .unwrap()
}

/// An ExeUnit with a session: endpoint, offer, connection. Also returns
/// the endpoint's record and the requestor's.
async fn session(
    p: NodeId,
    r: NodeId,
    activity: &str,
) -> (DataEndpoint, VerifiedRecord, Session, VerifiedRecord) {
    let ep = data_endpoint(r).await;
    let record = VerifiedRecord::verify(&ep.local_record().await.unwrap()).unwrap();
    let v = voucher(p, p, r, activity, &record).await;
    let accept = offer(p, r, v, &record).await.expect("offer refused");
    let requestor_record = VerifiedRecord::verify(&accept.record).unwrap();
    let session = within(
        "connect",
        ep.connect_to(Grant {
            requestor: to_p2p(r),
            record: accept.record,
            admitted_until: accept.admitted_until,
            max_streams: accept.max_streams,
        }),
    )
    .await
    .unwrap();
    (ep, record, session, requestor_record)
}

/// The bare golem-p2p endpoints of the test run here, not on the actix
/// thread, as yagna's and the ExeUnit's do.
async fn on_rt<T: Send + 'static>(f: impl Future<Output = T> + Send + 'static) -> T {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    let rt = RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    });
    rt.spawn(f).await.unwrap()
}

/// A bare golem-p2p endpoint with a throwaway identity, direct only.
async fn raw_endpoint() -> (Endpoint, VerifiedRecord) {
    on_rt(async {
        let signer = InMemorySigner::new();
        let id = signer.generate();
        let ep = Endpoint::builder(signer, Identities::new(id))
            .transport_mode(TransportMode::DirectOnly)
            .bind_addr("127.0.0.1:0".parse().unwrap())
            .bind()
            .await
            .unwrap();
        let record = ep.local_record();
        (ep, record)
    })
    .await
}

/// Opens a stream from `ep` to `to`, sends `bytes` and returns the reset
/// code of the answer, `None` if an answer came.
async fn probe(ep: &Endpoint, to: NodeId, bytes: Vec<u8>) -> Option<VarInt> {
    let ep = ep.clone();
    on_rt(async move {
        let from = ep.node_id();
        let (mut send, mut recv) = within("stream", ep.open_bi_from(from, to_p2p(to)))
            .await
            .unwrap();
        send.write_all(&bytes).await.unwrap();
        let _ = send.finish();
        let mut buf = [0u8; 4];
        match within("first read", recv.read_exact(&mut buf)).await {
            Ok(()) => None,
            Err(ReadExactError::ReadError(ReadError::Reset(code))) => Some(code),
            Err(e) => panic!("read: {}", e),
        }
    })
    .await
}

fn url_parts(url: &str) -> (NodeId, String) {
    let url: url::Url = url.parse().unwrap();
    let (node, hash) = gftp::extract_url(&url).unwrap();
    (node, hash)
}

async fn download(session: &Session, url: &str, expected_len: usize) {
    let (node, hash) = url_parts(url);
    let started = Instant::now();
    let mut get = within(
        "open download",
        session.get(to_p2p(node), hash.clone(), 0, Some(hash)),
    )
    .await
    .unwrap();
    assert_eq!(get.size, expected_len as u64);
    let mut got = 0;
    while let Some(chunk) = tokio::time::timeout(CALL_TIMEOUT, get.rx.recv())
        .await
        .expect("no data in time")
    {
        got += chunk.expect("download failed").len();
    }
    assert_eq!(got, expected_len);
    println!(
        "DOWNLOADED {expected_len} B in {:.2} s",
        started.elapsed().as_secs_f64()
    );
}

/// A GSB call of `Echo` as yagna's transport frames it.
fn gsb_echo(caller: p2p::NodeId, to: NodeId) -> Vec<u8> {
    use ya_sb_proto::codec::{GsbMessage, GsbMessageEncoder};
    let msg = GsbMessage::CallRequest(ya_sb_proto::CallRequest {
        caller: from_p2p(caller).to_string(),
        address: format!("/net/{to}/test/Echo"),
        request_id: "1".into(),
        data: ya_service_bus::serialization::to_vec(&Echo(b"ping".to_vec())).unwrap(),
        no_reply: false,
        ..Default::default()
    });
    let mut buf = bytes::BytesMut::new();
    GsbMessageEncoder.encode(msg, &mut buf).unwrap();
    buf.to_vec()
}

async fn run_provider(ids: Vec<NodeId>) {
    let (p, p_alias) = (ids[0], ids[1]);
    let peer = ids_env("YA_NET_TEST_PEER");
    let (r0, r) = (peer[0], peer[1]);
    let urls: Vec<String> = std::env::var("YA_NET_TEST_URLS")
        .unwrap()
        .split_whitespace()
        .map(String::from)
        .collect();
    let seen = Arc::new(AtomicUsize::new(0));
    let s = seen.clone();
    ya_net::bind_broadcast_with_caller(
        "/local/test/hello",
        move |_caller: String, _: SendBroadcastMessage<Hello>| {
            s.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        },
    )
    .await
    .expect("broadcast handler");

    // Offers the requestor refuses; for an endpoint that is then never
    // admitted.
    let (stranger, stranger_record) = raw_endpoint().await;
    let refusals = [
        // Signed by an identity without an agreement with the requestor.
        (
            p_alias,
            voucher(p_alias, p_alias, r, "activity-1", &stranger_record).await,
        ),
        // The provider's voucher, offered by someone else.
        (
            p_alias,
            voucher(p, p, r, "activity-1", &stranger_record).await,
        ),
        // A voucher for another requestor.
        (p, voucher(p, p, r0, "activity-1", &stranger_record).await),
    ];
    for (from, v) in refusals {
        let result = offer(from, r, v, &stranger_record).await;
        assert!(
            matches!(result, Err(RpcMessageError::Forbidden(_))),
            "{:?}",
            result.map(|_| ())
        );
    }
    println!("ok: offers refused");

    // The ExeUnit's session; another admitted endpoint without one.
    let (exe_unit, exe_unit_record, session, requestor_record) = session(p, r, "activity-1").await;
    assert!(session.serves(to_p2p(r0)) && session.serves(to_p2p(r)));
    let (admitted, admitted_record) = raw_endpoint().await;
    let v = voucher(p, p, r, "activity-1", &admitted_record).await;
    offer(p, r, v, &admitted_record).await.expect("admission");
    let incoming = Arc::new(AtomicUsize::new(0));
    let (ep, n, record) = (admitted.clone(), incoming.clone(), requestor_record.clone());
    on_rt(async move {
        ep.record_store().insert(&record);
        within("connect", ep.connect(to_p2p(r))).await.unwrap();
        tokio::spawn(async move {
            while let Some(stream) = ep.accept().await {
                n.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
    })
    .await;

    // The requestor's broadcast reaches this node, not the data endpoints.
    within("Shout", bus::service(format!("/net/{r0}/test")).send(Shout))
        .await
        .unwrap()
        .unwrap();
    let deadline = Instant::now() + CALL_TIMEOUT;
    while seen.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "broadcast not delivered");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(exe_unit.refused_streams(), 0, "broadcast to the ExeUnit");
    assert_eq!(
        incoming.load(Ordering::SeqCst),
        0,
        "broadcast to a data peer"
    );
    println!("ok: broadcast not sent to data endpoints");
    let neighbours = within(
        "Neighbours",
        bus::service(format!("/net/{r0}/test")).send(Neighbours),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(neighbours.contains(&p), "{:?}", neighbours);
    for data_peer in [&exe_unit_record, &admitted_record] {
        assert!(!neighbours.contains(&from_p2p(data_peer.default_id())));
    }
    println!("ok: data endpoints are not neighbours: {neighbours:?}");

    // Downloads, checked against the URL hashes.
    download(&session, &urls[0], SMALL).await;
    download(&session, &urls[1], BIG).await;

    // GSB from an admitted data endpoint is reset.
    let call = gsb_echo(admitted_record.default_id(), r0);
    assert_eq!(probe(&admitted, r0, call).await, Some(codes::PROTOCOL));
    println!("ok: GSB from a data endpoint reset");

    // A stranger: GSB works as for any peer; a data stream is reset.
    let (ep, record) = (stranger.clone(), requestor_record.clone());
    on_rt(async move {
        ep.record_store().insert(&record);
    })
    .await;
    let call = gsb_echo(stranger_record.default_id(), r0);
    assert_eq!(probe(&stranger, r0, call).await, None);
    println!("ok: GSB from another peer answered");
    let (node, hash) = url_parts(&urls[0]);
    let mut open = PREAMBLE.to_vec();
    let frame = Frame::Open(Open::Get {
        node: to_p2p(node),
        name: hash,
        offset: 0,
        length: None,
    });
    proto::write_frame(&mut open, &frame).await.unwrap();
    assert_eq!(probe(&stranger, r0, open).await, Some(codes::NOT_ADMITTED));
    println!("ok: data stream of an endpoint not admitted reset");

    // The ExeUnit's endpoint of the stranger: refused with NOT_ADMITTED too.
    let unadmitted = data_endpoint(r).await;
    let s2 = unadmitted
        .connect_to(Grant {
            requestor: to_p2p(r),
            record: requestor_record.to_bytes().to_vec(),
            admitted_until: 0,
            max_streams: 16,
        })
        .await
        .unwrap();
    let (node, hash) = url_parts(&urls[0]);
    let err = s2.get(to_p2p(node), hash, 0, None).await.err();
    assert!(matches!(err, Some(OpenError::NotAdmitted)), "{:?}", err);
    println!("ok: client sees NOT_ADMITTED");

    unadmitted.close().await;
    exe_unit.close().await;
    on_rt(async move {
        admitted.close().await;
        stranger.close().await;
    })
    .await;
}

/// Starts a 64 MiB download, takes one chunk and stops reading; the test
/// kills the process.
async fn run_killed(ids: Vec<NodeId>) {
    let p = ids[0];
    let peer = ids_env("YA_NET_TEST_PEER");
    let r = peer[1];
    let urls: Vec<String> = std::env::var("YA_NET_TEST_URLS")
        .unwrap()
        .split_whitespace()
        .map(String::from)
        .collect();
    let (_ep, _, session, _) = session(p, r, "activity-2").await;
    let (node, hash) = url_parts(&urls[1]);
    let mut get = within("open download", session.get(to_p2p(node), hash, 0, None))
        .await
        .unwrap();
    within("first chunk", get.rx.recv()).await.unwrap().unwrap();
    println!("STREAMING");
    futures::future::pending::<()>().await;
}

// ---- harness, as in p2p_two_nodes.rs ----

/// A child process, killed when dropped. Its output goes to stderr with a
/// prefix, and its lines (stdout and stderr) to a channel.
struct Proc {
    name: &'static str,
    child: Child,
    lines: mpsc::Receiver<String>,
}

impl Proc {
    fn spawn(name: &'static str, cmd: &mut Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("starting {}: {}", name, e));
        let (tx, lines) = mpsc::channel();
        forward(name, child.stdout.take().unwrap(), tx.clone());
        forward(name, child.stderr.take().unwrap(), tx);
        Proc { name, child, lines }
    }

    fn wait_line<T>(&self, timeout: Duration, mut f: impl FnMut(&str) -> Option<T>) -> T {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    if let Some(v) = f(&line) {
                        return v;
                    }
                }
                Err(e) => panic!("{}: expected line not printed: {e}", self.name),
            }
        }
    }

    fn drain(&self) {
        while self.lines.try_recv().is_ok() {}
    }

    fn wait(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "{}: still running", self.name);
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn forward(name: &'static str, out: impl Read + Send + 'static, tx: mpsc::Sender<String>) {
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            let line = match line {
                Ok(line) => line,
                Err(_) => break,
            };
            eprintln!("[{name}] {line}");
            let _ = tx.send(line);
        }
    });
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "ya-net-data-channel-test-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn program(var: &str) -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os(var).unwrap_or_else(|| panic!("{} is not set, see the module docs", var)),
    );
    assert!(path.is_file(), "{var}: {} is not a file", path.display());
    path
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_port(addr: SocketAddr, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err() {
        assert!(Instant::now() < deadline, "{}: not listening", addr);
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn self_signed_cert(cert: &Path, key: &Path) {
    let status = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
        .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"])
        .args(["-subj", "/CN=ya-net-p2p-test"])
        .args(["-addext", "subjectAltName=IP:127.0.0.1"])
        .args(["-addext", "basicConstraints=critical,CA:FALSE"])
        .arg("-keyout")
        .arg(key)
        .arg("-out")
        .arg(cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("running openssl");
    assert!(status.success(), "openssl: {}", status);
}

struct TestNet {
    relay_addr: SocketAddr,
    cert: PathBuf,
    directory_url: String,
    _relay: Proc,
    _directory: Proc,
    dir: TempDir,
}

impl TestNet {
    /// The directory does not answer neighbour queries: broadcasts go to
    /// connected peers only, which is what the filter is about.
    fn start() -> Self {
        let relay_bin = program("YA_NET_TEST_IROH_RELAY");
        let p2p_bin = program("YA_NET_TEST_GOLEM_P2P");
        let dir = TempDir::new();

        let (cert, key) = (dir.join("relay.crt"), dir.join("relay.key"));
        self_signed_cert(&cert, &key);
        let relay_addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let config = dir.join("relay.toml");
        std::fs::write(
            &config,
            format!(
                "http_bind_addr = \"127.0.0.1:0\"\n\
                 enable_metrics = false\n\
                 enable_quic_addr_discovery = false\n\
                 [tls]\n\
                 https_bind_addr = \"{relay_addr}\"\n\
                 cert_mode = \"Manual\"\n\
                 manual_cert_path = \"{}\"\n\
                 manual_key_path = \"{}\"\n",
                cert.display(),
                key.display()
            ),
        )
        .unwrap();
        let relay = Proc::spawn(
            "relay",
            Command::new(relay_bin).arg("--config-path").arg(&config),
        );
        wait_for_port(relay_addr, Duration::from_secs(20));

        let directory = Proc::spawn(
            "directory",
            Command::new(p2p_bin).args(["directory", "--listen", "127.0.0.1:0"]),
        );
        let directory_url = directory.wait_line(Duration::from_secs(20), |line| {
            line.strip_prefix("directory listening on ")
                .map(str::to_string)
        });

        TestNet {
            relay_addr,
            cert,
            directory_url,
            _relay: relay,
            _directory: directory,
            dir,
        }
    }

    fn node(&self, name: &str, role: &str, keys: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["data_channel_node", "--exact", "--ignored", "--nocapture"])
            .env("YA_NET_TEST_ROLE", role)
            .env("YA_NET_TEST_KEYS", keys)
            .env("YA_NET_TEST_DIR", &self.dir.0)
            .env(
                "GSB_URL",
                format!("unix:{}", self.dir.join(&format!("{name}.sock")).display()),
            )
            .env("YA_NET_TYPE", "p2p")
            .env("YA_DATA_CHANNEL", "on")
            .env("YA_NET_RELAY_URLS", format!("https://{}", self.relay_addr))
            .env("YA_NET_RELAY_CA", &self.cert)
            .env("YA_NET_DIRECTORY_URLS", &self.directory_url)
            .env("YA_NET_P2P_BIND_ADDR", "127.0.0.1:0")
            .env("RUST_LOG", "info,ya_data_channel=debug");
        cmd
    }
}

/// Two secret keys, hex, space separated.
fn new_keys() -> String {
    (0..2)
        .map(|_| hex::encode(rand::random::<[u8; 32]>()))
        .collect::<Vec<_>>()
        .join(" ")
}

fn ids_line(ids: &[NodeId]) -> String {
    ids.iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
#[ignore = "needs iroh-relay, the golem-p2p CLI and openssl, see the module docs"]
fn data_channel_between_two_nodes() {
    let net = TestNet::start();
    let (req_keys, prov_keys) = (new_keys(), new_keys());
    let (req_ids, prov_ids) = (ids_of(&req_keys), ids_of(&prov_keys));

    let requestor = Proc::spawn(
        "requestor",
        net.node("requestor", "requestor", &req_keys)
            .env("YA_NET_TEST_PROVIDER", prov_ids[0].to_string()),
    );
    let urls = requestor.wait_line(Duration::from_secs(120), |line| {
        line.strip_prefix("READY ").map(str::to_string)
    });

    let mut provider = Proc::spawn(
        "provider",
        net.node("provider", "provider", &prov_keys)
            .env("YA_NET_TEST_PEER", ids_line(&req_ids))
            .env("YA_NET_TEST_URLS", &urls),
    );
    let status = provider.wait(Duration::from_secs(300));
    assert!(status.success(), "provider: {}", status);
    provider.wait_line(Duration::from_secs(1), |line| {
        (line == "PROVIDER DONE").then_some(())
    });
    drop(provider);

    // An ExeUnit dies in the middle of a download: the requestor's stream
    // ends once QUIC notices (idle timeout 30 s) or after 60 s without
    // progress.
    requestor.drain();
    let killed = Proc::spawn(
        "killed",
        net.node("killed", "killed", &prov_keys)
            .env("YA_NET_TEST_PEER", ids_line(&req_ids))
            .env("YA_NET_TEST_URLS", &urls),
    );
    killed.wait_line(Duration::from_secs(120), |line| {
        (line == "STREAMING").then_some(())
    });
    let killed_at = Instant::now();
    drop(killed);
    requestor.wait_line(Duration::from_secs(90), |line| {
        (line.contains("Data channel: stream of") && line.contains("aborted")).then_some(())
    });
    println!(
        "requestor's stream ended {:.1} s after the kill",
        killed_at.elapsed().as_secs_f64()
    );
}
