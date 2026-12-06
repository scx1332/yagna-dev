//! `p2p` net backends over golem-p2p, through a relay and a directory on
//! 127.0.0.1: two nodes exchanging GSB calls ([`two_nodes_over_golem_p2p`],
//! with a directory that does not answer neighbour queries), and three nodes
//! where a broadcast reaches the directory neighbours of the sender
//! ([`broadcast_to_directory_neighbours`]).
//!
//! Needs the `p2p-net` feature, `openssl` on the `PATH`, and two programs
//! given by environment variables:
//! * `YA_NET_TEST_IROH_RELAY`: `iroh-relay` with the `server` feature, for
//!   example from the iroh revision golem-p2p builds on:
//!   `cargo install --git https://github.com/golemfactory/iroh --rev 4ad24ac2761e97fe57791d8d898fd608b78ca0d5 iroh-relay --features server`;
//! * `YA_NET_TEST_GOLEM_P2P`: the golem-p2p CLI
//!   (`cargo build --release -p golem-p2p-cli` in golem-p2p).
//!
//! ```sh
//! YA_NET_TEST_IROH_RELAY=.../iroh-relay YA_NET_TEST_GOLEM_P2P=.../golem-p2p \
//!     cargo test -p ya-net --features ya-net/p2p-net --test p2p_two_nodes -- --ignored
//! ```
//!
//! The GSB router of a process is global, so each node runs in a process of
//! its own: the tests run this test binary again as node processes
//! ([`node_process`]), each with its own GSB router, a fake identity
//! service with two unlocked identities, and the same test services.

#![cfg(feature = "p2p-net")]

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt;
use serde::{Deserialize, Serialize};

use ya_core_model::identity;
use ya_core_model::net::local::{
    self as net_local, BroadcastMessage, NewNeighbour, SendBroadcastMessage,
};
use ya_core_model::NodeId;
use ya_service_bus::{typed as bus, Error, RpcEndpoint, RpcMessage, RpcStreamMessage};

const TEST_SERVICE: &str = "/public/test";
const BIG_REPLY: usize = 3 * 1024 * 1024;
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize)]
struct Echo(Vec<u8>);

/// Replies with the caller and the data.
impl RpcMessage for Echo {
    const ID: &'static str = "Echo";
    type Item = (String, Vec<u8>);
    type Error = String;
}

#[derive(Serialize, Deserialize)]
struct Big(usize);

impl RpcMessage for Big {
    const ID: &'static str = "Big";
    type Item = Vec<u8>;
    type Error = String;
}

#[derive(Serialize, Deserialize)]
struct Fail;

impl RpcMessage for Fail {
    const ID: &'static str = "Fail";
    type Item = ();
    type Error = String;
}

/// Bound nowhere.
#[derive(Serialize, Deserialize)]
struct Missing;

impl RpcMessage for Missing {
    const ID: &'static str = "Missing";
    type Item = ();
    type Error = String;
}

#[derive(Serialize, Deserialize)]
struct Count(u32);

impl RpcStreamMessage for Count {
    const ID: &'static str = "Count";
    type Item = u32;
    type Error = String;
}

/// A push: recorded with its caller.
#[derive(Serialize, Deserialize)]
struct Note(u32);

impl RpcMessage for Note {
    const ID: &'static str = "Note";
    type Item = ();
    type Error = String;
}

/// The recorded notes and broadcasts, as `(caller, what)`.
#[derive(Serialize, Deserialize)]
struct Seen;

impl RpcMessage for Seen {
    const ID: &'static str = "Seen";
    type Item = Vec<(String, String)>;
    type Error = String;
}

#[derive(Clone, Serialize, Deserialize)]
struct Hello(String);

impl BroadcastMessage for Hello {
    const TOPIC: &'static str = "ya-net-p2p-test-hello";
}

/// The test services, under `/public/test` on every node. Broadcasts are
/// also printed, as `SEEN <caller> <what>`.
async fn bind_test_services() {
    let seen: Arc<Mutex<Vec<(String, String)>>> = Default::default();

    let _ = bus::bind_with_caller(TEST_SERVICE, |caller: String, msg: Echo| async move {
        Ok((caller, msg.0))
    });
    let _ = bus::bind(TEST_SERVICE, |msg: Big| async move {
        Ok((0..msg.0).map(|i| (i % 251) as u8).collect())
    });
    let _ = bus::bind(TEST_SERVICE, |_: Fail| async move {
        Err::<(), _>("failed on purpose".to_string())
    });
    let _ = bus::bind_stream(TEST_SERVICE, |msg: Count| {
        futures::stream::iter((1..=msg.0).map(Ok))
    });
    let s = seen.clone();
    let _ = bus::bind_with_caller(TEST_SERVICE, move |caller: String, msg: Note| {
        s.lock().unwrap().push((caller, format!("note {}", msg.0)));
        async { Ok(()) }
    });
    let s = seen.clone();
    let _ = bus::bind(TEST_SERVICE, move |_: Seen| {
        let seen = s.lock().unwrap().clone();
        async move { Ok(seen) }
    });

    let s = seen;
    ya_net::bind_broadcast_with_caller(
        "/local/test/hello",
        move |caller: String, msg: SendBroadcastMessage<Hello>| {
            let what = format!("hello {}", msg.body().0);
            println!("SEEN {caller} {what}");
            s.lock().unwrap().push((caller, what));
            async { Ok(()) }
        },
    )
    .await
    .expect("broadcast handler");
    ya_net::bind_broadcast_with_caller(
        "/local/test/new-neighbour",
        move |caller: String, _: SendBroadcastMessage<NewNeighbour>| {
            println!("SEEN {caller} new-neighbour");
            async { Ok(()) }
        },
    )
    .await
    .expect("new neighbour handler");
}

struct Keys {
    default: NodeId,
    alias: NodeId,
}

fn node_id(key: &ethsign::SecretKey) -> NodeId {
    NodeId::from(*key.public().address())
}

/// An identity service with two unlocked identities. `Sign` does what the
/// real one does (`IdentityKey::sign`): ethsign over the payload, `v || r || s`.
fn bind_identity_service() -> Keys {
    let new_key = || ethsign::SecretKey::from_raw(&rand::random::<[u8; 32]>()).unwrap();
    let (default_key, alias_key) = (new_key(), new_key());
    let keys = Keys {
        default: node_id(&default_key),
        alias: node_id(&alias_key),
    };
    let infos = vec![
        identity::IdentityInfo {
            alias: None,
            node_id: keys.default,
            is_locked: false,
            is_default: true,
            deleted: false,
        },
        identity::IdentityInfo {
            alias: Some("alias".into()),
            node_id: keys.alias,
            is_locked: false,
            is_default: false,
            deleted: false,
        },
    ];
    let secrets: Arc<HashMap<NodeId, ethsign::SecretKey>> = Arc::new(
        vec![(keys.default, default_key), (keys.alias, alias_key)]
            .into_iter()
            .collect(),
    );

    let _ = bus::bind(identity::BUS_ID, move |_: identity::List| {
        futures::future::ok(infos.clone())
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
    keys
}

/// One node; run by the tests below, does nothing otherwise.
#[test]
#[ignore = "a node process of the tests below"]
fn node_process() {
    let role = match std::env::var("YA_NET_TEST_ROLE") {
        Ok(role) => role,
        Err(_) => return,
    };
    let _ = env_logger::builder().format_timestamp_millis().try_init();

    actix::System::new().block_on(async move {
        ya_sb_router::bind_gsb_router(None)
            .await
            .expect("GSB router");
        let keys = bind_identity_service();
        ya_net::Net::gsb(()).await.expect("starting the p2p net");
        bind_test_services().await;

        match role.as_str() {
            "server" => {
                println!("READY {} {}", keys.default, keys.alias);
                futures::future::pending::<()>().await;
            }
            "client" => {
                let server = peer_keys().remove(0);
                run_client(keys, server).await;
                println!("CLIENT DONE");
            }
            "broadcaster" => {
                println!("READY {} {}", keys.default, keys.alias);
                run_broadcaster(keys, peer_keys()).await;
                println!("BROADCASTER DONE");
                // The broadcasts are sent from tasks of the net: keep going.
                futures::future::pending::<()>().await;
            }
            role => panic!("unknown role {}", role),
        }
    });
}

/// The identities of the other nodes: `YA_NET_TEST_PEER`, the `READY`
/// lines of their processes, `default alias` per node.
fn peer_keys() -> Vec<Keys> {
    let peers = std::env::var("YA_NET_TEST_PEER").expect("YA_NET_TEST_PEER");
    let ids: Vec<NodeId> = peers
        .split_whitespace()
        .map(|id| id.parse().unwrap())
        .collect();
    ids.chunks(2)
        .map(|pair| Keys {
            default: pair[0],
            alias: pair[1],
        })
        .collect()
}

async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
    let start = Instant::now();
    let result = tokio::time::timeout(CALL_TIMEOUT, f)
        .await
        .unwrap_or_else(|_| panic!("{}: no answer in {:?}", what, CALL_TIMEOUT));
    println!("ok: {what} ({} ms)", start.elapsed().as_millis());
    result
}

async fn echo(what: &str, addr: String) -> String {
    let (caller, data) = within(what, bus::service(addr).send(Echo(b"ping".to_vec())))
        .await
        .unwrap_or_else(|e| panic!("{}: {}", what, e))
        .unwrap_or_else(|e| panic!("{}: {}", what, e));
    assert_eq!(data, b"ping", "{what}");
    caller
}

async fn seen_by(addr: &str, expected: &[(String, String)]) {
    let deadline = Instant::now() + CALL_TIMEOUT;
    loop {
        let seen = bus::service(addr).send(Seen).await.unwrap().unwrap();
        if expected.iter().all(|e| seen.contains(e)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{}: expected {:?}, seen {:?}",
            addr,
            expected,
            seen
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn run_client(me: Keys, server: Keys) {
    let s = server.default;
    let (my_id, my_alias) = (me.default.to_string(), me.alias.to_string());

    // Unary calls on every channel; the server sees the calling identity.
    for prefix in ["", "/udp", "/transfer"] {
        let caller = echo(
            &format!("unary {prefix}/net"),
            format!("{prefix}/net/{s}/test"),
        )
        .await;
        assert_eq!(caller, my_id);
        let caller = echo(
            &format!("unary {prefix}/from (alias)"),
            format!("{prefix}/from/{}/to/{s}/test", me.alias),
        )
        .await;
        assert_eq!(caller, my_alias);
    }
    let caller = echo(
        "unary to the server's alias",
        format!("/net/{}/test", server.alias),
    )
    .await;
    assert_eq!(caller, my_id);

    // Streaming: several chunks, then the end.
    let items: Vec<_> = within(
        "streaming",
        bus::service(format!("/from/{}/to/{s}/test", me.default))
            .call_streaming(Count(5))
            .collect::<Vec<_>>(),
    )
    .await;
    let items: Vec<u32> = items
        .into_iter()
        .map(|item| item.unwrap().unwrap())
        .collect();
    assert_eq!(items, vec![1, 2, 3, 4, 5]);

    // Pushes: no reply, delivered with the caller.
    for i in 0..3 {
        within("push", bus::service(format!("/net/{s}/test")).push(Note(i)))
            .await
            .unwrap();
    }
    let notes: Vec<_> = (0..3)
        .map(|i| (my_id.clone(), format!("note {i}")))
        .collect();
    within(
        "pushes delivered",
        seen_by(&format!("/net/{s}/test"), &notes),
    )
    .await;

    // A reply larger than 1 MiB.
    let big = within(
        "3 MiB reply",
        bus::service(format!("/transfer/net/{s}/test")).send(Big(BIG_REPLY)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(big.len(), BIG_REPLY);
    assert!(big.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));

    // Errors: from the service, and for an address nobody serves.
    let fail = within(
        "service error",
        bus::service(format!("/net/{s}/test")).send(Fail),
    )
    .await
    .unwrap();
    assert_eq!(fail, Err("failed on purpose".to_string()));
    let missing = within(
        "unbound address",
        bus::service(format!("/net/{s}/test")).send(Missing),
    )
    .await;
    match missing {
        Err(Error::GsbBadRequest(msg)) => println!("unbound address: {msg}"),
        other => panic!("unbound address: {:?}", other),
    }

    // A node that does not exist fails, and not after a long wait.
    let unknown: NodeId = rand::random::<[u8; 20]>().into();
    let result = within(
        "unknown node",
        bus::service(format!("/net/{unknown}/test")).send(Echo(vec![])),
    )
    .await;
    match result {
        Err(Error::GsbFailure(msg)) => println!("unknown node: {msg}"),
        other => panic!("unknown node: {:?}", other),
    }
    // Sending as an identity that is not ours is refused.
    let result = within(
        "foreign sender",
        bus::service(format!("/from/{unknown}/to/{s}/test")).send(Echo(vec![])),
    )
    .await;
    assert!(result.is_err(), "foreign sender: {:?}", result);

    // Calls to our own identities stay local.
    let caller = echo("local unary", format!("/net/{}/test", me.alias)).await;
    assert_eq!(caller, my_id);
    let items: Vec<_> = within(
        "local streaming",
        bus::service(format!("/from/{}/to/{}/test", me.alias, me.default))
            .call_streaming(Count(3))
            .collect::<Vec<_>>(),
    )
    .await;
    assert_eq!(items.len(), 3, "local streaming");
    within(
        "local push",
        bus::service(format!("/net/{}/test", me.alias)).push(Note(7)),
    )
    .await
    .unwrap();
    within(
        "local push delivered",
        seen_by(
            &format!("/net/{}/test", me.alias),
            &[(my_id.clone(), "note 7".to_string())],
        ),
    )
    .await;

    // Broadcast: this directory does not answer neighbour queries, so it
    // goes to the peers we are connected to.
    within(
        "broadcast",
        ya_net::broadcast(me.default, Hello("world".into())),
    )
    .await
    .unwrap()
    .unwrap();
    within(
        "broadcast delivered",
        seen_by(
            &format!("/net/{s}/test"),
            &[(my_id.clone(), "hello world".to_string())],
        ),
    )
    .await;

    // `/local/net` services.
    let local = bus::service(net_local::BUS_ID);
    let status = within("Status", local.send(net_local::Status {}))
        .await
        .unwrap()
        .unwrap();
    println!("Status: {status:?}");
    assert_eq!(status.node_id, me.default);
    assert!(status.sessions >= 1);
    let sessions = within("Sessions", local.send(net_local::Sessions {}))
        .await
        .unwrap()
        .unwrap();
    println!("Sessions: {sessions:?}");
    assert!(sessions.iter().any(|x| x.node_id == Some(s)));
    let found = within(
        "FindNode",
        local.send(net_local::FindNode {
            node_id: s.to_string(),
        }),
    )
    .await
    .unwrap()
    .unwrap();
    println!("FindNode: {found:?}");
    assert_eq!(found.identities, vec![s, server.alias]);
    let pings = within("GsbPing", local.send(net_local::GsbPing { nodes: vec![] }))
        .await
        .unwrap()
        .unwrap();
    println!("GsbPing: {pings:?}");
    assert!(pings
        .iter()
        .any(|p| p.node_id == s && p.tcp_ping.is_some() && p.udp_ping.is_some()));
    // Without neighbours from the directory: the connected peers.
    let neighbours = within(
        "ListNeighbours",
        local.send(net_local::ListNeighbours { size: 8 }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(neighbours, vec![s]);
    let sockets = within("Sockets", local.send(net_local::Sockets {}))
        .await
        .unwrap();
    assert!(sockets.is_err());
    within(
        "Disconnect",
        local.send(net_local::Disconnect { node: server.alias }),
    )
    .await
    .unwrap()
    .unwrap();
    let caller = echo("unary after Disconnect", format!("/net/{s}/test")).await;
    assert_eq!(caller, my_id);
    let found = within(
        "Connect",
        local.send(net_local::Connect {
            node: s,
            keep: false,
            reliable_channel: true,
            transfer_channel: false,
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(found.identities.contains(&s));

    within("Shutdown", ya_net::Net::shutdown()).await.unwrap();
    let after = within(
        "unary after Shutdown",
        bus::service(format!("/net/{s}/test")).send(Echo(vec![])),
    )
    .await;
    assert!(after.is_err(), "unary after Shutdown: {:?}", after);
}

/// Hamming distance between node IDs, as the directory measures it.
fn distance(a: NodeId, b: NodeId) -> u32 {
    a.into_array()
        .iter()
        .zip(b.into_array().iter())
        .map(|(x, y)| (x ^ y).count_ones())
        .sum()
}

/// Node A: its neighbours are the other nodes, closest first; a broadcast
/// reaches them although A has not contacted them, and so does `NewNeighbour`.
/// The test checks what the others print.
async fn run_broadcaster(me: Keys, peers: Vec<Keys>) {
    // A node is as close as the closest of its identities; ties go to the
    // higher node ID.
    let mut expected: Vec<_> = peers
        .iter()
        .map(|p| {
            let key = [p.default, p.alias]
                .iter()
                .map(|id| (distance(me.default, *id), Reverse(id.into_array())))
                .min()
                .unwrap();
            (key, p.default)
        })
        .collect();
    expected.sort_by_key(|(key, _)| *key);
    let expected: Vec<NodeId> = expected.into_iter().map(|(_, id)| id).collect();

    let local = bus::service(net_local::BUS_ID);
    let neighbours = within(
        "ListNeighbours",
        local.send(net_local::ListNeighbours { size: 8 }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(neighbours, expected);
    let sessions = within("Sessions", local.send(net_local::Sessions {}))
        .await
        .unwrap()
        .unwrap();
    assert!(sessions.is_empty(), "already connected: {:?}", sessions);

    within(
        "broadcast",
        ya_net::broadcast(me.default, Hello("neighbours".into())),
    )
    .await
    .unwrap()
    .unwrap();
    println!("BROADCAST SENT");
    within("NewNeighbour", ya_net::send_bcast_new_neighbour()).await;
}

/// A child process, killed when dropped. Its output goes to stderr with a
/// prefix; its stdout lines also go to a channel.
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
        forward(name, child.stdout.take().unwrap(), Some(tx));
        forward(name, child.stderr.take().unwrap(), None);
        Proc { name, child, lines }
    }

    /// Waits for a stdout line that `f` accepts.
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

fn forward(name: &'static str, out: impl Read + Send + 'static, tx: Option<mpsc::Sender<String>>) {
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            let line = match line {
                Ok(line) => line,
                Err(_) => break,
            };
            eprintln!("[{name}] {line}");
            if let Some(tx) = &tx {
                let _ = tx.send(line);
            }
        }
    });
}

struct TempDir(PathBuf);

impl TempDir {
    /// A directory of its own for each test: the tests of this file run in
    /// one process, in parallel.
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "ya-net-p2p-test-{}-{}",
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

/// A relay and a directory on 127.0.0.1, and the node processes' settings
/// to use them.
struct TestNet {
    relay_addr: SocketAddr,
    cert: PathBuf,
    directory_url: String,
    _relay: Proc,
    _directory: Proc,
    dir: TempDir,
}

impl TestNet {
    /// `neighbours`: whether the directory answers neighbour queries.
    fn start(neighbours: bool) -> Self {
        let relay_bin = program("YA_NET_TEST_IROH_RELAY");
        let p2p_bin = program("YA_NET_TEST_GOLEM_P2P");
        let dir = TempDir::new();

        // The relay: https with a self-signed certificate for 127.0.0.1.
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

        let mut cmd = Command::new(p2p_bin);
        cmd.args(["directory", "--listen", "127.0.0.1:0"]);
        if neighbours {
            cmd.arg("--neighbours");
        }
        let directory = Proc::spawn("directory", &mut cmd);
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

    /// A node process `name` (also the name of its GSB socket) in `role`.
    fn node(&self, name: &str, role: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["node_process", "--exact", "--ignored", "--nocapture"])
            .env("YA_NET_TEST_ROLE", role)
            .env(
                "GSB_URL",
                format!("unix:{}", self.dir.join(&format!("{name}.sock")).display()),
            )
            .env("YA_NET_TYPE", "p2p")
            .env("YA_NET_RELAY_URLS", format!("https://{}", self.relay_addr))
            .env("YA_NET_RELAY_CA", &self.cert)
            .env("YA_NET_DIRECTORY_URLS", &self.directory_url)
            .env("YA_NET_P2P_BIND_ADDR", "127.0.0.1:0");
        cmd
    }
}

fn ready(node: &Proc) -> String {
    node.wait_line(Duration::from_secs(60), |line| {
        line.strip_prefix("READY ").map(str::to_string)
    })
}

#[test]
#[ignore = "needs iroh-relay, the golem-p2p CLI and openssl, see the module docs"]
fn two_nodes_over_golem_p2p() {
    let net = TestNet::start(false);
    let server = Proc::spawn("server", &mut net.node("server", "server"));
    let server_ids = ready(&server);
    let mut client = Proc::spawn(
        "client",
        net.node("client", "client")
            .env("YA_NET_TEST_PEER", &server_ids),
    );
    let status = client.wait(Duration::from_secs(300));
    assert!(status.success(), "client: {}", status);
    client.wait_line(Duration::from_secs(1), |line| {
        (line == "CLIENT DONE").then_some(())
    });
}

/// Nodes B and C start; A, which has contacted neither, broadcasts. Both get
/// it, because the directory returns them as A's neighbours.
#[test]
#[ignore = "needs iroh-relay, the golem-p2p CLI and openssl, see the module docs"]
fn broadcast_to_directory_neighbours() {
    let net = TestNet::start(true);
    let b = Proc::spawn("b", &mut net.node("b", "server"));
    let c = Proc::spawn("c", &mut net.node("c", "server"));
    let peers = format!("{} {}", ready(&b), ready(&c));
    let a = Proc::spawn(
        "a",
        net.node("a", "broadcaster").env("YA_NET_TEST_PEER", &peers),
    );
    let a_id = a.wait_line(Duration::from_secs(60), |line| {
        line.strip_prefix("READY ")
            .map(|ids| ids.split(' ').next().unwrap().to_string())
    });
    a.wait_line(Duration::from_secs(120), |line| {
        (line == "BROADCASTER DONE").then_some(())
    });
    for node in [&b, &c] {
        // In any order: every broadcast is a stream of its own.
        let mut missing: HashSet<String> = ["hello neighbours", "new-neighbour"]
            .iter()
            .map(|what| format!("SEEN {a_id} {what}"))
            .collect();
        node.wait_line(Duration::from_secs(30), |line| {
            missing.remove(line);
            missing.is_empty().then_some(())
        });
    }
}
