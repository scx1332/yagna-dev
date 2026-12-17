//! ExeUnit endpoints (`ya_data_channel::exeunit`) between two `p2p` nodes,
//! through a relay and a directory on 127.0.0.1, no market.
//!
//! * The requestor node runs the p2p net with `YA_EXEUNIT_ENDPOINT=on`, and
//!   stand-ins for its activity service: admitting the endpoint of a
//!   `Create` answer, making the activity service's calls of an activity
//!   (`Exec`, `GetExecBatchResults`, `StreamExecBatchResults`,
//!   `GetRunningCommand`) and revoking on destroy. A second requestor runs
//!   with the switch off.
//! * The provider node plays its own yagna and the ExeUnits: fake handlers
//!   of the four calls under `/public/exeunit/<A>`, an endpoint per
//!   activity served by `CallServer` with dispatch to the local bus, and
//!   vouchers signed by its identity service. It drives the test.
//!
//! Checked: the four calls give the same results on both paths (and the
//! handlers see the requestor as the caller); the requestor's broadcast
//! does not reach the endpoint; with the switch off on the requestor, the
//! admission is refused and calls take the provider's yagna; the provider's
//! net knows the requestor's record; a connection closed before a call:
//! the call takes the provider's yagna and `Exec` runs once; the requestor
//! redials after that; a connection closed during a streamed reply, and a
//! revoke (destroy) during one: the caller gets an error, not a normal end;
//! no redial after the revoke. An endpoint with one request slot, held by a
//! stream whose handler went silent: calls are refused as busy and take the
//! provider's yagna; once the requestor's caller drops the stream (the
//! connection stays) the slot is free and calls go direct again. A
//! provider with the switch off says so in its configuration and serves no
//! `GetPeerRecord`.
//!
//! Needs what `p2p_two_nodes.rs` needs (see there):
//!
//! ```sh
//! YA_NET_TEST_IROH_RELAY=.../iroh-relay YA_NET_TEST_GOLEM_P2P=.../golem-p2p \
//!     cargo test -p ya-net --features ya-net/p2p-net --test p2p_exeunit_endpoint -- --ignored
//! ```

#![cfg(feature = "p2p-net")]

use std::cell::RefCell;
use std::collections::HashMap;
use std::convert::TryInto;
use std::future::Future;
use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use ya_client_model::activity::{
    CommandOutput, CommandResult, ExeScriptCommandResult, ExeScriptCommandState, RuntimeEvent,
    RuntimeEventKind,
};
use ya_core_model::activity::{self, DataChannelOffer, RpcMessageError};
use ya_core_model::identity;
use ya_core_model::net::local::{
    self as net_local, AdmitDataPeer, BroadcastMessage, GetDataChannelConfig, GetPeerRecord,
    RevokeDataPeers, SendBroadcastMessage,
};
use ya_core_model::NodeId;
use ya_data_channel::client::{ClientConfig, DataEndpoint};
use ya_data_channel::exeunit::{dispatch_local, CallScope, CallServer, Limits, CALLS_VERSION};
use ya_data_channel::golem_p2p::{
    self as p2p, Endpoint, Identities, InMemorySigner, TransportMode, VerifiedRecord,
};
use ya_data_channel::proto::codes;
use ya_data_channel::voucher::{SignedVoucher, Voucher};
use ya_net::RemoteEndpoint;
use ya_service_bus::{typed as bus, RpcEndpoint, RpcMessage};

const TEST_SERVICE: &str = "/public/test";
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Provider to requestor: the ExeUnit endpoint of a `Create` answer.
#[derive(Serialize, Deserialize)]
struct Created {
    activity_id: String,
    offer: DataChannelOffer,
}

impl RpcMessage for Created {
    const ID: &'static str = "Created";
    type Item = ();
    type Error = String;
}

/// Provider to requestor: make the activity service's four calls.
#[derive(Serialize, Deserialize)]
struct RunCalls {
    activity_id: String,
    batch_id: String,
}

/// What the requestor got, as JSON (what its REST API would serve).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Outcome {
    exec: String,
    results: String,
    events: Vec<String>,
    end: String,
    running: String,
}

impl RpcMessage for RunCalls {
    const ID: &'static str = "RunCalls";
    type Item = Outcome;
    type Error = String;
}

/// Provider to requestor: the stream of batch results only.
#[derive(Serialize, Deserialize)]
struct RunStream {
    activity_id: String,
    batch_id: String,
}

impl RpcMessage for RunStream {
    const ID: &'static str = "RunStream";
    type Item = (Vec<String>, String);
    type Error = String;
}

/// Provider to requestor: start the stream of batch results, take its first
/// event and keep the stream without reading it.
#[derive(Serialize, Deserialize)]
struct Hold {
    activity_id: String,
    batch_id: String,
}

impl RpcMessage for Hold {
    const ID: &'static str = "Hold";
    type Item = ();
    type Error = String;
}

/// Provider to requestor: drop the stream that `Hold` kept, as a client
/// that goes away. The connection to the ExeUnit stays.
#[derive(Serialize, Deserialize)]
struct Abandon {
    batch_id: String,
}

impl RpcMessage for Abandon {
    const ID: &'static str = "Abandon";
    type Item = ();
    type Error = String;
}

/// A stream of batch results as the requestor's caller gets it.
type Events = futures::stream::LocalBoxStream<
    'static,
    Result<Result<RuntimeEvent, RpcMessageError>, ya_service_bus::Error>,
>;

/// Provider to requestor: what the activity service does after destroy.
#[derive(Serialize, Deserialize)]
struct Revoke {
    activity_id: String,
}

impl RpcMessage for Revoke {
    const ID: &'static str = "Revoke";
    type Item = ();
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
    const TOPIC: &'static str = "ya-net-exeunit-endpoint-test-hello";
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
fn exeunit_endpoint_node() {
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
            "provider-off" => {
                run_provider_off(ids).await;
                println!("PROVIDER DONE");
            }
            role => panic!("unknown role {}", role),
        }
    });
}

async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
    let start = Instant::now();
    let result = tokio::time::timeout(CALL_TIMEOUT, f)
        .await
        .unwrap_or_else(|_| panic!("{}: no answer in {:?}", what, CALL_TIMEOUT));
    println!("ok: {what} ({} ms)", start.elapsed().as_millis());
    result
}

// ---- requestor ----

async fn run_requestor(ids: Vec<NodeId>) {
    let (r0, r) = (ids[0], ids[1]);
    let provider = ids_env("YA_NET_TEST_PROVIDER")[0];

    let _ = bus::bind_with_caller(TEST_SERVICE, move |caller: String, msg: Created| {
        admit(caller, msg, provider, r)
    });
    let _ = bus::bind(TEST_SERVICE, move |msg: RunCalls| async move {
        Ok(run_calls(r, provider, &msg.activity_id, &msg.batch_id).await)
    });
    let _ = bus::bind(TEST_SERVICE, move |msg: RunStream| async move {
        let ep = ya_net::from(r)
            .to(provider)
            .service_transfer(&activity::exeunit::bus_id(&msg.activity_id));
        Ok(stream_results(&ep, &msg.activity_id, &msg.batch_id).await)
    });
    let held: Rc<RefCell<HashMap<String, Events>>> = Default::default();
    let h = held.clone();
    let _ = bus::bind(TEST_SERVICE, move |msg: Hold| {
        let held = h.clone();
        async move {
            let mut stream = ya_net::from(r)
                .to(provider)
                .service_transfer(&activity::exeunit::bus_id(&msg.activity_id))
                .call_streaming(activity::StreamExecBatchResults {
                    activity_id: msg.activity_id,
                    batch_id: msg.batch_id.clone(),
                })
                .boxed_local();
            match stream.next().await {
                Some(Ok(Ok(_))) => {
                    held.borrow_mut().insert(msg.batch_id, stream);
                    Ok(())
                }
                Some(Ok(Err(e))) => Err(format!("refused: {e}")),
                Some(Err(e)) => Err(format!("error: {e}")),
                None => Err("no event".into()),
            }
        }
    });
    let _ = bus::bind(TEST_SERVICE, move |msg: Abandon| {
        // Dropped here.
        let found = held.borrow_mut().remove(&msg.batch_id).is_some();
        let result = found
            .then_some(())
            .ok_or_else(|| format!("no stream of {}", msg.batch_id));
        async move { result }
    });
    let _ = bus::bind(TEST_SERVICE, |msg: Revoke| async move {
        bus::service(net_local::BUS_ID)
            .send(RevokeDataPeers {
                activity_id: msg.activity_id,
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    });
    let _ = bus::bind(TEST_SERVICE, move |_: Shout| async move {
        ya_net::broadcast(r0, Hello("ExeUnit endpoints".into()))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|()| "broadcast failed".to_string())
    });
    println!("READY");
}

/// The activity service's checks, reduced to one agreement: provider
/// `provider`, requestor `r`.
async fn admit(caller: String, msg: Created, provider: NodeId, r: NodeId) -> Result<(), String> {
    let v =
        SignedVoucher::verify(&msg.offer.voucher, SystemTime::now()).map_err(|e| e.to_string())?;
    if caller != provider.to_string()
        || from_p2p(v.principal()) != provider
        || from_p2p(v.counterparty()) != r
        || v.activity_id != msg.activity_id
    {
        return Err("not this agreement's endpoint".into());
    }
    bus::service(net_local::BUS_ID)
        .send(AdmitDataPeer {
            activity_id: msg.activity_id,
            requestor_id: r,
            provider_id: provider,
            subject: from_p2p(v.subject()),
            subject_endpoint: v.subject_endpoint,
            subject_instance: v.subject_instance,
            record: msg.offer.record,
            until: v.expires_at + 365 * 24 * 3600,
            dial: true,
            versions: msg.offer.versions,
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    println!("ADMITTED {}", v.subject());
    Ok(())
}

fn json<T: Serialize>(result: Result<Result<T, RpcMessageError>, ya_service_bus::Error>) -> String {
    match result {
        Ok(Ok(item)) => serde_json::to_string(&item).unwrap(),
        Ok(Err(e)) => format!("refused: {e}"),
        Err(e) => format!("failed: {e}"),
    }
}

/// The calls as the requestor's activity service makes them.
async fn run_calls(r: NodeId, p: NodeId, activity_id: &str, batch_id: &str) -> Outcome {
    let service = ya_net::from(r)
        .to(p)
        .service(&activity::exeunit::bus_id(activity_id));
    let transfer = ya_net::from(r)
        .to(p)
        .service_transfer(&activity::exeunit::bus_id(activity_id));
    let exec = json(
        service
            .send(activity::Exec {
                activity_id: activity_id.into(),
                batch_id: batch_id.into(),
                exe_script: vec![],
                timeout: None,
            })
            .await,
    );
    let results = json(
        transfer
            .send(activity::GetExecBatchResults {
                activity_id: activity_id.into(),
                batch_id: batch_id.into(),
                timeout: None,
                command_index: None,
            })
            .await,
    );
    let (events, end) = stream_results(&transfer, activity_id, batch_id).await;
    let running = json(
        service
            .send(activity::GetRunningCommand {
                activity_id: activity_id.into(),
                timeout: None,
            })
            .await,
    );
    Outcome {
        exec,
        results,
        events,
        end,
        running,
    }
}

/// The events of a batch, and how the stream ended.
async fn stream_results(
    ep: &bus::Endpoint,
    activity_id: &str,
    batch_id: &str,
) -> (Vec<String>, String) {
    let mut stream = ep.call_streaming(activity::StreamExecBatchResults {
        activity_id: activity_id.into(),
        batch_id: batch_id.into(),
    });
    let mut events = Vec::new();
    while let Some(item) = stream.next().await {
        match item {
            Ok(Ok(event)) => events.push(serde_json::to_string(&event).unwrap()),
            Ok(Err(e)) => return (events, format!("refused: {e}")),
            Err(e) => return (events, format!("error: {e}")),
        }
    }
    (events, "end".into())
}

// ---- provider ----

/// Calls by `<activity>/<method>`.
type Counts = Arc<Mutex<HashMap<String, usize>>>;

fn add(counts: &Counts, key: &str) {
    *counts.lock().unwrap().entry(key.to_string()).or_default() += 1;
}

fn get(counts: &Counts, key: &str) -> usize {
    counts.lock().unwrap().get(key).copied().unwrap_or(0)
}

/// A gated stream of batch results: one event, then it waits.
#[derive(Clone, Default)]
struct Gate {
    started: Arc<Notify>,
    release: Arc<Notify>,
}

fn event(batch_id: &str, index: usize) -> RuntimeEvent {
    RuntimeEvent {
        batch_id: batch_id.into(),
        index,
        timestamp: chrono::DateTime::from_timestamp(1_767_225_600, 0)
            .unwrap()
            .naive_utc(),
        kind: RuntimeEventKind::StdOut(CommandOutput::Str(format!("line {index}"))),
    }
}

/// The ExeUnit's handlers of the four calls for `activity_id`. They count
/// their calls in `totals` and refuse callers other than `r`, as the
/// ExeUnit's ACL does.
fn bind_exeunit(activity_id: &str, r: NodeId, totals: &Counts, gate: &Gate) {
    let addr = activity::exeunit::bus_id(activity_id);
    let key = |method: &str| format!("{activity_id}/{method}");
    let check = move |caller: &str| {
        (caller == r.to_string())
            .then_some(())
            .ok_or_else(|| RpcMessageError::Forbidden(caller.to_string()))
    };

    let (t, k) = (totals.clone(), key("Exec"));
    let _ = bus::bind_with_caller(&addr, move |caller: String, msg: activity::Exec| {
        add(&t, &k);
        let result = check(&caller).map(|()| msg.batch_id);
        async move { result }
    });
    let (t, k) = (totals.clone(), key("GetExecBatchResults"));
    let _ = bus::bind_with_caller(
        &addr,
        move |caller: String, msg: activity::GetExecBatchResults| {
            add(&t, &k);
            let result = check(&caller).map(|()| {
                vec![ExeScriptCommandResult {
                    index: 0,
                    result: CommandResult::Ok,
                    stdout: Some(CommandOutput::Str(format!("{} {caller}", msg.batch_id))),
                    stderr: None,
                    message: None,
                    is_batch_finished: true,
                    event_date: chrono::DateTime::from_timestamp(1_767_225_600, 0).unwrap(),
                }]
            });
            async move { result }
        },
    );
    let (t, k) = (totals.clone(), key("GetRunningCommand"));
    let _ = bus::bind_with_caller(
        &addr,
        move |caller: String, _: activity::GetRunningCommand| {
            add(&t, &k);
            let result = check(&caller).map(|()| {
                vec![ExeScriptCommandState {
                    command: "run".into(),
                    progress: Some(caller.clone()),
                    params: None,
                }]
            });
            async move { result }
        },
    );
    let (t, k, gate) = (totals.clone(), key("StreamExecBatchResults"), gate.clone());
    let _ = bus::bind_stream(&addr, move |msg: activity::StreamExecBatchResults| {
        add(&t, &k);
        let batch_id = msg.batch_id;
        let first = event(&batch_id, 0);
        if !batch_id.starts_with("gated") {
            let events: Vec<_> = (0..5).map(|i| Ok(event(&batch_id, i))).collect();
            return futures::stream::iter(events).boxed_local();
        }
        let gate = gate.clone();
        let rest = async move {
            gate.started.notify_one();
            gate.release.notified().await;
            Ok(event(&batch_id, 1))
        };
        futures::stream::once(async move { Ok(first) })
            .chain(futures::stream::once(rest))
            .boxed_local()
    });
}

/// A `CallServer` for `activity_id` whose calls are counted in `direct`
/// on their way to the local bus.
fn serve_calls(
    r: NodeId,
    p: NodeId,
    activity_id: &str,
    direct: &Counts,
    limits: Limits,
) -> Arc<CallServer> {
    let scope = CallScope {
        requestor: to_p2p(r),
        provider: to_p2p(p),
        activity_id: activity_id.into(),
    };
    let (server, mut calls) = CallServer::new(scope, limits);
    let (tx, rx) = tokio::sync::mpsc::channel(32);
    let direct = direct.clone();
    tokio::task::spawn_local(async move {
        while let Some(call) = calls.recv().await {
            let key = call
                .address
                .trim_start_matches("/public/exeunit/")
                .to_string();
            add(&direct, &key);
            if tx.send(call).await.is_err() {
                break;
            }
        }
    });
    tokio::task::spawn_local(dispatch_local(rx));
    server
}

/// The bare golem-p2p endpoints of the test run here, not on the actix
/// thread, as the ExeUnit's do.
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

/// An ExeUnit endpoint as a bare golem-p2p endpoint, direct only, serving
/// `server`: the test closes its connections.
async fn bare_endpoint(server: Arc<CallServer>) -> (Endpoint, VerifiedRecord) {
    on_rt(async move {
        let signer = InMemorySigner::new();
        let id = signer.generate();
        let ep = Endpoint::builder(signer, Identities::new(id))
            .transport_mode(TransportMode::DirectOnly)
            .bind_addr("127.0.0.1:0".parse().unwrap())
            .bind()
            .await
            .unwrap();
        tokio::spawn(server.serve(ep.clone()));
        let record = ep.local_record();
        (ep, record)
    })
    .await
}

fn connected(ep: &Endpoint, r: NodeId) -> bool {
    !connections(ep, r).is_empty()
}

/// The open connections of `r` to `ep`, by stable ID.
fn connections(ep: &Endpoint, r: NodeId) -> Vec<usize> {
    let mut ids: Vec<usize> = ep
        .connections()
        .iter()
        .filter(|c| !c.is_closed() && c.peer().contains(&to_p2p(r)))
        .map(|c| c.stable_id())
        .collect();
    ids.sort_unstable();
    ids
}

async fn wait_connected(ep: &Endpoint, r: NodeId) {
    let deadline = Instant::now() + CALL_TIMEOUT;
    while !connected(ep, r) {
        assert!(Instant::now() < deadline, "the requestor did not connect");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The requestor's side takes the connection a moment later.
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// Closes the requestor's connections to `ep` from the ExeUnit's side.
async fn disconnect(ep: &Endpoint, r: NodeId) {
    let ep = ep.clone();
    on_rt(async move {
        for conn in ep.connections() {
            if conn.peer().contains(&to_p2p(r)) {
                conn.close();
            }
        }
    })
    .await;
}

/// A voucher for `record`, signed by `p` through the identity service (as
/// the activity service does), in the offer of a `Create` answer.
async fn offer(
    p: NodeId,
    r: NodeId,
    activity_id: &str,
    record: &VerifiedRecord,
) -> DataChannelOffer {
    let v = Voucher::exe_unit(
        to_p2p(p),
        to_p2p(r),
        "agreement",
        activity_id,
        record.default_id(),
        *record.endpoint_id().as_bytes(),
        record.instance_id(),
        SystemTime::now(),
    );
    let payload = v.encode();
    let sig = bus::service(identity::BUS_ID)
        .send(identity::Sign {
            node_id: p,
            payload: Voucher::digest_of(&payload).to_vec(),
        })
        .await
        .unwrap()
        .unwrap();
    DataChannelOffer {
        voucher: SignedVoucher::assemble(payload, sig),
        record: record.to_bytes().to_vec(),
        versions: vec![CALLS_VERSION],
    }
}

async fn created(
    p: NodeId,
    r: NodeId,
    activity_id: &str,
    offer: DataChannelOffer,
) -> Result<(), String> {
    let msg = Created {
        activity_id: activity_id.into(),
        offer,
    };
    within(
        "Created",
        ya_net::from(p).to(r).service(TEST_SERVICE).send(msg),
    )
    .await
    .expect("Created not delivered")
}

async fn run_calls_at(p: NodeId, r: NodeId, activity_id: &str, batch_id: &str) -> Outcome {
    let msg = RunCalls {
        activity_id: activity_id.into(),
        batch_id: batch_id.into(),
    };
    within(
        "RunCalls",
        ya_net::from(p).to(r).service(TEST_SERVICE).send(msg),
    )
    .await
    .unwrap()
    .unwrap()
}

async fn run_stream_at(
    p: NodeId,
    r: NodeId,
    activity_id: &str,
    batch_id: &str,
) -> (Vec<String>, String) {
    let msg = RunStream {
        activity_id: activity_id.into(),
        batch_id: batch_id.into(),
    };
    within(
        "RunStream",
        ya_net::from(p).to(r).service(TEST_SERVICE).send(msg),
    )
    .await
    .unwrap()
    .unwrap()
}

/// What an old-path run of `RunCalls` gives: every call answered.
fn assert_answered(out: &Outcome, batch_id: &str) {
    assert_eq!(out.exec, format!("\"{batch_id}\""), "{out:?}");
    assert!(out.results.contains(batch_id), "{:?}", out);
    assert_eq!(out.events.len(), 5, "{out:?}");
    assert_eq!(out.end, "end", "{out:?}");
    assert!(out.running.contains("run"), "{:?}", out);
}

/// A gated stream on the direct path; `cut` ends it from the ExeUnit's or
/// the requestor's side once the first event has arrived. The caller must
/// get an error, not a normal end.
async fn stream_cut<F: Future<Output = ()>>(
    p: NodeId,
    r: NodeId,
    activity_id: &str,
    batch_id: &str,
    gate: &Gate,
    direct: &Counts,
    cut: F,
) {
    let key = format!("{activity_id}/StreamExecBatchResults");
    let before = get(direct, &key);
    let (a, b) = (activity_id.to_string(), batch_id.to_string());
    let stream = tokio::task::spawn_local(async move { run_stream_at(p, r, &a, &b).await });
    within("first event", gate.started.notified()).await;
    assert_eq!(
        get(direct, &key),
        before + 1,
        "stream not on the direct path"
    );
    // Let the first event reach the requestor.
    tokio::time::sleep(Duration::from_millis(500)).await;
    cut.await;
    let (events, end) = within("stream end", stream).await.unwrap();
    gate.release.notify_waiters();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(end.starts_with("error"), "{}", end);
}

async fn run_provider(ids: Vec<NodeId>) {
    let p = ids[0];
    let r = ids_env("YA_NET_TEST_PEER")[1];
    let r_off = ids_env("YA_NET_TEST_PEER_OFF")[1];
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

    let config = within(
        "GetDataChannelConfig",
        bus::service(net_local::BUS_ID).send(GetDataChannelConfig {}),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(config.exeunit_endpoint && !config.enabled);
    assert_eq!(config.versions, vec![CALLS_VERSION]);
    assert!(!config.relay_urls.is_empty() && config.relay_ca_pem.is_some());

    let (totals, direct) = (Counts::default(), Counts::default());
    let gate = Gate::default();

    // act-1: an endpoint as the ExeUnit starts it. The provider's yagna
    // first, then the same calls on the direct path.
    bind_exeunit("act-1", r, &totals, &gate);
    let server = serve_calls(r, p, "act-1", &direct, Limits::default());
    let e1 = DataEndpoint::start_serving(
        ClientConfig {
            relays: config.relay_urls.clone(),
            relay_ca_pem: config.relay_ca_pem.clone(),
            // Loopback needs no relay, and a direct path is what D9 wants.
            transport: TransportMode::DirectOnly,
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            peer: to_p2p(r),
        },
        server.clone(),
    )
    .unwrap();
    let record = VerifiedRecord::verify(&e1.local_record().await.unwrap()).unwrap();
    let old = run_calls_at(p, r, "act-1", "b1").await;
    assert_answered(&old, "b1");
    assert!(old.results.contains(&r.to_string()), "{:?}", old);
    assert_eq!(get(&totals, "act-1/Exec"), 1);
    assert_eq!(get(&direct, "act-1/Exec"), 0);
    println!("ok: old path {old:?}");

    // The record the ExeUnit opens its NAT toward.
    let peer = within(
        "GetPeerRecord",
        bus::service(net_local::BUS_ID).send(GetPeerRecord { node: r }),
    )
    .await
    .unwrap()
    .unwrap()
    .expect("no record of the requestor");
    assert!(VerifiedRecord::verify(&peer.0)
        .unwrap()
        .contains(&to_p2p(r)));
    println!("ok: the provider's net has the requestor's record");

    created(p, r, "act-1", offer(p, r, "act-1", &record).await)
        .await
        .expect("admission");
    assert!(within("connection", e1.wait_for_peer(CALL_TIMEOUT)).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let out = run_calls_at(p, r, "act-1", "b1").await;
    assert_eq!(out, old);
    for method in [
        "Exec",
        "GetExecBatchResults",
        "StreamExecBatchResults",
        "GetRunningCommand",
    ] {
        assert_eq!(get(&direct, &format!("act-1/{method}")), 1, "{method}");
        assert_eq!(get(&totals, &format!("act-1/{method}")), 2, "{method}");
    }
    println!("ok: both paths give the same results");

    // The requestor's broadcast reaches this node, not the endpoint.
    within(
        "Shout",
        ya_net::from(p).to(r).service(TEST_SERVICE).send(Shout),
    )
    .await
    .unwrap()
    .unwrap();
    let deadline = Instant::now() + CALL_TIMEOUT;
    while seen.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "broadcast not delivered");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let stats = server.stats();
    assert_eq!(
        stats.refused.load(Ordering::Relaxed),
        0,
        "broadcast to the ExeUnit"
    );
    assert_eq!(stats.failed.load(Ordering::Relaxed), 0);
    println!("ok: broadcast not sent to the ExeUnit endpoint");

    // A requestor with the switch off: no admission, the provider's yagna.
    bind_exeunit("act-off", r_off, &totals, &gate);
    let (e_off, record) =
        bare_endpoint(serve_calls(r_off, p, "act-off", &direct, Limits::default())).await;
    let refused = created(
        p,
        r_off,
        "act-off",
        offer(p, r_off, "act-off", &record).await,
    )
    .await;
    assert!(refused.is_err(), "admitted with the switch off");
    let out = run_calls_at(p, r_off, "act-off", "b1").await;
    assert_answered(&out, "b1");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!connected(&e_off, r_off), "dialed with the switch off");
    assert_eq!(get(&direct, "act-off/Exec"), 0);
    println!("ok: requestor with the switch off: refused ({refused:?}), old path");

    // act-2: connections closed under the requestor.
    bind_exeunit("act-2", r, &totals, &gate);
    let (e2, record) = bare_endpoint(serve_calls(r, p, "act-2", &direct, Limits::default())).await;
    let old = run_calls_at(p, r, "act-2", "b2").await;
    assert_answered(&old, "b2");
    created(p, r, "act-2", offer(p, r, "act-2", &record).await)
        .await
        .expect("admission");
    wait_connected(&e2, r).await;

    // Closed before the call: the provider's yagna, `Exec` once. The
    // requestor redials after 1 s.
    disconnect(&e2, r).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (execs, direct_execs) = (get(&totals, "act-2/Exec"), get(&direct, "act-2/Exec"));
    let out = run_calls_at(p, r, "act-2", "b2").await;
    assert_eq!(out, old);
    assert_eq!(get(&totals, "act-2/Exec"), execs + 1, "Exec ran twice");
    assert_eq!(get(&direct, "act-2/Exec"), direct_execs);
    println!("ok: connection closed before the call: old path, Exec once");

    // Closed while idle: the requestor redials and calls go direct again.
    wait_connected(&e2, r).await;
    let out = run_calls_at(p, r, "act-2", "b2").await;
    assert_eq!(out, old);
    assert_eq!(get(&direct, "act-2/Exec"), direct_execs + 1);
    println!("ok: redialed, direct again");

    // Closed during a streamed reply.
    stream_cut(p, r, "act-2", "gated-1", &gate, &direct, disconnect(&e2, r)).await;
    println!("ok: connection closed during a stream: the caller got an error");

    // Destroy during a streamed reply: the requestor revokes.
    wait_connected(&e2, r).await;
    let revoke = async {
        let msg = Revoke {
            activity_id: "act-2".into(),
        };
        within(
            "Revoke",
            ya_net::from(p).to(r).service(TEST_SERVICE).send(msg),
        )
        .await
        .unwrap()
        .unwrap();
    };
    stream_cut(p, r, "act-2", "gated-2", &gate, &direct, revoke).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!connected(&e2, r), "redialed after the revoke");
    let direct_execs = get(&direct, "act-2/Exec");
    let out = run_calls_at(p, r, "act-2", "b2").await;
    assert_eq!(out, old);
    assert_eq!(get(&direct, "act-2/Exec"), direct_execs);
    println!("ok: revoked during a stream: error, no redial, old path");

    // act-3: one request slot, held by a stream whose handler went silent
    // after its first event.
    let silent = Gate::default();
    bind_exeunit("act-3", r, &totals, &silent);
    let one_slot = Limits {
        requests: 1,
        ..Default::default()
    };
    let server3 = serve_calls(r, p, "act-3", &direct, one_slot);
    let (e3, record) = bare_endpoint(server3.clone()).await;
    created(p, r, "act-3", offer(p, r, "act-3", &record).await)
        .await
        .expect("admission");
    wait_connected(&e3, r).await;
    let conns = connections(&e3, r);
    let hold = Hold {
        activity_id: "act-3".into(),
        batch_id: "gated-3".into(),
    };
    within(
        "Hold",
        ya_net::from(p).to(r).service(TEST_SERVICE).send(hold),
    )
    .await
    .unwrap()
    .expect("held stream");
    assert_eq!(get(&direct, "act-3/StreamExecBatchResults"), 1);

    // Each call is refused as busy (see the requestor's log in the test
    // below) and goes to the provider's yagna.
    let old = run_calls_at(p, r, "act-3", "b3").await;
    assert_answered(&old, "b3");
    let stats3 = server3.stats();
    assert_eq!(stats3.refused.load(Ordering::Relaxed), 4);
    assert_eq!(stats3.dispatched.load(Ordering::Relaxed), 1);
    assert_eq!(get(&direct, "act-3/Exec"), 0);
    assert_eq!(get(&direct, "act-3/StreamExecBatchResults"), 1);
    println!("ok: the only slot held by a silent stream: calls refused, old path");

    // The caller drops the stream: no close, no revoke.
    let start = Instant::now();
    let abandon = Abandon {
        batch_id: "gated-3".into(),
    };
    within(
        "Abandon",
        ya_net::from(p).to(r).service(TEST_SERVICE).send(abandon),
    )
    .await
    .unwrap()
    .expect("abandoned stream");
    // Promptly: well before the activity would end.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let out = run_calls_at(p, r, "act-3", "b3").await;
    assert_eq!(out, old);
    for method in ["Exec", "GetExecBatchResults", "GetRunningCommand"] {
        assert_eq!(get(&direct, &format!("act-3/{method}")), 1, "{method}");
    }
    assert_eq!(get(&direct, "act-3/StreamExecBatchResults"), 2);
    assert_eq!(stats3.refused.load(Ordering::Relaxed), 4);
    assert_eq!(stats3.dispatched.load(Ordering::Relaxed), 5);
    assert_eq!(stats3.failed.load(Ordering::Relaxed), 0);
    assert_eq!(connections(&e3, r), conns, "the connection changed");
    println!(
        "ok: abandoned by its caller, the silent stream freed its slot: direct again ({} ms)",
        start.elapsed().as_millis()
    );

    let stats = server.stats();
    println!(
        "act-1 endpoint: {} dispatched, {} refused, {} failed",
        stats.dispatched.load(Ordering::Relaxed),
        stats.refused.load(Ordering::Relaxed),
        stats.failed.load(Ordering::Relaxed)
    );
    e1.close().await;
    on_rt(async move {
        e2.close().await;
        e3.close().await;
        e_off.close().await;
    })
    .await;
}

/// The switch off on the provider: nothing for ExeUnits to register.
async fn run_provider_off(_ids: Vec<NodeId>) {
    let config = within(
        "GetDataChannelConfig",
        bus::service(net_local::BUS_ID).send(GetDataChannelConfig {}),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!config.exeunit_endpoint && !config.enabled);
    assert!(config.versions.is_empty());
    let record = within(
        "GetPeerRecord",
        bus::service(net_local::BUS_ID).send(GetPeerRecord {
            node: NodeId::from([1u8; 20]),
        }),
    )
    .await;
    assert!(record.is_err(), "GetPeerRecord served with the switch off");
    println!("ok: provider with the switch off");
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

    /// The lines printed so far and not yet taken.
    fn printed(&self) -> Vec<String> {
        self.lines.try_iter().collect()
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
            "ya-net-exeunit-endpoint-test-{}-{}",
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

    fn node(&self, name: &str, role: &str, keys: &str, switch: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "exeunit_endpoint_node",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("YA_NET_TEST_ROLE", role)
        .env("YA_NET_TEST_KEYS", keys)
        .env(
            "GSB_URL",
            format!("unix:{}", self.dir.join(&format!("{name}.sock")).display()),
        )
        .env("YA_NET_TYPE", "p2p")
        .env("YA_DATA_CHANNEL", "off")
        .env("YA_EXEUNIT_ENDPOINT", switch)
        .env("YA_NET_RELAY_URLS", format!("https://{}", self.relay_addr))
        .env("YA_NET_RELAY_CA", &self.cert)
        .env("YA_NET_DIRECTORY_URLS", &self.directory_url)
        .env("YA_NET_P2P_BIND_ADDR", "127.0.0.1:0")
        .env(
            "RUST_LOG",
            "info,ya_net::p2p::exeunit=debug,ya_data_channel=debug",
        );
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
fn exeunit_endpoint_between_two_nodes() {
    let net = TestNet::start();
    let (req_keys, off_keys, prov_keys) = (new_keys(), new_keys(), new_keys());
    let (req_ids, off_ids, prov_ids) = (ids_of(&req_keys), ids_of(&off_keys), ids_of(&prov_keys));

    let requestor = Proc::spawn(
        "requestor",
        net.node("requestor", "requestor", &req_keys, "on")
            .env("YA_NET_TEST_PROVIDER", prov_ids[0].to_string()),
    );
    requestor.wait_line(Duration::from_secs(120), |line| {
        (line == "READY").then_some(())
    });
    let requestor_off = Proc::spawn(
        "requestor-off",
        net.node("requestor-off", "requestor", &off_keys, "off")
            .env("YA_NET_TEST_PROVIDER", prov_ids[0].to_string()),
    );
    requestor_off.wait_line(Duration::from_secs(120), |line| {
        (line == "READY").then_some(())
    });

    let mut provider = Proc::spawn(
        "provider",
        net.node("provider", "provider", &prov_keys, "on")
            .env("YA_NET_TEST_PEER", ids_line(&req_ids))
            .env("YA_NET_TEST_PEER_OFF", ids_line(&off_ids)),
    );
    let status = provider.wait(Duration::from_secs(300));
    assert!(status.success(), "provider: {}", status);
    provider.wait_line(Duration::from_secs(1), |line| {
        (line == "PROVIDER DONE").then_some(())
    });
    // act-3: the calls made while the only slot was held were refused as
    // busy and went to the provider's yagna.
    let busy = format!("code {}", codes::BUSY);
    let fallbacks = requestor
        .printed()
        .iter()
        .filter(|line| {
            line.contains("Net: call of activity act-3 sent to the provider")
                && line.contains(&busy)
        })
        .count();
    assert_eq!(fallbacks, 4, "calls of act-3 refused as busy");

    let mut provider_off = Proc::spawn(
        "provider-off",
        &mut net.node("provider-off", "provider-off", &new_keys(), "off"),
    );
    let status = provider_off.wait(Duration::from_secs(120));
    assert!(status.success(), "provider-off: {}", status);
    provider_off.wait_line(Duration::from_secs(1), |line| {
        (line == "PROVIDER DONE").then_some(())
    });
}
