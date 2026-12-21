//! The requestor's links to ExeUnits on loopback, with the real pieces on
//! both sides: the provider's service (the registration, the offer of
//! `Create`, `GetEndpoint`), an endpoint as the ExeUnit runs it
//! (`CallServer` and `dispatch_local` on a golem-p2p endpoint), the
//! activity service's requestor side (`on_created`, `revoke`), and the
//! net's links with the net's own handlers of calls to other nodes.
//!
//! The provider is this process. What stands in for the net's transport
//! (ya-relay) is `ya_net::hybrid::testing::loopback`: a call the old way
//! reaches the `/public` services here as the provider's yagna would
//! deliver it, and its replies come back as frames. Which side served a
//! call is told by the loopback (the old way), by the dispatch count of the
//! ExeUnit's endpoint (the link) and by the link counters.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;

use ya_client_model::activity::{
    ActivityState, CommandOutput, ExeScriptCommandResult, ExeScriptCommandState, RuntimeEvent,
    RuntimeEventKind, State, StatePair,
};
use ya_client_model::market::agreement::State as AgreementState;
use ya_client_model::market::Agreement;
use ya_client_model::NodeId;
use ya_core_model::activity::local::{RegisterEndpoint, RegisterEndpointResult};
use ya_core_model::activity::{
    self, CreateResponse, CreateResponseCompat, Exec, GetExecBatchResults, GetRunningCommand,
    GetState, RpcMessageError, StreamExecBatchResults,
};
use ya_core_model::net::local::AdmitExeUnitEndpoint;
use ya_core_model::{identity, market, net};
use ya_data_channel::client::CALLS_RECORD_TTL;
use ya_data_channel::exeunit::{
    dispatch_local, CallScope, CallServer, CallStats, Limits, CALLS_VERSION, OFFER_PROPERTY,
};
use ya_data_channel::golem_p2p::{
    Endpoint, Identities, InMemorySigner, TransportMode, VerifiedRecord,
};
use ya_net::exeunit_endpoint::{
    self as links, link_counters, Addresses, LinkCounters, Settings, Switch,
};
use ya_net::hybrid::testing::loopback::{self, Loopback};
use ya_net::RemoteEndpoint;
use ya_persistence::executor::DbExecutor;
use ya_service_bus::{typed as bus, RpcEndpoint};

use super::{
    keep_requestor_record, on_created, on_state, requestor_record, revoke, take_offer, to_p2p,
    BUS_TESTS,
};
use crate::dao::ActivityDao;

/// Events of a streamed batch.
const EVENTS: usize = 100;
/// Bytes of output in each.
const EVENT_SIZE: usize = 4096;

/// The identity service's signature takes this long when it is slow.
const SLOW_SIGN: Duration = Duration::from_secs(3);

fn from_p2p(id: ya_data_channel::NodeId) -> NodeId {
    NodeId::from(*id.as_bytes())
}

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

/// The net's settings here: on, and all addresses in the records, as the
/// ExeUnits' endpoints are on 127.0.0.1.
fn settings() -> Settings {
    Settings {
        exeunit_endpoint_addresses: Addresses::All,
        ..Default::default()
    }
}

/// An ExeUnit's endpoint.
struct ExeUnit {
    ep: Endpoint,
    stats: Arc<CallStats>,
}

impl ExeUnit {
    /// Calls it took from the requestor.
    fn dispatched(&self) -> u64 {
        self.stats.dispatched.load(Ordering::Relaxed)
    }

    /// Ends its connections, the endpoint stays.
    fn close_connections(&self) {
        for conn in self.ep.connections() {
            conn.close();
        }
    }
}

struct World {
    db: DbExecutor,
    p: NodeId,
    r: NodeId,
    agreement: Agreement,
    loopback: Loopback,
    /// The identity service refuses to sign as `R` (a locked identity).
    locked: Rc<Cell<bool>>,
    /// The identity service takes [`SLOW_SIGN`] to sign.
    slow: Rc<Cell<bool>>,
    /// Calls the activities' handlers got, by `<activity>/<call>`.
    served: Rc<RefCell<HashMap<String, usize>>>,
}

impl World {
    /// The provider `P` and the requestor `R` with an approved agreement,
    /// the provider's service, the net's handlers of calls to `P` over the
    /// loopback, and the net's ExeUnit endpoint settings (on).
    async fn new() -> World {
        let _ = env_logger::builder().is_test(true).try_init();
        // Nothing goes to a router.
        std::env::set_var("GSB_URL", "unix:/nonexistent/exeunit-link-test.sock");
        let signer = InMemorySigner::new();
        let (p, r) = (from_p2p(signer.generate()), from_p2p(signer.generate()));
        let agreement = super::tests::agreement(p, r, AgreementState::Approved);
        let approved = agreement.clone();
        let _ = bus::bind(market::local::BUS_ID, move |_: market::GetAgreement| {
            let agreement = approved.clone();
            async move { Ok(agreement) }
        });
        let (locked, slow) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
        let (locked_r, slow_r) = (locked.clone(), slow.clone());
        let _ = bus::bind(identity::BUS_ID, move |msg: identity::Sign| {
            let signature = (!locked_r.get() || msg.node_id != r).then(|| {
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&msg.payload);
                let signature = signer.sign_blocking(to_p2p(msg.node_id), &digest).unwrap();
                signature.as_bytes().to_vec()
            });
            let slow = slow_r.get();
            async move {
                if slow {
                    tokio::time::sleep(SLOW_SIGN).await;
                }
                signature.ok_or_else(|| identity::Error::InternalErr("identity locked".into()))
            }
        });
        let db = DbExecutor::in_memory(&format!("exeunit-link-{}", uuid::Uuid::new_v4())).unwrap();
        db.apply_migration(crate::db::migrations::MIGRATIONS)
            .unwrap();
        super::bind_gsb(&db);
        let loopback = Loopback::default();
        loopback::bind(vec![r], loopback.clone());
        links::bind(&settings());
        World {
            db,
            p,
            r,
            agreement,
            loopback,
            locked,
            slow,
            served: Default::default(),
        }
    }

    fn served(&self, activity_id: &str, call: &str) -> usize {
        let key = format!("{activity_id}/{call}");
        self.served.borrow().get(&key).copied().unwrap_or(0)
    }

    /// Calls of `activity_id` that went the old way.
    fn old(&self, activity_id: &str, call: &str) -> usize {
        let suffix = format!("/exeunit/{activity_id}/{call}");
        let calls = self.loopback.calls();
        calls.iter().filter(|a| a.ends_with(&suffix)).count()
    }

    /// `GetEndpoint` calls to the provider so far.
    fn asked(&self) -> usize {
        let calls = self.loopback.calls();
        let asked = calls
            .iter()
            .filter(|a| a.ends_with("/activity/GetActivityEndpoint"));
        asked.count()
    }

    /// The handlers of the ExeUnit of `activity_id`, which count their
    /// calls. A batch `hang` never ends.
    fn serve_calls(&self, activity_id: &str) {
        let address = activity::exeunit::bus_id(activity_id);
        let count = |call: &str| {
            let (served, key) = (self.served.clone(), format!("{activity_id}/{call}"));
            move || *served.borrow_mut().entry(key.clone()).or_default() += 1
        };
        let exec = count("Exec");
        let _ = bus::bind(&address, move |msg: Exec| {
            exec();
            async move {
                if msg.batch_id == "hang" {
                    futures::future::pending::<()>().await;
                }
                Ok(msg.batch_id)
            }
        });
        let results = count("GetExecBatchResults");
        let _ = bus::bind(&address, move |_: GetExecBatchResults| {
            results();
            async { Ok(Vec::<ExeScriptCommandResult>::new()) }
        });
        let running = count("GetRunningCommand");
        let _ = bus::bind(&address, move |_: GetRunningCommand| {
            running();
            async { Ok(Vec::<ExeScriptCommandState>::new()) }
        });
        let state = count("GetActivityState");
        let _ = bus::bind(&address, move |_: GetState| {
            state();
            async { Ok(ActivityState::from(StatePair(State::Ready, None))) }
        });
        let stream = count("StreamExecBatchResults");
        let _ = bus::bind_stream(&address, move |msg: StreamExecBatchResults| {
            stream();
            let n = match msg.batch_id.as_str() {
                "hang" => 3,
                _ => EVENTS,
            };
            let hang = msg.batch_id == "hang";
            let events = futures::stream::iter((0..n).map(move |i| {
                let out = CommandOutput::Bin(vec![i as u8; EVENT_SIZE]);
                Ok::<_, RpcMessageError>(RuntimeEvent::stdout(msg.batch_id.clone(), i, out))
            }));
            // A batch `hang` has three events, then none for ever.
            let rest = futures::stream::pending().take(usize::from(hang));
            events.chain(rest)
        });
    }

    /// An ExeUnit of a new activity with its endpoint, registered with the
    /// provider and confirmed by `Initialized`, as the ExeUnit does; and
    /// the provider's `Create` answer.
    async fn exeunit(&self, activity_id: &str) -> (ExeUnit, CreateResponseCompat) {
        self.exeunit_with(activity_id, Limits::default()).await
    }

    async fn exeunit_with(
        &self,
        activity_id: &str,
        limits: Limits,
    ) -> (ExeUnit, CreateResponseCompat) {
        let (exeunit, created, _) = self.exeunit_on(activity_id, limits, Some(loopback())).await;
        (exeunit, created)
    }

    /// As [`World::exeunit_with`], with the endpoint bound to `bind_addr`
    /// (all interfaces if `None`); also the requestor's record its
    /// registration got.
    async fn exeunit_on(
        &self,
        activity_id: &str,
        limits: Limits,
        bind_addr: Option<SocketAddr>,
    ) -> (ExeUnit, CreateResponseCompat, Vec<u8>) {
        self.db
            .as_dao::<ActivityDao>()
            .create_if_not_exists(activity_id, "agreement")
            .await
            .unwrap();
        self.serve_calls(activity_id);
        let signer = InMemorySigner::new();
        let e = signer.generate();
        let mut builder = Endpoint::builder(signer, Identities::new(e))
            .transport_mode(TransportMode::DirectOnly)
            .record_ttl(CALLS_RECORD_TTL);
        if let Some(addr) = bind_addr {
            builder = builder.bind_addr(addr);
        }
        let ep = builder.bind().await.unwrap();
        let scope = CallScope {
            requestor: to_p2p(self.r),
            provider: to_p2p(self.p),
            activity_id: activity_id.into(),
        };
        let (server, calls) = CallServer::new(scope, limits);
        tokio::task::spawn_local(dispatch_local(calls));
        let stats = server.stats();
        tokio::spawn(server.serve(ep.clone()));
        let registered = bus::service(activity::local::BUS_ID)
            .send(RegisterEndpoint {
                activity_id: activity_id.into(),
                record: ep.local_record().to_bytes().to_vec(),
                versions: vec![CALLS_VERSION],
            })
            .await
            .unwrap()
            .unwrap();
        let RegisterEndpointResult::Registered {
            registration_id,
            requestor_record,
        } = registered
        else {
            panic!("not registered");
        };
        on_state(activity_id, State::Initialized, Some(&registration_id));
        let created = CreateResponseCompat::Response(CreateResponse {
            activity_id: activity_id.into(),
            credentials: None,
            endpoint: take_offer(activity_id).map(Box::new),
        });
        assert!(created.endpoint().is_some());
        (ExeUnit { ep, stats }, created, requestor_record)
    }

    fn exeunit_service(&self, activity_id: &str) -> bus::Endpoint {
        ya_net::from(self.r)
            .to(self.p)
            .service(&activity::exeunit::bus_id(activity_id))
    }

    fn exeunit_transfer(&self, activity_id: &str) -> bus::Endpoint {
        ya_net::from(self.r)
            .to(self.p)
            .service_transfer(&activity::exeunit::bus_id(activity_id))
    }

    /// The requestor's calls, as its activity service makes them.
    async fn exec(&self, activity_id: &str, batch_id: &str) -> Result<String, String> {
        let exec = self.exeunit_service(activity_id).send(Exec {
            activity_id: activity_id.into(),
            batch_id: batch_id.into(),
            exe_script: vec![],
            timeout: None,
        });
        match exec.await {
            Ok(Ok(batch_id)) => Ok(batch_id),
            Ok(Err(e)) => Err(e.to_string()),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn results(&self, activity_id: &str) {
        self.exeunit_transfer(activity_id)
            .send(GetExecBatchResults {
                activity_id: activity_id.into(),
                batch_id: "b1".into(),
                timeout: None,
                command_index: None,
            })
            .await
            .unwrap()
            .unwrap();
    }

    async fn running(&self, activity_id: &str) {
        self.exeunit_service(activity_id)
            .send(GetRunningCommand {
                activity_id: activity_id.into(),
                timeout: None,
            })
            .await
            .unwrap()
            .unwrap();
    }

    async fn state(&self, activity_id: &str) {
        self.exeunit_service(activity_id)
            .send(GetState {
                activity_id: activity_id.into(),
                timeout: None,
            })
            .await
            .unwrap()
            .unwrap();
    }

    async fn stream(&self, activity_id: &str) -> Vec<RuntimeEvent> {
        let stream = self
            .exeunit_transfer(activity_id)
            .call_streaming(StreamExecBatchResults {
                activity_id: activity_id.into(),
                batch_id: "b1".into(),
            });
        stream.map(|item| item.unwrap().unwrap()).collect().await
    }
}

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..400 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {}", what);
}

/// The counters now, less those at `start`.
fn since(start: &LinkCounters) -> LinkCounters {
    let now = link_counters();
    LinkCounters {
        link_calls: now.link_calls - start.link_calls,
        old_path_calls: now.old_path_calls - start.old_path_calls,
        fallbacks: now.fallbacks - start.fallbacks,
        failed_calls: now.failed_calls - start.failed_calls,
        redials: now.redials - start.redials,
        refreshed_offers: now.refreshed_offers - start.refreshed_offers,
        ..now
    }
}

/// Cases a to g of the requestor's links, in an order that leaves each the
/// links it expects. One test: the bus and the links are one for the
/// process.
#[actix_rt::test]
async fn calls_of_linked_activities() {
    let _bus = BUS_TESTS.lock().await;
    let w = World::new().await;
    let start = link_counters();
    assert_eq!((start.links, start.endpoints), (0, 0), "{:?}", start);

    // g. Switched off on the requestor (the provider's side, in the same
    // process, registered the endpoint with it on): the offer is not used,
    // nothing is started, every call goes the old way.
    let (g, created) = w.exeunit("g").await;
    links::bind(&Settings {
        exeunit_endpoint: Switch::Off,
        ..settings()
    });
    on_created(&w.agreement, &created).await;
    links::bind(&settings());
    assert_eq!(w.exec("g", "b1").await, Ok("b1".into()));
    w.running("g").await;
    assert_eq!(
        (w.old("g", "Exec"), w.old("g", "GetRunningCommand")),
        (1, 1)
    );
    assert_eq!(g.dispatched(), 0);
    assert_eq!(since(&start), LinkCounters::default());

    // e. A provider without the feature: a bare activity ID. Nothing is
    // started either.
    w.db.as_dao::<ActivityDao>()
        .create_if_not_exists("e", "agreement")
        .await
        .unwrap();
    w.serve_calls("e");
    on_created(&w.agreement, &CreateResponseCompat::ActivityId("e".into())).await;
    assert_eq!(w.exec("e", "b1").await, Ok("b1".into()));
    assert_eq!(w.old("e", "Exec"), 1);
    assert_eq!(since(&start), LinkCounters::default());
    // Its destroy revokes a link it never had: nothing is started and
    // nothing goes to another node.
    let sent = w.loopback.calls().len();
    revoke("e").await;
    assert_eq!(since(&start), LinkCounters::default());
    assert_eq!(w.loopback.calls().len(), sent);

    // A locked requestor identity: its endpoint cannot sign its record, so
    // there is no link; the activity works, its calls go the old way. The
    // next offer binds the endpoint again.
    w.locked.set(true);
    let (l, created) = w.exeunit("l").await;
    on_created(&w.agreement, &created).await;
    wait_for("the link of l given up", || link_counters().links == 0).await;
    w.locked.set(false);
    assert_eq!(w.exec("l", "b1").await, Ok("b1".into()));
    assert_eq!((w.old("l", "Exec"), l.dispatched()), (1, 0));
    let c = since(&start);
    assert_eq!((c.link_calls, c.old_path_calls, c.redials), (0, 0, 0));

    // a. The link is up: the allowlisted calls go to the ExeUnit, the
    // others the old way. The ExeUnit takes one call at a time.
    let one = Limits {
        requests: 1,
        ..Default::default()
    };
    let (a, created) = w.exeunit_with("a", one).await;
    on_created(&w.agreement, &created).await;
    wait_for("the link of a", || link_counters().connected == 1).await;
    assert_eq!((link_counters().links, link_counters().endpoints), (1, 1));
    assert_eq!(w.exec("a", "b1").await, Ok("b1".into()));
    w.results("a").await;
    w.running("a").await;
    assert_eq!(a.dispatched(), 3);
    assert_eq!(w.served("a", "Exec"), 1);
    for call in ["Exec", "GetExecBatchResults", "GetRunningCommand"] {
        assert_eq!(w.old("a", call), 0, "{}", call);
    }
    w.state("a").await;
    assert_eq!(w.old("a", "GetActivityState"), 1);
    assert_eq!(w.served("a", "GetActivityState"), 1);
    // The net's session to the provider is direct; so is the link (on
    // loopback): it is still used.
    w.loopback.set_p2p(true);
    w.running("a").await;
    w.loopback.set_p2p(false);
    assert_eq!(a.dispatched(), 4);
    let c = since(&start);
    assert_eq!((c.link_calls, c.old_path_calls, c.fallbacks), (4, 0, 0));

    // b. Streamed results over the link: complete and in order.
    let events = w.stream("a").await;
    assert_eq!(events.len(), EVENTS);
    for (i, event) in events.iter().enumerate() {
        assert_eq!(event.index, i);
        match &event.kind {
            RuntimeEventKind::StdOut(CommandOutput::Bin(out)) => {
                assert_eq!(out, &vec![i as u8; EVENT_SIZE])
            }
            other => panic!("{:?}", other),
        }
    }
    assert_eq!(a.dispatched(), 5);
    assert_eq!(w.old("a", "StreamExecBatchResults"), 0);
    assert_eq!(since(&start).link_calls, 5);

    // A destroy drops the link of its activity whatever the activity
    // service saw: here the net admitted the offer without it.
    let (_x, created) = w.exeunit("x").await;
    let offer = created.endpoint().unwrap().clone();
    bus::service(net::local::BUS_ID)
        .send(AdmitExeUnitEndpoint {
            activity_id: "x".into(),
            agreement_id: w.agreement.agreement_id.clone(),
            requestor_id: w.r,
            provider_id: w.p,
            voucher: offer.voucher,
            record: offer.record,
            versions: offer.versions,
        })
        .await
        .unwrap()
        .unwrap();
    wait_for("the link of x", || link_counters().connected == 2).await;
    revoke("x").await;
    assert_eq!(link_counters().links, 1);

    // An error in the middle of a stream: the ExeUnit's endpoint goes
    // away after three events. The caller's stream ends there, without the
    // error: this bus drops an error item of a stream handler (the net's
    // handler of the call), on the old path too.
    let (s, created) = w.exeunit("s").await;
    on_created(&w.agreement, &created).await;
    wait_for("the link of s", || link_counters().connected == 2).await;
    let mut stream = w
        .exeunit_transfer("s")
        .call_streaming(StreamExecBatchResults {
            activity_id: "s".into(),
            batch_id: "hang".into(),
        });
    for i in 0..3 {
        let event = stream.next().await.unwrap().unwrap().unwrap();
        assert_eq!(event.index, i);
    }
    s.ep.close().await;
    let rest = tokio::time::timeout(Duration::from_secs(10), stream.collect::<Vec<_>>()).await;
    assert_eq!(rest.map(|rest| rest.len()), Ok(0));
    assert_eq!(w.old("s", "StreamExecBatchResults"), 0);
    assert_eq!(since(&start).failed_calls, 1);
    // The ExeUnit closed the connection: the link asks the provider for the
    // current offer. Waited for, so that no ask is still on its way later.
    wait_for("the offer of s", || since(&start).refreshed_offers == 1).await;
    assert_eq!(w.asked(), 1);
    revoke("s").await;

    // A caller that leaves a silent stream (the output of a batch that
    // prints nothing more): this bus tells the net's handler of the call
    // only when the next event comes, so the call keeps its stream and its
    // request slot at the ExeUnit until then. An ExeUnit with no slot left
    // refuses the next call unread, and it goes the old way.
    let (t, created) = w.exeunit_with("t", one).await;
    on_created(&w.agreement, &created).await;
    wait_for("the link of t", || link_counters().connected == 2).await;
    let mut stream = w
        .exeunit_transfer("t")
        .call_streaming(StreamExecBatchResults {
            activity_id: "t".into(),
            batch_id: "hang".into(),
        });
    for _ in 0..3 {
        stream.next().await.unwrap().unwrap().unwrap();
    }
    drop(stream);
    tokio::time::sleep(Duration::from_secs(1)).await;
    w.running("t").await;
    assert_eq!(w.old("t", "GetRunningCommand"), 1);
    assert_eq!(t.stats.refused.load(Ordering::Relaxed), 1);
    assert_eq!(since(&start).fallbacks, 1);
    // Dropping the link cuts the call off.
    revoke("t").await;
    wait_for("the call cut off", || since(&start).failed_calls == 2).await;

    // d. A bad voucher, a record that does not match the voucher: no link,
    // the calls go the old way.
    let (d, created) = w.exeunit("d").await;
    let offer = created.endpoint().unwrap().clone();
    let mut broken = offer.clone();
    *broken.voucher.last_mut().unwrap() ^= 1;
    let mut other = offer;
    other.record = a.ep.local_record().to_bytes().to_vec();
    for offer in [broken, other] {
        let created = CreateResponseCompat::Response(CreateResponse {
            activity_id: "d".into(),
            credentials: None,
            endpoint: Some(Box::new(offer)),
        });
        on_created(&w.agreement, &created).await;
    }
    assert_eq!(link_counters().links, 1);
    assert_eq!(w.exec("d", "b1").await, Ok("b1".into()));
    assert_eq!((w.old("d", "Exec"), d.dispatched()), (1, 0));

    // c. A call the ExeUnit refuses unread (busy with the next one) goes
    // the old way. The ExeUnit's endpoint goes away during a call it
    // dispatched: the caller gets an error and the call is not repeated
    // the old way. Later calls go the old way.
    let hanging = {
        let exec = w.exeunit_service("a").send(Exec {
            activity_id: "a".into(),
            batch_id: "hang".into(),
            exe_script: vec![],
            timeout: None,
        });
        tokio::task::spawn_local(exec)
    };
    wait_for("the call dispatched", || w.served("a", "Exec") == 2).await;
    w.running("a").await;
    assert_eq!(w.old("a", "GetRunningCommand"), 1);
    assert_eq!(a.stats.refused.load(Ordering::Relaxed), 1);
    assert_eq!(since(&start).fallbacks, 2);
    a.ep.close().await;
    let cut_off = hanging.await.unwrap();
    assert!(
        matches!(&cut_off, Err(e) if e.to_string().contains("from the ExeUnit")),
        "{:?}",
        cut_off
    );
    assert_eq!((w.served("a", "Exec"), w.old("a", "Exec")), (2, 0));
    assert_eq!(since(&start).failed_calls, 3);
    // As for s: the link asks the provider (the endpoint it gets is the
    // closed one), so no ask of a is on its way in the cases below.
    wait_for("the offer of a", || since(&start).refreshed_offers == 2).await;
    assert_eq!(w.asked(), 2);
    w.running("a").await;
    assert_eq!(w.old("a", "GetRunningCommand"), 2);
    assert_eq!(since(&start).old_path_calls, 1);
    // Destroyed: its link is dropped (before it asks the provider).
    revoke("a").await;
    assert_eq!(link_counters().links, 0);
    w.running("a").await;
    assert_eq!(w.old("a", "GetRunningCommand"), 3);
    assert_eq!(since(&start).old_path_calls, 1);

    // f. The ExeUnit ends the connection; the provider gives the current
    // offer (`GetEndpoint`), and the link comes back.
    let (f, created) = w.exeunit("f").await;
    on_created(&w.agreement, &created).await;
    wait_for("the link of f", || link_counters().connected == 1).await;
    let (before, asked) = (since(&start), w.asked());
    f.close_connections();
    wait_for("a current offer", || {
        since(&start).refreshed_offers == before.refreshed_offers + 1
    })
    .await;
    wait_for("the link of f back", || link_counters().connected == 1).await;
    assert_eq!(w.asked(), asked + 1);
    assert_eq!(w.exec("f", "b1").await, Ok("b1".into()));
    assert_eq!((f.dispatched(), w.old("f", "Exec")), (1, 0));

    // And from a provider that does not know `GetEndpoint`: one try, then
    // the link is dropped and the calls go the old way.
    let (f2, created) = w.exeunit("f2").await;
    on_created(&w.agreement, &created).await;
    wait_for("the link of f2", || link_counters().connected == 2).await;
    bus::unbind(activity::BUS_ID).await.unwrap();
    f2.close_connections();
    wait_for("the link of f2 dropped", || link_counters().links == 1).await;
    assert_eq!(w.asked(), asked + 2);
    let dropped = since(&start);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(w.asked(), asked + 2);
    assert_eq!(since(&start).redials, dropped.redials);
    assert_eq!(w.exec("f2", "b1").await, Ok("b1".into()));
    assert_eq!((f2.dispatched(), w.old("f2", "Exec")), (0, 1));
    // The other link is still used.
    assert_eq!(w.exec("f", "b2").await, Ok("b2".into()));
    assert_eq!(f.dispatched(), 2);

    revoke("f").await;
    assert_eq!(link_counters().links, 0);
    let c = since(&start);
    log::info!("Link counters of the test: {:?}", c);
}

/// The requestor's record in `Create`, to a provider whose offer has the
/// capability: asked of the net (which binds the endpoint), kept by the
/// provider until the ExeUnit registers, given to it in the answer; the
/// ExeUnit's NAT opening toward it arrives at the requestor's endpoint, and
/// the link comes up. Without the capability, with no common version or
/// with the feature off nothing is asked or started; an endpoint not bound
/// in time gives no record; a bad record is not given.
#[actix_rt::test]
async fn requestor_record_in_create() {
    let _bus = BUS_TESTS.lock().await;
    let w = World::new().await;
    let start = link_counters();
    assert_eq!((start.links, start.endpoints), (0, 0), "{:?}", start);
    let capable = |versions: Vec<u16>| {
        let mut agreement = w.agreement.clone();
        agreement.offer.properties = serde_json::json!({ OFFER_PROPERTY: versions });
        agreement
    };
    let none = Vec::<u8>::new();

    // No capability (and so `Create` is the old one), no version in
    // common, the feature off on the requestor.
    assert_eq!(requestor_record(&w.agreement).await, none);
    assert_eq!(requestor_record(&capable(vec![1, 3])).await, none);
    links::bind(&Settings {
        exeunit_endpoint: Switch::Off,
        ..settings()
    });
    assert_eq!(requestor_record(&capable(vec![CALLS_VERSION])).await, none);
    links::bind(&settings());
    assert_eq!(since(&start), LinkCounters::default());

    // The endpoint is not bound in time (the identity service is slow to
    // sign its first record): `Create` goes without the record, after the
    // net's wait. Bound later, it gives the record to the next one.
    w.slow.set(true);
    let asked = Instant::now();
    assert_eq!(requestor_record(&capable(vec![CALLS_VERSION])).await, none);
    let waited = asked.elapsed();
    w.slow.set(false);
    assert!(
        waited >= Duration::from_millis(1900) && waited < SLOW_SIGN,
        "{:?}",
        waited
    );
    assert_eq!(link_counters().endpoints, 1);
    let mut record = none.clone();
    for _ in 0..10 {
        record = requestor_record(&capable(vec![1, CALLS_VERSION])).await;
        if !record.is_empty() {
            break;
        }
    }
    let verified = VerifiedRecord::verify(&record).unwrap();
    assert_eq!(verified.identities(), [to_p2p(w.r)]);
    let addresses = verified.record().direct_addrs.len();
    assert!(addresses > 0);
    // Bound: at once now.
    let asked = Instant::now();
    assert_eq!(
        requestor_record(&capable(vec![CALLS_VERSION])).await,
        record
    );
    assert!(asked.elapsed() < Duration::from_millis(500));
    assert_eq!((link_counters().endpoints, link_counters().links), (1, 0));

    // The provider's `Create` keeps it before the ExeUnit starts; the
    // ExeUnit's registration gets it. A bad one is not kept.
    keep_requestor_record("n", &w.agreement, record.clone());
    keep_requestor_record("m", &w.agreement, vec![1, 2, 3]);
    let (n, created, given) = w.exeunit_on("n", Limits::default(), None).await;
    assert_eq!(given, record);
    let (_m, _, given) = w.exeunit_on("m", Limits::default(), Some(loopback())).await;
    assert_eq!(given, none);

    // The ExeUnit opens its NAT toward the record, as it does behind a NAT
    // (here, on one machine, it is behind none and its endpoint would not):
    // every address of the record is tried, and the attempt reaches the
    // requestor's endpoint, which refuses it in the handshake.
    let refused = link_counters().refused_attempts;
    let opened = ya_data_channel::nat::open_nat(&n.ep, &verified).await;
    assert_eq!(opened, addresses);
    wait_for("the NAT opening at the requestor's endpoint", || {
        link_counters().refused_attempts > refused
    })
    .await;

    // The link comes up and is used.
    on_created(&w.agreement, &created).await;
    wait_for("the link of n", || link_counters().connected == 1).await;
    assert_eq!(w.exec("n", "b1").await, Ok("b1".into()));
    assert_eq!((n.dispatched(), w.old("n", "Exec")), (1, 0));
    revoke("n").await;
    assert_eq!(link_counters().links, 0);
    let c = since(&start);
    assert_eq!((c.link_calls, c.old_path_calls, c.failed_calls), (1, 0, 0));
}
