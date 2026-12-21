//! The ExeUnit's own endpoint (`ya_data_channel::exeunit`): the requestor's
//! yagna sends `Exec` and the batch result calls of this activity here
//! instead of through the provider's yagna.
//!
//! Set up before `Initialized`, all of it within [`DEADLINE`] of the start:
//! the bind, the registration with the provider's yagna (which vouches for
//! the endpoint) and the NAT opening toward the requestor. The
//! `Initialized` report then carries the registration ID; without it the
//! provider drops the registration and the activity uses its yagna only.
//! The endpoint closes if the requestor has not connected within
//! [`CONNECT_WITHIN`] of `Initialized`, and on shutdown. While it runs,
//! each renewed record goes to the provider's yagna, which gives the
//! current one to the requestor when it asks.
//!
//! [`ExeUnitEndpoint`] is all the rest of the ExeUnit uses. Not in SGX
//! builds: there the requestor's calls are encrypted for the provider's
//! yagna.
//!
//! The offer says so ([`offer_versions`], `offer-template`): requestors
//! then send their record in `Create`, and the provider's yagna passes it
//! on at the registration.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use actix::prelude::*;
use futures::future::{LocalBoxFuture, Shared};
use futures::FutureExt;
use tokio::sync::watch;

use ya_client_model::NodeId;
use ya_core_model::activity::local::{RegisterEndpoint, RegisterEndpointResult, UpdateEndpoint};
use ya_core_model::net;
use ya_core_model::net::local::{DataChannelConfig, GetDataChannelConfig};
use ya_data_channel::client::{Addresses, ClientConfig, DataEndpoint};
use ya_data_channel::exeunit::{
    dispatch_local, CallScope, CallServer, CallStats, Limits, CALLS_VERSION,
};
use ya_data_channel::golem_p2p::record::NodeRecord;
use ya_data_channel::golem_p2p::{TransportMode, VerifiedRecord};
use ya_service_bus::{typed as bus, RpcEndpoint};

use crate::message::Shutdown;

/// `off` disables the endpoint of this ExeUnit, for A/B runs.
const KILL_SWITCH: &str = "EXE_UNIT_ENDPOINT";
/// The whole setup, from the start of the ExeUnit; past it, the activity
/// starts without the endpoint.
const DEADLINE: Duration = Duration::from_secs(5);
/// The requestor dials right after `Create`; one that has not by then
/// will not.
const CONNECT_WITHIN: Duration = Duration::from_secs(60);
/// A record update to the provider's yagna; the next one does not wait
/// longer.
const UPDATE_TIMEOUT: Duration = Duration::from_secs(10);
/// `offer-template` waits this long for the provider's yagna to say
/// whether ExeUnit endpoints are on.
const OFFER_CONFIG_WAIT: Duration = Duration::from_secs(2);

fn to_p2p(id: NodeId) -> ya_data_channel::NodeId {
    ya_data_channel::NodeId::from_bytes(id.into_array())
}

type Slot = Rc<RefCell<Option<Rc<DataEndpoint>>>>;
type Stats = Rc<RefCell<Option<Arc<CallStats>>>>;

/// What the provider's yagna registered.
#[derive(Clone)]
struct Registration {
    id: String,
    /// The record registered; later ones are passed on.
    record: Vec<u8>,
    /// With the requestor's record: the addresses the NAT was opened
    /// toward (none when this endpoint is behind no NAT).
    nat_opened: Option<usize>,
}

/// Whether this ExeUnit's endpoint is switched off ([`KILL_SWITCH`]).
fn killed() -> bool {
    std::env::var(KILL_SWITCH).is_ok_and(|v| v.eq_ignore_ascii_case("off"))
}

/// The versions of the calls protocol for the offer
/// (`ya_data_channel::exeunit::OFFER_PROPERTY`), if this ExeUnit will run
/// an endpoint: not in an SGX build, nor with [`KILL_SWITCH`], nor when the
/// provider's yagna has ExeUnit endpoints off (`YA_EXEUNIT_ENDPOINT`), does
/// not know the call or does not answer within [`OFFER_CONFIG_WAIT`].
pub async fn offer_versions() -> Option<Vec<u16>> {
    if cfg!(feature = "sgx") || killed() {
        return None;
    }
    let config = bus::service(net::local::BUS_ID).send(GetDataChannelConfig {});
    let config = match tokio::time::timeout(OFFER_CONFIG_WAIT, config).await {
        Ok(Ok(Ok(config))) => Some(config),
        _ => None,
    };
    versions_offered(cfg!(feature = "sgx"), killed(), config.as_ref())
}

fn versions_offered(
    sgx: bool,
    killed: bool,
    config: Option<&DataChannelConfig>,
) -> Option<Vec<u16>> {
    if sgx || killed {
        return None;
    }
    let config = config.filter(|c| c.exeunit_endpoint)?;
    config
        .versions
        .contains(&CALLS_VERSION)
        .then(|| vec![CALLS_VERSION])
}

/// Whether a requestor could reach an endpoint with `record`: through an
/// address or a relay. Without relays and with public addresses only, an
/// endpoint behind a NAT has neither.
fn reachable(record: &NodeRecord) -> bool {
    !record.direct_addrs.is_empty() || !record.relay_urls.is_empty()
}

/// The endpoint, from its start to the `Initialized` report and after.
#[derive(Clone)]
pub struct ExeUnitEndpoint {
    /// The registration, or `None` if the setup failed or ran late.
    setup: Shared<LocalBoxFuture<'static, Option<Registration>>>,
    endpoint: Slot,
    /// The registration ID for the `Initialized` report, once.
    report: Rc<RefCell<Option<String>>>,
    /// Set once registered.
    registered: Rc<RefCell<Option<Registration>>>,
    activity_id: String,
    report_url: String,
    /// The calls served, logged at shutdown.
    stats: Stats,
}

impl ExeUnitEndpoint {
    /// Starts the setup in the background. `None` if this ExeUnit runs
    /// without an activity, with the kill switch, or in an SGX build.
    pub fn start(
        activity_id: Option<String>,
        report_url: Option<String>,
        requestor: Option<NodeId>,
        provider: Option<NodeId>,
        started: Instant,
    ) -> Option<Self> {
        if cfg!(feature = "sgx") {
            return None;
        }
        let (activity_id, report_url) = (activity_id?, report_url?);
        let (requestor, provider) = (requestor?, provider?);
        if killed() {
            log::info!("ExeUnit endpoint disabled by {KILL_SWITCH}");
            return None;
        }
        let endpoint = Slot::default();
        let stats = Stats::default();
        let deadline = tokio::time::Instant::from_std(started + DEADLINE);
        let (slot, served) = (endpoint.clone(), stats.clone());
        let (activity, url) = (activity_id.clone(), report_url.clone());
        let setup = async move {
            let setup = set_up(activity, url, requestor, provider, slot.clone(), served);
            let reason = match tokio::time::timeout_at(deadline, setup).await {
                Ok(Ok(registration)) => {
                    match registration.nat_opened {
                        Some(n) if n > 0 => log::info!(
                            "ExeUnit endpoint registered, NAT opened toward the requestor ({n} addresses)"
                        ),
                        _ => log::info!("ExeUnit endpoint registered"),
                    }
                    return Some(registration);
                }
                Ok(Err(reason)) => reason,
                Err(_) => format!("not ready within {} s of the start", DEADLINE.as_secs()),
            };
            log::info!("ExeUnit endpoint not used: {reason}");
            close(&slot).await;
            None
        }
        .boxed_local()
        .shared();
        tokio::task::spawn_local(setup.clone());
        Some(ExeUnitEndpoint {
            setup,
            endpoint,
            report: Default::default(),
            registered: Default::default(),
            activity_id,
            report_url,
            stats,
        })
    }

    /// Waits for the setup, at most until its deadline. Called before the
    /// `Initialized` report.
    pub async fn prepare(&self) {
        let registration = self.setup.clone().await;
        *self.report.borrow_mut() = registration.as_ref().map(|r| r.id.clone());
        *self.registered.borrow_mut() = registration;
    }

    /// The registration ID for the `Initialized` report.
    pub fn take_registration(&self) -> Option<String> {
        self.report.borrow_mut().take()
    }

    /// `Initialized` was reported: renewed records go to the provider's
    /// yagna, and the endpoint closes unless the requestor connects in
    /// time.
    pub fn initialized(&self) {
        let Some(registration) = self.registered.borrow().clone() else {
            return;
        };
        let Some(endpoint) = self.endpoint.borrow().clone() else {
            return;
        };
        tokio::task::spawn_local(pass_records(
            endpoint.clone(),
            self.report_url.clone(),
            self.activity_id.clone(),
            registration,
        ));
        let slot = self.endpoint.clone();
        tokio::task::spawn_local(async move {
            if !endpoint.wait_for_peer(CONNECT_WITHIN).await {
                log::info!(
                    "ExeUnit endpoint closed: the requestor did not connect within {} s",
                    CONNECT_WITHIN.as_secs()
                );
                close(&slot).await;
            }
        });
    }

    async fn close(&self) {
        close(&self.endpoint).await;
        if let Some(stats) = self.stats.borrow().as_ref() {
            log::info!("ExeUnit endpoint closed; requestor calls {stats}");
        }
    }
}

async fn close(slot: &Slot) {
    let endpoint = slot.borrow_mut().take();
    if let Some(endpoint) = endpoint {
        endpoint.close().await;
    }
}

/// Binds the endpoint, registers it and opens the NAT toward the
/// requestor.
async fn set_up(
    activity_id: String,
    report_url: String,
    requestor: NodeId,
    provider: NodeId,
    slot: Slot,
    stats: Stats,
) -> Result<Registration, String> {
    let config = match bus::service(net::local::BUS_ID)
        .send(GetDataChannelConfig {})
        .await
    {
        Ok(Ok(config)) => config,
        Ok(Err(e)) => return Err(e.to_string()),
        // An older yagna, or another net backend.
        Err(e) => return Err(e.to_string()),
    };
    if !config.exeunit_endpoint {
        return Err("disabled by the provider's yagna".into());
    }
    if !config.versions.contains(&CALLS_VERSION) {
        return Err("no common protocol version".into());
    }
    let scope = CallScope {
        requestor: to_p2p(requestor),
        provider: to_p2p(provider),
        activity_id: activity_id.clone(),
    };
    let (server, calls) = CallServer::new(scope, Limits::default());
    *stats.borrow_mut() = Some(server.stats());
    // On this (the actix) thread: the handlers of the calls are bound here.
    tokio::task::spawn_local(dispatch_local(calls));
    let transport = match config.transport.as_str() {
        "relay-only" => TransportMode::RelayOnly,
        _ => TransportMode::DirectAndRelay,
    };
    let endpoint = DataEndpoint::start_serving(
        ClientConfig {
            relays: config.relay_urls,
            relay_ca_pem: config.relay_ca_pem,
            transport,
            bind_addr: None,
            addresses: Addresses::named(&config.addresses),
            peer: to_p2p(requestor),
        },
        server,
    )
    .map_err(|e| e.to_string())?;
    let endpoint = Rc::new(endpoint);
    *slot.borrow_mut() = Some(endpoint.clone());
    let record = endpoint.local_record().await.map_err(|e| e.to_string())?;
    let verified = VerifiedRecord::verify(&record).map_err(|e| e.to_string())?;
    if !reachable(verified.record()) {
        return Err("no address and no relay in its record".into());
    }

    let registered = bus::service(&report_url)
        .send(RegisterEndpoint {
            activity_id,
            record: record.clone(),
            versions: vec![CALLS_VERSION],
        })
        .await;
    let (id, requestor_record) = match registered {
        Ok(Ok(RegisterEndpointResult::Registered {
            registration_id,
            requestor_record,
        })) => (registration_id, requestor_record),
        Ok(Ok(RegisterEndpointResult::Unavailable { reason })) => return Err(reason),
        Ok(Err(e)) => return Err(e.to_string()),
        // The provider's yagna does not know the call.
        Err(e) => return Err(e.to_string()),
    };
    let mut nat_opened = None;
    if !requestor_record.is_empty() {
        match endpoint.open_nat_to(&requestor_record).await {
            Ok(n) => {
                log::debug!("ExeUnit endpoint: NAT opened toward {n} addresses");
                nat_opened = Some(n);
            }
            // The requestor's dial may still get through.
            Err(e) => log::debug!("ExeUnit endpoint: NAT not opened: {e}"),
        }
    }
    Ok(Registration {
        id,
        record,
        nat_opened,
    })
}

/// Passes each renewed record of the endpoint to the provider's yagna, and
/// says when the endpoint closed.
async fn pass_records(
    endpoint: Rc<DataEndpoint>,
    report_url: String,
    activity_id: String,
    registration: Registration,
) {
    let records = match endpoint.watch_record().await {
        Ok(records) => records,
        Err(e) => {
            log::debug!("ExeUnit endpoint: records not passed on: {e}");
            return;
        }
    };
    // The records end when the endpoint closes, whoever closes it.
    drop(endpoint);
    pass_on(records, &report_url, &activity_id, registration).await
}

async fn pass_on(
    mut records: watch::Receiver<Vec<u8>>,
    report_url: &str,
    activity_id: &str,
    registration: Registration,
) {
    let mut passed = registration.record;
    loop {
        let record = records.borrow_and_update().clone();
        if record != passed {
            update(
                report_url,
                activity_id,
                &registration.id,
                Some(record.clone()),
            )
            .await;
            passed = record;
        }
        if records.changed().await.is_err() {
            break;
        }
    }
    update(report_url, activity_id, &registration.id, None).await;
}

async fn update(
    report_url: &str,
    activity_id: &str,
    registration_id: &str,
    record: Option<Vec<u8>>,
) {
    let what = match record {
        Some(_) => "renewed record",
        None => "closure",
    };
    let sent = bus::service(report_url).send(UpdateEndpoint {
        activity_id: activity_id.to_string(),
        registration_id: registration_id.to_string(),
        record,
    });
    match tokio::time::timeout(UPDATE_TIMEOUT, sent).await {
        Ok(Ok(Ok(()))) => log::debug!("ExeUnit endpoint: {what} passed on"),
        Ok(Ok(Err(e))) => log::debug!("ExeUnit endpoint: {what} refused: {e}"),
        // The requestor redials with the record it has.
        Ok(Err(e)) => log::debug!("ExeUnit endpoint: {what} not passed on: {e}"),
        Err(_) => log::debug!("ExeUnit endpoint: {what} not passed on in time"),
    }
}

/// Closes the endpoint when the ExeUnit shuts down.
pub struct EndpointService(pub ExeUnitEndpoint);

impl Actor for EndpointService {
    type Context = Context<Self>;
}

impl Handler<Shutdown> for EndpointService {
    type Result = ResponseFuture<crate::Result<()>>;

    fn handle(&mut self, _: Shutdown, ctx: &mut Self::Context) -> Self::Result {
        ctx.stop();
        let endpoint = self.0.clone();
        async move {
            endpoint.close().await;
            Ok(())
        }
        .boxed_local()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    use ya_client_model::activity::{ActivityState, State, StatePair};
    use ya_client_model::market::agreement::State as AgreementState;
    use ya_client_model::market::Agreement;
    use ya_core_model::activity::local::SetState as SetActivityState;
    use ya_core_model::activity::{self, RpcMessageError};
    use ya_core_model::net::local::DataChannelConfig;
    use ya_core_model::net::GenericNetError;
    use ya_core_model::{identity, market};
    use ya_data_channel::golem_p2p::{Endpoint, Identities, InMemorySigner, VerifiedRecord};
    use ya_data_channel::gsb;
    use ya_data_channel::voucher::SignedVoucher;
    use ya_sb_proto::codec::GsbMessage;
    use ya_service_bus::ResponseChunk;

    /// Calls to addresses not bound in the test fail at once: no yagna is
    /// reached.
    fn no_router() {
        std::env::set_var("GSB_URL", "unix:/nonexistent/exe-unit-endpoint-test.sock");
    }

    fn config(transport: &str, exeunit_endpoint: bool) -> DataChannelConfig {
        DataChannelConfig {
            relay_urls: Vec::new(),
            relay_ca_pem: None,
            transport: transport.into(),
            versions: vec![CALLS_VERSION],
            exeunit_endpoint,
            // The setup runs on one machine, which may have no public
            // address.
            addresses: "all".into(),
        }
    }

    #[derive(Clone)]
    enum Answer<T> {
        Is(T),
        Fails,
        Hangs,
    }

    impl<T: 'static> Answer<T> {
        async fn give<E>(self, error: E) -> Result<T, E> {
            match self {
                Answer::Is(v) => Ok(v),
                Answer::Fails => Err(error),
                Answer::Hangs => futures::future::pending().await,
            }
        }
    }

    fn registered() -> RegisterEndpointResult {
        RegisterEndpointResult::Registered {
            registration_id: "r1".into(),
            requestor_record: Vec::new(),
        }
    }

    /// Binds the net's config and a provider at `report_url`.
    fn provider(
        report_url: &str,
        net: Answer<DataChannelConfig>,
        register: Answer<RegisterEndpointResult>,
    ) {
        let _ = bus::bind(net::local::BUS_ID, move |_: GetDataChannelConfig| {
            net.clone().give(GenericNetError("config".into()))
        });
        let _ = bus::bind(report_url, move |_: RegisterEndpoint| {
            register
                .clone()
                .give(RpcMessageError::Service("register".into()))
        });
    }

    fn node(b: u8) -> NodeId {
        NodeId::from([b; 20])
    }

    /// Runs the setup of an endpoint started `ago`, as the ExeUnit does
    /// before `Initialized`; returns the registration and how long
    /// `prepare` waited.
    async fn prepared(report_url: &str, ago: Duration) -> (Option<String>, Duration) {
        let started = Instant::now() - ago;
        let Some(endpoint) = ExeUnitEndpoint::start(
            Some("act".into()),
            Some(report_url.into()),
            Some(node(1)),
            Some(node(2)),
            started,
        ) else {
            return (None, Duration::ZERO);
        };
        let waited = Instant::now();
        endpoint.prepare().await;
        let waited = waited.elapsed();
        let registration = endpoint.take_registration();
        // Once.
        assert_eq!(endpoint.take_registration(), None);
        if registration.is_none() {
            assert!(endpoint.endpoint.borrow().is_none(), "not closed");
        }
        endpoint.close().await;
        (registration, waited)
    }

    /// The offer has the versions only where the endpoint will run: not in
    /// an SGX build, not with the kill switch, not when the provider's yagna
    /// has ExeUnit endpoints off, does not know the call or has no version
    /// in common.
    #[test]
    fn versions_in_the_offer() {
        let on = config("auto", true);
        let offered = versions_offered;
        assert_eq!(offered(false, false, Some(&on)), Some(vec![CALLS_VERSION]));
        assert_eq!(offered(true, false, Some(&on)), None);
        assert_eq!(offered(false, true, Some(&on)), None);
        assert_eq!(offered(false, false, Some(&config("auto", false))), None);
        assert_eq!(offered(false, false, None), None);
        let other = DataChannelConfig {
            versions: vec![1],
            ..on
        };
        assert_eq!(offered(false, false, Some(&other)), None);
    }

    /// An endpoint is registered only if a requestor could reach it.
    #[test]
    fn reachable_records() {
        let record =
            |direct_addrs: Vec<std::net::SocketAddr>, relay_urls: Vec<String>| NodeRecord {
                version: ya_data_channel::golem_p2p::record::RECORD_VERSION,
                seq: 1,
                expires_at: 0,
                instance_id: [1; 16],
                endpoint_id: [2; 32],
                default_id: to_p2p(node(1)),
                identities: vec![to_p2p(node(1))],
                relay_urls,
                direct_addrs,
            };
        let relay = || vec!["https://relay.example/".to_string()];
        let addr = || vec!["203.0.113.7:1234".parse().unwrap()];
        assert!(reachable(&record(addr(), Vec::new())));
        assert!(reachable(&record(Vec::new(), relay())));
        assert!(!reachable(&record(Vec::new(), Vec::new())));
    }

    /// `offer-template` asks the provider's yagna: the property is there
    /// with ExeUnit endpoints on, and not with them off, without an answer
    /// (bounded), or with the kill switch. It goes into the template after
    /// the runtime's, which cannot set it.
    #[cfg(unix)]
    #[serial_test::serial]
    async fn capability_in_the_offer_template() {
        use crate::exe_unit::ExeUnit;
        use crate::runtime::process::RuntimeProcess;
        use std::os::unix::fs::PermissionsExt;
        use ya_data_channel::exeunit::OFFER_PROPERTY;

        no_router();
        let report_url = "/local/test-endpoint/offer";
        provider(report_url, Answer::Is(config("auto", true)), Answer::Fails);
        let expected = (!cfg!(feature = "sgx")).then(|| vec![CALLS_VERSION]);
        assert_eq!(offer_versions().await, expected);
        std::env::set_var(KILL_SWITCH, "off");
        assert_eq!(offer_versions().await, None);
        std::env::remove_var(KILL_SWITCH);
        for net in [
            Answer::Is(config("auto", false)),
            Answer::Fails,
            Answer::Hangs,
        ] {
            provider(report_url, net, Answer::Fails);
            let asked = Instant::now();
            assert_eq!(offer_versions().await, None);
            assert!(asked.elapsed() < OFFER_CONFIG_WAIT + Duration::from_secs(1));
        }

        // A runtime whose template would claim the endpoint.
        let dir = tempdir::TempDir::new("offer-template").unwrap();
        let runtime = dir.path().join("runtime");
        let template = format!(
            r#"{{"properties":{{"golem.runtime.name":"fake","{OFFER_PROPERTY}":[9]}},"constraints":""}}"#
        );
        std::fs::write(&runtime, format!("#!/bin/sh\necho '{template}'\n")).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
        let property = |versions: Option<Vec<u16>>| {
            let template =
                ExeUnit::<RuntimeProcess>::offer_template(runtime.clone(), vec![], versions);
            let template = template.unwrap();
            assert_eq!(template.property("golem.runtime.name").unwrap(), "fake");
            template.property(OFFER_PROPERTY).cloned()
        };
        assert_eq!(
            property(Some(vec![CALLS_VERSION])),
            Some(serde_json::json!([2]))
        );
        assert_eq!(property(None), None);
    }

    /// What the setup does in each case, and how long `Initialized` waits
    /// for it: never past the deadline, and at once when the provider's
    /// yagna says no or does not know the calls.
    #[serial_test::serial]
    async fn setup_outcomes() {
        no_router();
        let auto = || Answer::Is(config("auto", true));
        let quick = Duration::from_secs(1);

        provider("/local/test-endpoint/ok", auto(), Answer::Is(registered()));
        let (registration, waited) = prepared("/local/test-endpoint/ok", Duration::ZERO).await;
        assert_eq!(registration.as_deref(), Some("r1"));
        eprintln!("endpoint set up, prepare waited {waited:?}");
        assert!(waited < DEADLINE);
        // The runtime took longer than the setup: nothing to wait for.
        let (registration, waited) = prepared("/local/test-endpoint/ok", DEADLINE).await;
        assert_eq!(registration, None);
        assert!(waited < quick, "{:?}", waited);

        // Switched off for this ExeUnit.
        std::env::set_var(KILL_SWITCH, "off");
        let (registration, waited) = prepared("/local/test-endpoint/ok", Duration::ZERO).await;
        std::env::remove_var(KILL_SWITCH);
        assert_eq!((registration, waited), (None, Duration::ZERO));

        // The provider's yagna: off, failing, relay-only without a relay,
        // an older one that does not know the calls; each at once.
        let cases = vec![
            (Answer::Is(config("auto", false)), Answer::Is(registered())),
            (Answer::Fails, Answer::Is(registered())),
            (
                Answer::Is(config("relay-only", true)),
                Answer::Is(registered()),
            ),
            (
                auto(),
                Answer::Is(RegisterEndpointResult::Unavailable {
                    reason: "no".into(),
                }),
            ),
            (auto(), Answer::Fails),
        ];
        for (i, (net, register)) in cases.into_iter().enumerate() {
            let report_url = format!("/local/test-endpoint/case{i}");
            provider(&report_url, net, register);
            let (registration, waited) = prepared(&report_url, Duration::ZERO).await;
            assert_eq!(registration, None, "case {i}");
            assert!(waited < quick, "case {}: {:?}", i, waited);
        }
        // Nothing bound: the call goes to the bus router. A provider's
        // yagna is the router and refuses an unknown call at once; here is
        // no router, and the bus waits about a second for one after the
        // first attempt.
        let (registration, waited) = prepared("/local/test-endpoint/unbound", Duration::ZERO).await;
        assert_eq!(registration, None);
        assert!(waited < DEADLINE, "{:?}", waited);
        let _ = bus::unbind(net::local::BUS_ID).await;
        let (registration, waited) = prepared("/local/test-endpoint/ok", Duration::ZERO).await;
        assert_eq!(registration, None);
        assert!(waited < DEADLINE, "{:?}", waited);

        // No answer: bounded by the deadline, from the start of the
        // ExeUnit.
        let ago = DEADLINE - Duration::from_millis(500);
        let cases = vec![
            (Answer::Hangs, Answer::Is(registered())),
            (auto(), Answer::Hangs),
        ];
        for (i, (net, register)) in cases.into_iter().enumerate() {
            let report_url = format!("/local/test-endpoint/hangs{i}");
            provider(&report_url, net, register);
            let (registration, waited) = prepared(&report_url, ago).await;
            assert_eq!(registration, None, "case {i}");
            assert!(
                waited >= Duration::from_millis(400),
                "case {}: {:?}",
                i,
                waited
            );
            assert!(waited < quick, "case {}: {:?}", i, waited);
        }
    }

    /// Each renewed record goes to the provider's yagna once, and the
    /// closure after the last.
    #[actix_rt::test]
    async fn records_passed_on() {
        let report_url = "/local/test-endpoint/records";
        let got = Rc::new(RefCell::new(Vec::new()));
        let seen = got.clone();
        let _ = bus::bind(report_url, move |msg: UpdateEndpoint| {
            seen.borrow_mut().push(msg);
            async { Ok(()) }
        });
        let (tx, rx) = watch::channel(vec![1]);
        let registration = Registration {
            id: "r1".into(),
            record: vec![1],
            nat_opened: None,
        };
        let passing = tokio::task::spawn_local(pass_on(rx, report_url, "act", registration));
        tokio::task::yield_now().await;
        tx.send(vec![2]).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        // The same again: not passed on.
        tx.send(vec![2]).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send(vec![3]).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(tx);
        passing.await.unwrap();
        let got: Vec<_> = got.borrow().iter().map(|m| m.record.clone()).collect();
        assert_eq!(got, vec![Some(vec![2]), Some(vec![3]), None]);
    }

    /// A stand-in for the ExeUnit's handler of `StreamExecBatchResults`.
    /// It keeps the reply channel of a silent stream, to see when its
    /// caller left.
    struct Batches(Rc<RefCell<Option<futures::channel::mpsc::Sender<StreamItem>>>>);

    type StreamItem = Result<ya_client_model::activity::RuntimeEvent, RpcMessageError>;

    impl Actor for Batches {
        type Context = Context<Self>;
    }

    impl Handler<ya_service_bus::RpcStreamCall<activity::StreamExecBatchResults>> for Batches {
        type Result = ActorResponse<Self, Result<(), ya_service_bus::Error>>;

        fn handle(
            &mut self,
            msg: ya_service_bus::RpcStreamCall<activity::StreamExecBatchResults>,
            _: &mut Self::Context,
        ) -> Self::Result {
            use futures::SinkExt;
            let mut reply = msg.reply;
            match msg.body.batch_id.as_str() {
                "unknown" => ActorResponse::reply(Err(ya_service_bus::Error::GsbBadRequest(
                    "Unknown batch".into(),
                ))),
                "broken" => ActorResponse::r#async(
                    async move {
                        let broken = Err(RpcMessageError::Service("stream error".into()));
                        let _ = reply.send(broken).await;
                        Ok(())
                    }
                    .into_actor(self),
                ),
                _ => {
                    *self.0.borrow_mut() = Some(reply);
                    ActorResponse::reply(Ok(()))
                }
            }
        }
    }

    /// The bus of this yagna (no fork) on the endpoint's call path, which
    /// runs a call on the ExeUnit's local bus (`dispatch_local`), not
    /// through a raw stream handler: an error of the handler or of its
    /// stream reaches the requestor, and a requestor that leaves a silent
    /// stream frees its request at once and closes the handler's reply
    /// channel; the handler sees that when it next sends.
    #[actix_rt::test]
    async fn stream_calls_on_the_local_bus() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use ya_data_channel::exeunit::Outcome;

        let (r, p) = (to_p2p(node(1)), to_p2p(node(2)));
        let silent = Rc::new(RefCell::new(None));
        let batches = Batches(silent.clone()).start();
        let _ = ya_service_bus::actix_rpc::binds::<activity::StreamExecBatchResults>(
            &activity::exeunit::bus_id("act"),
            batches.recipient(),
        );
        let scope = CallScope {
            requestor: r,
            provider: p,
            activity_id: "act".into(),
        };
        let (server, calls) = CallServer::new(scope, Limits::default());
        tokio::task::spawn_local(dispatch_local(calls));
        let request = |batch_id: &str| {
            let body = ya_service_bus::serialization::to_vec(&activity::StreamExecBatchResults {
                activity_id: "act".into(),
                batch_id: batch_id.into(),
            })
            .unwrap();
            gsb::encode_request(
                r,
                format!("/net/{p}/exeunit/act/StreamExecBatchResults"),
                "1".into(),
                body,
                false,
            )
            .unwrap()
        };
        let run = |batch_id: &str, gone: tokio::sync::oneshot::Receiver<()>| {
            let server = server.clone();
            let frame = request(batch_id);
            async move {
                let (mut client, server_side) = tokio::io::duplex(1 << 16);
                client.write_all(&frame).await.unwrap();
                let (mut recv, mut send) = tokio::io::split(server_side);
                let gone = async {
                    let _ = gone.await;
                };
                let outcome = server.serve_call_until(r, &mut recv, &mut send, gone).await;
                drop((recv, send));
                let mut buf = Vec::new();
                let _ = client.read_to_end(&mut buf).await;
                let mut replies = Vec::new();
                let mut at = 0;
                while let Ok(Some(GsbMessage::CallReply(reply))) = gsb::decode_message(&buf[at..]) {
                    at += 4 + u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
                        as usize;
                    replies.push(gsb::reply_item(reply));
                }
                (outcome, replies)
            }
        };

        // The handler's error: the call's only reply.
        let (_stay, gone) = tokio::sync::oneshot::channel();
        let (outcome, replies) = run("unknown", gone).await;
        assert_eq!(outcome, Outcome::Answered);
        match &replies[..] {
            [(Err(e), true)] => assert!(e.to_string().contains("Unknown batch"), "{}", e),
            _ => panic!("{} replies", replies.len()),
        }

        // An error of the stream: an item, then the end.
        let (_stay, gone) = tokio::sync::oneshot::channel();
        let (outcome, replies) = run("broken", gone).await;
        assert_eq!(outcome, Outcome::Answered);
        let item: StreamItem = match &replies[..] {
            [(Ok(ResponseChunk::Part(item)), false), (Ok(ResponseChunk::Full(end)), true)]
                if end.is_empty() =>
            {
                ya_service_bus::serialization::from_slice(item).unwrap()
            }
            _ => panic!("{} replies", replies.len()),
        };
        assert!(matches!(item, Err(RpcMessageError::Service(_))));

        // A silent stream whose caller leaves.
        let (leave, gone) = tokio::sync::oneshot::channel();
        let call = tokio::task::spawn_local(run("silent", gone));
        while silent.borrow().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!silent.borrow().as_ref().unwrap().is_closed());
        leave.send(()).unwrap();
        let (outcome, replies) = call.await.unwrap();
        assert_eq!(outcome, Outcome::Broken);
        assert!(replies.is_empty());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(silent.borrow().as_ref().unwrap().is_closed());
    }

    fn agreement(provider: NodeId, requestor: NodeId) -> Agreement {
        serde_json::from_value(serde_json::json!({
            "agreementId": "agreement",
            "demand": {
                "properties": {},
                "constraints": "",
                "demandId": "d",
                "requestorId": requestor,
                "expiration": "2026-01-01T00:00:00Z",
                "timestamp": "2026-01-01T00:00:00Z"
            },
            "offer": {
                "properties": {},
                "constraints": "",
                "offerId": "o",
                "providerId": provider,
                "expiration": "2026-01-01T00:00:00Z",
                "timestamp": "2026-01-01T00:00:00Z"
            },
            "validTo": "2026-01-01T00:00:00Z",
            "state": AgreementState::Approved,
            "timestamp": "2026-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    struct ActivityContext {
        db: ya_persistence::executor::DbExecutor,
        tracker: ya_activity::TrackerRef,
    }

    impl
        ya_service_api_interfaces::Provider<
            ya_activity::service::Activity,
            ya_persistence::executor::DbExecutor,
        > for ActivityContext
    {
        fn component(&self) -> ya_persistence::executor::DbExecutor {
            self.db.clone()
        }
    }

    impl
        ya_service_api_interfaces::Provider<ya_activity::service::Activity, ya_activity::TrackerRef>
        for ActivityContext
    {
        fn component(&self) -> ya_activity::TrackerRef {
            self.tracker.clone()
        }
    }

    /// One call of the requestor `r` on the ExeUnit's endpoint `e`, as the
    /// requestor's yagna sends it; returns the replies.
    async fn call(
        ep: &Endpoint,
        e: ya_data_channel::NodeId,
        address: String,
        body: Vec<u8>,
    ) -> Vec<(gsb::Reply, bool)> {
        let (mut send, mut recv) = ep.open_bi(e).await.unwrap();
        let frame = gsb::encode_request(ep.node_id(), address, "1".into(), body, false).unwrap();
        send.write_all(&frame).await.unwrap();
        send.finish().unwrap();
        let buf = recv.read_to_end(1 << 20).await.unwrap();
        let mut replies = Vec::new();
        let mut at = 0;
        while let Ok(Some(GsbMessage::CallReply(reply))) = gsb::decode_message(&buf[at..]) {
            at += 4 + u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]) as usize;
            replies.push(gsb::reply_item(reply));
        }
        replies
    }

    /// The ExeUnit's endpoint with the provider's real activity service
    /// and the net's answer without a relay: the requestor's record of
    /// `Create` reaches it at the registration (it opens no NAT, behind none
    /// here); registered before `Initialized`, offered in the `Create`
    /// answer, dialed by a requestor from the offer's record alone (no
    /// discovery), its call answered on the ExeUnit's local bus; the
    /// current offer for the requestor, until the activity ends.
    #[serial_test::serial]
    async fn link_with_the_provider() {
        no_router();
        // Identities: the requestor `r` (also its golem-p2p endpoint), and
        // the provider `p`, whose identity service signs here.
        let signer = InMemorySigner::new();
        let r_p2p = signer.generate();
        let p_p2p = signer.generate();
        let (r, p) = (
            NodeId::from(*r_p2p.as_bytes()),
            NodeId::from(*p_p2p.as_bytes()),
        );
        let approved = agreement(p, r);
        let _ = bus::bind(market::local::BUS_ID, move |_: market::GetAgreement| {
            let agreement = approved.clone();
            async move { Ok(agreement) }
        });
        let key = signer.clone();
        let _ = bus::bind(identity::BUS_ID, move |msg: identity::Sign| {
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&msg.payload);
            let signature = key.sign_blocking(to_p2p(msg.node_id), &digest).unwrap();
            async move { Ok(signature.as_bytes().to_vec()) }
        });
        ya_net::exeunit_endpoint::bind(&ya_net::exeunit_endpoint::Settings {
            exeunit_endpoint_addresses: ya_net::exeunit_endpoint::Addresses::All,
            ..Default::default()
        });
        let db = ya_persistence::executor::DbExecutor::in_memory(&format!(
            "exe-unit-endpoint-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ))
        .unwrap();
        let mut tracker = ya_activity::TrackerRef::create();
        let (_, mut events) = tracker.subscribe().await.unwrap();
        ya_activity::service::Activity::gsb(&ActivityContext { db, tracker })
            .await
            .unwrap();

        // The requestor creates the activity, with the record of its
        // endpoint; the provider starts the ExeUnit for it.
        let requestor = Endpoint::builder(signer.clone(), Identities::new(r_p2p))
            .bind()
            .await
            .unwrap();
        let create = tokio::task::spawn_local(bus::service(activity::BUS_ID).send_as(
            r,
            activity::Create {
                provider_id: p,
                agreement_id: "agreement".into(),
                timeout: Some(30.0),
                requestor_pub_key: None,
                requestor_record: requestor.local_record().to_bytes().to_vec(),
            },
        ));
        let activity_id = loop {
            let event = serde_json::to_value(events.recv().await.unwrap()).unwrap();
            if let Some(id) = event["activities"][0]["id"].as_str() {
                break id.to_string();
            }
        };
        let started = Instant::now();
        let endpoint = ExeUnitEndpoint::start(
            Some(activity_id.clone()),
            Some(activity::local::BUS_ID.into()),
            Some(r),
            Some(p),
            started,
        )
        .unwrap();
        endpoint.prepare().await;
        eprintln!(
            "endpoint registered {:?} after the start",
            started.elapsed()
        );
        let registration = endpoint.take_registration();
        assert!(registration.is_some());
        let nat_opened = endpoint.registered.borrow().as_ref().unwrap().nat_opened;
        assert_eq!(nat_opened, Some(0));
        bus::service(activity::local::BUS_ID)
            .send(SetActivityState {
                endpoint_registration: registration,
                ..SetActivityState::new(
                    activity_id.clone(),
                    ActivityState::from(StatePair(State::Initialized, None)),
                    None,
                )
            })
            .await
            .unwrap()
            .unwrap();
        endpoint.initialized();

        let created = create.await.unwrap().unwrap().unwrap();
        assert_eq!(created.activity_id(), activity_id);
        let offer = created.endpoint().unwrap().clone();
        let voucher = SignedVoucher::verify(&offer.voucher, SystemTime::now()).unwrap();
        assert_eq!(
            (voucher.principal(), voucher.counterparty()),
            (p_p2p, r_p2p)
        );
        assert_eq!(voucher.activity_id, activity_id);
        let record = VerifiedRecord::verify(&offer.record).unwrap();
        assert_eq!(record.identities(), [voucher.subject()]);
        assert!(record.relay_urls().is_empty());

        // The ExeUnit answers on its local bus.
        let _ = bus::bind(
            &activity::exeunit::bus_id(&activity_id),
            move |msg: activity::GetRunningCommand| async move {
                assert_eq!(msg.timeout, Some(1.0));
                Ok(Vec::new())
            },
        );
        requestor.record_store().insert(&record);
        let body = ya_service_bus::serialization::to_vec(&activity::GetRunningCommand {
            activity_id: activity_id.clone(),
            timeout: Some(1.0),
        })
        .unwrap();
        let replies = call(
            &requestor,
            voucher.subject(),
            format!("/net/{p}/exeunit/{activity_id}/GetRunningCommand"),
            body,
        )
        .await;
        let answer = match &replies[..] {
            [(Ok(ResponseChunk::Full(answer)), true)] => answer.clone(),
            _ => panic!("{} replies", replies.len()),
        };
        let answer: Result<Vec<ya_client_model::activity::ExeScriptCommandState>, RpcMessageError> =
            ya_service_bus::serialization::from_slice(&answer).unwrap();
        assert!(answer.unwrap().is_empty());
        let served = endpoint.stats.borrow().as_ref().unwrap().clone();
        assert_eq!(
            served.dispatched.load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        // The current offer, for the requestor only.
        let ask = |caller: NodeId| {
            bus::service(activity::BUS_ID).send_as(
                caller,
                activity::GetEndpoint {
                    activity_id: activity_id.clone(),
                },
            )
        };
        let current = ask(r).await.unwrap().unwrap().unwrap();
        assert_eq!(current.record, offer.record);
        let renewed = SignedVoucher::verify(&current.voucher, SystemTime::now()).unwrap();
        assert_eq!(renewed.subject(), voucher.subject());
        assert_ne!(renewed.nonce, voucher.nonce);
        assert!(matches!(
            ask(p).await.unwrap(),
            Err(RpcMessageError::Forbidden(_))
        ));

        // Ended: no offer, and the endpoint closes.
        bus::service(activity::local::BUS_ID)
            .send(SetActivityState::new(
                activity_id.clone(),
                ActivityState::from(StatePair(State::Terminated, None)),
                None,
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ask(r).await.unwrap().unwrap(), None);
        endpoint.close().await;
        requestor.close().await;
    }
}
