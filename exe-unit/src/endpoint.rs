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
//! [`CONNECT_WITHIN`] of `Initialized`, and on shutdown.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use actix::prelude::*;
use futures::future::{LocalBoxFuture, Shared};
use futures::FutureExt;

use ya_client_model::NodeId;
use ya_core_model::activity::local::{RegisterEndpoint, RegisterEndpointResult};
use ya_core_model::net;
use ya_core_model::net::local::GetDataChannelConfig;
use ya_data_channel::client::{ClientConfig, DataEndpoint};
use ya_data_channel::exeunit::{
    dispatch_local, CallScope, CallServer, CallStats, Limits, CALLS_VERSION,
};
use ya_data_channel::golem_p2p::TransportMode;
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

fn to_p2p(id: NodeId) -> ya_data_channel::NodeId {
    ya_data_channel::NodeId::from_bytes(id.into_array())
}

type Slot = Rc<RefCell<Option<Rc<DataEndpoint>>>>;
type Stats = Rc<RefCell<Option<Arc<CallStats>>>>;

/// The endpoint, from its start to the `Initialized` report and after.
#[derive(Clone)]
pub struct ExeUnitEndpoint {
    /// The registration ID, or `None` if the setup failed or ran late.
    setup: Shared<LocalBoxFuture<'static, Option<String>>>,
    endpoint: Slot,
    /// For the `Initialized` report, once.
    registration: Rc<RefCell<Option<String>>>,
    /// Set once registered: the stage 1 data channel then stays off.
    registered: Rc<Cell<bool>>,
    /// The calls served, logged at shutdown.
    stats: Stats,
}

impl ExeUnitEndpoint {
    /// Starts the setup in the background. `None` if this ExeUnit runs
    /// without an activity or with the kill switch.
    pub fn start(
        activity_id: Option<String>,
        report_url: Option<String>,
        requestor: Option<NodeId>,
        provider: Option<NodeId>,
        started: Instant,
    ) -> Option<Self> {
        let (activity_id, report_url) = (activity_id?, report_url?);
        let (requestor, provider) = (requestor?, provider?);
        if std::env::var(KILL_SWITCH).is_ok_and(|v| v.eq_ignore_ascii_case("off")) {
            log::info!("ExeUnit endpoint disabled by {KILL_SWITCH}");
            return None;
        }
        let endpoint = Slot::default();
        let stats = Stats::default();
        let deadline = tokio::time::Instant::from_std(started + DEADLINE);
        let (slot, served) = (endpoint.clone(), stats.clone());
        let setup = async move {
            let setup = set_up(
                activity_id,
                report_url,
                requestor,
                provider,
                slot.clone(),
                served,
            );
            let reason = match tokio::time::timeout_at(deadline, setup).await {
                Ok(Ok(registration)) => {
                    log::info!("ExeUnit endpoint registered");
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
            registration: Default::default(),
            registered: Default::default(),
            stats,
        })
    }

    /// Waits for the setup, at most until its deadline. Called before the
    /// `Initialized` report.
    pub async fn prepare(&self) {
        let registration = self.setup.clone().await;
        self.registered.set(registration.is_some());
        *self.registration.borrow_mut() = registration;
    }

    /// The registration ID for the `Initialized` report.
    pub fn take_registration(&self) -> Option<String> {
        self.registration.borrow_mut().take()
    }

    pub fn registered(&self) -> Rc<Cell<bool>> {
        self.registered.clone()
    }

    /// `Initialized` was reported: the endpoint closes unless the
    /// requestor connects in time.
    pub fn initialized(&self) {
        if !self.registered.get() {
            return;
        }
        let Some(endpoint) = self.endpoint.borrow().clone() else {
            return;
        };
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
/// requestor. Returns the registration ID.
async fn set_up(
    activity_id: String,
    report_url: String,
    requestor: NodeId,
    provider: NodeId,
    slot: Slot,
    stats: Stats,
) -> Result<String, String> {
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
            peer: to_p2p(requestor),
        },
        server,
    )
    .map_err(|e| e.to_string())?;
    let endpoint = Rc::new(endpoint);
    *slot.borrow_mut() = Some(endpoint.clone());
    let record = endpoint.local_record().await.map_err(|e| e.to_string())?;

    let registered = bus::service(&report_url)
        .send(RegisterEndpoint {
            activity_id,
            record,
            versions: vec![CALLS_VERSION],
        })
        .await;
    let (registration, requestor_record) = match registered {
        Ok(Ok(RegisterEndpointResult::Registered {
            registration_id,
            requestor_record,
        })) => (registration_id, requestor_record),
        Ok(Ok(RegisterEndpointResult::Unavailable { reason })) => return Err(reason),
        Ok(Err(e)) => return Err(e.to_string()),
        // The provider's yagna does not know the call.
        Err(e) => return Err(e.to_string()),
    };
    if !requestor_record.is_empty() {
        match endpoint.open_nat_to(&requestor_record).await {
            Ok(0) => {}
            Ok(n) => log::debug!("ExeUnit endpoint: NAT opened toward {n} addresses"),
            // The requestor's dial may still get through.
            Err(e) => log::debug!("ExeUnit endpoint: NAT not opened: {e}"),
        }
    }
    Ok(registration)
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
