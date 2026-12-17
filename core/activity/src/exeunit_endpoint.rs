//! ExeUnit endpoints (`ya_data_channel::exeunit`): the requestor sends the
//! allowlisted calls of an activity straight to its ExeUnit.
//!
//! Provider side, `/local/activity/RegisterEndpoint`: before it reports
//! `Initialized`, an ExeUnit registers its endpoint; the provider identity
//! vouches for it and keeps the offer. The offer goes into the `Create`
//! answer only if the `Initialized` report repeats the registration ID;
//! otherwise it is dropped (the ExeUnit gave up on its endpoint).
//!
//! Requestor side: the endpoint of a `Create` answer is checked as a stage
//! 1 offer is and admitted for calls, and net dials it. Destroy revokes it.
//! Nothing here fails an activity: without the endpoint, calls take the
//! provider's yagna.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

use ya_client_model::activity::State;
use ya_client_model::market::agreement::State as AgreementState;
use ya_client_model::market::{Agreement, Role};
use ya_core_model::activity::local::{RegisterEndpoint, RegisterEndpointResult};
use ya_core_model::activity::{self, DataChannelOffer, RpcMessageError};
use ya_core_model::net::local::{
    AdmitDataPeer, GetDataChannelConfig, GetPeerRecord, RevokeDataPeers,
};
use ya_core_model::{identity, net};
use ya_data_channel::exeunit::CALLS_VERSION;
use ya_data_channel::golem_p2p::VerifiedRecord;
use ya_data_channel::voucher::{Voucher, VOUCHER_LIFETIME};
use ya_persistence::executor::DbExecutor;
use ya_service_bus::typed::ServiceBinder;
use ya_service_bus::{typed as bus, RpcEndpoint};

use crate::common::{get_agreement, get_agreement_id, get_persisted_state, RpcMessageResult};
use crate::data_channel::{check_context, check_voucher, from_p2p, sign_voucher, to_p2p, unix};

/// Offers kept at once; registrations beyond are refused.
const MAX_OFFERS: usize = 4096;
/// An offer not taken by then is dropped; the voucher has expired.
const OFFER_TTL: Duration = VOUCHER_LIFETIME;
/// Asked for; the admission ends with the destroy or idleness.
const ADMISSION: Duration = Duration::from_secs(365 * 24 * 3600);
/// Each local call while admitting; creation does not wait longer.
const LOCAL_CALL: Duration = Duration::from_secs(2);
/// Activities whose endpoint we admitted, for the revoke on destroy.
const MAX_ADMITTED: usize = 4096;

static OFFERS: LazyLock<Offers> = LazyLock::new(Offers::default);
static ADMITTED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);

pub fn bind_gsb(db: &DbExecutor) {
    ServiceBinder::new(activity::local::BUS_ID, db, ()).bind(register_endpoint_gsb);
}

/// What `GetDataChannelConfig` of the local net says about ExeUnit
/// endpoints (`YA_EXEUNIT_ENDPOINT`).
async fn enabled() -> Result<bool, String> {
    let config = bus::service(net::local::BUS_ID).send(GetDataChannelConfig {});
    match tokio::time::timeout(LOCAL_CALL, config).await {
        Ok(Ok(Ok(config))) => Ok(config.exeunit_endpoint),
        Ok(Ok(Err(e))) => Err(e.to_string()),
        // Another net backend.
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("net did not answer".into()),
    }
}

enum Slot {
    /// Being vouched for.
    Pending,
    Offered {
        id: String,
        offer: DataChannelOffer,
    },
    /// `Initialized` repeated the ID: the `Create` answer takes it.
    Confirmed(DataChannelOffer),
    /// Refused, dropped or taken: no second registration.
    Spent,
}

struct Entry {
    slot: Slot,
    since: Instant,
}

/// The provider's offers, by activity.
#[derive(Default)]
pub(crate) struct Offers(Mutex<HashMap<String, Entry>>);

impl Offers {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The first registration of an activity; `false` for any later one.
    fn reserve(&self, activity_id: &str, now: Instant) -> bool {
        let mut map = self.lock();
        if map.contains_key(activity_id) {
            return false;
        }
        if map.len() >= MAX_OFFERS {
            map.retain(|_, e| now.duration_since(e.since) < OFFER_TTL);
            if map.len() >= MAX_OFFERS {
                return false;
            }
        }
        map.insert(
            activity_id.to_string(),
            Entry {
                slot: Slot::Pending,
                since: now,
            },
        );
        true
    }

    fn offer(&self, activity_id: &str, id: String, offer: DataChannelOffer) {
        if let Some(e) = self.lock().get_mut(activity_id) {
            if matches!(e.slot, Slot::Pending) {
                e.slot = Slot::Offered { id, offer };
            }
        }
    }

    fn spend(&self, activity_id: &str) {
        if let Some(e) = self.lock().get_mut(activity_id) {
            e.slot = Slot::Spent;
        }
    }

    /// A state reported by the ExeUnit, before it is stored.
    pub(crate) fn on_state(&self, activity_id: &str, state: State, registration: Option<&str>) {
        let mut map = self.lock();
        match state {
            State::Initialized => {
                let Some(e) = map.get_mut(activity_id) else {
                    return;
                };
                e.slot = match std::mem::replace(&mut e.slot, Slot::Spent) {
                    Slot::Offered { id, offer } if Some(id.as_str()) == registration => {
                        Slot::Confirmed(offer)
                    }
                    Slot::Confirmed(offer) => Slot::Confirmed(offer),
                    _ => Slot::Spent,
                };
            }
            State::Terminated => {
                map.remove(activity_id);
            }
            _ => {}
        }
    }

    /// The confirmed offer for the `Create` answer, once.
    pub(crate) fn take(&self, activity_id: &str, now: Instant) -> Option<DataChannelOffer> {
        match self.lock().remove(activity_id) {
            Some(Entry {
                slot: Slot::Confirmed(offer),
                since,
            }) if now.duration_since(since) < OFFER_TTL => Some(offer),
            _ => None,
        }
    }
}

/// Provider: the state an ExeUnit reports, before it is stored (so that
/// `Create`, which waits for `Initialized`, finds the offer confirmed).
pub(crate) fn on_state(activity_id: &str, state: State, registration: Option<&str>) {
    OFFERS.on_state(activity_id, state, registration)
}

/// Provider: the endpoint for the `Create` answer, if one was confirmed.
pub(crate) fn take_offer(activity_id: &str) -> Option<DataChannelOffer> {
    OFFERS.take(activity_id, Instant::now())
}

fn unavailable(reason: impl Into<String>) -> RegisterEndpointResult {
    RegisterEndpointResult::Unavailable {
        reason: reason.into(),
    }
}

/// Why a registration in this state is refused, if it is.
fn refusal(versions: &[u16], state: State) -> Result<(), String> {
    if !versions.contains(&CALLS_VERSION) {
        return Err("no common protocol version".into());
    }
    if state != State::New {
        return Err(format!("activity is {state:?}, not New"));
    }
    Ok(())
}

/// `E`, its endpoint ID and instance, from the ExeUnit's record, which must
/// list `E` alone.
fn record_subject(record: &[u8]) -> Result<(ya_data_channel::NodeId, [u8; 32], [u8; 16]), String> {
    let record = VerifiedRecord::verify(record).map_err(|e| format!("ExeUnit record: {e}"))?;
    match record.identities() {
        [e] => Ok((*e, *record.endpoint_id().as_bytes(), record.instance_id())),
        ids => Err(format!(
            "ExeUnit record lists {} identities, not one",
            ids.len()
        )),
    }
}

/// The voucher of the provider `P` of `agreement` for the ExeUnit's
/// endpoint.
fn endpoint_voucher(
    agreement: &Agreement,
    activity_id: &str,
    record: &[u8],
    now: SystemTime,
) -> Result<Voucher, String> {
    if agreement.state != AgreementState::Approved {
        return Err("agreement not approved".into());
    }
    let (e, endpoint, instance) = record_subject(record)?;
    Ok(Voucher::exe_unit(
        to_p2p(*agreement.provider_id()),
        to_p2p(*agreement.requestor_id()),
        &agreement.agreement_id,
        activity_id,
        e,
        endpoint,
        instance,
        now,
    ))
}

fn registration_id() -> String {
    use rand::Rng;
    hex::encode(rand::thread_rng().gen::<[u8; 16]>())
}

/// Called by an ExeUnit of this provider. Authorized like `SetState`: by
/// knowing the activity ID.
async fn register_endpoint_gsb(
    db: DbExecutor,
    _caller: String,
    msg: RegisterEndpoint,
) -> RpcMessageResult<RegisterEndpoint> {
    let activity_id = msg.activity_id.clone();
    let result = register_endpoint(&db, &OFFERS, msg).await;
    match &result {
        Ok(RegisterEndpointResult::Registered { .. }) => {
            log::info!("ExeUnit endpoint of activity {activity_id} registered")
        }
        Ok(RegisterEndpointResult::Unavailable { reason }) => {
            log::info!("ExeUnit endpoint of activity {activity_id} refused: {reason}")
        }
        Err(e) => log::debug!("ExeUnit endpoint of activity {activity_id}: {e}"),
    }
    result
}

async fn register_endpoint(
    db: &DbExecutor,
    offers: &Offers,
    msg: RegisterEndpoint,
) -> Result<RegisterEndpointResult, RpcMessageError> {
    match enabled().await {
        Ok(true) => {}
        Ok(false) => return Ok(unavailable("ExeUnit endpoints disabled")),
        Err(e) => return Ok(unavailable(format!("no ExeUnit endpoints: {e}"))),
    }
    let not_found = |_| RpcMessageError::NotFound(format!("activity {}", msg.activity_id));
    let state = get_persisted_state(db, &msg.activity_id)
        .await
        .map_err(not_found)?;
    if let Err(reason) = refusal(&msg.versions, state.state.0) {
        return Ok(unavailable(reason));
    }
    if !offers.reserve(&msg.activity_id, Instant::now()) {
        return Ok(unavailable("endpoint already registered"));
    }
    match vouch(db, &msg).await {
        Ok((offer, requestor_record)) => {
            let id = registration_id();
            offers.offer(&msg.activity_id, id.clone(), offer);
            Ok(RegisterEndpointResult::Registered {
                registration_id: id,
                requestor_record,
            })
        }
        Err(reason) => {
            offers.spend(&msg.activity_id);
            Ok(unavailable(reason))
        }
    }
}

/// The signed offer, and the requestor's record if our net has it.
async fn vouch(
    db: &DbExecutor,
    msg: &RegisterEndpoint,
) -> Result<(DataChannelOffer, Vec<u8>), String> {
    let agreement_id = get_agreement_id(db, &msg.activity_id)
        .await
        .map_err(|e| e.to_string())?;
    let agreement = get_agreement(&agreement_id, Role::Provider)
        .await
        .map_err(|e| e.to_string())?;
    let voucher = endpoint_voucher(&agreement, &msg.activity_id, &msg.record, SystemTime::now())?;
    let voucher = sign_voucher(&voucher, *agreement.provider_id()).await?;

    let r = *agreement.requestor_id();
    let record = bus::service(net::local::BUS_ID).send(GetPeerRecord { node: r });
    let requestor_record = match tokio::time::timeout(LOCAL_CALL, record).await {
        Ok(Ok(Ok(Some(record)))) => record.0,
        // The ExeUnit then opens no NAT; a direct dial may still work.
        _ => Vec::new(),
    };
    let offer = DataChannelOffer {
        voucher,
        record: msg.record.clone(),
        versions: vec![CALLS_VERSION],
    };
    Ok((offer, requestor_record))
}

/// Requestor: admits the ExeUnit endpoint of a `Create` answer; net then
/// dials it. Logs and gives up on any failure.
pub(crate) async fn admit(
    db: &DbExecutor,
    agreement: &Agreement,
    activity_id: &str,
    offer: &DataChannelOffer,
) {
    match admit_checked(db, agreement, activity_id, offer).await {
        Ok(()) => {
            let mut admitted = ADMITTED.lock().unwrap_or_else(|e| e.into_inner());
            if admitted.len() < MAX_ADMITTED {
                admitted.insert(activity_id.to_string());
            }
            log::info!("ExeUnit endpoint of activity {activity_id} admitted");
        }
        Err(e) => log::info!(
            "ExeUnit endpoint of activity {activity_id} not used: {e}; calls go to the provider"
        ),
    }
}

async fn admit_checked(
    db: &DbExecutor,
    agreement: &Agreement,
    activity_id: &str,
    offer: &DataChannelOffer,
) -> Result<(), String> {
    if !enabled().await? {
        return Err("ExeUnit endpoints disabled".into());
    }
    if !offer.versions.contains(&CALLS_VERSION) {
        return Err("no common protocol version".into());
    }
    let provider = agreement.provider_id().to_string();
    let voucher =
        check_voucher(&offer.voucher, &provider, SystemTime::now()).map_err(|e| e.to_string())?;
    if voucher.activity_id != activity_id {
        return Err(format!("voucher of activity {}", voucher.activity_id));
    }
    let identities = bus::service(identity::BUS_ID).send(identity::List::default());
    let identities = match tokio::time::timeout(LOCAL_CALL, identities).await {
        Ok(Ok(Ok(ids))) => ids,
        Ok(Ok(Err(e))) => return Err(e.to_string()),
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("identity service did not answer".into()),
    };
    let activity_agreement_id = get_agreement_id(db, activity_id)
        .await
        .map_err(|e| e.to_string())?;
    // `Create` answered only after `Initialized`.
    check_context(
        &voucher,
        &identities,
        agreement,
        &activity_agreement_id,
        State::Initialized,
    )
    .map_err(|e| e.to_string())?;

    let admit = bus::service(net::local::BUS_ID).send(AdmitDataPeer {
        activity_id: activity_id.to_string(),
        requestor_id: from_p2p(voucher.counterparty()),
        provider_id: from_p2p(voucher.principal()),
        subject: from_p2p(voucher.subject()),
        subject_endpoint: voucher.subject_endpoint,
        subject_instance: voucher.subject_instance,
        record: offer.record.clone(),
        until: unix(SystemTime::now() + ADMISSION),
        dial: true,
        versions: vec![CALLS_VERSION],
    });
    match tokio::time::timeout(LOCAL_CALL, admit).await {
        Ok(Ok(Ok(_))) => Ok(()),
        Ok(Ok(Err(e))) => Err(format!("admission: {e}")),
        Ok(Err(e)) => Err(format!("admission: {e}")),
        Err(_) => Err("net did not answer".into()),
    }
}

/// Requestor: the activity was destroyed (or its destroy failed); net
/// drops the endpoint and stops dialing it.
pub(crate) async fn revoke(activity_id: &str) {
    let admitted = ADMITTED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(activity_id);
    if !admitted {
        return;
    }
    let revoke = bus::service(net::local::BUS_ID).send(RevokeDataPeers {
        activity_id: activity_id.to_string(),
    });
    match tokio::time::timeout(LOCAL_CALL, revoke).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => log::debug!("ExeUnit endpoint of activity {activity_id}: revoke: {e}"),
        Ok(Err(e)) => log::debug!("ExeUnit endpoint of activity {activity_id}: revoke: {e}"),
        Err(_) => log::debug!("ExeUnit endpoint of activity {activity_id}: revoke timed out"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use ya_client_model::NodeId;
    use ya_data_channel::golem_p2p::{Endpoint, Identities, InMemorySigner, TransportMode};

    fn offer(n: u8) -> DataChannelOffer {
        DataChannelOffer {
            voucher: vec![n],
            record: vec![n],
            versions: vec![CALLS_VERSION],
        }
    }

    #[test]
    fn refusals() {
        assert!(refusal(&[CALLS_VERSION], State::New).is_ok());
        assert!(refusal(&[1, CALLS_VERSION], State::New).is_ok());
        // No common version, or not before `Initialized`.
        assert!(refusal(&[1], State::New).is_err());
        assert!(refusal(&[], State::New).is_err());
        for state in [
            State::Initialized,
            State::Deployed,
            State::Ready,
            State::Unresponsive,
            State::Terminated,
        ] {
            assert!(refusal(&[CALLS_VERSION], state).is_err(), "{:?}", state);
        }
    }

    #[test]
    fn offer_confirmed_by_its_registration() {
        let o = Offers::default();
        let now = Instant::now();
        assert!(o.reserve("a", now));
        // Once per activity, also while the first is vouched for.
        assert!(!o.reserve("a", now));
        o.offer("a", "id1".into(), offer(1));
        // Not before `Initialized`.
        o.on_state("a", State::New, None);
        o.on_state("a", State::Initialized, Some("id1"));
        assert_eq!(o.take("a", now), Some(offer(1)));
        // Taken once; no second registration after that either, as the
        // activity is no longer `New`.
        assert_eq!(o.take("a", now), None);
    }

    #[test]
    fn offer_dropped_without_its_registration() {
        let now = Instant::now();
        for registration in [None, Some("other")] {
            let o = Offers::default();
            assert!(o.reserve("a", now));
            o.offer("a", "id1".into(), offer(1));
            o.on_state("a", State::Initialized, registration);
            // A later report with the ID does not bring it back.
            o.on_state("a", State::Initialized, Some("id1"));
            assert_eq!(o.take("a", now), None);
        }
        // Still being vouched for when `Initialized` came.
        let o = Offers::default();
        assert!(o.reserve("a", now));
        o.on_state("a", State::Initialized, Some("id1"));
        o.offer("a", "id1".into(), offer(1));
        assert_eq!(o.take("a", now), None);
        // Refused: no second try.
        let o = Offers::default();
        assert!(o.reserve("a", now));
        o.spend("a");
        assert!(!o.reserve("a", now));
        assert_eq!(o.take("a", now), None);
        // Terminated before `Create` answered.
        let o = Offers::default();
        assert!(o.reserve("a", now));
        o.offer("a", "id1".into(), offer(1));
        o.on_state("a", State::Terminated, None);
        assert_eq!(o.take("a", now), None);
        // Too old: the voucher has expired.
        let o = Offers::default();
        assert!(o.reserve("a", now));
        o.offer("a", "id1".into(), offer(1));
        o.on_state("a", State::Initialized, Some("id1"));
        assert_eq!(o.take("a", now + OFFER_TTL), None);
    }

    #[test]
    fn offers_are_bounded() {
        let o = Offers::default();
        let now = Instant::now();
        for i in 0..MAX_OFFERS {
            assert!(o.reserve(&i.to_string(), now));
        }
        assert!(!o.reserve("x", now));
        // Old entries make room.
        assert!(o.reserve("x", now + OFFER_TTL));
    }

    /// The handler's refusals before it vouches: switch off, unknown
    /// activity, no common version, a second registration, not `New`.
    #[actix_rt::test]
    async fn register_endpoint_refusals() {
        use crate::common::set_persisted_state;
        use crate::dao::ActivityDao;
        use std::sync::atomic::{AtomicBool, Ordering};
        use ya_client_model::activity::{ActivityState, StatePair};
        use ya_core_model::net::local::DataChannelConfig;

        let db =
            DbExecutor::in_memory(&format!("exeunit-endpoint-{}", uuid::Uuid::new_v4())).unwrap();
        db.apply_migration(crate::db::migrations::MIGRATIONS)
            .unwrap();
        let on = Arc::new(AtomicBool::new(false));
        let switch = on.clone();
        let _ = bus::bind(net::local::BUS_ID, move |_: GetDataChannelConfig| {
            let exeunit_endpoint = switch.load(Ordering::SeqCst);
            async move {
                Ok(DataChannelConfig {
                    enabled: false,
                    relay_urls: vec![],
                    relay_ca_pem: None,
                    transport: "auto".into(),
                    versions: vec![CALLS_VERSION],
                    exeunit_endpoint,
                })
            }
        });
        let offers = Offers::default();
        let register = |activity_id: &str, versions: Vec<u16>| {
            register_endpoint(
                &db,
                &offers,
                RegisterEndpoint {
                    activity_id: activity_id.into(),
                    record: vec![],
                    versions,
                },
            )
        };
        let reason = |result: Result<RegisterEndpointResult, RpcMessageError>| match result {
            Ok(RegisterEndpointResult::Unavailable { reason }) => reason,
            Ok(RegisterEndpointResult::Registered { .. }) => panic!("registered"),
            Err(e) => panic!("{}", e),
        };
        let dao = db.as_dao::<ActivityDao>();
        dao.create_if_not_exists("a1", "agreement").await.unwrap();

        let refused = reason(register("a1", vec![CALLS_VERSION]).await);
        assert!(refused.contains("disabled"), "{}", refused);
        on.store(true, Ordering::SeqCst);
        assert!(matches!(
            register("unknown", vec![CALLS_VERSION]).await,
            Err(RpcMessageError::NotFound(_))
        ));
        let refused = reason(register("a1", vec![1]).await);
        assert!(refused.contains("version"), "{}", refused);
        // Refusals so far leave the first registration open.
        assert!(offers.reserve("a1", Instant::now()));
        let refused = reason(register("a1", vec![CALLS_VERSION]).await);
        assert!(refused.contains("already"), "{}", refused);

        dao.create_if_not_exists("a2", "agreement").await.unwrap();
        let initialized = ActivityState::from(StatePair(State::Initialized, None));
        set_persisted_state(&db, "a2", initialized).await.unwrap();
        let refused = reason(register("a2", vec![CALLS_VERSION]).await);
        assert!(refused.contains("not New"), "{}", refused);
        assert!(offers.reserve("a2", Instant::now()));
    }

    fn agreement(provider: NodeId, requestor: NodeId, state: AgreementState) -> Agreement {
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
            "state": state,
            "timestamp": "2026-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    async fn record_of(ids: Identities, signer: InMemorySigner) -> (Endpoint, Vec<u8>) {
        let ep = Endpoint::builder(signer, ids)
            .transport_mode(TransportMode::DirectOnly)
            .bind_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .bind()
            .await
            .unwrap();
        let record = ep.local_record().to_bytes().to_vec();
        (ep, record)
    }

    #[actix_rt::test]
    async fn voucher_fields() {
        let signer = InMemorySigner::new();
        let (e, other) = (signer.generate(), signer.generate());
        let (p, r) = (NodeId::from([1u8; 20]), NodeId::from([2u8; 20]));
        let (ep, record) = record_of(Identities::new(e), signer.clone()).await;
        let now = SystemTime::now();
        let a = agreement(p, r, AgreementState::Approved);
        let v = endpoint_voucher(&a, "activity", &record, now).unwrap();
        let local = ep.local_record();
        assert_eq!(
            (v.principal(), v.counterparty(), v.subject()),
            (to_p2p(p), to_p2p(r), e)
        );
        assert_eq!(v.agreement_id, "agreement");
        assert_eq!(v.activity_id, "activity");
        assert_eq!(v.subject_endpoint, *local.endpoint_id().as_bytes());
        assert_eq!(v.subject_instance, local.instance_id());
        assert_eq!(v.expires_at, unix(now + VOUCHER_LIFETIME));

        // Not for an agreement that is not approved, a broken record or
        // one with more than one identity.
        let pending = agreement(p, r, AgreementState::Pending);
        assert!(endpoint_voucher(&pending, "activity", &record, now).is_err());
        let mut broken = record.clone();
        broken[10] ^= 1;
        assert!(endpoint_voucher(&a, "activity", &broken, now).is_err());
        let (ep2, two) = record_of(Identities::with_aliases(e, [other]), signer).await;
        assert!(endpoint_voucher(&a, "activity", &two, now).is_err());
        ep.close().await;
        ep2.close().await;
    }
}
