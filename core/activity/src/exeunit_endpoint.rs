//! ExeUnit endpoints (`ya_data_channel::exeunit`): the requestor sends the
//! allowlisted calls of an activity straight to its ExeUnit.
//!
//! Provider side, `/local/activity/RegisterEndpoint`: before it reports
//! `Initialized`, an ExeUnit registers its endpoint; the provider identity
//! vouches for it and keeps the offer. The offer goes into the `Create`
//! answer only if the `Initialized` report repeats the registration ID;
//! otherwise it is dropped (the ExeUnit gave up on its endpoint). The
//! requestor's record of the `Create` (if it sent one) is kept from before
//! the ExeUnit is started until it registers, and goes to it in the
//! answer: the ExeUnit opens its NAT toward it.
//!
//! While the endpoint runs, the ExeUnit passes each renewed record
//! (`/local/activity/UpdateEndpoint`); the provider keeps the latest until
//! the activity ends, and gives the agreement's requestor a current offer,
//! with a new voucher, when it asks (`/public/activity/GetActivityEndpoint`).
//! Nothing here fails an activity: without the endpoint, calls take the
//! provider's yagna.
//!
//! Requestor side: to a provider whose offer says its ExeUnits open their
//! NAT ([`OFFER_PROPERTY`]), `Create` carries the record of the endpoint
//! the link will dial from (`GetExeUnitLinkRecord`). The offer of a
//! `Create` answer goes to the net (`AdmitExeUnitEndpoint`), which checks
//! it and keeps a link to the ExeUnit for the allowlisted calls of the
//! activity; destroying the activity drops the link
//! (`RevokeExeUnitEndpoint`). Without a link the calls go through the
//! provider's yagna, as before.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

use ya_client_model::activity::State;
use ya_client_model::market::agreement::State as AgreementState;
use ya_client_model::market::{Agreement, Role};
use ya_client_model::NodeId;
use ya_core_model::activity::local::{RegisterEndpoint, RegisterEndpointResult, UpdateEndpoint};
use ya_core_model::activity::{self, DataChannelOffer, GetEndpoint, RpcMessageError};
use ya_core_model::net::local::{
    AdmitExeUnitEndpoint, GetDataChannelConfig, GetExeUnitLinkRecord, RevokeExeUnitEndpoint,
};
use ya_core_model::{identity, net};
use ya_data_channel::exeunit::{CALLS_VERSION, OFFER_PROPERTY};
use ya_data_channel::golem_p2p::VerifiedRecord;
use ya_data_channel::voucher::{SignedVoucher, Voucher, VOUCHER_LIFETIME};
use ya_persistence::executor::DbExecutor;
use ya_service_bus::typed::ServiceBinder;
use ya_service_bus::{typed as bus, RpcEndpoint};

use crate::common::{
    authorize_activity_initiator, get_agreement, get_agreement_id, get_persisted_state,
    RpcMessageResult,
};

/// Offers kept at once; registrations beyond are refused.
const MAX_OFFERS: usize = 4096;
/// An offer not taken by then is dropped; the voucher has expired.
const OFFER_TTL: Duration = VOUCHER_LIFETIME;
/// Each local call while registering; creation does not wait longer.
const LOCAL_CALL: Duration = Duration::from_secs(2);
/// Requestors' records kept at once for ExeUnits to come; more are not
/// kept.
const MAX_REQUESTOR_RECORDS: usize = 1024;
/// A requestor's record not taken by then is dropped: the ExeUnit
/// registers within seconds of its start.
const REQUESTOR_RECORD_TTL: Duration = Duration::from_secs(300);
/// The requestor's call for its record; the net waits up to 2 s for an
/// endpoint being bound.
const RECORD_CALL: Duration = Duration::from_secs(3);

static OFFERS: LazyLock<Offers> = LazyLock::new(Offers::default);
static REQUESTOR_RECORDS: LazyLock<RequestorRecords> = LazyLock::new(Default::default);

pub fn bind_gsb(db: &DbExecutor) {
    ServiceBinder::new(activity::local::BUS_ID, db, ())
        .bind(register_endpoint_gsb)
        .bind(update_endpoint_gsb);
    // Public, for the agreement's requestor.
    ServiceBinder::new(activity::BUS_ID, db, ()).bind(get_endpoint_gsb);
}

fn to_p2p(id: NodeId) -> ya_data_channel::NodeId {
    ya_data_channel::NodeId::from_bytes(id.into_array())
}

/// `voucher` signed by its principal `p` through the identity service.
async fn sign_voucher(voucher: &Voucher, p: NodeId) -> Result<Vec<u8>, String> {
    let payload = voucher.encode();
    let signature = bus::service(identity::BUS_ID)
        .send(identity::Sign {
            node_id: p,
            payload: Voucher::digest_of(&payload).to_vec(),
        })
        .await
        .map_err(|e| format!("signing the voucher: {e}"))?
        .map_err(|e| format!("signing the voucher: {e}"))?;
    Ok(SignedVoucher::assemble(payload, signature))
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

/// `E`, its endpoint ID and instance: what a voucher for the endpoint
/// covers. The same in every record of one endpoint.
type Subject = (ya_data_channel::NodeId, [u8; 32], [u8; 16]);

/// A registered endpoint.
#[derive(Clone)]
struct Registered {
    id: String,
    /// Signed at the registration, for the `Create` answer.
    voucher: Vec<u8>,
    subject: Subject,
    /// The latest record; `None` once the endpoint closed.
    record: Option<VerifiedRecord>,
}

enum Slot {
    /// Being vouched for.
    Pending,
    Offered(Registered),
    /// `Initialized` repeated the ID: the `Create` answer takes the offer
    /// once, and the requestor may ask for a current one until the
    /// activity ends.
    Confirmed {
        endpoint: Registered,
        taken: bool,
    },
    /// Refused or dropped: no second registration.
    Spent,
}

struct Entry {
    slot: Slot,
    since: Instant,
}

impl Entry {
    /// Whether the entry is still of use, for the bound of [`Offers`].
    fn live(&self, now: Instant, wall: SystemTime) -> bool {
        match &self.slot {
            Slot::Pending | Slot::Offered(_) => now.duration_since(self.since) < OFFER_TTL,
            Slot::Confirmed { endpoint, .. } => endpoint
                .record
                .as_ref()
                .is_some_and(|r| !r.is_expired_at(wall)),
            Slot::Spent => false,
        }
    }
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
            let wall = SystemTime::now();
            map.retain(|_, e| e.live(now, wall));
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

    fn offer(&self, activity_id: &str, endpoint: Registered) {
        if let Some(e) = self.lock().get_mut(activity_id) {
            if matches!(e.slot, Slot::Pending) {
                e.slot = Slot::Offered(endpoint);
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
                    Slot::Offered(endpoint) if Some(endpoint.id.as_str()) == registration => {
                        Slot::Confirmed {
                            endpoint,
                            taken: false,
                        }
                    }
                    confirmed @ Slot::Confirmed { .. } => confirmed,
                    _ => Slot::Spent,
                };
            }
            State::Terminated => {
                map.remove(activity_id);
            }
            _ => {}
        }
    }

    /// The confirmed offer for the `Create` answer, once, with the latest
    /// record. Any other entry is dropped.
    pub(crate) fn take(&self, activity_id: &str, now: Instant) -> Option<DataChannelOffer> {
        let mut map = self.lock();
        let e = map.get_mut(activity_id)?;
        let since = e.since;
        if let Slot::Confirmed { endpoint, taken } = &mut e.slot {
            if std::mem::replace(taken, true) {
                return None;
            }
            // Past it, the voucher has expired; the requestor may still ask
            // for a current offer.
            if now.duration_since(since) >= OFFER_TTL {
                return None;
            }
            let record = endpoint.record.as_ref()?;
            return Some(DataChannelOffer {
                voucher: endpoint.voucher.clone(),
                record: record.to_bytes().to_vec(),
                versions: vec![CALLS_VERSION],
            });
        }
        map.remove(activity_id);
        None
    }

    /// `Create` failed: the activity will not be used.
    pub(crate) fn forget(&self, activity_id: &str) {
        self.lock().remove(activity_id);
    }

    /// A renewed record of the registered endpoint, already verified, or
    /// `None` if the endpoint closed. An older record than the one kept is
    /// ignored.
    fn update(
        &self,
        activity_id: &str,
        registration_id: &str,
        record: Option<VerifiedRecord>,
    ) -> Result<(), String> {
        let mut map = self.lock();
        let endpoint = match map.get_mut(activity_id).map(|e| &mut e.slot) {
            Some(Slot::Offered(endpoint)) | Some(Slot::Confirmed { endpoint, .. })
                if endpoint.id == registration_id =>
            {
                endpoint
            }
            _ => return Err("no such registration".into()),
        };
        let Some(record) = record else {
            endpoint.record = None;
            return Ok(());
        };
        if record_subject(&record)? != endpoint.subject {
            return Err("the record of another endpoint".into());
        }
        match &endpoint.record {
            None => Err("the endpoint closed".into()),
            Some(current) if record.seq() <= current.seq() => Ok(()),
            Some(_) => {
                endpoint.record = Some(record);
                Ok(())
            }
        }
    }

    /// The confirmed endpoint and its latest record, unless it closed or
    /// the record expired.
    fn current(&self, activity_id: &str, wall: SystemTime) -> Option<(Subject, VerifiedRecord)> {
        match self.lock().get(activity_id).map(|e| &e.slot) {
            Some(Slot::Confirmed { endpoint, .. }) => endpoint
                .record
                .as_ref()
                .filter(|r| !r.is_expired_at(wall))
                .map(|r| (endpoint.subject, r.clone())),
            _ => None,
        }
    }
}

/// Requestors' records of `Create`, by activity, until the ExeUnit
/// registers.
#[derive(Default)]
struct RequestorRecords(Mutex<HashMap<String, (Vec<u8>, Instant)>>);

impl RequestorRecords {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, (Vec<u8>, Instant)>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keeps `record` for the activity; `false` if as many as allowed are
    /// kept and none is too old.
    fn keep(&self, activity_id: &str, record: Vec<u8>, now: Instant) -> bool {
        let mut map = self.lock();
        if map.len() >= MAX_REQUESTOR_RECORDS {
            map.retain(|_, (_, since)| now.duration_since(*since) < REQUESTOR_RECORD_TTL);
            if map.len() >= MAX_REQUESTOR_RECORDS {
                return false;
            }
        }
        map.insert(activity_id.to_string(), (record, now));
        true
    }

    /// The record for the ExeUnit's registration, once; none if too old.
    fn take(&self, activity_id: &str, now: Instant) -> Option<Vec<u8>> {
        let (record, since) = self.lock().remove(activity_id)?;
        (now.duration_since(since) < REQUESTOR_RECORD_TTL).then_some(record)
    }

    fn forget(&self, activity_id: &str) {
        self.lock().remove(activity_id);
    }
}

/// Why a requestor's record of `Create` is not of use, if it is not: it
/// must verify (which also bounds its size, `MAX_RECORD_SIZE`) and list
/// the agreement's requestor.
fn check_requestor_record(record: &[u8], requestor: NodeId) -> Result<(), String> {
    let record = VerifiedRecord::verify(record).map_err(|e| e.to_string())?;
    if !record.contains(&to_p2p(requestor)) {
        return Err(format!("it does not list the requestor {requestor}"));
    }
    Ok(())
}

/// Provider, in `Create` before the ExeUnit is started: keeps the
/// requestor's record for the ExeUnit's registration. One that is not of
/// use is ignored, with a log line; `Create` goes on as without it.
pub(crate) fn keep_requestor_record(activity_id: &str, agreement: &Agreement, record: Vec<u8>) {
    keep_record_in(&REQUESTOR_RECORDS, activity_id, agreement, record)
}

fn keep_record_in(
    records: &RequestorRecords,
    activity_id: &str,
    agreement: &Agreement,
    record: Vec<u8>,
) {
    if record.is_empty() {
        return;
    }
    match check_requestor_record(&record, *agreement.requestor_id()) {
        Ok(()) if records.keep(activity_id, record, Instant::now()) => {}
        Ok(()) => log::info!(
            "Requestor record of activity {activity_id} not kept: {MAX_REQUESTOR_RECORDS} kept already"
        ),
        Err(e) => log::info!("Requestor record of activity {activity_id} ignored: {e}"),
    }
}

/// Provider: the state an ExeUnit reports, before it is stored (so that
/// `Create`, which waits for `Initialized`, finds the offer confirmed).
pub(crate) fn on_state(activity_id: &str, state: State, registration: Option<&str>) {
    if state == State::Terminated {
        REQUESTOR_RECORDS.forget(activity_id);
    }
    OFFERS.on_state(activity_id, state, registration)
}

/// Provider: the endpoint for the `Create` answer, if one was confirmed.
pub(crate) fn take_offer(activity_id: &str) -> Option<DataChannelOffer> {
    OFFERS.take(activity_id, Instant::now())
}

/// Provider: `Create` failed.
pub(crate) fn forget(activity_id: &str) {
    REQUESTOR_RECORDS.forget(activity_id);
    OFFERS.forget(activity_id)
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
fn record_subject(record: &VerifiedRecord) -> Result<Subject, String> {
    match record.identities() {
        [e] => Ok((*e, *record.endpoint_id().as_bytes(), record.instance_id())),
        ids => Err(format!(
            "ExeUnit record lists {} identities, not one",
            ids.len()
        )),
    }
}

fn verify_record(record: &[u8]) -> Result<VerifiedRecord, String> {
    VerifiedRecord::verify(record).map_err(|e| format!("ExeUnit record: {e}"))
}

/// The voucher of the provider `P` of `agreement` for the ExeUnit's
/// endpoint.
fn endpoint_voucher(
    agreement: &Agreement,
    activity_id: &str,
    subject: Subject,
    now: SystemTime,
) -> Result<Voucher, String> {
    if agreement.state != AgreementState::Approved {
        return Err("agreement not approved".into());
    }
    let (e, endpoint, instance) = subject;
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
    let result = register_endpoint(&db, &OFFERS, &REQUESTOR_RECORDS, msg).await;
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
    records: &RequestorRecords,
    msg: RegisterEndpoint,
) -> Result<RegisterEndpointResult, RpcMessageError> {
    // Used by the first registration only, whatever its outcome.
    let requestor_record = records
        .take(&msg.activity_id, Instant::now())
        .unwrap_or_default();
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
        Ok((voucher, subject, record)) => {
            let id = registration_id();
            let endpoint = Registered {
                id: id.clone(),
                voucher,
                subject,
                record: Some(record),
            };
            offers.offer(&msg.activity_id, endpoint);
            Ok(RegisterEndpointResult::Registered {
                registration_id: id,
                // Empty without one: the ExeUnit then opens no NAT toward
                // the requestor; a direct dial may still work.
                requestor_record,
            })
        }
        Err(reason) => {
            offers.spend(&msg.activity_id);
            Ok(unavailable(reason))
        }
    }
}

/// The signed voucher, and what it covers.
async fn vouch(
    db: &DbExecutor,
    msg: &RegisterEndpoint,
) -> Result<(Vec<u8>, Subject, VerifiedRecord), String> {
    let agreement_id = get_agreement_id(db, &msg.activity_id)
        .await
        .map_err(|e| e.to_string())?;
    let agreement = get_agreement(&agreement_id, Role::Provider)
        .await
        .map_err(|e| e.to_string())?;
    let record = verify_record(&msg.record)?;
    let subject = record_subject(&record)?;
    let voucher = endpoint_voucher(&agreement, &msg.activity_id, subject, SystemTime::now())?;
    let voucher = sign_voucher(&voucher, *agreement.provider_id()).await?;
    Ok((voucher, subject, record))
}

/// Called by the ExeUnit for each renewed record of its endpoint, and when
/// it closes. Authorized by the registration ID.
async fn update_endpoint_gsb(
    _db: DbExecutor,
    _caller: String,
    msg: UpdateEndpoint,
) -> RpcMessageResult<UpdateEndpoint> {
    let activity_id = &msg.activity_id;
    match update_endpoint(&OFFERS, &msg) {
        Ok(()) if msg.record.is_none() => {
            log::debug!("ExeUnit endpoint of activity {activity_id} closed");
            Ok(())
        }
        Ok(()) => {
            log::debug!("ExeUnit endpoint of activity {activity_id}: record renewed");
            Ok(())
        }
        Err(e) => {
            log::debug!("ExeUnit endpoint of activity {activity_id}: {e}");
            Err(RpcMessageError::BadRequest(e))
        }
    }
}

fn update_endpoint(offers: &Offers, msg: &UpdateEndpoint) -> Result<(), String> {
    // Verified before the lock is taken: a signature check per identity.
    let record = msg.record.as_deref().map(verify_record).transpose()?;
    offers.update(&msg.activity_id, &msg.registration_id, record)
}

/// The requestor's call: the current offer of the activity's endpoint,
/// with a new voucher. Authorized like `GetState`.
async fn get_endpoint_gsb(
    db: DbExecutor,
    caller: String,
    msg: GetEndpoint,
) -> RpcMessageResult<GetEndpoint> {
    get_endpoint(&db, &OFFERS, caller, msg).await
}

async fn get_endpoint(
    db: &DbExecutor,
    offers: &Offers,
    caller: String,
    msg: GetEndpoint,
) -> RpcMessageResult<GetEndpoint> {
    authorize_activity_initiator(db, caller, &msg.activity_id, Role::Provider).await?;
    current_offer(db, offers, &msg.activity_id, SystemTime::now()).await
}

async fn current_offer(
    db: &DbExecutor,
    offers: &Offers,
    activity_id: &str,
    now: SystemTime,
) -> Result<Option<DataChannelOffer>, RpcMessageError> {
    let Some((subject, record)) = offers.current(activity_id, now) else {
        return Ok(None);
    };
    let agreement_id = get_agreement_id(db, activity_id).await?;
    let agreement = get_agreement(&agreement_id, Role::Provider).await?;
    let voucher = match endpoint_voucher(&agreement, activity_id, subject, now) {
        Ok(voucher) => voucher,
        Err(e) => {
            log::debug!("ExeUnit endpoint of activity {activity_id} not offered: {e}");
            return Ok(None);
        }
    };
    let voucher = sign_voucher(&voucher, *agreement.provider_id())
        .await
        .map_err(RpcMessageError::Service)?;
    Ok(Some(DataChannelOffer {
        voucher,
        record: record.to_bytes().to_vec(),
        versions: vec![CALLS_VERSION],
    }))
}

/// The versions of [`OFFER_PROPERTY`] in an offer's properties (flat, as
/// the market keeps them, or nested); none if it is not there or not a
/// list of integers.
fn offered_versions(properties: &serde_json::Value) -> Vec<u16> {
    let nested = format!("/{}", OFFER_PROPERTY.replace('.', "/"));
    let value = properties
        .get(OFFER_PROPERTY)
        .or_else(|| properties.pointer(&nested));
    match value {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_u64())
            .filter(|v| *v <= u64::from(u16::MAX))
            .map(|v| v as u16)
            .collect(),
        _ => Vec::new(),
    }
}

/// Requestor: the record of our endpoint for the `Create` of an activity
/// under `agreement`, for its ExeUnit to open its NAT toward before the
/// link dials. Asked of the net only when the provider's offer says its
/// ExeUnits do, with a version in common; empty otherwise, or when the net
/// has none in time (the first `Create` of an identity waits for its
/// endpoint to be bound, at most 2 s).
pub(crate) async fn requestor_record(agreement: &Agreement) -> Vec<u8> {
    if !offered_versions(&agreement.offer.properties).contains(&CALLS_VERSION) {
        return Vec::new();
    }
    let get = bus::service(net::local::BUS_ID).send(GetExeUnitLinkRecord {
        requestor_id: *agreement.requestor_id(),
    });
    let record = match tokio::time::timeout(RECORD_CALL, get).await {
        Ok(Ok(Ok(record))) => Ok(record),
        Ok(Ok(Err(e))) => Err(e.to_string()),
        // Another net backend.
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("net did not answer".to_string()),
    };
    match record {
        Ok(record) => record,
        Err(e) => {
            log::debug!(
                "No record for the ExeUnit of agreement {}: {e}",
                agreement.agreement_id
            );
            Vec::new()
        }
    }
}

/// Requestor: the provider created the activity. An answer with an
/// ExeUnit endpoint (a provider with the feature on) admits it; a bare
/// activity ID (an older provider, or the feature off) changes nothing.
pub(crate) async fn on_created(agreement: &Agreement, created: &activity::CreateResponseCompat) {
    if let Some(offer) = created.endpoint() {
        admit(agreement, created.activity_id(), offer).await;
    }
}

/// Requestor: hands the ExeUnit endpoint of a `Create` answer to the net,
/// which checks the offer against the agreement and dials the endpoint.
/// Logs and gives up on any failure: the calls then go to the provider.
async fn admit(agreement: &Agreement, activity_id: &str, offer: &DataChannelOffer) {
    let admit = bus::service(net::local::BUS_ID).send(AdmitExeUnitEndpoint {
        activity_id: activity_id.to_string(),
        agreement_id: agreement.agreement_id.clone(),
        requestor_id: *agreement.requestor_id(),
        provider_id: *agreement.provider_id(),
        voucher: offer.voucher.clone(),
        record: offer.record.clone(),
        versions: offer.versions.clone(),
    });
    let admitted = match tokio::time::timeout(LOCAL_CALL, admit).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(e))) => Err(e.to_string()),
        // Another net backend.
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("net did not answer".into()),
    };
    match admitted {
        Ok(()) => log::info!("ExeUnit endpoint of activity {activity_id} admitted"),
        Err(e) => log::info!(
            "ExeUnit endpoint of activity {activity_id} not used: {e}; calls go to the provider"
        ),
    }
}

/// Requestor: the activity was destroyed (or its destroy failed); the net
/// drops its link and stops dialing. Sent for every activity, as nothing
/// here keeps which ones have a link: the net answers at once when it has
/// none, starts nothing and sends nothing to other nodes.
pub(crate) async fn revoke(activity_id: &str) {
    let revoke = bus::service(net::local::BUS_ID).send(RevokeExeUnitEndpoint {
        activity_id: activity_id.to_string(),
    });
    match tokio::time::timeout(LOCAL_CALL, revoke).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => log::debug!("ExeUnit endpoint of activity {activity_id}: revoke: {e}"),
        Ok(Err(e)) => log::debug!("ExeUnit endpoint of activity {activity_id}: revoke: {e}"),
        Err(_) => log::debug!("ExeUnit endpoint of activity {activity_id}: revoke timed out"),
    }
}

/// Tests that bind services on the bus, which is one for the process, run
/// one at a time.
#[cfg(test)]
static BUS_TESTS: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(Default::default);

#[cfg(test)]
mod link_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::UNIX_EPOCH;
    use ya_core_model::market;
    use ya_data_channel::golem_p2p::iroh::SecretKey;
    use ya_data_channel::golem_p2p::record::{
        sign_record, NodeRecord, MAX_RECORD_SIZE, RECORD_VERSION,
    };
    use ya_data_channel::golem_p2p::{Endpoint, Identities, InMemorySigner, TransportMode};

    use crate::common::set_persisted_state;
    use crate::dao::ActivityDao;
    use ya_client_model::activity::{ActivityState, StatePair};

    fn unix(t: SystemTime) -> u64 {
        t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
    }

    /// An ExeUnit endpoint `E` whose records are signed here, with any
    /// sequence number and lifetime.
    struct ExeUnitKeys {
        signer: InMemorySigner,
        key: SecretKey,
        e: ya_data_channel::NodeId,
    }

    impl ExeUnitKeys {
        fn new() -> Self {
            let signer = InMemorySigner::new();
            let e = signer.generate();
            ExeUnitKeys {
                signer,
                key: SecretKey::generate(),
                e,
            }
        }

        fn record(&self, seq: u64, expires_at: SystemTime) -> VerifiedRecord {
            self.record_of(seq, expires_at, [1; 16], vec![self.e])
        }

        fn record_of(
            &self,
            seq: u64,
            expires_at: SystemTime,
            instance_id: [u8; 16],
            identities: Vec<ya_data_channel::NodeId>,
        ) -> VerifiedRecord {
            let record = NodeRecord {
                version: RECORD_VERSION,
                seq,
                expires_at: unix(expires_at),
                instance_id,
                endpoint_id: *self.key.public().as_bytes(),
                default_id: identities[0],
                identities,
                relay_urls: Vec::new(),
                direct_addrs: vec!["127.0.0.1:1234".parse().unwrap()],
            };
            futures::executor::block_on(sign_record(&record, &self.key, &self.signer)).unwrap()
        }
    }

    fn hour() -> SystemTime {
        SystemTime::now() + Duration::from_secs(3600)
    }

    fn registered(keys: &ExeUnitKeys, id: &str, voucher: u8) -> Registered {
        let record = keys.record(1, hour());
        Registered {
            id: id.into(),
            voucher: vec![voucher],
            subject: record_subject(&record).unwrap(),
            record: Some(record),
        }
    }

    fn offer_of(endpoint: &Registered) -> DataChannelOffer {
        DataChannelOffer {
            voucher: endpoint.voucher.clone(),
            record: endpoint.record.as_ref().unwrap().to_bytes().to_vec(),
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
        let keys = ExeUnitKeys::new();
        let o = Offers::default();
        let now = Instant::now();
        assert!(o.reserve("a", now));
        // Once per activity, also while the first is vouched for.
        assert!(!o.reserve("a", now));
        let endpoint = registered(&keys, "id1", 1);
        let expected = offer_of(&endpoint);
        o.offer("a", endpoint);
        // Not before `Initialized`.
        o.on_state("a", State::New, None);
        assert!(o.current("a", SystemTime::now()).is_none());
        o.on_state("a", State::Initialized, Some("id1"));
        assert_eq!(o.take("a", now), Some(expected.clone()));
        // Taken once; no second registration after that either, as the
        // activity is no longer `New`.
        assert_eq!(o.take("a", now), None);
        assert!(!o.reserve("a", now));
        // Kept for the requestor until the activity ends.
        let (_, record) = o.current("a", SystemTime::now()).unwrap();
        assert_eq!(record.to_bytes(), &expected.record[..]);
        o.on_state("a", State::Ready, None);
        assert!(o.current("a", SystemTime::now()).is_some());
        o.on_state("a", State::Terminated, None);
        assert!(o.current("a", SystemTime::now()).is_none());
    }

    #[test]
    fn offer_dropped_without_its_registration() {
        let keys = ExeUnitKeys::new();
        let now = Instant::now();
        for registration in [None, Some("other")] {
            let o = Offers::default();
            assert!(o.reserve("a", now));
            o.offer("a", registered(&keys, "id1", 1));
            o.on_state("a", State::Initialized, registration);
            // A later report with the ID does not bring it back.
            o.on_state("a", State::Initialized, Some("id1"));
            assert_eq!(o.take("a", now), None);
            assert!(o.current("a", SystemTime::now()).is_none());
        }
        // Still being vouched for when `Initialized` came.
        let o = Offers::default();
        assert!(o.reserve("a", now));
        o.on_state("a", State::Initialized, Some("id1"));
        o.offer("a", registered(&keys, "id1", 1));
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
        o.offer("a", registered(&keys, "id1", 1));
        o.on_state("a", State::Terminated, None);
        assert_eq!(o.take("a", now), None);
        // `Create` failed.
        let o = Offers::default();
        assert!(o.reserve("a", now));
        o.offer("a", registered(&keys, "id1", 1));
        o.on_state("a", State::Initialized, Some("id1"));
        o.forget("a");
        assert_eq!(o.take("a", now), None);
        assert!(o.current("a", SystemTime::now()).is_none());
        // Too old: the voucher has expired. The requestor may still ask
        // for a current offer.
        let o = Offers::default();
        assert!(o.reserve("a", now));
        o.offer("a", registered(&keys, "id1", 1));
        o.on_state("a", State::Initialized, Some("id1"));
        assert_eq!(o.take("a", now + OFFER_TTL), None);
        assert!(o.current("a", SystemTime::now()).is_some());
    }

    #[test]
    fn offers_are_bounded() {
        let keys = ExeUnitKeys::new();
        let o = Offers::default();
        let now = Instant::now();
        for i in 0..MAX_OFFERS {
            assert!(o.reserve(&i.to_string(), now));
        }
        assert!(!o.reserve("x", now));
        // Old entries make room.
        assert!(o.reserve("x", now + OFFER_TTL));

        // Confirmed endpoints stay while their record is valid.
        let o = Offers::default();
        let endpoint = registered(&keys, "id1", 1);
        for i in 0..MAX_OFFERS {
            let a = i.to_string();
            assert!(o.reserve(&a, now));
            o.offer(&a, endpoint.clone());
            o.on_state(&a, State::Initialized, Some("id1"));
        }
        assert!(!o.reserve("x", now + OFFER_TTL));
        // A closed one makes room.
        let closed = UpdateEndpoint {
            activity_id: "7".into(),
            registration_id: "id1".into(),
            record: None,
        };
        update_endpoint(&o, &closed).unwrap();
        assert!(o.reserve("x", now + OFFER_TTL));
    }

    /// The ExeUnit's renewed records: the provider keeps the latest of its
    /// own endpoint, until it closed or the record expired.
    #[test]
    fn renewed_records() {
        let keys = ExeUnitKeys::new();
        let o = Offers::default();
        let now = Instant::now();
        assert!(o.reserve("a", now));
        o.offer("a", registered(&keys, "id1", 1));
        let update = |registration: &str, record: Option<&VerifiedRecord>| {
            update_endpoint(
                &o,
                &UpdateEndpoint {
                    activity_id: "a".into(),
                    registration_id: registration.into(),
                    record: record.map(|r| r.to_bytes().to_vec()),
                },
            )
        };
        let renewed = keys.record(2, hour() + Duration::from_secs(1200));
        // Also before `Initialized`.
        update("id1", Some(&renewed)).unwrap();
        o.on_state("a", State::Initialized, Some("id1"));
        let (_, record) = o.current("a", SystemTime::now()).unwrap();
        assert_eq!(record.seq(), 2);
        assert_eq!(o.take("a", now).unwrap().record, renewed.to_bytes());

        // Another registration, another endpoint, a record of more than
        // one identity, another instance, a broken record: refused.
        assert!(update("id2", Some(&keys.record(3, hour()))).is_err());
        assert!(update("id1", Some(&ExeUnitKeys::new().record(3, hour()))).is_err());
        let other = keys.signer.generate();
        let two = keys.record_of(3, hour(), [1; 16], vec![keys.e, other]);
        assert!(update("id1", Some(&two)).is_err());
        let restarted = keys.record_of(3, hour(), [2; 16], vec![keys.e]);
        assert!(update("id1", Some(&restarted)).is_err());
        let mut broken = keys.record(3, hour()).to_bytes().to_vec();
        broken[10] ^= 1;
        assert!(update_endpoint(
            &o,
            &UpdateEndpoint {
                activity_id: "a".into(),
                registration_id: "id1".into(),
                record: Some(broken),
            }
        )
        .is_err());
        assert!(update_endpoint(
            &o,
            &UpdateEndpoint {
                activity_id: "b".into(),
                registration_id: "id1".into(),
                record: None,
            }
        )
        .is_err());
        // An older record than the one kept is ignored.
        update("id1", Some(&keys.record(1, hour()))).unwrap();
        assert_eq!(o.current("a", SystemTime::now()).unwrap().1.seq(), 2);

        // Not served once expired (golem-p2p allows for clock skew).
        let short = keys.record(4, SystemTime::now() + Duration::from_secs(10));
        update("id1", Some(&short)).unwrap();
        assert_eq!(o.current("a", SystemTime::now()).unwrap().1.seq(), 4);
        assert!(o
            .current("a", SystemTime::now() + Duration::from_secs(400))
            .is_none());

        // Closed: nothing to serve, and no record brings it back.
        update("id1", None).unwrap();
        assert!(o.current("a", SystemTime::now()).is_none());
        assert!(update("id1", Some(&keys.record(5, hour()))).is_err());
    }

    /// The handler's refusals before it vouches: switch off, unknown
    /// activity, no common version, a second registration, not `New`.
    #[actix_rt::test]
    async fn register_endpoint_refusals() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use ya_core_model::net::local::DataChannelConfig;

        let _bus = BUS_TESTS.lock().await;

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
                    relay_urls: vec![],
                    relay_ca_pem: None,
                    transport: "auto".into(),
                    versions: vec![CALLS_VERSION],
                    exeunit_endpoint,
                    addresses: "all".into(),
                })
            }
        });
        let offers = Offers::default();
        let records = RequestorRecords::default();
        let register = |activity_id: &str, versions: Vec<u16>| {
            register_endpoint(
                &db,
                &offers,
                &records,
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

    /// The requestor's record of `Create`: kept until the registration
    /// takes it, once; dropped when `Create` fails, the activity ends or it
    /// is too old; at most `MAX_REQUESTOR_RECORDS` at once.
    #[test]
    fn requestor_records_kept_until_registration() {
        let r = RequestorRecords::default();
        let now = Instant::now();
        assert!(r.keep("a", vec![1], now));
        assert_eq!(r.take("a", now), Some(vec![1]));
        assert_eq!(r.take("a", now), None);
        assert!(r.keep("b", vec![2], now));
        r.forget("b");
        assert_eq!(r.take("b", now), None);
        assert!(r.keep("c", vec![3], now));
        assert_eq!(r.take("c", now + REQUESTOR_RECORD_TTL), None);

        for i in 0..MAX_REQUESTOR_RECORDS {
            assert!(r.keep(&i.to_string(), vec![4], now));
        }
        assert!(!r.keep("x", vec![5], now));
        // Old ones make room.
        assert!(r.keep("x", vec![5], now + REQUESTOR_RECORD_TTL));
        assert_eq!(r.lock().len(), 1);

        // The provider's own: `Create` failed, the activity ended.
        for (id, end) in [
            ("records-create-failed", forget as fn(&str)),
            ("records-terminated", |id: &str| {
                on_state(id, State::Terminated, None)
            }),
        ] {
            assert!(REQUESTOR_RECORDS.keep(id, vec![6], now));
            end(id);
            assert_eq!(REQUESTOR_RECORDS.take(id, now), None, "{id}");
        }
    }

    /// A record that does not verify, is too large or does not list the
    /// agreement's requestor is not kept, and nothing fails.
    #[actix_rt::test]
    async fn requestor_record_checked() {
        let signer = InMemorySigner::new();
        let (r, other) = (signer.generate(), signer.generate());
        let r_id = NodeId::from(*r.as_bytes());
        let a = agreement(NodeId::from([1u8; 20]), r_id, AgreementState::Approved);
        let (ep, record) = record_of(Identities::new(r), signer.clone()).await;
        let (ep2, of_other) = record_of(Identities::new(other), signer).await;
        let mut broken = record.clone();
        broken[10] ^= 1;
        let mut large = record.clone();
        large.resize(MAX_RECORD_SIZE + 1, 0);

        let records = RequestorRecords::default();
        let now = Instant::now();
        keep_record_in(&records, "ok", &a, record.clone());
        assert_eq!(records.take("ok", now), Some(record));
        for (case, bad) in [
            ("broken", broken),
            ("too large", large),
            ("of another identity", of_other),
            ("not a record", vec![1, 2, 3]),
            ("none", vec![]),
        ] {
            keep_record_in(&records, case, &a, bad);
            assert_eq!(records.take(case, now), None, "{case}");
        }
        ep.close().await;
        ep2.close().await;
    }

    /// The offer property, flat as the market keeps it or nested; anything
    /// but a list of integers is no capability.
    #[test]
    fn offered_versions_of_an_offer() {
        use serde_json::json;
        let flat = json!({ OFFER_PROPERTY: [CALLS_VERSION, 3] });
        assert_eq!(offered_versions(&flat), [CALLS_VERSION, 3]);
        let nested =
            json!({"golem": {"activity": {"caps": {"exeunit-endpoint": {"versions": [2]}}}}});
        assert_eq!(offered_versions(&nested), [2]);
        for none in [
            json!({}),
            json!({ OFFER_PROPERTY: 2 }),
            json!({ OFFER_PROPERTY: "2" }),
            json!({ OFFER_PROPERTY: ["2", -1, 70000] }),
        ] {
            assert_eq!(offered_versions(&none), Vec::<u16>::new(), "{none}");
        }
    }

    pub(super) fn agreement(
        provider: NodeId,
        requestor: NodeId,
        state: AgreementState,
    ) -> Agreement {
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
        let subject = record_subject(&verify_record(&record).unwrap()).unwrap();
        let v = endpoint_voucher(&a, "activity", subject, now).unwrap();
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
        assert!(endpoint_voucher(&pending, "activity", subject, now).is_err());
        let mut broken = record.clone();
        broken[10] ^= 1;
        assert!(verify_record(&broken).is_err());
        let (ep2, two) = record_of(Identities::with_aliases(e, [other]), signer).await;
        assert!(record_subject(&verify_record(&two).unwrap()).is_err());
        ep.close().await;
        ep2.close().await;
    }

    /// From the registration to the requestor's `GetEndpoint`: the offer
    /// of `Create` and the current offer, with the renewed record and a new
    /// voucher, for the agreement's requestor only.
    #[actix_rt::test]
    async fn current_offer_for_the_requestor() {
        let _bus = BUS_TESTS.lock().await;
        let signer = InMemorySigner::new();
        let p = NodeId::from(*signer.generate().as_bytes());
        let r = NodeId::from([2u8; 20]);
        let approved = agreement(p, r, AgreementState::Approved);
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
        let db =
            DbExecutor::in_memory(&format!("exeunit-endpoint-{}", uuid::Uuid::new_v4())).unwrap();
        db.apply_migration(crate::db::migrations::MIGRATIONS)
            .unwrap();
        db.as_dao::<ActivityDao>()
            .create_if_not_exists("a1", "agreement")
            .await
            .unwrap();

        // Registered (past the checks of `register_endpoint`) and
        // confirmed by `Initialized`.
        let keys = ExeUnitKeys::new();
        let first = keys.record(1, hour());
        let offers = Offers::default();
        assert!(offers.reserve("a1", Instant::now()));
        let msg = RegisterEndpoint {
            activity_id: "a1".into(),
            record: first.to_bytes().to_vec(),
            versions: vec![CALLS_VERSION],
        };
        let (voucher, subject, record) = vouch(&db, &msg).await.unwrap();
        offers.offer(
            "a1",
            Registered {
                id: "id1".into(),
                voucher,
                subject,
                record: Some(record),
            },
        );
        offers.on_state("a1", State::Initialized, Some("id1"));
        let created = offers.take("a1", Instant::now()).unwrap();
        let checked = |offer: &DataChannelOffer| {
            let v = SignedVoucher::verify(&offer.voucher, SystemTime::now()).unwrap();
            assert_eq!(
                (v.principal(), v.counterparty(), v.subject()),
                (to_p2p(p), to_p2p(r), keys.e)
            );
            assert_eq!(
                (v.agreement_id.as_str(), v.activity_id.as_str()),
                ("agreement", "a1")
            );
            assert_eq!(v.subject_endpoint, *keys.key.public().as_bytes());
            assert_eq!(offer.versions, vec![CALLS_VERSION]);
            v
        };
        let created_voucher = checked(&created);
        assert_eq!(created.record, first.to_bytes());

        // Renewed by the ExeUnit; the requestor asks.
        let renewed = keys.record(2, hour() + Duration::from_secs(1200));
        update_endpoint(
            &offers,
            &UpdateEndpoint {
                activity_id: "a1".into(),
                registration_id: "id1".into(),
                record: Some(renewed.to_bytes().to_vec()),
            },
        )
        .unwrap();
        let ask = |caller: NodeId| {
            get_endpoint(
                &db,
                &offers,
                caller.to_string(),
                GetEndpoint {
                    activity_id: "a1".into(),
                },
            )
        };
        let current = ask(r).await.unwrap().unwrap();
        assert_eq!(current.record, renewed.to_bytes());
        let current_voucher = checked(&current);
        assert_ne!(current_voucher.nonce, created_voucher.nonce);

        // Nobody else.
        assert!(matches!(
            ask(NodeId::from([9u8; 20])).await,
            Err(RpcMessageError::Forbidden(_))
        ));
        assert!(matches!(ask(p).await, Err(RpcMessageError::Forbidden(_))));
        // No endpoint once the activity ended.
        offers.on_state("a1", State::Terminated, None);
        assert_eq!(ask(r).await.unwrap(), None);
    }
}
