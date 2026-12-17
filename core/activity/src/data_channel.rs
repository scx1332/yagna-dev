//! Data channel set-up (see `ya_data_channel`).
//!
//! Provider side, `/local/activity/OpenDataChannel`: an ExeUnit asks for a
//! data channel to the requestor; the activity's provider identity signs a
//! voucher for the ExeUnit's endpoint and offers it to the requestor.
//!
//! Requestor side, `/public/activity/DataChannelOffer`: the voucher is
//! checked against the caller, the local identities, the agreement and the
//! activity; then net admits the endpoint.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ya_client_model::activity::State;
use ya_client_model::market::agreement::State as AgreementState;
use ya_client_model::market::{Agreement, Role};
use ya_client_model::NodeId;
use ya_core_model::activity::local::{DataChannelGrant, OpenDataChannel, OpenDataChannelResult};
use ya_core_model::activity::{self, DataChannelAccept, DataChannelOffer, RpcMessageError};
use ya_core_model::net::local::{AdmitDataPeer, GetDataChannelConfig};
use ya_core_model::{identity, net};
use ya_data_channel::golem_p2p::VerifiedRecord;
use ya_data_channel::voucher::{SignedVoucher, Voucher, VoucherRole};
use ya_data_channel::VERSIONS;
use ya_net::RemoteEndpoint;
use ya_persistence::executor::DbExecutor;
use ya_service_bus::typed::ServiceBinder;
use ya_service_bus::{typed as bus, RpcEndpoint};

use crate::common::{get_agreement, get_agreement_id, get_persisted_state, RpcMessageResult};
use crate::error::Error;

/// The provider's call to the requestor.
const OFFER_TIMEOUT: Duration = Duration::from_secs(10);
/// Admissions asked for; net caps them, idle ones expire after 10 minutes.
const ADMISSION: Duration = Duration::from_secs(24 * 3600);
/// Offers per activity per minute.
const MAX_OFFERS_PER_MINUTE: u32 = 10;
/// Activities whose offers are counted at once.
const MAX_RATE_ENTRIES: usize = 4096;

pub fn bind_gsb(db: &DbExecutor) {
    ServiceBinder::new(activity::local::BUS_ID, db, ()).bind(open_data_channel_gsb);
    let rate = Arc::new(RateLimit::default());
    ServiceBinder::new(activity::BUS_ID, db, rate).bind_with_processor(data_channel_offer_gsb);
}

fn unavailable(reason: impl Into<String>, retry_after_secs: Option<u32>) -> OpenDataChannelResult {
    OpenDataChannelResult::Unavailable {
        reason: reason.into(),
        retry_after_secs,
    }
}

pub(crate) fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub(crate) fn to_p2p(id: NodeId) -> ya_data_channel::NodeId {
    ya_data_channel::NodeId::from_bytes(id.into_array())
}

pub(crate) fn from_p2p(id: ya_data_channel::NodeId) -> NodeId {
    NodeId::from(*id.as_bytes())
}

async fn data_channel_enabled() -> Result<bool, String> {
    match bus::service(net::local::BUS_ID)
        .send(GetDataChannelConfig {})
        .await
    {
        Ok(Ok(config)) => Ok(config.enabled),
        Ok(Err(e)) => Err(e.to_string()),
        // Another net backend: no data channel.
        Err(e) => Err(e.to_string()),
    }
}

/// Called by an ExeUnit of this provider. Authorized like `SetState`: by
/// knowing the activity ID.
async fn open_data_channel_gsb(
    db: DbExecutor,
    _caller: String,
    msg: OpenDataChannel,
) -> RpcMessageResult<OpenDataChannel> {
    let activity_id = msg.activity_id.clone();
    let result = open_data_channel(db, msg).await;
    match &result {
        Ok(OpenDataChannelResult::Granted(grant)) => log::info!(
            "Data channel for activity {activity_id} granted by {} until {}",
            grant.requestor_id,
            grant.admitted_until
        ),
        Ok(OpenDataChannelResult::Unavailable {
            reason,
            retry_after_secs,
        }) => log::info!(
            "Data channel for activity {activity_id} unavailable: {reason} (retry after {retry_after_secs:?} s)"
        ),
        Err(e) => log::debug!("Data channel for activity {activity_id}: {e}"),
    }
    result
}

async fn open_data_channel(
    db: DbExecutor,
    msg: OpenDataChannel,
) -> Result<OpenDataChannelResult, RpcMessageError> {
    match data_channel_enabled().await {
        Ok(true) => {}
        Ok(false) => return Ok(unavailable("data channel disabled", None)),
        Err(e) => return Ok(unavailable(format!("no data channel: {e}"), None)),
    }
    if !msg.versions.iter().any(|v| VERSIONS.contains(v)) {
        return Ok(unavailable("no common protocol version", None));
    }
    let state = get_persisted_state(&db, &msg.activity_id)
        .await
        .map_err(|_| RpcMessageError::NotFound(format!("activity {}", msg.activity_id)))?;
    if !state.alive() {
        return Ok(unavailable("activity ended", None));
    }
    let agreement_id = get_agreement_id(&db, &msg.activity_id).await?;
    let agreement = get_agreement(&agreement_id, Role::Provider).await?;
    if agreement.state != AgreementState::Approved {
        return Ok(unavailable("agreement not approved", None));
    }
    let (p, r) = (*agreement.provider_id(), *agreement.requestor_id());

    let record = VerifiedRecord::verify(&msg.record)
        .map_err(|e| RpcMessageError::BadRequest(format!("ExeUnit record: {e}")))?;
    let e = match record.identities() {
        [e] => *e,
        ids => {
            return Err(RpcMessageError::BadRequest(format!(
                "ExeUnit record lists {} identities, not one",
                ids.len()
            )))
        }
    };

    let voucher = Voucher::exe_unit(
        to_p2p(p),
        to_p2p(r),
        &agreement_id,
        &msg.activity_id,
        e,
        *record.endpoint_id().as_bytes(),
        record.instance_id(),
        SystemTime::now(),
    );
    let voucher = match sign_voucher(&voucher, p).await {
        Ok(voucher) => voucher,
        Err(e) => return Ok(unavailable(e, None)),
    };

    let offer = DataChannelOffer {
        voucher: voucher.clone(),
        record: msg.record,
        versions: VERSIONS.to_vec(),
    };
    let sent = ya_net::from(p).to(r).service(activity::BUS_ID).send(offer);
    let accept = match tokio::time::timeout(OFFER_TIMEOUT, sent).await {
        Err(_) => return Ok(unavailable("requestor did not answer", Some(60))),
        // Includes requestors without the handler (older yagna).
        Ok(Err(e)) => return Ok(unavailable(format!("offer failed: {e}"), None)),
        Ok(Ok(Err(e))) => return Ok(offer_refused(e)),
        Ok(Ok(Ok(accept))) => accept,
    };
    if !VERSIONS.contains(&accept.version) {
        return Ok(unavailable(
            format!("requestor chose version {}", accept.version),
            None,
        ));
    }
    Ok(OpenDataChannelResult::Granted(DataChannelGrant {
        version: accept.version,
        requestor_id: r,
        requestor_record: accept.record,
        voucher,
        admitted_until: accept.admitted_until,
        max_streams: accept.max_streams,
    }))
}

/// `voucher` signed by its principal `p` through the identity service.
pub(crate) async fn sign_voucher(voucher: &Voucher, p: NodeId) -> Result<Vec<u8>, String> {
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

/// What the ExeUnit does after a refusal.
fn offer_refused(e: RpcMessageError) -> OpenDataChannelResult {
    let retry = match &e {
        // The requestor has not stored the activity yet.
        RpcMessageError::NotFound(_) => Some(2),
        RpcMessageError::UsageLimitExceeded(_) | RpcMessageError::Timeout => Some(60),
        _ => None,
    };
    unavailable(format!("refused by the requestor: {e}"), retry)
}

/// Offers per activity in the current minute.
#[derive(Default)]
struct RateLimit(Mutex<HashMap<String, (Instant, u32)>>);

impl RateLimit {
    fn allow(&self, activity_id: &str, now: Instant) -> bool {
        let minute = Duration::from_secs(60);
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_RATE_ENTRIES && !map.contains_key(activity_id) {
            map.retain(|_, (start, _)| now.duration_since(*start) < minute);
            if map.len() >= MAX_RATE_ENTRIES {
                return false;
            }
        }
        let (start, count) = map.entry(activity_id.to_string()).or_insert((now, 0));
        if now.duration_since(*start) >= minute {
            *start = now;
            *count = 0;
        }
        *count += 1;
        *count <= MAX_OFFERS_PER_MINUTE
    }
}

/// Checks 1 and 2: the voucher, and that it comes from its principal.
pub(crate) fn check_voucher(bytes: &[u8], caller: &str, now: SystemTime) -> Result<Voucher, Error> {
    let voucher =
        SignedVoucher::verify(bytes, now).map_err(|e| Error::Forbidden(format!("voucher: {e}")))?;
    if voucher.role != VoucherRole::ExeUnit {
        return Err(Error::Forbidden("voucher is not for an ExeUnit".into()));
    }
    let caller: NodeId = caller.parse()?;
    if caller != from_p2p(voucher.principal()) {
        return Err(Error::Forbidden(format!(
            "voucher of {} offered by {caller}",
            voucher.principal()
        )));
    }
    Ok(voucher)
}

/// Checks 3 to 5, on what the services and the database said: the
/// counterparty is one of our unlocked identities; the agreement is between
/// principal and counterparty and approved; the activity is of that
/// agreement and not over.
pub(crate) fn check_context(
    voucher: &Voucher,
    identities: &[identity::IdentityInfo],
    agreement: &Agreement,
    activity_agreement_id: &str,
    activity_state: State,
) -> Result<(), Error> {
    let r = from_p2p(voucher.counterparty());
    if !identities
        .iter()
        .any(|id| id.node_id == r && !id.is_locked && !id.deleted)
    {
        return Err(Error::Forbidden(format!(
            "{r} is not an identity of this node"
        )));
    }
    if *agreement.provider_id() != from_p2p(voucher.principal()) || *agreement.requestor_id() != r {
        return Err(Error::Forbidden(
            "agreement is not between the voucher's parties".into(),
        ));
    }
    if agreement.state != AgreementState::Approved {
        return Err(Error::Forbidden("agreement not approved".into()));
    }
    if activity_agreement_id != voucher.agreement_id {
        return Err(Error::Forbidden("activity of another agreement".into()));
    }
    if activity_state == State::Terminated {
        return Err(Error::Forbidden("activity terminated".into()));
    }
    Ok(())
}

/// Called by the agreement's provider (`/from/P/to/R`), for an ExeUnit.
async fn data_channel_offer_gsb(
    db: DbExecutor,
    rate: Arc<RateLimit>,
    caller: String,
    msg: DataChannelOffer,
) -> RpcMessageResult<DataChannelOffer> {
    match data_channel_offer(db, rate, &caller, msg).await {
        Ok(accept) => Ok(accept),
        Err(e) => {
            log::info!("Data channel offer from {caller} refused: {e}");
            Err(e)
        }
    }
}

async fn data_channel_offer(
    db: DbExecutor,
    rate: Arc<RateLimit>,
    caller: &str,
    msg: DataChannelOffer,
) -> Result<DataChannelAccept, RpcMessageError> {
    if !matches!(data_channel_enabled().await, Ok(true)) {
        return Err(RpcMessageError::Service("data channel disabled".into()));
    }
    if !msg.versions.iter().any(|v| VERSIONS.contains(v)) {
        return Err(RpcMessageError::BadRequest(
            "no common protocol version".into(),
        ));
    }
    let voucher = check_voucher(&msg.voucher, caller, SystemTime::now())?;
    if !rate.allow(&voucher.activity_id, Instant::now()) {
        return Err(RpcMessageError::UsageLimitExceeded(
            "too many data channel offers".into(),
        ));
    }

    let identities = bus::service(identity::BUS_ID)
        .send(identity::List::default())
        .await
        .map_err(Error::from)?
        .map_err(|e| RpcMessageError::Service(e.to_string()))?;
    let agreement = get_agreement(&voucher.agreement_id, Role::Requestor)
        .await
        .map_err(|e| RpcMessageError::Forbidden(format!("agreement: {e}")))?;
    // The activity row is written after the provider answered `Create`.
    let activity_agreement_id = get_agreement_id(&db, &voucher.activity_id)
        .await
        .map_err(|_| RpcMessageError::NotFound(format!("activity {}", voucher.activity_id)))?;
    let state = get_persisted_state(&db, &voucher.activity_id)
        .await
        .map_err(|_| RpcMessageError::NotFound(format!("activity {}", voucher.activity_id)))?;
    check_context(
        &voucher,
        &identities,
        &agreement,
        &activity_agreement_id,
        state.state.0,
    )?;

    let admitted = bus::service(net::local::BUS_ID)
        .send(AdmitDataPeer {
            activity_id: voucher.activity_id.clone(),
            requestor_id: from_p2p(voucher.counterparty()),
            provider_id: from_p2p(voucher.principal()),
            subject: from_p2p(voucher.subject()),
            subject_endpoint: voucher.subject_endpoint,
            subject_instance: voucher.subject_instance,
            record: msg.record,
            until: unix(SystemTime::now() + ADMISSION),
            dial: false,
            versions: vec![],
        })
        .await
        .map_err(Error::from)?
        .map_err(|e| RpcMessageError::Forbidden(format!("admission: {e}")))?;
    log::info!(
        "Data channel: ExeUnit {} of {} admitted for activity {}",
        voucher.subject(),
        caller,
        voucher.activity_id
    );
    Ok(DataChannelAccept {
        version: ya_data_channel::proto::PROTOCOL_VERSION,
        record: admitted.record,
        admitted_until: admitted.until,
        max_streams: admitted.max_streams,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ya_data_channel::golem_p2p::InMemorySigner;

    struct Parties {
        signer: InMemorySigner,
        p: NodeId,
        r: NodeId,
    }

    fn parties() -> Parties {
        let signer = InMemorySigner::new();
        let p = from_p2p(signer.generate());
        let r = from_p2p(signer.generate());
        Parties { signer, p, r }
    }

    fn voucher_of(k: &Parties, signer: NodeId, v: &Voucher) -> Vec<u8> {
        let payload = v.encode();
        let sig = k
            .signer
            .sign_blocking(to_p2p(signer), &Voucher::digest_of(&payload))
            .unwrap();
        SignedVoucher::assemble(payload, sig.as_bytes().to_vec())
    }

    fn voucher(k: &Parties) -> Voucher {
        let e = ya_data_channel::NodeId::from_bytes([5; 20]);
        Voucher::exe_unit(
            to_p2p(k.p),
            to_p2p(k.r),
            "agreement",
            "activity",
            e,
            [1; 32],
            [2; 16],
            SystemTime::now(),
        )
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

    fn identities(ids: &[(NodeId, bool)]) -> Vec<identity::IdentityInfo> {
        ids.iter()
            .map(|(node_id, is_locked)| identity::IdentityInfo {
                alias: None,
                node_id: *node_id,
                is_locked: *is_locked,
                is_default: false,
                deleted: false,
            })
            .collect()
    }

    #[test]
    fn offer_from_its_principal_only() {
        let k = parties();
        let v = voucher(&k);
        let bytes = voucher_of(&k, k.p, &v);
        let now = SystemTime::now();
        assert_eq!(check_voucher(&bytes, &k.p.to_string(), now).unwrap(), v);
        // Another caller, even the counterparty.
        assert!(matches!(
            check_voucher(&bytes, &k.r.to_string(), now),
            Err(Error::Forbidden(_))
        ));
        // Signed by someone else than the principal.
        let forged = voucher_of(&k, k.r, &v);
        assert!(check_voucher(&forged, &k.p.to_string(), now).is_err());
        // Expired.
        let later = now + Duration::from_secs(600 + 301);
        assert!(check_voucher(&bytes, &k.p.to_string(), later).is_err());
        // Not for an ExeUnit.
        let mut agent = v;
        agent.role = VoucherRole::RequestorAgent;
        let bytes = voucher_of(&k, k.p, &agent);
        assert!(check_voucher(&bytes, &k.p.to_string(), now).is_err());
    }

    #[test]
    fn offer_checked_against_agreement_and_activity() {
        let k = parties();
        let v = voucher(&k);
        let ids = identities(&[(k.r, false)]);
        let approved = agreement(k.p, k.r, AgreementState::Approved);
        let ok = |ids: &[identity::IdentityInfo], a: &Agreement, g: &str, s: State| {
            check_context(&v, ids, a, g, s)
        };
        ok(&ids, &approved, "agreement", State::Ready).unwrap();

        // The counterparty is not one of our identities, or is locked.
        let other = from_p2p(k.signer.generate());
        assert!(ok(
            &identities(&[(other, false)]),
            &approved,
            "agreement",
            State::Ready
        )
        .is_err());
        assert!(ok(
            &identities(&[(k.r, true)]),
            &approved,
            "agreement",
            State::Ready
        )
        .is_err());
        // The agreement is of another provider, or of another requestor.
        let a = agreement(other, k.r, AgreementState::Approved);
        assert!(ok(&ids, &a, "agreement", State::Ready).is_err());
        let a = agreement(k.p, other, AgreementState::Approved);
        assert!(ok(
            &identities(&[(k.r, false), (other, false)]),
            &a,
            "agreement",
            State::Ready
        )
        .is_err());
        // The agreement ended.
        let a = agreement(k.p, k.r, AgreementState::Terminated);
        assert!(ok(&ids, &a, "agreement", State::Ready).is_err());
        // The activity is of another agreement, or terminated.
        assert!(ok(&ids, &approved, "other", State::Ready).is_err());
        assert!(ok(&ids, &approved, "agreement", State::Terminated).is_err());
    }

    #[test]
    fn offers_are_rate_limited() {
        let rate = RateLimit::default();
        let t = Instant::now();
        for _ in 0..MAX_OFFERS_PER_MINUTE {
            assert!(rate.allow("a", t));
        }
        assert!(!rate.allow("a", t + Duration::from_secs(59)));
        assert!(rate.allow("b", t));
        assert!(rate.allow("a", t + Duration::from_secs(60)));
    }

    #[test]
    fn refusals_map_to_retries() {
        let retry = |e| match offer_refused(e) {
            OpenDataChannelResult::Unavailable {
                retry_after_secs, ..
            } => retry_after_secs,
            _ => unreachable!(),
        };
        assert_eq!(retry(RpcMessageError::NotFound("a".into())), Some(2));
        assert_eq!(
            retry(RpcMessageError::UsageLimitExceeded("a".into())),
            Some(60)
        );
        assert_eq!(retry(RpcMessageError::Service("disabled".into())), None);
        assert_eq!(retry(RpcMessageError::Forbidden("a".into())), None);
    }
}
