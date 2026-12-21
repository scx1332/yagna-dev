//! Activity service bus API.
//!
//! Top level objects constitutes public activity API.
//! Local and Exeunit are in dedicated submodules.
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

use ya_client_model::activity::{
    ActivityState, ActivityUsage, ExeScriptCommand, ExeScriptCommandResult, ExeScriptCommandState,
    RuntimeEvent,
};
use ya_client_model::NodeId;
use ya_service_bus::{RpcMessage, RpcStreamMessage};

/// Public Activity bus address.
///
/// # See also
///  * [`local::BUS_ID`](local/constant.BUS_ID.html)
///  * [`exeunit::bus_id`](exeunit/fn.bus_id.html)
pub const BUS_ID: &str = "/public/activity";

/// Public Exe Unit service bus API.
pub mod exeunit {
    /// Public exeunit bus address for given `activity_id`.
    pub fn bus_id(activity_id: &str) -> String {
        format!("/public/exeunit/{}", activity_id)
    }

    /// Public network VPN bus address for given `network_id`.
    pub fn network_id(network_id: &str) -> String {
        format!("/public/vpn/{}", network_id)
    }
}

// --------

/// Create activity. Returns `activity_id`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Create {
    pub provider_id: NodeId,
    pub agreement_id: String,
    pub timeout: Option<f32>,
    // secp256k1 - public key
    #[serde(default)]
    pub requestor_pub_key: Option<Vec<u8>>,
    /// The requestor's signed golem-p2p record, for the ExeUnit to open its
    /// NAT toward before the requestor dials it. Only to a provider whose
    /// offer says its ExeUnits do; empty otherwise, and then left out: the
    /// message is the old one. Older providers skip the key.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub requestor_record: Vec<u8>,
}

impl RpcMessage for Create {
    const ID: &'static str = "CreateActivity";
    type Item = CreateResponseCompat;
    type Error = RpcMessageError;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateResponse {
    pub activity_id: String,
    pub credentials: Option<local::Credentials>,
    /// The ExeUnit's own endpoint, vouched for by the provider. Older
    /// requestors skip the unknown key. Boxed: most answers have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<Box<DataChannelOffer>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CreateResponseCompat {
    ActivityId(String),
    Response(CreateResponse),
}

impl CreateResponseCompat {
    pub fn activity_id(&self) -> &str {
        match self {
            Self::ActivityId(v) => v.as_ref(),
            Self::Response(r) => r.activity_id.as_ref(),
        }
    }

    pub fn credentials(&self) -> Option<&local::Credentials> {
        match self {
            Self::ActivityId(_) => None,
            Self::Response(r) => r.credentials.as_ref(),
        }
    }

    pub fn endpoint(&self) -> Option<&DataChannelOffer> {
        match self {
            Self::ActivityId(_) => None,
            Self::Response(r) => r.endpoint.as_deref(),
        }
    }
}

impl From<CreateResponseCompat> for CreateResponse {
    fn from(compat: CreateResponseCompat) -> Self {
        match compat {
            CreateResponseCompat::ActivityId(activity_id) => CreateResponse {
                activity_id,
                credentials: None,
                endpoint: None,
            },
            CreateResponseCompat::Response(response) => response,
        }
    }
}

impl From<CreateResponse> for CreateResponseCompat {
    fn from(response: CreateResponse) -> Self {
        CreateResponseCompat::Response(response)
    }
}

/// Destroy activity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Destroy {
    pub agreement_id: String,
    pub activity_id: String,
    pub timeout: Option<f32>,
}

impl RpcMessage for Destroy {
    const ID: &'static str = "DestroyActivity";
    type Item = ();
    type Error = RpcMessageError;
}

/// Get state of the activity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetState {
    pub activity_id: String,
    pub timeout: Option<f32>,
}

impl RpcMessage for GetState {
    const ID: &'static str = "GetActivityState";
    type Item = ActivityState;
    type Error = RpcMessageError;
}

/// Get the activity usage counters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetUsage {
    pub activity_id: String,
    pub timeout: Option<f32>,
}

impl RpcMessage for GetUsage {
    const ID: &'static str = "GetActivityUsage";
    type Item = ActivityUsage;
    type Error = RpcMessageError;
}

/// The current offer of the activity's ExeUnit endpoint: a new voucher and
/// the endpoint's latest record, for the agreement's requestor whose
/// stored record expired or whose redial failed. `None` if the activity
/// has no endpoint (any more). A provider that does not know the call
/// answers with a bus error; the requestor then keeps using the provider's
/// yagna.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetEndpoint {
    pub activity_id: String,
}

impl RpcMessage for GetEndpoint {
    const ID: &'static str = "GetActivityEndpoint";
    type Item = Option<DataChannelOffer>;
    type Error = RpcMessageError;
}

/// Update remote network configuration
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VpnControl {
    AddNodes {
        network_id: String,
        nodes: HashMap<String, String>, // IP -> NodeId
    },
    RemoveNodes {
        network_id: String,
        node_ids: HashSet<String>,
    },
}

impl VpnControl {
    pub fn add_node(network_id: String, node_ip: String, node_id: String) -> Self {
        VpnControl::AddNodes {
            network_id,
            nodes: vec![(node_ip, node_id)].into_iter().collect(),
        }
    }

    pub fn remove_node(network_id: String, node_id: String) -> Self {
        VpnControl::RemoveNodes {
            network_id,
            node_ids: vec![(node_id)].into_iter().collect(),
        }
    }
}

impl RpcMessage for VpnControl {
    const ID: &'static str = "VpnControl";
    type Item = ();
    type Error = RpcMessageError;
}

/// Network data
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnPacket(pub Vec<u8>);

impl RpcMessage for VpnPacket {
    const ID: &'static str = "VpnPacket";
    type Item = ();
    type Error = RpcMessageError;
}

pub mod sgx {
    use super::*;

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct CallEncryptedService {
        pub activity_id: String,
        pub sender: NodeId,
        pub bytes: Vec<u8>,
    }

    impl RpcMessage for CallEncryptedService {
        const ID: &'static str = "CallEncryptedService";
        type Item = Vec<u8>;
        type Error = RpcMessageError;
    }
}

/// Execute a script within the activity. Returns `batch_id`.
///
/// Commands are executed sequentially.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Exec {
    pub activity_id: String,
    pub batch_id: String,
    pub exe_script: Vec<ExeScriptCommand>,
    pub timeout: Option<f32>,
}

impl RpcMessage for Exec {
    const ID: &'static str = "Exec";
    type Item = String;
    type Error = RpcMessageError;
}

/// Get script execution results.
///
/// Returns vector of results: one for every **already executed** script command.
/// Results are populated upon consecutive exe script commands finish.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetExecBatchResults {
    pub activity_id: String,
    pub batch_id: String,
    pub timeout: Option<f32>,
    pub command_index: Option<usize>,
}

impl RpcMessage for GetExecBatchResults {
    const ID: &'static str = "GetExecBatchResults";
    type Item = Vec<ExeScriptCommandResult>;
    type Error = RpcMessageError;
}

/// Stream script execution events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamExecBatchResults {
    pub activity_id: String,
    pub batch_id: String,
}

impl RpcStreamMessage for StreamExecBatchResults {
    const ID: &'static str = "StreamExecBatchResults";
    type Item = RuntimeEvent;
    type Error = RpcMessageError;
}

/// Get currently running command and its state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetRunningCommand {
    pub activity_id: String,
    pub timeout: Option<f32>,
}

impl RpcMessage for GetRunningCommand {
    const ID: &'static str = "GetRunningCommand";
    type Item = Vec<ExeScriptCommandState>;
    type Error = RpcMessageError;
}

/// The golem-p2p endpoint of an ExeUnit, vouched for by the agreement's
/// provider identity. Carried by the `Create` answer
/// ([`CreateResponse::endpoint`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataChannelOffer {
    /// `postcard(SignedVoucher)`, see `ya_data_channel::voucher`.
    #[serde(with = "serde_bytes")]
    pub voucher: Vec<u8>,
    /// The ExeUnit endpoint's signed golem-p2p record.
    #[serde(with = "serde_bytes")]
    pub record: Vec<u8>,
    /// Data channel protocol versions the ExeUnit speaks.
    pub versions: Vec<u16>,
}

/// Local activity bus API (used by ExeUnit).
///
/// Should be accessible only from local service bus (not via net ie. from remote hosts).
pub mod local {
    use super::*;
    use chrono::{DateTime, Utc};
    use std::collections::BTreeMap;
    use ya_client_model::market::Role;

    /// Local activity bus address.
    pub const BUS_ID: &str = "/local/activity";

    /// Set state of the activity.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Stats {
        pub identity: NodeId,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct StatsResult {
        pub total: BTreeMap<String, u64>,
        pub last_1h: BTreeMap<String, u64>,
        pub last_activity_ts: Option<DateTime<Utc>>,
    }

    impl RpcMessage for Stats {
        const ID: &'static str = "Stats";
        type Item = StatsResult;
        type Error = RpcMessageError;
    }

    /// Set state of the activity.
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SetState {
        pub activity_id: String,
        pub state: ActivityState,
        pub timeout: Option<f32>,
        #[serde(default)]
        pub credentials: Option<Credentials>,
        /// With `Initialized`: the ID `RegisterEndpoint` answered, if the
        /// ExeUnit's endpoint is still up. Without it the provider drops the
        /// registration. Older yagnas skip the key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoint_registration: Option<String>,
    }

    impl SetState {
        pub fn new(
            activity_id: String,
            state: ActivityState,
            credentials: Option<Credentials>,
        ) -> Self {
            SetState {
                activity_id,
                state,
                timeout: Default::default(),
                credentials,
                endpoint_registration: None,
            }
        }
    }

    impl RpcMessage for SetState {
        const ID: &'static str = "SetActivityState";
        type Item = ();
        type Error = RpcMessageError;
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum Credentials {
        Sgx {
            requestor: Vec<u8>,
            enclave: Vec<u8>,
            // sha3-256
            payload_sha3: [u8; 32],
            enclave_hash: [u8; 32],
            ias_report: String,
            ias_sig: Vec<u8>,
        },
    }

    /// Set usage counters for the activity.
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SetUsage {
        pub activity_id: String,
        pub usage: ActivityUsage,
        pub timeout: Option<f32>,
    }

    impl RpcMessage for SetUsage {
        const ID: &'static str = "SetActivityUsage";
        type Item = ();
        type Error = RpcMessageError;
    }

    /// Get agreement ID of the activity.
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct GetAgreementId {
        pub activity_id: String,
        pub timeout: Option<f32>,
        pub role: Role,
    }

    impl RpcMessage for GetAgreementId {
        const ID: &'static str = "GetAgreementId";
        type Item = String;
        type Error = RpcMessageError;
    }

    /// The ExeUnit's own endpoint, for the requestor's calls of this
    /// activity. Sent once, before `SetState(Initialized)`; the provider
    /// vouches for the endpoint and keeps the offer until then. Authorized
    /// like `SetState`: by knowing the activity ID.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct RegisterEndpoint {
        pub activity_id: String,
        /// The ExeUnit endpoint's signed golem-p2p record.
        #[serde(with = "serde_bytes")]
        pub record: Vec<u8>,
        pub versions: Vec<u16>,
    }

    impl RpcMessage for RegisterEndpoint {
        const ID: &'static str = "RegisterEndpoint";
        type Item = RegisterEndpointResult;
        type Error = RpcMessageError;
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum RegisterEndpointResult {
        /// Provisional: the offer goes to the requestor only if
        /// `SetState(Initialized)` repeats `registration_id`.
        #[serde(rename_all = "camelCase")]
        Registered {
            registration_id: String,
            /// The requestor's signed golem-p2p record, if the provider has
            /// one; empty if not.
            #[serde(with = "serde_bytes")]
            requestor_record: Vec<u8>,
        },
        /// The activity uses the provider's yagna only.
        #[serde(rename_all = "camelCase")]
        Unavailable { reason: String },
    }

    /// A new record of an endpoint registered with `RegisterEndpoint`:
    /// golem-p2p re-signs it a third of the way through its lifetime and
    /// when the endpoint's addresses change. The provider keeps the latest
    /// for the requestor's `GetEndpoint`. The endpoint, its identity and
    /// instance stay the same, so the voucher does too. Authorized by the
    /// registration ID.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct UpdateEndpoint {
        pub activity_id: String,
        pub registration_id: String,
        /// The endpoint's signed golem-p2p record; `None`: the endpoint
        /// closed.
        #[serde(default, with = "serde_bytes")]
        pub record: Option<Vec<u8>>,
    }

    impl RpcMessage for UpdateEndpoint {
        const ID: &'static str = "UpdateEndpoint";
        type Item = ();
        type Error = RpcMessageError;
    }
}

/// Error message for activity service bus API.
#[derive(thiserror::Error, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RpcMessageError {
    #[error("Service error: {0}")]
    Service(String),
    #[error("Activity API error: {0}")]
    Activity(String),
    #[error("Bad request: {0}")]
    BadRequest(String),
    #[error("Usage limit exceeded: {0}")]
    UsageLimitExceeded(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Forbidden: {0}")]
    Forbidden(String),
    #[error("Timeout")]
    Timeout,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::DeserializeOwned;
    use std::sync::Mutex;
    use ya_service_bus::serialization;

    /// The messages as they were before the endpoint fields.
    mod old {
        use serde::{Deserialize, Serialize};
        use ya_client_model::activity::ActivityState;
        use ya_client_model::NodeId;

        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub struct Create {
            pub provider_id: NodeId,
            pub agreement_id: String,
            pub timeout: Option<f32>,
            #[serde(default)]
            pub requestor_pub_key: Option<Vec<u8>>,
        }

        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub struct CreateResponse {
            pub activity_id: String,
            pub credentials: Option<Credentials>,
        }

        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(untagged)]
        pub enum CreateResponseCompat {
            ActivityId(String),
            Response(CreateResponse),
        }

        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub struct SetState {
            pub activity_id: String,
            pub state: ActivityState,
            pub timeout: Option<f32>,
            #[serde(default)]
            pub credentials: Option<Credentials>,
        }

        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub enum Credentials {
            Sgx {
                requestor: Vec<u8>,
                enclave: Vec<u8>,
                // sha3-256
                payload_sha3: [u8; 32],
                enclave_hash: [u8; 32],
                ias_report: String,
                ias_sig: Vec<u8>,
            },
        }
    }

    /// The bus compresses bodies or not by a process wide switch (the net
    /// turns it on). Every encode here holds this lock.
    static COMPRESS: Mutex<()> = Mutex::new(());

    /// A body as the bus writes it.
    fn encode<T: Serialize>(value: &T, compress: bool) -> Vec<u8> {
        let _guard = COMPRESS.lock().unwrap_or_else(|e| e.into_inner());
        serialization::CONFIG.set_compress(compress);
        let body = serialization::to_vec(value);
        serialization::CONFIG.set_compress(false);
        body.unwrap()
    }

    /// A reply body as the bus writes it: the handler's result.
    fn reply<T: Serialize>(item: T, compress: bool) -> Vec<u8> {
        encode(&Ok::<_, RpcMessageError>(item), compress)
    }

    fn decode<T: DeserializeOwned>(body: &[u8]) -> T {
        serialization::from_slice(body).unwrap()
    }

    fn offer() -> DataChannelOffer {
        DataChannelOffer {
            voucher: (0..200u8).collect(),
            record: vec![0xab; 300],
            versions: vec![2],
        }
    }

    /// The same credentials as the new and the old type: none, and SGX.
    fn credentials() -> [(Option<local::Credentials>, Option<old::Credentials>); 2] {
        let sgx = local::Credentials::Sgx {
            requestor: vec![1, 2, 3],
            enclave: vec![4, 5],
            payload_sha3: [6; 32],
            enclave_hash: [7; 32],
            ias_report: "report".into(),
            ias_sig: vec![8; 16],
        };
        let sgx_old = old::Credentials::Sgx {
            requestor: vec![1, 2, 3],
            enclave: vec![4, 5],
            payload_sha3: [6; 32],
            enclave_hash: [7; 32],
            ias_report: "report".into(),
            ias_sig: vec![8; 16],
        };
        [(None, None), (Some(sgx), Some(sgx_old))]
    }

    /// `Create` as the new and the old type, with and without the public
    /// key.
    fn creates(record: Vec<u8>) -> [(Create, old::Create); 2] {
        [None, Some(vec![4; 33])].map(|requestor_pub_key| {
            let provider_id = NodeId::from([1u8; 20]);
            let new = Create {
                provider_id,
                agreement_id: "g1".into(),
                timeout: Some(30.0),
                requestor_pub_key: requestor_pub_key.clone(),
                requestor_record: record.clone(),
            };
            let old = old::Create {
                provider_id,
                agreement_id: "g1".into(),
                timeout: Some(30.0),
                requestor_pub_key,
            };
            (new, old)
        })
    }

    /// Without the requestor's record `Create` is byte for byte the old one,
    /// and a new provider reads an old requestor's.
    #[test]
    fn create_without_record_is_unchanged() {
        for compress in [false, true] {
            for (new, old) in creates(Vec::new()) {
                assert_eq!(encode(&new, compress), encode(&old, compress));
                let read: Create = decode(&encode(&old, compress));
                assert_eq!(read, new, "compress {compress}");
                assert!(read.requestor_record.is_empty());
            }
        }
    }

    /// An old provider skips the record; a new one reads it back.
    #[test]
    fn old_reads_create_with_record() {
        for compress in [false, true] {
            for (new, old) in creates(vec![0xab; 400]) {
                let read: old::Create = decode(&encode(&new, compress));
                assert_eq!(read, old, "compress {compress}");
                let back: Create = decode(&encode(&new, compress));
                assert_eq!(back, new, "compress {compress}");
            }
        }
    }

    /// Without an endpoint the answer is byte for byte the old one.
    #[test]
    fn create_answer_without_endpoint_is_unchanged() {
        for compress in [false, true] {
            for (credentials, old_credentials) in credentials() {
                let new = CreateResponseCompat::Response(CreateResponse {
                    activity_id: "a1".into(),
                    credentials,
                    endpoint: None,
                });
                let old = old::CreateResponseCompat::Response(old::CreateResponse {
                    activity_id: "a1".into(),
                    credentials: old_credentials,
                });
                assert_eq!(encode(&new, compress), encode(&old, compress));
                assert_eq!(reply(new, compress), reply(old, compress));
            }
            assert_eq!(
                reply(CreateResponseCompat::ActivityId("a1".into()), compress),
                reply(old::CreateResponseCompat::ActivityId("a1".into()), compress)
            );
        }
    }

    /// An old requestor skips the endpoint; a new one reads it back.
    #[test]
    fn old_reads_create_answer_with_endpoint() {
        for compress in [false, true] {
            for (credentials, old_credentials) in credentials() {
                let new = CreateResponseCompat::Response(CreateResponse {
                    activity_id: "a1".into(),
                    credentials,
                    endpoint: Some(Box::new(offer())),
                });
                let expected = old::CreateResponseCompat::Response(old::CreateResponse {
                    activity_id: "a1".into(),
                    credentials: old_credentials,
                });

                let old: old::CreateResponseCompat = decode(&encode(&new, compress));
                assert_eq!(old, expected, "compress {compress}");
                let old: Result<old::CreateResponseCompat, RpcMessageError> =
                    decode(&reply(new.clone(), compress));
                assert_eq!(old.unwrap(), expected, "compress {compress}");

                let back: Result<CreateResponseCompat, RpcMessageError> =
                    decode(&reply(new.clone(), compress));
                let back = back.unwrap();
                assert_eq!(back, new);
                assert_eq!(back.endpoint(), Some(&offer()));
            }
        }
    }

    /// A new requestor reads both forms of an old provider's answer.
    #[test]
    fn new_reads_old_create_answer() {
        for compress in [false, true] {
            for (credentials, old_credentials) in credentials() {
                let old = old::CreateResponseCompat::Response(old::CreateResponse {
                    activity_id: "a1".into(),
                    credentials: old_credentials,
                });
                let expected = CreateResponseCompat::Response(CreateResponse {
                    activity_id: "a1".into(),
                    credentials,
                    endpoint: None,
                });

                let new: CreateResponseCompat = decode(&encode(&old, compress));
                assert_eq!(new, expected, "compress {compress}");
                let new: Result<CreateResponseCompat, RpcMessageError> =
                    decode(&reply(old, compress));
                let new = new.unwrap();
                assert_eq!(new, expected, "compress {compress}");
                assert_eq!(new.endpoint(), None);
            }

            let new: Result<CreateResponseCompat, RpcMessageError> = decode(&reply(
                old::CreateResponseCompat::ActivityId("a1".into()),
                compress,
            ));
            let new = new.unwrap();
            assert_eq!(new, CreateResponseCompat::ActivityId("a1".into()));
            assert_eq!(new.endpoint(), None);
            assert_eq!(CreateResponse::from(new).endpoint, None);
        }
    }

    /// Without a registration `SetState` is the old message; each side
    /// reads the other's.
    #[test]
    fn set_state_registration_compat() {
        let initialized = || {
            ActivityState::from(ya_client_model::activity::StatePair(
                ya_client_model::activity::State::Initialized,
                None,
            ))
        };
        for compress in [false, true] {
            for (credentials, old_credentials) in credentials() {
                let mut new = local::SetState::new("a1".into(), initialized(), credentials);
                let old = old::SetState {
                    activity_id: "a1".into(),
                    state: initialized(),
                    timeout: None,
                    credentials: old_credentials,
                };
                assert_eq!(encode(&new, compress), encode(&old, compress));
                let back: local::SetState = decode(&encode(&old, compress));
                assert_eq!(back, new);

                new.endpoint_registration = Some("r1".into());
                let read: old::SetState = decode(&encode(&new, compress));
                assert_eq!(read, old, "compress {compress}");
                let back: local::SetState = decode(&encode(&new, compress));
                assert_eq!(back.endpoint_registration.as_deref(), Some("r1"));
            }
        }
    }

    /// `GetEndpoint` is new (an older provider answers it with a bus
    /// error): its request and both forms of its answer read back, also
    /// with keys a later version may add.
    #[test]
    fn get_endpoint_compat() {
        /// A later requestor's request.
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct LaterRequest {
            activity_id: String,
            max_age: u32,
        }
        /// A later provider's offer.
        #[derive(Clone, Serialize)]
        #[serde(rename_all = "camelCase")]
        struct LaterOffer {
            #[serde(with = "serde_bytes")]
            voucher: Vec<u8>,
            #[serde(with = "serde_bytes")]
            record: Vec<u8>,
            versions: Vec<u16>,
            relay_hint: String,
        }

        for compress in [false, true] {
            let request = GetEndpoint {
                activity_id: "a1".into(),
            };
            let back: GetEndpoint = decode(&encode(&request, compress));
            assert_eq!(back, request);
            let later = LaterRequest {
                activity_id: "a1".into(),
                max_age: 5,
            };
            let back: GetEndpoint = decode(&encode(&later, compress));
            assert_eq!(back, request, "compress {compress}");

            for answer in [Some(offer()), None] {
                let back: Result<Option<DataChannelOffer>, RpcMessageError> =
                    decode(&reply(answer.clone(), compress));
                assert_eq!(back.unwrap(), answer, "compress {compress}");
            }
            let later = LaterOffer {
                voucher: offer().voucher,
                record: offer().record,
                versions: offer().versions,
                relay_hint: "relay".into(),
            };
            let back: Result<Option<DataChannelOffer>, RpcMessageError> =
                decode(&reply(Some(later), compress));
            assert_eq!(back.unwrap(), Some(offer()), "compress {compress}");
            let back: Result<Option<DataChannelOffer>, RpcMessageError> = decode(&encode(
                &Err::<Option<DataChannelOffer>, _>(RpcMessageError::Forbidden("no".into())),
                compress,
            ));
            assert!(matches!(back, Err(RpcMessageError::Forbidden(_))));
        }
    }

    /// `UpdateEndpoint` reads back with a record and without one (the
    /// endpoint closed).
    #[test]
    fn update_endpoint_compat() {
        for compress in [false, true] {
            for record in [Some(vec![0xab; 300]), None] {
                let msg = local::UpdateEndpoint {
                    activity_id: "a1".into(),
                    registration_id: "r1".into(),
                    record,
                };
                let back: local::UpdateEndpoint = decode(&encode(&msg, compress));
                assert_eq!(back, msg, "compress {compress}");
            }
        }
    }
}
