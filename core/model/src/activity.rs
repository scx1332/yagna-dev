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

/// Offer of a data channel: the agreement's provider identity vouches for
/// the golem-p2p endpoint of an ExeUnit. Sent by the provider yagna to the
/// agreement's requestor identity (`/from/P/to/R/public/activity`).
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

impl RpcMessage for DataChannelOffer {
    const ID: &'static str = "DataChannelOffer";
    type Item = DataChannelAccept;
    type Error = RpcMessageError;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataChannelAccept {
    pub version: u16,
    /// The requestor yagna endpoint's signed golem-p2p record.
    #[serde(with = "serde_bytes")]
    pub record: Vec<u8>,
    /// Unix seconds; offer again before this.
    pub admitted_until: u64,
    /// Concurrent data streams the requestor serves for this endpoint.
    pub max_streams: u16,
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

    /// Asks the provider yagna to offer a data channel to the requestor for
    /// the ExeUnit endpoint of `record`. Authorized like `SetState`: by
    /// knowing the activity ID.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OpenDataChannel {
        pub activity_id: String,
        /// The ExeUnit endpoint's signed golem-p2p record.
        #[serde(with = "serde_bytes")]
        pub record: Vec<u8>,
        pub versions: Vec<u16>,
    }

    impl RpcMessage for OpenDataChannel {
        const ID: &'static str = "OpenDataChannel";
        type Item = OpenDataChannelResult;
        type Error = RpcMessageError;
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum OpenDataChannelResult {
        Granted(DataChannelGrant),
        /// Not now or not at all; the ExeUnit uses gftp over GSB.
        #[serde(rename_all = "camelCase")]
        Unavailable {
            reason: String,
            /// `None`: do not ask again during this activity.
            retry_after_secs: Option<u32>,
        },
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
            /// The requestor's record as the provider's net knows it; empty
            /// if it knows none.
            #[serde(with = "serde_bytes")]
            requestor_record: Vec<u8>,
        },
        /// The activity uses the provider's yagna only.
        #[serde(rename_all = "camelCase")]
        Unavailable { reason: String },
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct DataChannelGrant {
        pub version: u16,
        pub requestor_id: NodeId,
        #[serde(with = "serde_bytes")]
        pub requestor_record: Vec<u8>,
        #[serde(with = "serde_bytes")]
        pub voucher: Vec<u8>,
        /// Unix seconds.
        pub admitted_until: u64,
        pub max_streams: u16,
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
    use ya_service_bus::serialization;

    /// `CreateResponse` and `CreateResponseCompat` as they were before the
    /// `endpoint` field.
    mod old {
        use super::super::local;
        use serde::{Deserialize, Serialize};

        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub struct CreateResponse {
            pub activity_id: String,
            pub credentials: Option<local::Credentials>,
        }

        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(untagged)]
        pub enum CreateResponseCompat {
            ActivityId(String),
            Response(CreateResponse),
        }
    }

    fn offer() -> DataChannelOffer {
        DataChannelOffer {
            voucher: (0..200u8).collect(),
            record: vec![0xab; 300],
            versions: vec![2],
        }
    }

    fn sgx() -> local::Credentials {
        local::Credentials::Sgx {
            requestor: vec![1, 2, 3],
            enclave: vec![4, 5],
            payload_sha3: [6; 32],
            enclave_hash: [7; 32],
            ias_report: "report".into(),
            ias_sig: vec![8; 16],
        }
    }

    fn encode<T: Serialize>(value: &T, compress: bool) -> Vec<u8> {
        serialization::CONFIG.set_compress(compress);
        let body = serialization::to_vec(value).unwrap();
        serialization::CONFIG.set_compress(false);
        body
    }

    /// One test, because the compression switch is process wide.
    #[test]
    fn create_response_endpoint_compat() {
        for compress in [false, true] {
            for credentials in [None, Some(sgx())] {
                let new = CreateResponseCompat::Response(CreateResponse {
                    activity_id: "a1".into(),
                    credentials: credentials.clone(),
                    endpoint: Some(Box::new(offer())),
                });

                // An old requestor: the bare enum and the reply envelope.
                let body = encode(&new, compress);
                let old: old::CreateResponseCompat = serialization::from_slice(&body).unwrap();
                assert_eq!(
                    old,
                    old::CreateResponseCompat::Response(old::CreateResponse {
                        activity_id: "a1".into(),
                        credentials: credentials.clone(),
                    }),
                    "compress {compress}"
                );
                let body = encode(&Ok::<_, RpcMessageError>(new.clone()), compress);
                let old: Result<old::CreateResponseCompat, RpcMessageError> =
                    serialization::from_slice(&body).unwrap();
                assert_eq!(old.unwrap().activity_id_old(), "a1");

                // A new requestor reads the field back.
                let back: CreateResponseCompat =
                    serialization::from_slice(&encode(&new, compress)).unwrap();
                assert_eq!(back, new);

                // A new requestor and an old provider: no field.
                let from_old = old::CreateResponseCompat::Response(old::CreateResponse {
                    activity_id: "a1".into(),
                    credentials: credentials.clone(),
                });
                let back: CreateResponseCompat =
                    serialization::from_slice(&encode(&from_old, compress)).unwrap();
                assert_eq!(back.endpoint(), None);
                assert_eq!(back.credentials(), credentials.as_ref());
            }

            // Without the field the answer is byte for byte the old one.
            let new = CreateResponseCompat::Response(CreateResponse {
                activity_id: "a1".into(),
                credentials: Some(sgx()),
                endpoint: None,
            });
            let old = old::CreateResponseCompat::Response(old::CreateResponse {
                activity_id: "a1".into(),
                credentials: Some(sgx()),
            });
            assert_eq!(encode(&new, compress), encode(&old, compress));

            let bare: CreateResponseCompat = serialization::from_slice(&encode(
                &old::CreateResponseCompat::ActivityId("a1".into()),
                compress,
            ))
            .unwrap();
            assert_eq!(bare, CreateResponseCompat::ActivityId("a1".into()));
        }
    }

    #[test]
    fn set_state_registration_compat() {
        /// `SetState` before `endpoint_registration`.
        #[derive(Debug, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct OldSetState {
            activity_id: String,
            state: ActivityState,
            timeout: Option<f32>,
            #[serde(default)]
            credentials: Option<local::Credentials>,
        }

        let state = ActivityState::from(ya_client_model::activity::StatePair(
            ya_client_model::activity::State::Initialized,
            None,
        ));
        let mut new = local::SetState::new("a1".into(), state.clone(), None);
        let old = OldSetState {
            activity_id: "a1".into(),
            state,
            timeout: None,
            credentials: None,
        };
        // Without a registration the message is the old one.
        assert_eq!(
            serialization::to_vec(&new).unwrap(),
            serialization::to_vec(&old).unwrap()
        );
        let back: local::SetState =
            serialization::from_slice(&serialization::to_vec(&old).unwrap()).unwrap();
        assert_eq!(back.endpoint_registration, None);

        new.endpoint_registration = Some("r1".into());
        let body = serialization::to_vec(&new).unwrap();
        let old: OldSetState = serialization::from_slice(&body).unwrap();
        assert_eq!(old.activity_id, "a1");
        let back: local::SetState = serialization::from_slice(&body).unwrap();
        assert_eq!(back.endpoint_registration.as_deref(), Some("r1"));
    }

    impl old::CreateResponseCompat {
        fn activity_id_old(&self) -> &str {
            match self {
                Self::ActivityId(v) => v,
                Self::Response(r) => &r.activity_id,
            }
        }
    }
}
