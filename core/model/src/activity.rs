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

    /// Public bus address of the VPN TCP proxy for the VM with address `ip`
    /// in network `network_id` ([`VpnTcpOpen`](super::VpnTcpOpen),
    /// [`VpnTcpWrite`](super::VpnTcpWrite)).
    pub fn network_tcp_id(network_id: &str, ip: &str) -> String {
        format!("/public/vpn/{}/tcp/{}", network_id, ip)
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
}

impl From<CreateResponseCompat> for CreateResponse {
    fn from(compat: CreateResponseCompat) -> Self {
        match compat {
            CreateResponseCompat::ActivityId(activity_id) => CreateResponse {
                activity_id,
                credentials: None,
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

/// Experimental VPN TCP proxy (`YA_VPN_TCP_PROXY`): opens a TCP connection
/// to `port` of the VM at the address the call is sent to
/// ([`exeunit::network_tcp_id`]). The reply stream lives as long as the
/// connection: `Connected` first, then `Data` and at most one `Eof`, then
/// `Closed`; or an error. Dropping the stream resets the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnTcpOpen {
    /// [`VpnTcpOpen::VERSION`].
    pub version: u16,
    /// Chosen by the caller: 128 random bits, hex.
    pub conn_id: String,
    pub port: u16,
    /// The ExeUnit caps it at 30 s.
    pub connect_timeout_ms: u32,
}

impl VpnTcpOpen {
    /// 2: up to [`VpnTcpWrite::MAX_IN_FLIGHT`] writes on their way at once.
    /// 1: one write at a time.
    /// The ExeUnit takes both.
    pub const VERSION: u16 = 2;
    /// The oldest version the ExeUnit takes.
    pub const MIN_VERSION: u16 = 1;
}

impl RpcStreamMessage for VpnTcpOpen {
    const ID: &'static str = "VpnTcpOpen";
    type Item = VpnTcpEvent;
    type Error = VpnTcpError;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VpnTcpEvent {
    /// The first item, once. `local_port` is the port the VM sees the
    /// connection come from.
    #[serde(rename_all = "camelCase")]
    Connected { local_port: u16 },
    /// 1 to 64 KiB of bytes from the VM.
    Data(#[serde(with = "serde_bytes")] Vec<u8>),
    /// The VM sent FIN: no more `Data`.
    Eof,
    /// Both directions are done; the last item.
    Closed,
}

/// Bytes for a connection opened with [`VpnTcpOpen`], sent to the same
/// address. Up to [`VpnTcpWrite::MAX_IN_FLIGHT`] writes of a connection, with
/// [`VpnTcpWrite::MAX_IN_FLIGHT_DATA`] bytes in all, may be on their way at
/// once, and they may arrive in any order: the ExeUnit passes a write on to
/// the VM side only once all bytes before its `offset` are taken. Answered
/// once the bytes are taken by the VM side, with the number of bytes taken
/// so far (`offset` plus the length of `data`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnTcpWrite {
    pub conn_id: String,
    /// The number of bytes of the connection that come before `data`.
    pub offset: u64,
    /// At most [`VpnTcpWrite::MAX_DATA`] bytes.
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    /// FIN to the VM after `data`.
    pub fin: bool,
    /// Abort the connection (RST to the VM); `data` and `fin` are ignored.
    pub reset: bool,
}

impl VpnTcpWrite {
    pub const MAX_DATA: usize = 1024 * 1024;
    /// Writes of one connection on their way at once.
    pub const MAX_IN_FLIGHT: usize = 4;
    /// Bytes of one connection on their way at once (the data of its
    /// writes on their way), and how far beyond the bytes taken so far the
    /// data of a write may end.
    pub const MAX_IN_FLIGHT_DATA: usize = 2 * 1024 * 1024;
}

impl RpcMessage for VpnTcpWrite {
    const ID: &'static str = "VpnTcpWrite";
    type Item = u64;
    type Error = VpnTcpError;
}

#[derive(thiserror::Error, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VpnTcpError {
    #[error("connection refused")]
    Refused,
    #[error("connect timeout")]
    Timeout,
    #[error("unreachable")]
    Unreachable,
    #[error("forbidden")]
    Forbidden,
    #[error("too many connections")]
    Busy,
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("connection reset")]
    Reset,
    #[error("unknown connection")]
    UnknownConnection,
    #[error("internal error: {0}")]
    Internal(String),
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
#[derive(Clone, Debug, Serialize, Deserialize)]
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
