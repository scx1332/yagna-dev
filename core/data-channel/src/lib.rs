//! The data channel: a direct golem-p2p connection between an ExeUnit and
//! the requestor's yagna. Control (agreements, activity, usage, payments)
//! stays on yagna's GSB.
//!
//! * The ExeUnit runs its own golem-p2p endpoint with a throwaway identity
//!   ([`client`]).
//! * The provider's yagna vouches for that endpoint with a [`voucher`] signed
//!   by the agreement's provider identity; the requestor's yagna checks it
//!   and admits the endpoint ([`admission`]).
//! * The requestor dials the endpoint and sends its calls for the activity
//!   there; the ExeUnit serves them ([`exeunit`]).
//! * The side behind a NAT opens it toward the other before the other
//!   dials, so that a direct path can form ([`nat`]).
//!
//! The same parts also carry gftp downloads, with the ExeUnit dialing: one
//! stream per transfer on the requestor's endpoint, or several for the byte
//! ranges of a large file ([`ranges`]); a 4-byte preamble tells data streams
//! from GSB streams there. Frames are in [`proto`]; the requestor side is
//! [`server`]. Downloads (`Get`) only, open networks only. This yagna does
//! not use the file parts: gftp transfers stay on GSB.

pub mod admission;
pub mod client;
pub mod exeunit;
pub mod gsb;
pub mod nat;
pub mod proto;
pub mod ranges;
pub mod server;
pub mod voucher;

pub use golem_p2p;

/// Data channel protocol versions this build speaks.
pub const VERSIONS: &[u16] = &[proto::PROTOCOL_VERSION];

/// The NodeId of golem-p2p, which is what the data channel uses throughout.
pub type NodeId = golem_p2p::NodeId;

/// Hex of a SHA3-256 digest, as gftp writes its hashes.
pub(crate) fn hex_sha3(hasher: sha3::Sha3_256) -> String {
    use sha3::Digest;
    hex::encode(hasher.finalize())
}
