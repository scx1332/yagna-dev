//! The voucher: the agreement's provider identity `P` states that the
//! golem-p2p endpoint `X` with identity `E` acts for it in activity `A` of
//! agreement `G` with requestor `R`, until `T`.
//!
//! Signed by the provider's yagna (activity service, `identity::Sign`) and
//! checked by the requestor's yagna before it admits the endpoint. The
//! signed bytes are exactly the transmitted `postcard(Voucher)`, under a
//! domain tag of its own, so no other yagna or golem-p2p signature can be
//! taken for a voucher.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use golem_p2p::{NodeId, Signature};

/// Domain tag: golem-p2p records use "golem-p2p/node-record/v1\0",
/// certificates "golem-p2p/membership/v1\0".
pub const VOUCHER_DOMAIN: &[u8] = b"yagna/data-channel/voucher/v1\0";
pub const VOUCHER_VERSION: u8 = 1;
pub const MAX_VOUCHER_SIZE: usize = 1024;
/// Issued vouchers are valid this long; verifiers refuse more than 1 h.
pub const VOUCHER_LIFETIME: Duration = Duration::from_secs(600);
pub const MAX_VOUCHER_LIFETIME: Duration = Duration::from_secs(3600);
/// As golem-p2p's records.
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(300);
/// Longest agreement or activity ID in a voucher.
pub const MAX_ID_LEN: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoucherRole {
    /// The subject is an ExeUnit acting for `principal`, the provider.
    ExeUnit,
    /// Reserved: the subject acts for `principal`, the requestor.
    RequestorAgent,
}

/// What the principal signs. Field order is the wire format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Voucher {
    pub version: u8,
    pub role: VoucherRole,
    /// `P`, who signs.
    pub principal: [u8; 20],
    /// `R`, the only node that may accept it.
    pub counterparty: [u8; 20],
    pub agreement_id: String,
    pub activity_id: String,
    /// `E`, the endpoint's identity.
    pub subject: [u8; 20],
    /// `X`, the endpoint's iroh ID.
    pub subject_endpoint: [u8; 32],
    /// `instance_id` of the subject's record.
    pub subject_instance: [u8; 16],
    /// Unix seconds.
    pub issued_at: u64,
    pub expires_at: u64,
    /// Random; for logs and audit.
    pub nonce: [u8; 16],
}

/// Wire form: `postcard(SignedVoucher)`, at most [`MAX_VOUCHER_SIZE`] bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedVoucher {
    /// `postcard(Voucher)`.
    pub payload: Vec<u8>,
    /// 65 bytes, `v || r || s`.
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum VoucherError {
    #[error("voucher too large ({0} B)")]
    TooLarge(usize),
    #[error("malformed voucher: {0}")]
    Malformed(&'static str),
    #[error("unsupported voucher version {0}")]
    Version(u8),
    #[error("voucher not valid now: {0}")]
    Expiry(&'static str),
    #[error("voucher signature does not recover its principal")]
    Signature,
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

impl Voucher {
    /// A voucher for an ExeUnit endpoint, valid for [`VOUCHER_LIFETIME`].
    #[allow(clippy::too_many_arguments)]
    pub fn exe_unit(
        principal: NodeId,
        counterparty: NodeId,
        agreement_id: &str,
        activity_id: &str,
        subject: NodeId,
        subject_endpoint: [u8; 32],
        subject_instance: [u8; 16],
        now: SystemTime,
    ) -> Self {
        let issued_at = unix(now);
        Voucher {
            version: VOUCHER_VERSION,
            role: VoucherRole::ExeUnit,
            principal: *principal.as_bytes(),
            counterparty: *counterparty.as_bytes(),
            agreement_id: agreement_id.to_string(),
            activity_id: activity_id.to_string(),
            subject: *subject.as_bytes(),
            subject_endpoint,
            subject_instance,
            issued_at,
            expires_at: issued_at + VOUCHER_LIFETIME.as_secs(),
            nonce: rand::random(),
        }
    }

    pub fn principal(&self) -> NodeId {
        NodeId::from_bytes(self.principal)
    }

    pub fn counterparty(&self) -> NodeId {
        NodeId::from_bytes(self.counterparty)
    }

    pub fn subject(&self) -> NodeId {
        NodeId::from_bytes(self.subject)
    }

    /// The bytes to sign.
    pub fn encode(&self) -> Vec<u8> {
        // Fixed-size fields and strings: encoding cannot fail.
        postcard::to_allocvec(self).expect("voucher encoding")
    }

    /// `sha256(VOUCHER_DOMAIN || payload)`: what the principal signs.
    pub fn digest_of(payload: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(VOUCHER_DOMAIN);
        h.update(payload);
        h.finalize().into()
    }

    fn validate(&self, now: SystemTime) -> Result<(), VoucherError> {
        if self.version != VOUCHER_VERSION {
            return Err(VoucherError::Version(self.version));
        }
        if self.agreement_id.is_empty()
            || self.agreement_id.len() > MAX_ID_LEN
            || self.activity_id.is_empty()
            || self.activity_id.len() > MAX_ID_LEN
        {
            return Err(VoucherError::Malformed("agreement or activity ID length"));
        }
        if self.expires_at <= self.issued_at {
            return Err(VoucherError::Expiry("expires before it was issued"));
        }
        if self.expires_at - self.issued_at > MAX_VOUCHER_LIFETIME.as_secs() {
            return Err(VoucherError::Expiry("lifetime above the limit"));
        }
        let now = unix(now);
        let skew = MAX_CLOCK_SKEW.as_secs();
        if self.issued_at > now.saturating_add(skew) {
            return Err(VoucherError::Expiry("issued in the future"));
        }
        if self.expires_at.saturating_add(skew) < now {
            return Err(VoucherError::Expiry("expired"));
        }
        Ok(())
    }
}

impl SignedVoucher {
    /// The wire form of a signed voucher.
    pub fn assemble(payload: Vec<u8>, signature: Vec<u8>) -> Vec<u8> {
        postcard::to_allocvec(&SignedVoucher { payload, signature }).expect("voucher encoding")
    }

    /// Strict decode (no trailing bytes), size limit, version, lifetime
    /// bounds, and the signature recovers `principal` (golem-p2p's
    /// `Signature::recover_node_id`, which also refuses high-s). Does not
    /// check the role, the agreement or the activity: that is the caller's
    /// job.
    pub fn verify(bytes: &[u8], now: SystemTime) -> Result<Voucher, VoucherError> {
        if bytes.len() > MAX_VOUCHER_SIZE {
            return Err(VoucherError::TooLarge(bytes.len()));
        }
        let (signed, rest): (SignedVoucher, _) =
            postcard::take_from_bytes(bytes).map_err(|_| VoucherError::Malformed("encoding"))?;
        if !rest.is_empty() {
            return Err(VoucherError::Malformed("trailing bytes"));
        }
        let (voucher, rest): (Voucher, _) = postcard::take_from_bytes(&signed.payload)
            .map_err(|_| VoucherError::Malformed("payload encoding"))?;
        if !rest.is_empty() {
            return Err(VoucherError::Malformed("trailing payload bytes"));
        }
        voucher.validate(now)?;
        let signature =
            Signature::from_slice(&signed.signature).map_err(|_| VoucherError::Signature)?;
        match signature.recover_node_id(&Voucher::digest_of(&signed.payload)) {
            Ok(signer) if signer == voucher.principal() => Ok(voucher),
            _ => Err(VoucherError::Signature),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use golem_p2p::record::NodeRecord;
    use golem_p2p::InMemorySigner;

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    struct Keys {
        signer: InMemorySigner,
        p: NodeId,
        r: NodeId,
        e: NodeId,
    }

    fn keys() -> Keys {
        let signer = InMemorySigner::new();
        let (p, r, e) = (signer.generate(), signer.generate(), signer.generate());
        Keys { signer, p, r, e }
    }

    fn voucher(k: &Keys) -> Voucher {
        Voucher::exe_unit(
            k.p,
            k.r,
            "agreement",
            "activity",
            k.e,
            [7; 32],
            [9; 16],
            now(),
        )
    }

    fn sign_as(k: &Keys, id: NodeId, payload: &[u8]) -> Vec<u8> {
        let digest = Voucher::digest_of(payload);
        k.signer
            .sign_blocking(id, &digest)
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    fn signed(k: &Keys, v: &Voucher) -> Vec<u8> {
        let payload = v.encode();
        let sig = sign_as(k, k.p, &payload);
        SignedVoucher::assemble(payload, sig)
    }

    #[test]
    fn round_trip() {
        let k = keys();
        let v = voucher(&k);
        let back = SignedVoucher::verify(&signed(&k, &v), now()).unwrap();
        assert_eq!(back, v);
        assert_eq!(back.principal(), k.p);
        assert_eq!(back.counterparty(), k.r);
        assert_eq!(back.subject(), k.e);
        assert_eq!(back.role, VoucherRole::ExeUnit);
        assert_eq!(back.expires_at - back.issued_at, 600);
    }

    /// What yagna's identity service returns for `identity::Sign` of a
    /// 32-byte payload: ethsign over the payload as a prehash, `v || r || s`.
    #[test]
    fn identity_service_signature() {
        let secret = ethsign::SecretKey::from_raw(&[42; 32]).unwrap();
        let p = NodeId::from_bytes(*secret.public().address());
        let k = keys();
        let v = Voucher::exe_unit(p, k.r, "g", "a", k.e, [1; 32], [2; 16], now());
        let payload = v.encode();
        let s = secret.sign(&Voucher::digest_of(&payload)).unwrap();
        assert!(s.v == 0 || s.v == 1);
        let mut sig = vec![s.v];
        sig.extend_from_slice(&s.r);
        sig.extend_from_slice(&s.s);
        assert_eq!(sig.len(), 65);
        let bytes = SignedVoucher::assemble(payload.clone(), sig.clone());
        assert_eq!(SignedVoucher::verify(&bytes, now()).unwrap(), v);

        // The legacy Ethereum offset of v is accepted too.
        let mut legacy = sig.clone();
        legacy[0] += 27;
        let bytes = SignedVoucher::assemble(payload, legacy);
        assert!(SignedVoucher::verify(&bytes, now()).is_ok());
    }

    /// n - s with v flipped is the same signature in high-s form; refused.
    #[test]
    fn high_s_refused() {
        const N: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        let k = keys();
        let payload = voucher(&k).encode();
        let mut sig = sign_as(&k, k.p, &payload);
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = N[i] as i16 - sig[33 + i] as i16 - borrow;
            borrow = (d < 0) as i16;
            sig[33 + i] = d.rem_euclid(256) as u8;
        }
        sig[0] ^= 1;
        let bytes = SignedVoucher::assemble(payload, sig);
        assert_eq!(
            SignedVoucher::verify(&bytes, now()),
            Err(VoucherError::Signature)
        );
    }

    #[test]
    fn every_payload_byte_is_signed() {
        let k = keys();
        let payload = voucher(&k).encode();
        let sig = sign_as(&k, k.p, &payload);
        for i in 0..payload.len() {
            let mut p = payload.clone();
            p[i] ^= 0x01;
            let bytes = SignedVoucher::assemble(p, sig.clone());
            assert!(
                SignedVoucher::verify(&bytes, now()).is_err(),
                "flipped byte {i} still verifies"
            );
        }
    }

    #[test]
    fn signed_by_someone_else() {
        let k = keys();
        let payload = voucher(&k).encode();
        let sig = sign_as(&k, k.e, &payload);
        let bytes = SignedVoucher::assemble(payload, sig);
        assert_eq!(
            SignedVoucher::verify(&bytes, now()),
            Err(VoucherError::Signature)
        );
    }

    #[test]
    fn expiry_and_skew_edges() {
        let k = keys();
        let v = voucher(&k);
        let bytes = signed(&k, &v);
        let at = |secs: u64| UNIX_EPOCH + Duration::from_secs(secs);

        // Issued up to 5 minutes in the future (the verifier's clock is behind).
        assert!(SignedVoucher::verify(&bytes, at(v.issued_at - 300)).is_ok());
        assert!(SignedVoucher::verify(&bytes, at(v.issued_at - 301)).is_err());
        // Accepted up to 5 minutes after expiry.
        assert!(SignedVoucher::verify(&bytes, at(v.expires_at + 300)).is_ok());
        assert_eq!(
            SignedVoucher::verify(&bytes, at(v.expires_at + 301)),
            Err(VoucherError::Expiry("expired"))
        );
    }

    #[test]
    fn lifetime_limits() {
        let k = keys();
        let mut v = voucher(&k);
        v.expires_at = v.issued_at + 3600;
        assert!(SignedVoucher::verify(&signed(&k, &v), now()).is_ok());
        v.expires_at = v.issued_at + 3601;
        assert_eq!(
            SignedVoucher::verify(&signed(&k, &v), now()),
            Err(VoucherError::Expiry("lifetime above the limit"))
        );
        v.expires_at = v.issued_at;
        assert!(SignedVoucher::verify(&signed(&k, &v), now()).is_err());
    }

    #[test]
    fn strict_encoding() {
        let k = keys();
        let v = voucher(&k);
        let mut bytes = signed(&k, &v);
        bytes.push(0);
        assert_eq!(
            SignedVoucher::verify(&bytes, now()),
            Err(VoucherError::Malformed("trailing bytes"))
        );

        // Trailing bytes inside the signed payload.
        let mut payload = v.encode();
        payload.push(0);
        let sig = sign_as(&k, k.p, &payload);
        assert_eq!(
            SignedVoucher::verify(&SignedVoucher::assemble(payload, sig), now()),
            Err(VoucherError::Malformed("trailing payload bytes"))
        );

        let mut other = v.clone();
        other.version = 2;
        assert_eq!(
            SignedVoucher::verify(&signed(&k, &other), now()),
            Err(VoucherError::Version(2))
        );
    }

    #[test]
    fn size_limits() {
        let k = keys();
        let mut v = voucher(&k);
        v.agreement_id = "g".repeat(MAX_ID_LEN + 1);
        assert_eq!(
            SignedVoucher::verify(&signed(&k, &v), now()),
            Err(VoucherError::Malformed("agreement or activity ID length"))
        );
        v.agreement_id = "g".repeat(MAX_ID_LEN);
        v.activity_id = "a".repeat(MAX_ID_LEN);
        let bytes = signed(&k, &v);
        assert!(bytes.len() <= MAX_VOUCHER_SIZE);
        assert!(SignedVoucher::verify(&bytes, now()).is_ok());

        let big = vec![0u8; MAX_VOUCHER_SIZE + 1];
        assert_eq!(
            SignedVoucher::verify(&big, now()),
            Err(VoucherError::TooLarge(MAX_VOUCHER_SIZE + 1))
        );
    }

    /// A signature over the golem-p2p record digest of the same bytes is not
    /// a voucher signature.
    #[test]
    fn other_domain_does_not_verify() {
        let k = keys();
        let payload = voucher(&k).encode();
        let digest = NodeRecord::digest_of(&payload);
        let sig = k.signer.sign_blocking(k.p, &digest).unwrap();
        let bytes = SignedVoucher::assemble(payload, sig.as_bytes().to_vec());
        assert_eq!(
            SignedVoucher::verify(&bytes, now()),
            Err(VoucherError::Signature)
        );
    }
}
