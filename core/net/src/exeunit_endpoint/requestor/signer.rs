//! [`golem_p2p::Signer`] over the identity service.
//!
//! golem-p2p signs its node record with every identity the record lists: it
//! asks the signer for a yagna-format signature (`v || r || s`, `v` in
//! `{0, 1}`, 65 bytes) over a 32-byte digest, without any message prefix.
//! That is exactly what `identity::Sign` returns for a 32-byte payload: the
//! identity service signs the payload as a prehash with ethsign
//! (`IdentityKey::sign` in `core/identity/src/id_key.rs`). golem-p2p
//! verifies every signature it gets by recovering the signer's address, so
//! a mismatch fails loudly at `bind`. The test at the end of this file checks
//! the format against golem-p2p.
//!
//! The GSB client is not `Send`, while [`golem_p2p::Signer::sign`] returns a
//! `Send` future that runs on the links' runtime. So [`GsbSigner`] only
//! sends the request over a channel; [`serve`] runs on the net thread and
//! makes the GSB call.

use tokio::sync::{mpsc, oneshot};

use ya_core_model::identity;
use ya_data_channel::golem_p2p::signer::BoxFuture;
use ya_data_channel::golem_p2p::{self as golem_p2p, SignError, Signature};
use ya_service_bus::{typed, RpcEndpoint};

use super::super::from_p2p;

pub(super) struct SignRequest {
    node_id: golem_p2p::NodeId,
    digest: [u8; 32],
    reply: oneshot::Sender<Result<Signature, SignError>>,
}

/// The signer handed to golem-p2p.
#[derive(Clone)]
pub(super) struct GsbSigner {
    tx: mpsc::Sender<SignRequest>,
}

impl GsbSigner {
    pub(super) fn new(tx: mpsc::Sender<SignRequest>) -> Self {
        Self { tx }
    }
}

fn stopped() -> SignError {
    SignError::Backend("net service stopped".into())
}

impl golem_p2p::Signer for GsbSigner {
    fn sign(
        &self,
        node_id: golem_p2p::NodeId,
        digest: [u8; 32],
    ) -> BoxFuture<'_, Result<Signature, SignError>> {
        Box::pin(async move {
            let (reply, rx) = oneshot::channel();
            self.tx
                .send(SignRequest {
                    node_id,
                    digest,
                    reply,
                })
                .await
                .map_err(|_| stopped())?;
            rx.await.map_err(|_| stopped())?
        })
    }
}

/// Answers sign requests on the net thread until every [`GsbSigner`] is gone.
pub(super) async fn serve(mut rx: mpsc::Receiver<SignRequest>) {
    while let Some(req) = rx.recv().await {
        tokio::task::spawn_local(async move {
            let result = sign(req.node_id, req.digest).await;
            if let Err(e) = &result {
                log::warn!(
                    "Signing the record of the ExeUnit links' endpoint as {} failed: {e}",
                    req.node_id
                );
            }
            let _ = req.reply.send(result);
        });
    }
}

async fn sign(node_id: golem_p2p::NodeId, digest: [u8; 32]) -> Result<Signature, SignError> {
    let bytes = typed::service(identity::BUS_ID)
        .send(identity::Sign {
            node_id: from_p2p(node_id),
            payload: digest.to_vec(),
        })
        .await
        .map_err(|e| SignError::Backend(e.to_string()))?
        .map_err(|e| match e {
            identity::Error::NodeNotFound(_) => SignError::UnknownIdentity(node_id),
            e => SignError::Backend(e.to_string()),
        })?;
    Signature::from_slice(&bytes).map_err(|e| {
        SignError::Backend(format!(
            "identity service returned an invalid signature: {e}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use ya_data_channel::golem_p2p::record::NodeRecord;
    use ya_data_channel::golem_p2p::Signature;

    /// What the identity service does for `identity::Sign`
    /// (`IdentityKey::sign`): ethsign signs the payload as a prehash, and the
    /// result is laid out as `v || r || s`.
    fn identity_service_sign(secret: &ethsign::SecretKey, payload: &[u8]) -> Vec<u8> {
        let s = secret.sign(payload).unwrap();
        let mut v = Vec::with_capacity(65);
        v.push(s.v);
        v.extend_from_slice(&s.r[..]);
        v.extend_from_slice(&s.s[..]);
        v
    }

    #[test]
    fn identity_service_signature_verifies_in_golem_p2p() {
        for seed in 1u8..=16 {
            let secret = ethsign::SecretKey::from_raw(&[seed; 32]).unwrap();
            let address = secret.public().address().to_vec();

            // A record digest (domain-separated SHA-256 of a payload), as
            // golem-p2p asks the signer to sign it.
            let digest = NodeRecord::digest_of(&[seed; 100]);

            let bytes = identity_service_sign(&secret, &digest);
            let sig = Signature::from_slice(&bytes).unwrap();
            let recovered = sig.recover_node_id(&digest).unwrap();
            assert_eq!(&recovered.as_bytes()[..], &address[..]);
        }
    }

    /// The ethsign test vector that golem-p2p reproduces with k256
    /// (`identity.rs`, `signature_matches_ethsign_vector`): the same bytes
    /// come out of yagna's signing path.
    #[test]
    fn identity_service_signature_matches_golem_p2p_vector() {
        let secret: [u8; 32] =
            hex_decode("4d5db4107d237df6a3d58ee5f70ae63d73d7658d4026f2eefd2f204c81682cb7");
        let key = ethsign::SecretKey::from_raw(&secret).unwrap();
        let bytes = identity_service_sign(&key, &secret);
        let expected = concat!(
            "00",
            "8a4f2d73a2cc80cdfe27c6e3ab68de7913865a5968298731bee7b4673752fd76",
            "77c9027a03e635b730b3e3e593f968d0ef7cad1848cf0293be9d7aba56c71859"
        );
        assert_eq!(hex_encode(&bytes), expected);
        let sig = Signature::from_slice(&bytes).unwrap();
        assert_eq!(
            sig.recover_node_id(&secret).unwrap().to_string(),
            "0x00a329c0648769a73afac7f9381e08fb43dbea72"
        );
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn hex_decode(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }
}
