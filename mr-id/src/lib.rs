//! Identity of a relay and proof that whoever registers it holds its keys.
//!
//! ```text
//! relay_id = SHA3-256("murimaru-relay-v1" ‖ ed25519(32) ‖ ml_dsa_44(1312))
//! message  = "murimaru-relay-register-v1" ‖ genesis(32) ‖ holder(32) ‖ relay_id(32)
//! proof    = ed25519_signature(64) ‖ ml_dsa_44_signature(2420)
//! ```
//!
//! * The Ed25519 key is the same one libp2p's `PeerId` comes from: that is how the chain says which relay
//!   must answer on a connection.
//! * **Both** signatures are needed: impersonating a relay requires breaking both.
//! * The message fixes the chain and the holder account: copying someone else's proof is useless.
//!
//! Without the `sign` feature only verification remains, without `std` or randomness.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ml_dsa::{EncodedVerifyingKey, MlDsa44};
use sha3::{Digest, Sha3_256};

/// Length of the Ed25519 public key.
pub const ED25519_LEN: usize = 32;
/// Length of the ML-DSA-44 public key.
pub const ML_DSA_LEN: usize = 1312;
const ED25519_SIG: usize = 64;
const ML_DSA_SIG: usize = 2420;
/// Length of the proof of possession.
pub const PROOF_LEN: usize = ED25519_SIG + ML_DSA_SIG;

const ID_DOMAIN: &[u8] = b"murimaru-relay-v1";
const REGISTER_DOMAIN: &[u8; 26] = b"murimaru-relay-register-v1";
const MESSAGE_LEN: usize = REGISTER_DOMAIN.len() + 3 * 32;

/// Relay identifier of these public keys.
pub fn relay_id(ed25519: &[u8; ED25519_LEN], ml_dsa: &[u8; ML_DSA_LEN]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ID_DOMAIN);
    h.update(ed25519);
    h.update(ml_dsa);
    h.finalize().into()
}

fn message(genesis: &[u8; 32], owner: &[u8; 32], id: &[u8; 32]) -> [u8; MESSAGE_LEN] {
    let mut m = [0u8; MESSAGE_LEN];
    let (domain, rest) = m.split_at_mut(REGISTER_DOMAIN.len());
    domain.copy_from_slice(REGISTER_DOMAIN);
    rest[..32].copy_from_slice(genesis);
    rest[32..64].copy_from_slice(owner);
    rest[64..].copy_from_slice(id);
    m
}

/// Checks the proof of possession and returns the relay identifier; `None` if it is not valid.
pub fn verify_registration(
    ed25519: &[u8; ED25519_LEN],
    ml_dsa: &[u8; ML_DSA_LEN],
    genesis: &[u8; 32],
    owner: &[u8; 32],
    proof: &[u8; PROOF_LEN],
) -> Option<[u8; 32]> {
    let id = relay_id(ed25519, ml_dsa);
    let msg = message(genesis, owner, &id);
    let (classic, pq) = proof.split_at(ED25519_SIG);

    let key = ed25519_dalek::VerifyingKey::from_bytes(ed25519).ok()?;
    key.verify_strict(&msg, &ed25519_dalek::Signature::from_slice(classic).ok()?).ok()?;

    use ml_dsa::Verifier;
    let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(&ml_dsa[..]).ok()?;
    let key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&encoded);
    key.verify(&msg, &ml_dsa::Signature::<MlDsa44>::try_from(pq).ok()?).ok()?;
    Some(id)
}

/// Length of the ML-DSA-44 signature that authenticates a link.
pub const LINK_SIG_LEN: usize = ML_DSA_SIG;
const LINK_DOMAIN: &[u8] = b"murimaru-link-v1";

/// What is signed on a link: domain, role (`b'c'` the caller, `b's'` the one called) and the material
/// exported from the TLS session, different on every connection.
pub fn link_message(role: u8, exporter: &[u8; 32]) -> [u8; 16 + 1 + 32] {
    let mut m = [0u8; 16 + 1 + 32];
    m[..16].copy_from_slice(LINK_DOMAIN);
    m[16] = role;
    m[17..].copy_from_slice(exporter);
    m
}

/// Checks a link's ML-DSA-44 signature and returns the identifier of the relay that this key and the
/// `PeerId`'s Ed25519 key form; `None` if the signature is not valid.
pub fn verify_link(
    ed25519: &[u8; ED25519_LEN],
    ml_dsa: &[u8; ML_DSA_LEN],
    role: u8,
    exporter: &[u8; 32],
    sig: &[u8],
) -> Option<[u8; 32]> {
    use ml_dsa::Verifier;
    let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(&ml_dsa[..]).ok()?;
    let key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&encoded);
    key.verify(&link_message(role, exporter), &ml_dsa::Signature::<MlDsa44>::try_from(sig).ok()?).ok()?;
    Some(relay_id(ed25519, ml_dsa))
}

#[cfg(feature = "sign")]
pub use secret::RelayIdentity;

#[cfg(feature = "sign")]
mod secret {
    use super::*;
    use ml_dsa::{KeyInit, Keypair, SignatureEncoding, Signer};

    /// Secret keys of a relay, derived from its seed.
    pub struct RelayIdentity {
        classic: ed25519_dalek::SigningKey,
        pq: ml_dsa::SigningKey<MlDsa44>,
        ml_dsa: [u8; ML_DSA_LEN],
    }

    impl RelayIdentity {
        /// Identity of `seed`. The Ed25519 key uses the seed as is, like the transport.
        pub fn from_seed(seed: &[u8; 32]) -> RelayIdentity {
            let mut h = Sha3_256::new();
            h.update(b"murimaru-relay-ml-dsa-v1");
            h.update(seed);
            let pq = ml_dsa::SigningKey::<MlDsa44>::new_from_slice(&h.finalize())
                .expect("the ML-DSA seed is 32 bytes");
            let mut ml_dsa = [0u8; ML_DSA_LEN];
            ml_dsa.copy_from_slice(&pq.verifying_key().encode());
            RelayIdentity { classic: ed25519_dalek::SigningKey::from_bytes(seed), pq, ml_dsa }
        }

        /// Ed25519 public key (the `PeerId`'s).
        pub fn ed25519(&self) -> [u8; ED25519_LEN] {
            self.classic.verifying_key().to_bytes()
        }

        /// ML-DSA-44 public key.
        pub fn ml_dsa(&self) -> &[u8; ML_DSA_LEN] {
            &self.ml_dsa
        }

        /// Relay identifier.
        pub fn relay_id(&self) -> [u8; 32] {
            relay_id(&self.ed25519(), &self.ml_dsa)
        }

        /// ML-DSA-44 signature of a link (see [`link_message`]).
        pub fn sign_link(&self, role: u8, exporter: &[u8; 32]) -> [u8; LINK_SIG_LEN] {
            let sig: ml_dsa::Signature<MlDsa44> = self.pq.sign(&link_message(role, exporter));
            let mut out = [0u8; LINK_SIG_LEN];
            out.copy_from_slice(&sig.to_bytes());
            out
        }

        /// Proof for `owner` to register this relay on the chain with `genesis`.
        pub fn prove(&self, genesis: &[u8; 32], owner: &[u8; 32]) -> [u8; PROOF_LEN] {
            let msg = message(genesis, owner, &self.relay_id());
            let mut proof = [0u8; PROOF_LEN];
            let classic = ed25519_dalek::Signer::sign(&self.classic, &msg);
            proof[..ED25519_SIG].copy_from_slice(&classic.to_bytes());
            let pq: ml_dsa::Signature<MlDsa44> = self.pq.sign(&msg);
            proof[ED25519_SIG..].copy_from_slice(&pq.to_bytes());
            proof
        }
    }
}

#[cfg(all(test, feature = "sign"))]
mod tests {
    use super::*;

    const G: [u8; 32] = [7; 32];
    const OWNER: [u8; 32] = [8; 32];

    #[test]
    fn identity_is_stable_and_proof_verifies() {
        let a = RelayIdentity::from_seed(&[1; 32]);
        assert_eq!(a.relay_id(), RelayIdentity::from_seed(&[1; 32]).relay_id());
        assert_ne!(a.relay_id(), RelayIdentity::from_seed(&[2; 32]).relay_id());
        let proof = a.prove(&G, &OWNER);
        assert_eq!(verify_registration(&a.ed25519(), a.ml_dsa(), &G, &OWNER, &proof), Some(a.relay_id()));
    }

    #[test]
    fn proof_is_bound_to_chain_and_owner() {
        let a = RelayIdentity::from_seed(&[1; 32]);
        let proof = a.prove(&G, &OWNER);
        assert_eq!(verify_registration(&a.ed25519(), a.ml_dsa(), &[0; 32], &OWNER, &proof), None);
        assert_eq!(verify_registration(&a.ed25519(), a.ml_dsa(), &G, &[0; 32], &proof), None);
    }

    /// Breaking one of the two keys is not enough: each signature is required on its own.
    #[test]
    fn both_signatures_are_required() {
        let (a, b) = (RelayIdentity::from_seed(&[1; 32]), RelayIdentity::from_seed(&[2; 32]));
        let good = a.prove(&G, &OWNER);
        for i in [0, ED25519_SIG - 1, ED25519_SIG, PROOF_LEN - 1] {
            let mut bad = good;
            bad[i] ^= 1;
            assert_eq!(verify_registration(&a.ed25519(), a.ml_dsa(), &G, &OWNER, &bad), None, "byte {i}");
        }
        // mixing the keys of two relays gives another identifier and no proof works
        for p in [good, b.prove(&G, &OWNER)] {
            assert_eq!(verify_registration(&a.ed25519(), b.ml_dsa(), &G, &OWNER, &p), None);
        }
    }
}

#[cfg(all(test, feature = "sign"))]
mod link_tests {
    use super::*;

    #[test]
    fn a_link_signature_names_the_relay_and_only_this_session() {
        let me = RelayIdentity::from_seed(&[7; 32]);
        let other = RelayIdentity::from_seed(&[8; 32]);
        let session = [1u8; 32];
        let sig = me.sign_link(b's', &session);
        assert_eq!(verify_link(&me.ed25519(), me.ml_dsa(), b's', &session, &sig), Some(me.relay_id()));
        // Another session, the other role or another key: not valid.
        assert_eq!(verify_link(&me.ed25519(), me.ml_dsa(), b's', &[2u8; 32], &sig), None);
        assert_eq!(verify_link(&me.ed25519(), me.ml_dsa(), b'c', &session, &sig), None);
        assert_eq!(verify_link(&me.ed25519(), other.ml_dsa(), b's', &session, &sig), None);
        // With its own ML-DSA key and someone else's Ed25519 key, it is another relay.
        let mixed = verify_link(&other.ed25519(), me.ml_dsa(), b's', &session, &sig);
        assert!(mixed.is_some() && mixed != Some(me.relay_id()));
    }
}
