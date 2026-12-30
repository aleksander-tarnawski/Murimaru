//! Signature of transactions: Ed25519 and ML-DSA-44 together (`mr-account`).
//!
//! The account is the hash of both public keys, so each transaction carries the keys next to the
//! signature. Verifying it inside the runtime takes about 0.6 ms, which is charged in the fixed weight of
//! each transaction (`configs::SIGNATURE_WEIGHT`).
//!
//! The ML-DSA key and signature go as bounded lists and not as fixed arrays. Polkadot.js does not read
//! arrays of more than 2,048 elements, and with one of 1,312 it thinks the empty signature of unsigned
//! transactions is not empty: in both cases it would stop being able to show the blocks.

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::{traits::ConstU32, BoundedVec};
use mr_account::{ED25519_LEN, ML_DSA_LEN, SIG_LEN};
use scale_info::TypeInfo;
use sp_runtime::{
    traits::{IdentifyAccount, Lazy, Verify},
    AccountId32,
};

/// Esquema 0: Ed25519 y ML-DSA-44.
pub const HYBRID_44: u8 = 0;
/// Length of a scheme-0 signature: scheme, both keys and both signatures.
pub const HYBRID_44_LEN: usize = 1 + ED25519_LEN + ML_DSA_LEN + SIG_LEN;

/// Public keys of an account.
#[derive(Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, TypeInfo, MaxEncodedLen, Debug)]
pub struct AccountKeys {
    /// Ed25519 key.
    pub ed25519: [u8; ED25519_LEN],
    /// ML-DSA-44 key.
    pub ml_dsa: [u8; ML_DSA_LEN],
}

impl IdentifyAccount for AccountKeys {
    type AccountId = AccountId32;
    fn into_account(self) -> AccountId32 {
        mr_account::account_id(&self.ed25519, &self.ml_dsa).into()
    }
}

type Bytes = BoundedVec<u8, ConstU32<{ HYBRID_44_LEN as u32 }>>;

/// Signature of a transaction, with the keys that verify it: scheme ‖ Ed25519 key ‖ ML-DSA-44 key ‖
/// Ed25519 signature ‖ ML-DSA-44 signature, 3,829 bytes.
///
/// It goes as a single list of bytes. Polkadot.js does not read fixed arrays of more than 2,048 elements
/// and takes as signed any transaction whose signature type is a struct with fields, so with either of the
/// two it would stop showing the blocks. The first byte leaves room for other schemes later.
/// In the metadata it carries its own name: without it, Polkadot.js mistakes it for Substrate's usual
/// signature.
#[derive(Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, TypeInfo, MaxEncodedLen, Debug)]
pub struct HybridSignature(pub Bytes);

impl HybridSignature {
    /// Joins the parts of a scheme-0 signature.
    pub fn new(ed25519_key: &[u8; ED25519_LEN], ml_dsa_key: &[u8; ML_DSA_LEN], signature: &[u8; SIG_LEN]) -> Self {
        let bytes = [&[HYBRID_44][..], ed25519_key, ml_dsa_key, signature].concat();
        HybridSignature(bytes.try_into().expect("is HYBRID_44_LEN long"))
    }

    /// Keys and signature, if it is a scheme-0 signature of the right length.
    fn parts(&self) -> Option<(&[u8; ED25519_LEN], &[u8; ML_DSA_LEN], &[u8; SIG_LEN])> {
        let rest = self.0.strip_prefix(&[HYBRID_44])?;
        let (ed25519, rest) = rest.split_at_checked(ED25519_LEN)?;
        let (ml_dsa, signature) = rest.split_at_checked(ML_DSA_LEN)?;
        Some((ed25519.try_into().ok()?, ml_dsa.try_into().ok()?, signature.try_into().ok()?))
    }
}

impl Verify for HybridSignature {
    type Signer = AccountKeys;

    fn verify<L: Lazy<[u8]>>(&self, mut msg: L, signer: &AccountId32) -> bool {
        let Some((ed25519, ml_dsa, signature)) = self.parts() else { return false };
        AccountId32::from(mr_account::account_id(ed25519, ml_dsa)) == *signer
            && mr_account::verify(ed25519, ml_dsa, msg.get(), signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mr_account::Keypair;

    fn signed(k: &Keypair, msg: &[u8]) -> HybridSignature {
        HybridSignature::new(k.ed25519(), k.ml_dsa(), &k.sign(msg))
    }

    #[test]
    fn only_the_account_of_the_keys_can_sign() {
        let (alice, bob) = (Keypair::dev("Alice"), Keypair::dev("Bob"));
        let (a, b) = (AccountId32::from(mr_account::dev::ALICE), AccountId32::from(mr_account::dev::BOB));
        let sig = signed(&alice, b"remark");
        assert!(sig.verify(&b"remark"[..], &a));
        assert!(!sig.verify(&b"remark"[..], &b));
        assert!(!sig.verify(&b"something else"[..], &a));
        // Bob's keys with Alice's signature: neither the account nor the signature match.
        let mixed = HybridSignature::new(bob.ed25519(), bob.ml_dsa(), &alice.sign(b"remark"));
        assert!(!mixed.verify(&b"remark"[..], &b));
    }

    #[test]
    fn only_the_known_scheme_with_its_exact_length_passes() {
        let alice = AccountId32::from(mr_account::dev::ALICE);
        let good = signed(&Keypair::dev("Alice"), b"m");
        let mut other_scheme = good.clone();
        other_scheme.0[0] = 1;
        assert!(!other_scheme.verify(&b"m"[..], &alice));
        let mut short = good.clone();
        short.0.pop();
        assert!(!short.verify(&b"m"[..], &alice));
        assert!(!HybridSignature(Default::default()).verify(&b"m"[..], &alice));
    }

    #[test]
    fn it_is_encoded_as_a_list_of_bytes() {
        let sig = signed(&Keypair::dev("Alice"), b"m");
        let bytes = sig.encode();
        assert_eq!(bytes.len(), 2 + HYBRID_44_LEN); // 2 length bytes
        assert_eq!(bytes, sig.0.to_vec().encode());
        assert_eq!(HybridSignature::decode(&mut &bytes[..]).unwrap(), sig);
        // One more does not fit.
        assert!(HybridSignature::decode(&mut &vec![0u8; HYBRID_44_LEN + 1].encode()[..]).is_err());
    }
}
