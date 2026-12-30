//! Encryption of the descriptor for the storage ring.
//!
//! Blob = `salt(16) ‖ ciphertext(5486) ‖ tag(16)` = 5518 bytes, of fixed length.
//!
//! The key comes from the address and the epoch (`BLAKE3 derive_key`) plus a random salt per publication:
//! two descriptors published in the same epoch with the same address key do not reuse the keystream.
//! Whoever knows the address can decrypt (by design, as in Tor v3); the relays that keep it do not know it.

use mr_addr::Address;
use mr_crypto::{ct_eq, random_bytes, DirKeys, LayerCipher, TAG_LEN};

use crate::desc::{SignedDescriptor, PLAIN_LEN};
use crate::error::DescError;

const SALT_LEN: usize = 16;
/// Length of the encrypted blob.
pub const BLOB_LEN: usize = SALT_LEN + PLAIN_LEN + TAG_LEN;

fn derive_keys(address: &Address, epoch: u64, salt: &[u8]) -> DirKeys {
    let mut h = blake3::Hasher::new_derive_key("murimaru 2026 descriptor encryption v1");
    h.update(address.as_bytes());
    h.update(&epoch.to_be_bytes());
    h.update(salt);
    let mut okm = [0u8; 64];
    h.finalize_xof().fill(&mut okm);
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    enc.copy_from_slice(&okm[..32]);
    mac.copy_from_slice(&okm[32..]);
    DirKeys::new(enc, mac)
}

fn encrypt(plain: &[u8], address: &Address, epoch: u64) -> Vec<u8> {
    let salt = random_bytes::<SALT_LEN>();
    let layer = LayerCipher::new(derive_keys(address, epoch, &salt));
    let mut ct = plain.to_vec();
    layer.encrypt_body(&mut ct);
    let tag = layer.tag(&ct);
    let mut blob = Vec::with_capacity(BLOB_LEN);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&ct);
    blob.extend_from_slice(&tag);
    blob
}

/// Encrypts an already verified descriptor to publish it at the position of `epoch`.
/// Refuses to encrypt a descriptor that is invalid for that address and epoch.
pub fn seal(desc: &SignedDescriptor, address: &Address, epoch: u64) -> Result<Vec<u8>, DescError> {
    desc.verify(address, epoch)?;
    Ok(encrypt(&desc.to_plaintext()?, address, epoch))
}

/// Encrypts without verifying. Only for tests: simulates an attacker publishing bad descriptors.
#[cfg(test)]
pub(crate) fn seal_unchecked(
    desc: &SignedDescriptor,
    address: &Address,
    epoch: u64,
) -> Vec<u8> {
    encrypt(&desc.to_plaintext().expect("descriptor serializable"), address, epoch)
}

/// Shape check a relay can do without knowing the address.
pub fn is_well_formed_blob(blob: &[u8]) -> bool {
    blob.len() == BLOB_LEN
}

/// Decrypts and verifies a blob obtained from the ring for `address` and `epoch`.
pub fn open(blob: &[u8], address: &Address, epoch: u64) -> Result<SignedDescriptor, DescError> {
    if !is_well_formed_blob(blob) {
        return Err(DescError::BadLength);
    }
    let salt = &blob[..SALT_LEN];
    let ct = &blob[SALT_LEN..SALT_LEN + PLAIN_LEN];
    let tag = &blob[SALT_LEN + PLAIN_LEN..];
    let layer = LayerCipher::new(derive_keys(address, epoch, salt));
    if !ct_eq(&layer.tag(ct), tag) {
        return Err(DescError::Decrypt);
    }
    let mut plain = ct.to_vec();
    layer.decrypt_body(&mut plain);
    let desc = SignedDescriptor::from_plaintext(&plain)?;
    desc.verify(address, epoch)?;
    Ok(desc)
}

/// Among the blobs returned by the responsible relays, returns the valid descriptor with the highest
/// revision. Blobs that do not open or do not verify are ignored.
pub fn select_best(blobs: &[Vec<u8>], address: &Address, epoch: u64) -> Option<SignedDescriptor> {
    let mut best: Option<SignedDescriptor> = None;
    for blob in blobs {
        if let Ok(d) = open(blob, address, epoch) {
            let better = match &best {
                Some(b) => d.body.revision > b.body.revision,
                None => true,
            };
            if better {
                best = Some(d);
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desc::{DescriptorBody, IntroPoint, ServiceKeys};
    use mr_crypto::RelayOnionSecret;

    fn body(keys: &ServiceKeys, n: usize) -> DescriptorBody {
        DescriptorBody {
            revision: 1,
            valid_from: 10,
            valid_until: 12,
            intro_points: (0..n)
                .map(|i| IntroPoint { relay_id: [i as u8 + 1; 32], token: [i as u8 + 101; 32] })
                .collect(),
            onion: RelayOnionSecret::generate(keys.address_hash()).public(),
            public_key: keys.public_key().to_vec(),
        }
    }

    #[test]
    fn modified_content_fails_signature() {
        let k = ServiceKeys::from_seed(&[11u8; 32]).unwrap();
        let mut signed = k.sign(body(&k, 2)).unwrap();
        signed.body.intro_points[0].relay_id = [0xEE; 32];
        let blob = seal_unchecked(&signed, k.address(), 11);
        assert_eq!(open(&blob, k.address(), 11).err(), Some(DescError::BadSignature));
    }

    #[test]
    fn descriptor_of_another_service_is_rejected() {
        let (a, b) = (
            ServiceKeys::from_seed(&[12u8; 32]).unwrap(),
            ServiceKeys::from_seed(&[13u8; 32]).unwrap(),
        );
        let signed_by_a = a.sign(body(&a, 2)).unwrap();
        let blob_under_b = seal_unchecked(&signed_by_a, b.address(), 11);
        assert_eq!(open(&blob_under_b, b.address(), 11).err(), Some(DescError::AddressMismatch));
    }

    #[test]
    fn bound_onion_keys_are_required() {
        let k = ServiceKeys::from_seed(&[14u8; 32]).unwrap();
        let mut signed = k.sign(body(&k, 2)).unwrap();
        signed.body.onion.relay_id = [9u8; 32];
        assert_eq!(signed.verify(k.address(), 11).err(), Some(DescError::BadOnion));
    }

    #[test]
    fn nonzero_padding_is_rejected_on_parse() {
        let k = ServiceKeys::from_seed(&[15u8; 32]).unwrap();
        let signed = k.sign(body(&k, 2)).unwrap();
        let mut plain = signed.to_plaintext().unwrap();
        plain[26 + 5 * 64] = 1; // unused slot 5
        assert_eq!(SignedDescriptor::from_plaintext(&plain).err(), Some(DescError::BadPadding));
    }

    #[test]
    fn same_descriptor_encrypts_differently_each_time() {
        let k = ServiceKeys::from_seed(&[16u8; 32]).unwrap();
        let signed = k.sign(body(&k, 2)).unwrap();
        let (b1, b2) = (seal(&signed, k.address(), 11).unwrap(), seal(&signed, k.address(), 11).unwrap());
        assert_ne!(b1, b2);
        assert!(open(&b1, k.address(), 11).is_ok() && open(&b2, k.address(), 11).is_ok());
    }
}
