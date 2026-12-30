//! Service descriptor: content, fixed-length serialization and ML-DSA-44 signature.
//!
//! Layout of the signed descriptor (all integers big-endian):
//!
//! ```text
//! version(1) | revision(8) | valid_from(8) | valid_until(8) | n_intro(1)
//! | intro[8 x 64] (relay_id 32 ‖ token 32; unused ones zeroed) | x25519(32) | mlkem768_ek(1184)
//! | ml_dsa_44_public_key(1312) | signature(2420)
//! ```
//!
//! The signature covers `"murimaru-descriptor-v1" ‖ (everything before the signature)`. `ml-dsa`'s high-level
//! API only signs with an empty context, so the domain separation is done with that prefix. The fixed
//! length (5486 bytes) hides how many introduction points there are.

use ml_dsa::{
    Generate, KeyExport, KeyInit, Keypair, MlDsa44, Signature, SignatureEncoding, Signer,
    SigningKey, Verifier, VerifyingKey,
};
use mr_addr::{Address, Scheme};
use mr_crypto::{RelayOnionPublic, MLKEM768_EK_LEN, X25519_LEN};

use crate::error::DescError;

/// Version of the descriptor format.
pub const DESC_VERSION: u8 = 1;
/// Most introduction points.
pub const MAX_INTRO_POINTS: usize = 8;
/// Most validity epochs (a proposal; adjustable).
pub const MAX_VALIDITY_EPOCHS: u64 = 4;
/// Length of the ML-DSA-44 public key.
pub const VK_LEN: usize = 1312;
/// Length of the ML-DSA-44 signature.
pub const SIG_LEN: usize = 2420;

const OFF_REVISION: usize = 1;
const OFF_FROM: usize = 9;
const OFF_UNTIL: usize = 17;
const OFF_NINTRO: usize = 25;
const OFF_INTRO: usize = 26;
const INTRO_SLOT_LEN: usize = 64;
const OFF_X25519: usize = OFF_INTRO + MAX_INTRO_POINTS * INTRO_SLOT_LEN;
const OFF_EK: usize = OFF_X25519 + X25519_LEN;
const OFF_PK: usize = OFF_EK + MLKEM768_EK_LEN;
const OFF_SIG: usize = OFF_PK + VK_LEN;

/// Length of the signed part.
pub const SIGNED_LEN: usize = OFF_SIG;
/// Length of the full descriptor in the clear (signed + signature).
pub const PLAIN_LEN: usize = OFF_SIG + SIG_LEN;

const SIGN_DOMAIN: &[u8] = b"murimaru-descriptor-v1";

/// Introduction point: relay and secret token.
///
/// The token only appears in the encrypted descriptor and in the service's registration at the relay
/// (`ESTABLISH_INTRO`). The relay indexes by token, so it does not know the service's address and
/// nobody who has not read the descriptor can take or use that spot.
#[derive(Clone, PartialEq, Eq)]
pub struct IntroPoint {
    /// Identifier of the introduction relay (its keys come from the chain's directory).
    pub relay_id: [u8; 32],
    /// 32-byte secret token.
    pub token: [u8; 32],
}

/// Content of a descriptor (the part the service signs).
#[derive(Clone, PartialEq, Eq)]
pub struct DescriptorBody {
    /// Monotonic counter: among several valid descriptors the highest wins.
    pub revision: u64,
    /// First epoch of validity (inclusive).
    pub valid_from: u64,
    /// Last epoch of validity (inclusive).
    pub valid_until: u64,
    /// Introduction points (1 to 8).
    pub intro_points: Vec<IntroPoint>,
    /// Onion keys of the service for the end-to-end handshake. Their `relay_id` must be the hash of the
    /// address, which ties the handshake to the service's identity.
    pub onion: RelayOnionPublic,
    /// Full ML-DSA-44 public key (1312 bytes); its hash is the address.
    pub public_key: Vec<u8>,
}

impl DescriptorBody {
    /// Checks the shape rules (not the signature or the address).
    pub fn validate(&self) -> Result<(), DescError> {
        let n = self.intro_points.len();
        if n == 0 || n > MAX_INTRO_POINTS {
            return Err(DescError::BadIntroCount);
        }
        for (i, a) in self.intro_points.iter().enumerate() {
            if self.intro_points[..i]
                .iter()
                .any(|b| b.relay_id == a.relay_id || b.token == a.token)
            {
                return Err(DescError::DuplicateIntro);
            }
        }
        if self.valid_from > self.valid_until
            || self.valid_until - self.valid_from >= MAX_VALIDITY_EPOCHS
        {
            return Err(DescError::BadValidity);
        }
        if self.public_key.len() != VK_LEN || self.onion.mlkem_ek.len() != MLKEM768_EK_LEN {
            return Err(DescError::BadLength);
        }
        Ok(())
    }

    /// Serialization of the signed part (fixed length `SIGNED_LEN`).
    pub fn signed_bytes(&self) -> Result<Vec<u8>, DescError> {
        self.validate()?;
        let mut v = Vec::with_capacity(SIGNED_LEN);
        v.push(DESC_VERSION);
        v.extend_from_slice(&self.revision.to_be_bytes());
        v.extend_from_slice(&self.valid_from.to_be_bytes());
        v.extend_from_slice(&self.valid_until.to_be_bytes());
        v.push(self.intro_points.len() as u8);
        for i in 0..MAX_INTRO_POINTS {
            match self.intro_points.get(i) {
                Some(ip) => {
                    v.extend_from_slice(&ip.relay_id);
                    v.extend_from_slice(&ip.token);
                }
                None => v.extend_from_slice(&[0u8; INTRO_SLOT_LEN]),
            }
        }
        v.extend_from_slice(&self.onion.x25519);
        v.extend_from_slice(&self.onion.mlkem_ek);
        v.extend_from_slice(&self.public_key);
        if v.len() != SIGNED_LEN {
            return Err(DescError::BadLength);
        }
        Ok(v)
    }

    fn signing_message(&self) -> Result<Vec<u8>, DescError> {
        let mut m = Vec::with_capacity(SIGN_DOMAIN.len() + SIGNED_LEN);
        m.extend_from_slice(SIGN_DOMAIN);
        m.extend_from_slice(&self.signed_bytes()?);
        Ok(m)
    }
}

/// Signed descriptor.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedDescriptor {
    /// Signed content.
    pub body: DescriptorBody,
    /// Firma ML-DSA-44 (2420 bytes).
    pub signature: Vec<u8>,
}

fn be64(p: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&p[off..off + 8]);
    u64::from_be_bytes(a)
}

impl SignedDescriptor {
    /// Full serialization in the clear (`PLAIN_LEN` bytes).
    pub fn to_plaintext(&self) -> Result<Vec<u8>, DescError> {
        let mut v = self.body.signed_bytes()?;
        if self.signature.len() != SIG_LEN {
            return Err(DescError::BadLength);
        }
        v.extend_from_slice(&self.signature);
        Ok(v)
    }

    /// Strict parsing of a descriptor in the clear.
    pub fn from_plaintext(p: &[u8]) -> Result<SignedDescriptor, DescError> {
        if p.len() != PLAIN_LEN {
            return Err(DescError::BadLength);
        }
        if p[0] != DESC_VERSION {
            return Err(DescError::BadVersion);
        }
        let n = p[OFF_NINTRO] as usize;
        if n == 0 || n > MAX_INTRO_POINTS {
            return Err(DescError::BadIntroCount);
        }
        let mut intro_points = Vec::with_capacity(n);
        for i in 0..MAX_INTRO_POINTS {
            let slot = &p[OFF_INTRO + i * INTRO_SLOT_LEN..OFF_INTRO + (i + 1) * INTRO_SLOT_LEN];
            if i < n {
                let mut relay_id = [0u8; 32];
                let mut token = [0u8; 32];
                relay_id.copy_from_slice(&slot[..32]);
                token.copy_from_slice(&slot[32..]);
                intro_points.push(IntroPoint { relay_id, token });
            } else if slot.iter().any(|b| *b != 0) {
                return Err(DescError::BadPadding);
            }
        }
        let public_key = p[OFF_PK..OFF_SIG].to_vec();
        let address = Address::from_public_key(Scheme::MlDsa44, &public_key)
            .map_err(|_| DescError::BadKey)?;
        let mut relay_id = [0u8; 32];
        relay_id.copy_from_slice(address.hash());
        let mut x25519 = [0u8; 32];
        x25519.copy_from_slice(&p[OFF_X25519..OFF_EK]);
        let onion = RelayOnionPublic::from_parts(relay_id, x25519, p[OFF_EK..OFF_PK].to_vec())
            .map_err(|_| DescError::BadOnion)?;
        let body = DescriptorBody {
            revision: be64(p, OFF_REVISION),
            valid_from: be64(p, OFF_FROM),
            valid_until: be64(p, OFF_UNTIL),
            intro_points,
            onion,
            public_key,
        };
        body.validate()?;
        Ok(SignedDescriptor { body, signature: p[OFF_SIG..].to_vec() })
    }

    /// Verifies the descriptor for `expected` in epoch `epoch`: address, binding of the onion keys,
    /// validity window and signature.
    pub fn verify(&self, expected: &Address, epoch: u64) -> Result<(), DescError> {
        self.body.validate()?;
        if !expected.verify_public_key(&self.body.public_key) {
            return Err(DescError::AddressMismatch);
        }
        if self.body.onion.relay_id[..] != expected.hash()[..] {
            return Err(DescError::BadOnion);
        }
        if epoch < self.body.valid_from || epoch > self.body.valid_until {
            return Err(DescError::NotValidInEpoch);
        }
        let vk = VerifyingKey::<MlDsa44>::new_from_slice(&self.body.public_key)
            .map_err(|_| DescError::BadKey)?;
        let sig = Signature::<MlDsa44>::try_from(&self.signature[..])
            .map_err(|_| DescError::BadSignature)?;
        let msg = self.body.signing_message()?;
        vk.verify(&msg, &sig).map_err(|_| DescError::BadSignature)
    }
}

/// Identity of a service: ML-DSA-44 key pair and its address.
pub struct ServiceKeys {
    sk: SigningKey<MlDsa44>,
    public_key: Vec<u8>,
    address: Address,
}

impl ServiceKeys {
    /// Generates a new identity with the system's random generator.
    pub fn generate() -> Result<ServiceKeys, DescError> {
        ServiceKeys::from_signing_key(SigningKey::<MlDsa44>::generate())
    }

    /// Deterministic identity from a 32-byte seed (tests and recovery).
    pub fn from_seed(seed: &[u8; 32]) -> Result<ServiceKeys, DescError> {
        let sk = SigningKey::<MlDsa44>::new_from_slice(seed).map_err(|_| DescError::BadKey)?;
        ServiceKeys::from_signing_key(sk)
    }

    fn from_signing_key(sk: SigningKey<MlDsa44>) -> Result<ServiceKeys, DescError> {
        let vk = sk.verifying_key();
        let encoded = vk.to_bytes();
        let slice: &[u8] = encoded.as_ref();
        let public_key = slice.to_vec();
        if public_key.len() != VK_LEN {
            return Err(DescError::BadKey);
        }
        let address = Address::from_public_key(Scheme::MlDsa44, &public_key)
            .map_err(|_| DescError::BadKey)?;
        Ok(ServiceKeys { sk, public_key, address })
    }

    /// Address of the service.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// Full ML-DSA-44 public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Hash of the public key (the 32 bytes of the address), which identifies the service in the
    /// handshake.
    pub fn address_hash(&self) -> [u8; 32] {
        let mut h = [0u8; 32];
        h.copy_from_slice(self.address.hash());
        h
    }

    /// Signs a content. The content's public key must be this service's.
    pub fn sign(&self, body: DescriptorBody) -> Result<SignedDescriptor, DescError> {
        body.validate()?;
        if body.public_key != self.public_key {
            return Err(DescError::AddressMismatch);
        }
        if body.onion.relay_id != self.address_hash() {
            return Err(DescError::BadOnion);
        }
        let msg = body.signing_message()?;
        let sig: Signature<MlDsa44> = self.sk.try_sign(&msg).map_err(|_| DescError::Sign)?;
        let repr = sig.to_bytes();
        let bytes: &[u8] = repr.as_ref();
        if bytes.len() != SIG_LEN {
            return Err(DescError::BadSignature);
        }
        Ok(SignedDescriptor { body, signature: bytes.to_vec() })
    }
}
