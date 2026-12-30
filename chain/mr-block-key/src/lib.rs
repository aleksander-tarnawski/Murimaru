//! # mr-block-key
//!
//! Murimaru's block key: **ML-DSA-44**, with the types Substrate expects of a key (`Public`, `Signature`,
//! `Pair`), so Aura seals the blocks with it and the committee votes on finality with it. It replaces
//! sr25519 (BABE) and Ed25519 (GRANDPA).
//!
//! - The key comes from a 32-byte seed; `//Alice` and other development paths are derived as in Ed25519
//!   (hard junctions only).
//! - The runtime verifies in wasm with the same code as the node.
//! - Generating and signing inside the runtime (the session keys and their proof of possession) goes
//!   through two node functions ([`block_key`]): Substrate's keystore does not know ML-DSA, and the node
//!   has one that does.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use ml_dsa::{EncodedVerifyingKey, MlDsa44};
use scale_info::TypeInfo;
use sp_core::crypto::{
    ByteArray, CryptoType, CryptoTypeId, Derive, DeriveError, DeriveJunction, Pair as TraitPair, SecretStringError,
};
use sp_core::crypto::KeyTypeId;

/// Identifier of the scheme in the keystore.
pub const CRYPTO_ID: CryptoTypeId = CryptoTypeId(*b"mlds");
/// ML-DSA-44 public key.
pub const PUBLIC_LEN: usize = 1312;
/// ML-DSA-44 signature.
pub const SIGNATURE_LEN: usize = 2420;

/// Public block key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo)]
pub struct Public(pub [u8; PUBLIC_LEN]);

/// Block signature.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo)]
pub struct Signature(pub [u8; SIGNATURE_LEN]);

/// Proof of possession: a signature over the ownership statement.
pub type ProofOfPossession = Signature;

macro_rules! bytes {
    ($t:ident, $n:expr) => {
        impl AsRef<[u8]> for $t {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        impl AsMut<[u8]> for $t {
            fn as_mut(&mut self) -> &mut [u8] {
                &mut self.0
            }
        }
        impl<'a> TryFrom<&'a [u8]> for $t {
            type Error = ();
            fn try_from(data: &'a [u8]) -> Result<Self, ()> {
                data.try_into().map($t).map_err(|_| ())
            }
        }
        impl TryFrom<Vec<u8>> for $t {
            type Error = ();
            fn try_from(data: Vec<u8>) -> Result<Self, ()> {
                Self::try_from(&data[..])
            }
        }
        impl ByteArray for $t {
            const LEN: usize = $n;
        }
        impl CryptoType for $t {
            type Pair = Pair;
        }
        impl core::fmt::Debug for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                for b in &self.0[..8] {
                    write!(f, "{b:02x}")?;
                }
                write!(f, "…")
            }
        }
    };
}
bytes!(Public, PUBLIC_LEN);
bytes!(Signature, SIGNATURE_LEN);

impl Derive for Public {}
impl sp_core::crypto::Public for Public {}
impl sp_core::crypto::Signature for Signature {}

/// Verifies an ML-DSA-44 signature.
pub fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::Verifier;
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa44>::try_from(public) else { return false };
    let key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&encoded);
    let Ok(sig) = ml_dsa::Signature::<MlDsa44>::try_from(sig) else { return false };
    key.verify(msg, &sig).is_ok()
}

/// Block key pair.
#[derive(Clone)]
pub struct Pair {
    seed: [u8; 32],
    #[cfg_attr(not(feature = "full_crypto"), allow(dead_code))]
    secret: ml_dsa::SigningKey<MlDsa44>,
    public: Public,
}

fn derive_hard(seed: &[u8; 32], cc: &[u8; 32]) -> [u8; 32] {
    ("MlDsa44HDKD", seed, cc).using_encoded(sp_crypto_hashing::blake2_256)
}

impl TraitPair for Pair {
    type Public = Public;
    type Seed = [u8; 32];
    type Signature = Signature;
    type ProofOfPossession = ProofOfPossession;

    fn from_seed_slice(seed: &[u8]) -> Result<Pair, SecretStringError> {
        use ml_dsa::{KeyInit, Keypair};
        let seed: [u8; 32] = seed.try_into().map_err(|_| SecretStringError::InvalidSeedLength)?;
        let secret = ml_dsa::SigningKey::<MlDsa44>::new_from_slice(&seed).map_err(|_| SecretStringError::InvalidSeed)?;
        let mut public = [0u8; PUBLIC_LEN];
        public.copy_from_slice(&secret.verifying_key().encode());
        Ok(Pair { seed, secret, public: Public(public) })
    }

    fn derive<Iter: Iterator<Item = DeriveJunction>>(
        &self,
        path: Iter,
        _seed: Option<[u8; 32]>,
    ) -> Result<(Pair, Option<[u8; 32]>), DeriveError> {
        let mut acc = self.seed;
        for j in path {
            match j {
                DeriveJunction::Soft(_) => return Err(DeriveError::SoftKeyInPath),
                DeriveJunction::Hard(cc) => acc = derive_hard(&acc, &cc),
            }
        }
        Ok((Self::from_seed(&acc), Some(acc)))
    }

    fn public(&self) -> Public {
        self.public
    }

    #[cfg(feature = "full_crypto")]
    fn sign(&self, message: &[u8]) -> Signature {
        use ml_dsa::Signer;
        let sig: ml_dsa::Signature<MlDsa44> = self.secret.sign(message);
        let mut out = [0u8; SIGNATURE_LEN];
        out.copy_from_slice(&sig.encode());
        Signature(out)
    }

    fn verify<M: AsRef<[u8]>>(sig: &Signature, message: M, public: &Public) -> bool {
        verify(&public.0, message.as_ref(), &sig.0)
    }

    fn to_raw_vec(&self) -> Vec<u8> {
        self.seed.to_vec()
    }
}

impl CryptoType for Pair {
    type Pair = Pair;
}

impl sp_core::proof_of_possession::NonAggregatable for Pair {}

impl sp_application_crypto::RuntimePublic for Public {
    type Signature = Signature;
    type ProofOfPossession = Signature;

    fn all(_key_type: KeyTypeId) -> Vec<Self> {
        Vec::new()
    }

    fn generate_pair(key_type: KeyTypeId, seed: Option<Vec<u8>>) -> Self {
        let raw = block_key::generate(key_type.0, seed);
        Public::try_from(&raw[..]).expect("the node returns ML-DSA-44 keys")
    }

    fn sign<M: AsRef<[u8]>>(&self, key_type: KeyTypeId, msg: &M) -> Option<Signature> {
        block_key::sign(key_type.0, &self.0, msg.as_ref()).and_then(|s| Signature::try_from(&s[..]).ok())
    }

    fn verify<M: AsRef<[u8]>>(&self, msg: &M, signature: &Signature) -> bool {
        verify(&self.0, msg.as_ref(), &signature.0)
    }

    fn generate_proof_of_possession(&mut self, key_type: KeyTypeId, owner: &[u8]) -> Option<Signature> {
        let statement = <Pair as sp_core::proof_of_possession::NonAggregatable>::proof_of_possession_statement(owner);
        self.sign(key_type, &statement)
    }

    fn verify_proof_of_possession(&self, owner: &[u8], pop: &Signature) -> bool {
        let statement = <Pair as sp_core::proof_of_possession::NonAggregatable>::proof_of_possession_statement(owner);
        verify(&self.0, &statement, &pop.0)
    }

    fn to_raw_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

/// Development key named `name` (`Alice`, `Bob`…). Derived without a phrase, so the runtime computes it
/// in wasm the same way as the node; anyone can sign with it.
pub fn dev(name: &str) -> Pair {
    let seed = sp_crypto_hashing::blake2_256(&[&b"murimaru-dev-block-key-v1"[..], name.as_bytes()].concat());
    Pair::from_seed(&seed)
}

/// Public development key named `name`, as an Aura key.
pub fn dev_aura(name: &str) -> aura::AuraId {
    aura::AuraId::from(dev(name).public())
}

/// Block keys for Aura: the same, with the `aura` key type.
pub mod aura {
    use super::*;
    mod app {
        sp_application_crypto::app_crypto!(super, sp_core::crypto::key_types::AURA);
    }
    pub use app::{Pair as AuraPair, Public as AuraId, Signature as AuraSignature};
}

/// What the runtime asks of the node to generate a block key and sign with it.
#[sp_runtime_interface::runtime_interface]
pub trait BlockKey {
    /// Generates a key of type `key_type` in the node's keystore, from the path `seed` (for example
    /// `//Alice`) or at random, and returns its public key.
    fn generate(
        &mut self,
        key_type: sp_runtime_interface::pass_by::PassPointerAndReadCopy<[u8; 4], 4>,
        seed: sp_runtime_interface::pass_by::PassFatPointerAndDecode<Option<Vec<u8>>>,
    ) -> sp_runtime_interface::pass_by::AllocateAndReturnByCodec<Vec<u8>> {
        use sp_externalities::ExternalitiesExt;
        let keystore = &***self.extension::<sp_keystore::KeystoreExt>().expect("the node has no keystore");
        let hex = |seed: &[u8]| -> alloc::string::String { seed.iter().map(|b| alloc::format!("{b:02x}")).collect() };
        let (pair, suri) = match seed.map(alloc::string::String::from_utf8) {
            // `//Alice` and other development names: the same key the genesis computes.
            Some(Ok(suri)) if suri.strip_prefix("//").is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric())) => {
                let pair = dev(&suri[2..]);
                let suri = alloc::format!("0x{}", hex(&pair.seed));
                (pair, suri)
            }
            Some(Ok(suri)) => (Pair::from_string(&suri, None).expect("invalid key path"), suri),
            _ => {
                let (pair, seed) = Pair::generate();
                let hex: alloc::string::String = seed.iter().map(|b| alloc::format!("{b:02x}")).collect();
                (pair, alloc::format!("0x{hex}"))
            }
        };
        keystore.insert(KeyTypeId(key_type), &suri, pair.public().as_ref()).expect("could not save the key");
        pair.public().0.to_vec()
    }

    /// Signs `msg` with the public key `public` of type `key_type`, if the node has it.
    fn sign(
        &mut self,
        key_type: sp_runtime_interface::pass_by::PassPointerAndReadCopy<[u8; 4], 4>,
        public: sp_runtime_interface::pass_by::PassFatPointerAndRead<&[u8]>,
        msg: sp_runtime_interface::pass_by::PassFatPointerAndRead<&[u8]>,
    ) -> sp_runtime_interface::pass_by::AllocateAndReturnByCodec<Option<Vec<u8>>> {
        use sp_externalities::ExternalitiesExt;
        let keystore = &***self.extension::<sp_keystore::KeystoreExt>().expect("the node has no keystore");
        keystore.sign_with(KeyTypeId(key_type), CRYPTO_ID, public, msg).ok().flatten()
    }
}

/// What the node registers next to the `sp_io` functions.
#[cfg(feature = "std")]
pub type HostFunctions = block_key::HostFunctions;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_keys_derive_and_sign() {
        let alice = Pair::from_string("//Alice", None).unwrap();
        assert_eq!(alice.public(), Pair::from_string("//Alice", None).unwrap().public());
        assert_ne!(alice.public(), Pair::from_string("//Bob", None).unwrap().public());
        let sig = alice.sign(b"block");
        assert!(Pair::verify(&sig, b"block", &alice.public()));
        assert!(!Pair::verify(&sig, b"other", &alice.public()));
        let app = aura::AuraPair::from_string("//Alice", None).unwrap();
        assert_eq!(AsRef::<[u8]>::as_ref(&app.public()), &alice.public().0[..]);
        let seeded = Pair::from_seed(&[7; 32]);
        assert_eq!(seeded.to_raw_vec(), [7; 32].to_vec());
    }

    #[test]
    fn the_node_generates_and_signs_through_the_keystore() {
        use sp_application_crypto::RuntimeAppPublic;
        use sp_keystore::{Keystore, KeystoreExt};
        let store = std::sync::Arc::new(keystore::MlDsaKeystore::new(sp_keystore::testing::MemoryKeystore::new(), None));
        let mut ext = sp_io::TestExternalities::default();
        ext.register_extension(KeystoreExt(store.clone()));
        ext.execute_with(|| {
            let key = aura::AuraId::generate_pair(Some(b"//Alice".to_vec()));
            assert_eq!(key, dev_aura("Alice"));
            let sig = key.sign(&b"hello").expect("the keystore has the key");
            assert!(key.verify(&b"hello", &sig));
            let random = aura::AuraId::generate_pair(None);
            assert!(random.sign(&b"x").is_some());
        });
        assert!(store.has_keys(&[(dev("Alice").public().0.to_vec(), sp_core::crypto::key_types::AURA)]));
        assert_eq!(store.keys(sp_core::crypto::key_types::AURA).unwrap().len(), 2);

        // On disk: another instance of the keystore finds them.
        let dir = std::env::temp_dir().join(format!("mr-block-key-{}", std::process::id()));
        let a = keystore::MlDsaKeystore::new(sp_keystore::testing::MemoryKeystore::new(), Some(dir.clone()));
        let alice = dev("Alice");
        let suri: String = alice.to_raw_vec().iter().map(|b| format!("{b:02x}")).collect();
        a.insert(sp_core::crypto::key_types::AURA, &format!("0x{suri}"), &alice.public().0).unwrap();
        let b = keystore::MlDsaKeystore::new(sp_keystore::testing::MemoryKeystore::new(), Some(dir.clone()));
        let raw = alice.public().0.to_vec();
        assert!(b.has_keys(&[(raw.clone(), sp_core::crypto::key_types::AURA)]));
        assert_eq!(b.keys(sp_core::crypto::key_types::AURA).unwrap(), vec![raw.clone()]);
        let sig = b.sign_with(sp_core::crypto::key_types::AURA, CRYPTO_ID, &raw, b"block").unwrap().unwrap();
        assert!(verify(&raw, b"block", &sig));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// Keystore that can also sign with ML-DSA: wraps Substrate's.
///
/// ML-DSA keys are kept apart, in `<keystore>/ml-dsa/`: Substrate's local keystore names each file with
/// the whole public key in hexadecimal, and a 1,312-byte key does not fit in a file name. Here the name
/// carries the key's hash, and the file, its path (for example, `0x…`).
#[cfg(feature = "std")]
pub mod keystore {
    use super::*;
    use sp_core::{ecdsa, ed25519, sr25519};
    use sp_keystore::{Error, Keystore};
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::RwLock;

    /// The keystore `K`, with support for ML-DSA keys.
    pub struct MlDsaKeystore<K> {
        inner: K,
        dir: Option<PathBuf>,
        known: RwLock<HashMap<(KeyTypeId, Vec<u8>), String>>,
    }

    impl<K: Keystore> MlDsaKeystore<K> {
        /// Wraps `inner`. `dir` is the folder of the local keystore, if it saves to disk.
        pub fn new(inner: K, dir: Option<PathBuf>) -> Self {
            MlDsaKeystore { inner, dir, known: RwLock::new(HashMap::new()) }
        }

        fn folder(&self) -> Option<PathBuf> {
            Some(self.dir.as_ref()?.join("ml-dsa"))
        }

        fn file(&self, key_type: KeyTypeId, public: &[u8]) -> Option<PathBuf> {
            let hash = sp_crypto_hashing::blake2_256(public);
            let name: String = key_type.0.iter().chain(&hash).map(|b| format!("{b:02x}")).collect();
            Some(self.folder()?.join(name))
        }

        fn pair(&self, key_type: KeyTypeId, public: &[u8]) -> Option<Pair> {
            let known = self.known.read().ok()?.get(&(key_type, public.to_vec())).cloned();
            let suri = known.or_else(|| {
                let text = std::fs::read_to_string(self.file(key_type, public)?).ok()?;
                Some(text.trim().to_string())
            })?;
            let pair = Pair::from_string(&suri, None).ok()?;
            (pair.public().as_ref() == public).then_some(pair)
        }

        fn save(&self, key_type: KeyTypeId, suri: &str, public: &[u8]) -> std::io::Result<()> {
            let Some(path) = self.file(key_type, public) else { return Ok(()) };
            std::fs::create_dir_all(path.parent().expect("folder"))?;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            std::io::Write::write_all(&mut options.open(path)?, suri.as_bytes())
        }

        /// ML-DSA keys of a type saved on disk.
        fn stored(&self, key_type: KeyTypeId) -> Vec<Vec<u8>> {
            let prefix: String = key_type.0.iter().map(|b| format!("{b:02x}")).collect();
            let Some(Ok(entries)) = self.folder().map(std::fs::read_dir) else { return Vec::new() };
            entries
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
                .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                .filter_map(|suri| Pair::from_string(suri.trim(), None).ok())
                .map(|p| p.public().0.to_vec())
                .collect()
        }
    }

    impl<K: Keystore> Keystore for MlDsaKeystore<K> {
        fn sr25519_public_keys(&self, key_type: KeyTypeId) -> Vec<sr25519::Public> {
            self.inner.sr25519_public_keys(key_type)
        }
        fn sr25519_generate_new(&self, key_type: KeyTypeId, seed: Option<&str>) -> Result<sr25519::Public, Error> {
            self.inner.sr25519_generate_new(key_type, seed)
        }
        fn sr25519_sign(&self, key_type: KeyTypeId, public: &sr25519::Public, msg: &[u8]) -> Result<Option<sr25519::Signature>, Error> {
            self.inner.sr25519_sign(key_type, public, msg)
        }
        fn sr25519_vrf_sign(
            &self,
            key_type: KeyTypeId,
            public: &sr25519::Public,
            data: &sr25519::vrf::VrfSignData,
        ) -> Result<Option<sr25519::vrf::VrfSignature>, Error> {
            self.inner.sr25519_vrf_sign(key_type, public, data)
        }
        fn sr25519_vrf_pre_output(
            &self,
            key_type: KeyTypeId,
            public: &sr25519::Public,
            input: &sr25519::vrf::VrfInput,
        ) -> Result<Option<sr25519::vrf::VrfPreOutput>, Error> {
            self.inner.sr25519_vrf_pre_output(key_type, public, input)
        }
        fn ed25519_public_keys(&self, key_type: KeyTypeId) -> Vec<ed25519::Public> {
            self.inner.ed25519_public_keys(key_type)
        }
        fn ed25519_generate_new(&self, key_type: KeyTypeId, seed: Option<&str>) -> Result<ed25519::Public, Error> {
            self.inner.ed25519_generate_new(key_type, seed)
        }
        fn ed25519_sign(&self, key_type: KeyTypeId, public: &ed25519::Public, msg: &[u8]) -> Result<Option<ed25519::Signature>, Error> {
            self.inner.ed25519_sign(key_type, public, msg)
        }
        fn ecdsa_public_keys(&self, key_type: KeyTypeId) -> Vec<ecdsa::Public> {
            self.inner.ecdsa_public_keys(key_type)
        }
        fn ecdsa_generate_new(&self, key_type: KeyTypeId, seed: Option<&str>) -> Result<ecdsa::Public, Error> {
            self.inner.ecdsa_generate_new(key_type, seed)
        }
        fn ecdsa_sign(&self, key_type: KeyTypeId, public: &ecdsa::Public, msg: &[u8]) -> Result<Option<ecdsa::Signature>, Error> {
            self.inner.ecdsa_sign(key_type, public, msg)
        }
        fn ecdsa_sign_prehashed(
            &self,
            key_type: KeyTypeId,
            public: &ecdsa::Public,
            msg: &[u8; 32],
        ) -> Result<Option<ecdsa::Signature>, Error> {
            self.inner.ecdsa_sign_prehashed(key_type, public, msg)
        }
        fn insert(&self, key_type: KeyTypeId, suri: &str, public: &[u8]) -> Result<(), ()> {
            if public.len() != PUBLIC_LEN {
                return self.inner.insert(key_type, suri, public);
            }
            self.save(key_type, suri, public).map_err(|_| ())?;
            if let Ok(mut known) = self.known.write() {
                known.insert((key_type, public.to_vec()), suri.to_string());
            }
            Ok(())
        }
        fn keys(&self, key_type: KeyTypeId) -> Result<Vec<Vec<u8>>, Error> {
            let mut keys = self.inner.keys(key_type)?;
            for k in self.stored(key_type) {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
            if let Ok(known) = self.known.read() {
                for (t, k) in known.keys() {
                    if *t == key_type && !keys.contains(k) {
                        keys.push(k.clone());
                    }
                }
            }
            Ok(keys)
        }
        fn has_keys(&self, public_keys: &[(Vec<u8>, KeyTypeId)]) -> bool {
            public_keys.iter().all(|(k, t)| {
                if k.len() == PUBLIC_LEN {
                    self.pair(*t, k).is_some()
                } else {
                    self.inner.has_keys(&[(k.clone(), *t)])
                }
            })
        }
        fn sign_with(&self, id: KeyTypeId, crypto_id: CryptoTypeId, public: &[u8], msg: &[u8]) -> Result<Option<Vec<u8>>, Error> {
            if crypto_id == CRYPTO_ID {
                return Ok(self.pair(id, public).map(|p| p.sign(msg).0.to_vec()));
            }
            self.inner.sign_with(id, crypto_id, public, msg)
        }
    }
}
