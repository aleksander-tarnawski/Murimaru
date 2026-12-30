//! # mr-account
//!
//! Murimaru accounts. They sign with Ed25519 and ML-DSA-44 together, like the relays: if one of the two
//! schemes falls, the other still stands, and a quantum computer is not enough to spend.
//!
//! ```text
//! account = SHA3-256("murimaru-account-v1" ‖ ed25519(32) ‖ ml_dsa_44(1312))
//! signature = ed25519(64) ‖ ml_dsa_44(2420), both over the same message
//! address = prefix ‖ base32(account ‖ checksum(2) ‖ version(1))     // 35 bytes -> 56 characters
//! checksum = SHA3-256("murimaru-account-checksum" ‖ account ‖ version)[0..2]
//! ```
//!
//! The account is the hash of both public keys, so each transaction carries the whole keys next to the
//! signature: 3,828 bytes in total.
//!
//! Prefix and version go together: `T` (version 1) is Terumaru on the main network and `tT` (version 2),
//! on test networks. `H` and `tH` are for Himemaru. The version goes into the checksum, so an address
//! with its prefix changed does not pass. Since base32 does not tell upper from lower case, the network
//! is also recognized by the length: 57 characters on the main network, 58 on test networks.
//!
//! It does not need `std`: verification runs inside the runtime.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;
use core::str::FromStr;

use ml_dsa::{EncodedVerifyingKey, MlDsa44};
use sha3::{Digest, Sha3_256};

/// Ed25519 public key.
pub const ED25519_LEN: usize = 32;
/// ML-DSA-44 public key.
pub const ML_DSA_LEN: usize = 1312;
/// Ed25519 signature.
pub const ED25519_SIG: usize = 64;
/// ML-DSA-44 signature.
pub const ML_DSA_SIG: usize = 2420;
/// Full signature: Ed25519 followed by ML-DSA-44.
pub const SIG_LEN: usize = ED25519_SIG + ML_DSA_SIG;
/// Base32 characters of an address, without the prefix.
pub const BODY_CHARS: usize = 56;

const ACCOUNT_DOMAIN: &[u8] = b"murimaru-account-v1";
const CHECKSUM_DOMAIN: &[u8] = b"murimaru-account-checksum";
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const ADDR_BYTES: usize = 35;

const _: () = assert!(ADDR_BYTES * 8 == BODY_CHARS * 5);

/// Account these two public keys belong to.
pub fn account_id(ed25519: &[u8; ED25519_LEN], ml_dsa: &[u8; ML_DSA_LEN]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ACCOUNT_DOMAIN);
    h.update(ed25519);
    h.update(ml_dsa);
    h.finalize().into()
}

/// Checks both signatures of `msg`. Each one is required on its own.
pub fn verify(ed25519: &[u8; ED25519_LEN], ml_dsa: &[u8; ML_DSA_LEN], msg: &[u8], sig: &[u8; SIG_LEN]) -> bool {
    let (classic, pq) = sig.split_at(ED25519_SIG);
    let classic_ok = ed25519_dalek::VerifyingKey::from_bytes(ed25519).is_ok_and(|key| {
        let sig = ed25519_dalek::Signature::from_slice(classic);
        sig.is_ok_and(|sig| key.verify_strict(msg, &sig).is_ok())
    });
    classic_ok && verify_ml_dsa(ml_dsa, msg, pq)
}

fn verify_ml_dsa(key: &[u8; ML_DSA_LEN], msg: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::Verifier;
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa44>::try_from(&key[..]) else { return false };
    let key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&encoded);
    let Ok(sig) = ml_dsa::Signature::<MlDsa44>::try_from(sig) else { return false };
    key.verify(msg, &sig).is_ok()
}

/// ML-DSA-44 signatures alone, without Ed25519: for the vouchers of the payment channels, signed by a
/// single-use key per channel.
pub mod ml_dsa44 {
    use super::*;

    /// Public key.
    pub const PUBLIC_LEN: usize = ML_DSA_LEN;
    /// Signature.
    pub const SIGNATURE_LEN: usize = ML_DSA_SIG;

    /// Is `sig` a signature of `key` over `msg`?
    pub fn verify(key: &[u8; PUBLIC_LEN], msg: &[u8], sig: &[u8]) -> bool {
        verify_ml_dsa(key, msg, sig)
    }

    /// ML-DSA-44 secret key derived from a 32-byte seed.
    #[cfg(feature = "sign")]
    pub struct Key {
        secret: ml_dsa::SigningKey<MlDsa44>,
        public: [u8; PUBLIC_LEN],
    }

    #[cfg(feature = "sign")]
    impl Key {
        /// The key of `seed`.
        pub fn from_seed(seed: &[u8; 32]) -> Key {
            use ml_dsa::{KeyInit, Keypair as _};
            let secret = ml_dsa::SigningKey::<MlDsa44>::new_from_slice(seed).expect("the seed is 32 bytes");
            let mut public = [0u8; PUBLIC_LEN];
            public.copy_from_slice(&secret.verifying_key().encode());
            Key { secret, public }
        }

        /// Public key.
        pub fn public(&self) -> &[u8; PUBLIC_LEN] {
            &self.public
        }

        /// Signs `msg`.
        pub fn sign(&self, msg: &[u8]) -> [u8; SIGNATURE_LEN] {
            use ml_dsa::{SignatureEncoding, Signer};
            let sig: ml_dsa::Signature<MlDsa44> = self.secret.sign(msg);
            let mut out = [0u8; SIGNATURE_LEN];
            out.copy_from_slice(&sig.to_bytes());
            out
        }
    }
}

/// Network of an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    /// Main network: prefix `T`.
    Main,
    /// Test and development networks: prefix `tT`.
    Test,
}

impl Network {
    const fn version(self) -> u8 {
        match self {
            Network::Main => 1,
            Network::Test => 2,
        }
    }

    const fn prefix(self) -> &'static str {
        match self {
            Network::Main => "T",
            Network::Test => "tT",
        }
    }
}

/// Error reading an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressError {
    /// Neither `T` with 56 characters nor `tT` with 56.
    Shape,
    /// A character that is not in the base32 alphabet.
    Char,
    /// The checksum does not match: the address was copied wrong or is from another network.
    Checksum,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AddressError::Shape => "not a Terumaru address (T… or tT…)",
            AddressError::Char => "it has a character that does not belong in an address",
            AddressError::Checksum => "it was copied wrong or is from another network",
        })
    }
}

/// Address of a Terumaru account, already validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Address {
    /// Account.
    pub account: [u8; 32],
    /// Red.
    pub network: Network,
}

fn checksum(account: &[u8; 32], version: u8) -> [u8; 2] {
    let mut h = Sha3_256::new();
    h.update(CHECKSUM_DOMAIN);
    h.update(account);
    h.update([version]);
    let d = h.finalize();
    [d[0], d[1]]
}

impl Address {
    /// Address of `account` on `network`.
    pub const fn new(account: [u8; 32], network: Network) -> Address {
        Address { account, network }
    }

    fn bytes(&self) -> [u8; ADDR_BYTES] {
        let version = self.network.version();
        let mut out = [0u8; ADDR_BYTES];
        out[..32].copy_from_slice(&self.account);
        out[32..34].copy_from_slice(&checksum(&self.account, version));
        out[34] = version;
        out
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.network.prefix())?;
        let (mut acc, mut bits) = (0u32, 0u32);
        for b in self.bytes() {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                let c = ALPHABET[((acc >> bits) & 31) as usize];
                fmt::Write::write_char(f, char::from(c))?;
            }
        }
        Ok(())
    }
}

impl FromStr for Address {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Address, AddressError> {
        let s = s.trim().as_bytes();
        // The length decides the network: the prefix alone is not enough if someone lower-cased everything.
        let (network, body) = match s.len() {
            n if n == BODY_CHARS + 1 && s[0].eq_ignore_ascii_case(&b't') => (Network::Main, &s[1..]),
            n if n == BODY_CHARS + 2 && s[..2].eq_ignore_ascii_case(b"tt") => (Network::Test, &s[2..]),
            _ => return Err(AddressError::Shape),
        };
        let mut bytes = [0u8; ADDR_BYTES];
        let (mut acc, mut bits, mut o) = (0u32, 0u32, 0);
        for &c in body {
            let v = match c {
                b'a'..=b'z' => c - b'a',
                b'A'..=b'Z' => c - b'A',
                b'2'..=b'7' => c - b'2' + 26,
                _ => return Err(AddressError::Char),
            };
            acc = (acc << 5) | u32::from(v);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                bytes[o] = ((acc >> bits) & 0xff) as u8;
                o += 1;
            }
        }
        let mut account = [0u8; 32];
        account.copy_from_slice(&bytes[..32]);
        let version = bytes[34];
        if version != network.version() || bytes[32..34] != checksum(&account, version) {
            return Err(AddressError::Checksum);
        }
        Ok(Address { account, network })
    }
}

/// Development accounts, already computed so the genesis does not have to generate keys.
/// `Keypair::dev("Alice")` gives Alice's; a test checks that they match.
pub mod dev {
    /// Alice: receives the launch allocation and administers the development chain.
    pub const ALICE: [u8; 32] = [
        55, 81, 212, 103, 96, 180, 51, 227, 171, 41, 252, 49, 154, 12, 182, 205, 202, 152, 181, 56, 239, 84, 125, 205,
        171, 4, 21, 66, 161, 143, 152, 131,
    ];
    /// Bob: receives the treasury.
    pub const BOB: [u8; 32] = [
        88, 179, 128, 147, 111, 214, 141, 192, 123, 128, 68, 91, 226, 1, 147, 204, 35, 199, 106, 98, 10, 87, 56, 61,
        245, 144, 127, 213, 174, 73, 242, 63,
    ];
}

#[cfg(feature = "sign")]
pub use secret::Keypair;

#[cfg(feature = "sign")]
mod secret {
    use super::*;
    use ml_dsa::{KeyInit, Keypair as _, SignatureEncoding, Signer};

    /// Secret keys of an account, derived from a 32-byte seed.
    pub struct Keypair {
        classic: ed25519_dalek::SigningKey,
        pq: ml_dsa::SigningKey<MlDsa44>,
        ed25519: [u8; ED25519_LEN],
        ml_dsa: [u8; ML_DSA_LEN],
        seed: [u8; 32],
    }

    fn derive(domain: &[u8], seed: &[u8]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(domain);
        h.update(seed);
        h.finalize().into()
    }

    impl Keypair {
        /// Keys of `seed`. Each scheme uses its own derived seed.
        pub fn from_seed(seed: &[u8; 32]) -> Keypair {
            let classic = ed25519_dalek::SigningKey::from_bytes(&derive(b"murimaru-account-ed25519-v1", seed));
            let pq = ml_dsa::SigningKey::<MlDsa44>::new_from_slice(&derive(b"murimaru-account-ml-dsa-v1", seed))
                .expect("the ML-DSA seed is 32 bytes");
            let mut ml_dsa = [0u8; ML_DSA_LEN];
            ml_dsa.copy_from_slice(&pq.verifying_key().encode());
            Keypair { ed25519: classic.verifying_key().to_bytes(), classic, pq, ml_dsa, seed: *seed }
        }

        /// Seed of the account: the Himemaru keys come from it too.
        pub fn seed(&self) -> &[u8; 32] {
            &self.seed
        }

        /// Development account named `name` (`Alice`, `Bob`…). Anyone can spend its funds: it is only
        /// for tests.
        pub fn dev(name: &str) -> Keypair {
            Keypair::from_seed(&derive(b"murimaru-dev-account-v1", name.as_bytes()))
        }

        /// Ed25519 public key.
        pub fn ed25519(&self) -> &[u8; ED25519_LEN] {
            &self.ed25519
        }

        /// ML-DSA-44 public key.
        pub fn ml_dsa(&self) -> &[u8; ML_DSA_LEN] {
            &self.ml_dsa
        }

        /// Account.
        pub fn account_id(&self) -> [u8; 32] {
            account_id(&self.ed25519, &self.ml_dsa)
        }

        /// Signs `msg` with both schemes.
        pub fn sign(&self, msg: &[u8]) -> [u8; SIG_LEN] {
            let mut out = [0u8; SIG_LEN];
            out[..ED25519_SIG].copy_from_slice(&ed25519_dalek::Signer::sign(&self.classic, msg).to_bytes());
            let pq: ml_dsa::Signature<MlDsa44> = self.pq.sign(msg);
            out[ED25519_SIG..].copy_from_slice(&pq.to_bytes());
            out
        }
    }
}

#[cfg(all(test, feature = "sign"))]
mod tests {
    use super::*;

    #[test]
    fn a_signature_verifies_only_with_its_keys_and_message() {
        let (a, b) = (Keypair::from_seed(&[1; 32]), Keypair::from_seed(&[2; 32]));
        let sig = a.sign(b"pay Bob");
        assert!(verify(a.ed25519(), a.ml_dsa(), b"pay Bob", &sig));
        assert!(!verify(a.ed25519(), a.ml_dsa(), b"pay Eve", &sig));
        assert!(!verify(b.ed25519(), b.ml_dsa(), b"pay Bob", &sig));
        assert_ne!(a.account_id(), b.account_id());
        assert_eq!(a.account_id(), Keypair::from_seed(&[1; 32]).account_id());
    }

    /// Breaking one of the two schemes is not enough: each signature is required on its own.
    #[test]
    fn both_signatures_are_required() {
        let (a, b) = (Keypair::from_seed(&[1; 32]), Keypair::from_seed(&[2; 32]));
        let good = a.sign(b"m");
        for i in [0, ED25519_SIG - 1, ED25519_SIG, SIG_LEN - 1] {
            let mut bad = good;
            bad[i] ^= 1;
            assert!(!verify(a.ed25519(), a.ml_dsa(), b"m", &bad), "byte {i}");
        }
        // Mixing one account's classical key with another's quantum one works with no signature.
        for sig in [good, b.sign(b"m")] {
            assert!(!verify(a.ed25519(), b.ml_dsa(), b"m", &sig));
        }
    }

    #[test]
    fn development_accounts_match_their_constants() {
        assert_eq!(Keypair::dev("Alice").account_id(), dev::ALICE, "{:?}", Keypair::dev("Alice").account_id());
        assert_eq!(Keypair::dev("Bob").account_id(), dev::BOB, "{:?}", Keypair::dev("Bob").account_id());
    }

    #[test]
    fn addresses_round_trip_and_carry_their_network() {
        let account = Keypair::dev("Alice").account_id();
        let main = Address::new(account, Network::Main).to_string();
        let test = Address::new(account, Network::Test).to_string();
        assert!(main.starts_with('T') && main.len() == 57, "{main}");
        assert!(test.starts_with("tT") && test.len() == 58, "{test}");
        assert_eq!(main.parse(), Ok(Address::new(account, Network::Main)));
        assert_eq!(test.parse(), Ok(Address::new(account, Network::Test)));
        // Lower-cased or upper-cased they are still the same address.
        assert_eq!(main.to_lowercase().parse(), Ok(Address::new(account, Network::Main)));
        assert_eq!(test.to_uppercase().parse(), Ok(Address::new(account, Network::Test)));
    }

    #[test]
    fn a_changed_prefix_or_character_is_caught() {
        let account = Keypair::dev("Bob").account_id();
        let main = Address::new(account, Network::Main).to_string();
        let test = Address::new(account, Network::Test).to_string();
        // The body of one network with the other's prefix.
        assert_eq!(format!("tT{}", &main[1..]).parse::<Address>(), Err(AddressError::Checksum));
        assert_eq!(format!("T{}", &test[2..]).parse::<Address>(), Err(AddressError::Checksum));
        for i in [1, 20, 56] {
            let mut s = main.clone().into_bytes();
            s[i] = if s[i] == b'a' { b'b' } else { b'a' };
            assert_eq!(String::from_utf8(s).unwrap().parse::<Address>(), Err(AddressError::Checksum), "{i}");
        }
        assert_eq!("T".parse::<Address>(), Err(AddressError::Shape));
        assert_eq!(format!("H{}", &main[1..]).parse::<Address>(), Err(AddressError::Shape));
        assert_eq!(format!("{}1", &main[..56]).parse::<Address>(), Err(AddressError::Char));
    }
}
