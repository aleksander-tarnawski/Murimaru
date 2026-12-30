//! # mr-addr
//!
//! Murimaru's cryptographic service addresses (`.muri32` / `.maru32`).
//!
//! Format (whitepaper, section 4.4):
//!
//! ```text
//! hash     = SHA3-256("murimaru-addr-v1" ‖ version ‖ public_key)
//! checksum = SHA3-256("murimaru-checksum" ‖ hash ‖ version)[0..2]
//! address  = base32(hash ‖ checksum ‖ version)      // 32 + 2 + 1 = 35 bytes -> 56 characters
//! ```
//!
//! The version byte has the form `0bSSS10011`: the 3 high bits (`SSS`) identify the signature scheme and
//! the 5 low bits are always `10011`, so **every** valid address ends in `t`. Scheme 0 (`0x13`) is
//! ML-DSA-44.
//!
//! Decisions of this implementation:
//! * The identity is the 56-character block; `.muri32` and `.maru32` are exact synonyms.
//! * Input is accepted without telling upper from lower case; the canonical form (`Display`) is the
//!   56-character block in lower case and **without a suffix**.
//! * Unknown schemes are refused (a key of a scheme that is not known cannot be verified).
//! * No `unsafe`. It does not need `std` (`mr-chain` uses it, and runs inside the runtime).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::{format, string::String};
use core::fmt;
use core::str::FromStr;

use sha3::{Digest, Sha3_256};

/// Length of the public key's hash, in bytes.
pub const HASH_LEN: usize = 32;
/// Length of the checksum, in bytes.
pub const CHECKSUM_LEN: usize = 2;
/// Length of the address in bytes (hash + checksum + version).
pub const ADDR_BYTES: usize = HASH_LEN + CHECKSUM_LEN + 1;
/// Length of the address in base32 characters.
pub const ADDR_CHARS: usize = 56;
/// The 5 low bits of the version byte (`10011`); they fix the final "t".
pub const VERSION_LOW5: u8 = 0b1_0011;

const _: () = assert!(ADDR_BYTES * 8 == ADDR_CHARS * 5);

const ADDR_DOMAIN: &[u8] = b"murimaru-addr-v1";
const CHECKSUM_DOMAIN: &[u8] = b"murimaru-checksum";
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Signature scheme of the service's identity (3 high bits of the version byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// ML-DSA-44 (scheme 0, version byte `0x13`).
    MlDsa44,
}

impl Scheme {
    /// Scheme identifier (0..=7).
    pub const fn id(self) -> u8 {
        match self {
            Scheme::MlDsa44 => 0,
        }
    }

    /// Full version byte for this scheme.
    pub const fn version_byte(self) -> u8 {
        (self.id() << 5) | VERSION_LOW5
    }

    /// Expected size of the public key, in bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            Scheme::MlDsa44 => 1312,
        }
    }

    /// Scheme from its identifier, if known.
    pub const fn from_id(id: u8) -> Option<Scheme> {
        match id {
            0 => Some(Scheme::MlDsa44),
            _ => None,
        }
    }
}

/// Decorative suffix of an address. Both are exact synonyms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suffix {
    /// `.muri32`
    Muri32,
    /// `.maru32`
    Maru32,
}

impl Suffix {
    /// The suffix without the dot.
    pub const fn as_str(self) -> &'static str {
        match self {
            Suffix::Muri32 => "muri32",
            Suffix::Maru32 => "maru32",
        }
    }
}

/// Errors building and parsing addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrError {
    /// The address block does not have 56 bytes (the received length is reported).
    InvalidLength(usize),
    /// Character outside the base32 alphabet.
    InvalidChar,
    /// Suffix other than `muri32` / `maru32`.
    BadSuffix,
    /// The 5 low bits of the version byte are not `10011` (the address does not end in "t").
    BadVersion,
    /// Unknown or reserved signature scheme (its identifier is reported).
    UnknownScheme(u8),
    /// The checksum does not match (typing mistake or altered address).
    BadChecksum,
    /// The public key does not have the scheme's size.
    BadKeyLength {
        /// Expected size.
        expected: usize,
        /// Received size.
        got: usize,
    },
}

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddrError::InvalidLength(n) => write!(f, "invalid length: {} ({} expected)", n, ADDR_CHARS),
            AddrError::InvalidChar => f.write_str("character outside the base32 alphabet"),
            AddrError::BadSuffix => f.write_str("invalid suffix (.muri32 or .maru32 expected)"),
            AddrError::BadVersion => f.write_str("invalid version byte"),
            AddrError::UnknownScheme(id) => write!(f, "unknown signature scheme: {}", id),
            AddrError::BadChecksum => f.write_str("wrong checksum"),
            AddrError::BadKeyLength { expected, got } => {
                write!(f, "public key of {} bytes ({} expected)", got, expected)
            }
        }
    }
}

impl core::error::Error for AddrError {}

/// Cryptographic service address, already validated.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Address {
    bytes: [u8; ADDR_BYTES],
    scheme: Scheme,
}

fn checksum(hash: &[u8], version: u8) -> [u8; CHECKSUM_LEN] {
    let mut h = Sha3_256::new();
    h.update(CHECKSUM_DOMAIN);
    h.update(hash);
    h.update([version]);
    let d = h.finalize();
    [d[0], d[1]]
}

fn build(version: u8, public_key: &[u8]) -> [u8; ADDR_BYTES] {
    let mut h = Sha3_256::new();
    h.update(ADDR_DOMAIN);
    h.update([version]);
    h.update(public_key);
    let hash = h.finalize();

    let mut out = [0u8; ADDR_BYTES];
    out[..HASH_LEN].copy_from_slice(&hash);
    let sum = checksum(&out[..HASH_LEN], version);
    out[HASH_LEN..HASH_LEN + CHECKSUM_LEN].copy_from_slice(&sum);
    out[ADDR_BYTES - 1] = version;
    out
}

fn encode(bytes: &[u8; ADDR_BYTES]) -> [u8; ADDR_CHARS] {
    let mut out = [0u8; ADDR_CHARS];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut o = 0;
    for &b in bytes.iter() {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out[o] = ALPHABET[((acc >> bits) & 31) as usize];
            o += 1;
        }
    }
    out
}

fn decode(s: &[u8]) -> Result<[u8; ADDR_BYTES], AddrError> {
    let mut out = [0u8; ADDR_BYTES];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut o = 0;
    for &c in s.iter() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(AddrError::InvalidChar),
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[o] = ((acc >> bits) & 0xff) as u8;
            o += 1;
        }
    }
    Ok(out)
}

impl Address {
    /// Derives the address from the service's full public key.
    pub fn from_public_key(scheme: Scheme, public_key: &[u8]) -> Result<Address, AddrError> {
        if public_key.len() != scheme.public_key_len() {
            return Err(AddrError::BadKeyLength {
                expected: scheme.public_key_len(),
                got: public_key.len(),
            });
        }
        Ok(Address {
            bytes: build(scheme.version_byte(), public_key),
            scheme,
        })
    }

    /// Checks that `public_key` (taken from the descriptor) matches this address.
    pub fn verify_public_key(&self, public_key: &[u8]) -> bool {
        public_key.len() == self.scheme.public_key_len()
            && build(self.scheme.version_byte(), public_key) == self.bytes
    }

    /// Signature scheme of the identity.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// 32-byte hash of the public key (what is kept on chain for names).
    pub fn hash(&self) -> &[u8] {
        &self.bytes[..HASH_LEN]
    }

    /// The 35 bytes of the address (hash ‖ checksum ‖ version).
    pub fn as_bytes(&self) -> &[u8; ADDR_BYTES] {
        &self.bytes
    }

    /// Builds an address from its 35 bytes, validating version, scheme and checksum.
    pub fn from_bytes(bytes: [u8; ADDR_BYTES]) -> Result<Address, AddrError> {
        let version = bytes[ADDR_BYTES - 1];
        if version & 0x1f != VERSION_LOW5 {
            return Err(AddrError::BadVersion);
        }
        let id = version >> 5;
        let scheme = Scheme::from_id(id).ok_or(AddrError::UnknownScheme(id))?;
        let expected = checksum(&bytes[..HASH_LEN], version);
        if bytes[HASH_LEN..HASH_LEN + CHECKSUM_LEN] != expected {
            return Err(AddrError::BadChecksum);
        }
        Ok(Address { bytes, scheme })
    }

    /// Form with suffix, for example `<56 characters>.muri32`.
    pub fn with_suffix(&self, suffix: Suffix) -> String {
        format!("{}.{}", self, suffix.as_str())
    }
}

impl fmt::Display for Address {
    /// Canonical form: 56 characters in lower case, without a suffix.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let enc = encode(&self.bytes);
        f.write_str(core::str::from_utf8(&enc).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", self)
    }
}

impl FromStr for Address {
    type Err = AddrError;

    /// Accepts `<56 characters>` with or without the `.muri32` / `.maru32` suffix, ignoring case.
    fn from_str(s: &str) -> Result<Address, AddrError> {
        let body = match s.split_once('.') {
            None => s,
            Some((body, suffix)) => {
                if suffix.eq_ignore_ascii_case("muri32") || suffix.eq_ignore_ascii_case("maru32") {
                    body
                } else {
                    return Err(AddrError::BadSuffix);
                }
            }
        };
        if body.len() != ADDR_CHARS {
            return Err(AddrError::InvalidLength(body.len()));
        }
        Address::from_bytes(decode(body.as_bytes())?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same test key as `reference/addr_ref.py::test_pk`.
    fn test_pk(seed: usize) -> Vec<u8> {
        (0..1312).map(|i| ((i * 7 + seed * 13 + 1) % 256) as u8).collect()
    }

    /// Generated by `reference/addr_ref.py`.
    const VECTORS: [(usize, &str); 5] = [
        (0, "3kai7xjs2itgv5md6aopouy7vrak2rymo6xkhhaufzmjcmm5v247f7at"),
        (1, "ioocgapj3po67sxfft4ngxu73dbo5e5fsqryacicq6lk5tmd5xoi7xqt"),
        (2, "tbaylixfsf5j6bsvhikaukd4gexdcqbbo5zehsolud2avh4mv6ogwzqt"),
        (3, "esc5ax2a2jioqfavdhq6aw3cklpkuon7y4ay3hs52aa5xbi5ouf3hdyt"),
        (255, "3rr44ub2plixvribrcl7ezcmj4yydtecgajgsbhlhe6stlvooayjqzit"),
    ];
    const ZERO_KEY: &str = "q6h4ry3ter6nlgtx5j2bcztoho65jlbmbfb7vylppreqa5is7de25bit";

    #[test]
    fn vectors_match_reference() {
        for (seed, expected) in VECTORS {
            let a = Address::from_public_key(Scheme::MlDsa44, &test_pk(seed)).unwrap();
            assert_eq!(a.to_string(), expected, "seed {seed}");
            assert!(a.verify_public_key(&test_pk(seed)));
            assert!(!a.verify_public_key(&test_pk(seed + 1)));
        }
        let z = Address::from_public_key(Scheme::MlDsa44, &[0u8; 1312]).unwrap();
        assert_eq!(z.to_string(), ZERO_KEY);
    }

    #[test]
    fn roundtrip_suffixes_and_case() {
        for (_, s) in VECTORS {
            let a: Address = s.parse().unwrap();
            assert_eq!(a.to_string(), s);
            assert_eq!(a.scheme(), Scheme::MlDsa44);
            assert_eq!(a.with_suffix(Suffix::Muri32).parse::<Address>().unwrap(), a);
            assert_eq!(a.with_suffix(Suffix::Maru32).parse::<Address>().unwrap(), a);
            assert_eq!(format!("{s}.MURI32").parse::<Address>().unwrap(), a);
            assert_eq!(s.to_uppercase().parse::<Address>().unwrap(), a);
            assert_eq!(Address::from_bytes(*a.as_bytes()).unwrap(), a);
        }
    }

    #[test]
    fn every_scheme_id_ends_in_t_and_tor_v3_does_not() {
        let pk = test_pk(1);
        for id in 0u8..8 {
            let enc = encode(&build((id << 5) | VERSION_LOW5, &pk));
            assert_eq!(enc[ADDR_CHARS - 1], b't', "scheme {id}");
        }
        assert_eq!(encode(&build(0x03, &pk))[ADDR_CHARS - 1], b'd');
    }

    #[test]
    fn rejects_bad_version_and_unknown_scheme() {
        let pk = test_pk(1);
        let tor = String::from_utf8(encode(&build(0x03, &pk)).to_vec()).unwrap();
        assert_eq!(tor.parse::<Address>(), Err(AddrError::BadVersion));
        let reserved = String::from_utf8(encode(&build(0x33, &pk)).to_vec()).unwrap();
        assert_eq!(reserved.parse::<Address>(), Err(AddrError::UnknownScheme(1)));
    }

    #[test]
    fn rejects_any_single_bit_flip() {
        let mut inputs: Vec<&str> = VECTORS.iter().map(|(_, s)| *s).collect();
        inputs.push(ZERO_KEY);
        for s in inputs {
            let raw = *s.parse::<Address>().unwrap().as_bytes();
            for bit in 0..ADDR_BYTES * 8 {
                let mut f = raw;
                f[bit / 8] ^= 1 << (7 - bit % 8);
                let flipped = String::from_utf8(encode(&f).to_vec()).unwrap();
                assert!(flipped.parse::<Address>().is_err(), "bit {bit} of {s}");
            }
        }
    }

    #[test]
    fn rejects_malformed_input() {
        let base = VECTORS[0].1;
        let short = &base[..ADDR_CHARS - 1];
        assert_eq!(short.parse::<Address>(), Err(AddrError::InvalidLength(55)));
        assert_eq!(format!("{base}a").parse::<Address>(), Err(AddrError::InvalidLength(57)));
        assert_eq!("".parse::<Address>(), Err(AddrError::InvalidLength(0)));
        assert_eq!(".muri32".parse::<Address>(), Err(AddrError::InvalidLength(0)));
        assert_eq!(format!("{base}.onion").parse::<Address>(), Err(AddrError::BadSuffix));
        assert_eq!("a.b.muri32".parse::<Address>(), Err(AddrError::BadSuffix));
        let bad_char = format!("{}1", &base[..ADDR_CHARS - 1]);
        assert_eq!(bad_char.parse::<Address>(), Err(AddrError::InvalidChar));
        let non_ascii = format!("{}é", &base[..ADDR_CHARS - 1]);
        assert_eq!(non_ascii.parse::<Address>(), Err(AddrError::InvalidLength(57)));
    }

    #[test]
    fn rejects_wrong_key_size() {
        assert_eq!(
            Address::from_public_key(Scheme::MlDsa44, &[0u8; 10]),
            Err(AddrError::BadKeyLength { expected: 1312, got: 10 })
        );
    }
}
