//! Hybrid circuit handshake: X25519 + ML-KEM-768 (one round trip).
//!
//! * The relay publishes a rotating **onion key**: a static X25519 `B` and an ML-KEM-768 encapsulation
//!   key (`ek`), with a **key epoch** number. The keys are derived deterministically from a seed and the
//!   epoch, so a relay keeps its identity across restarts and can rotate without storing keys.
//! * Client -> relay: `epoch(4) ‖ X ‖ ct`, with `X` an ephemeral X25519 and `ct = Encaps(ek)` (1124 bytes).
//!   The epoch says which of its current keys the relay must answer with.
//! * Relay -> client: `Y ‖ auth`, with `Y` an ephemeral X25519 of the relay (64 bytes).
//! * KDF input: `DH(x,Y) ‖ DH(x,B) ‖ ss_kem ‖ transcript` (the epoch is in the transcript). An attacker
//!   has to break both components (classical and post-quantum) to recover the keys.
//! * `auth` proves that the relay holds `b` and the decapsulation key.
//!
//! Properties and limits: the X25519 part has forward secrecy through the ephemeral key `Y`; the ML-KEM
//! part only has it once the relay rotates and destroys its decapsulation key (onion key rotation, e.g.
//! daily).

use blake3::Hasher;
use ml_kem::{
    Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, KeyExport, TryKeyInit,
};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::Zeroize;

use crate::layer::DirKeys;
use crate::util::{ct_eq, is_zero, random_bytes};

/// Length of an X25519 public key.
pub const X25519_LEN: usize = 32;
/// Length of the ML-KEM-768 encapsulation key.
pub const MLKEM768_EK_LEN: usize = 1184;
/// Length of the ML-KEM-768 ciphertext.
pub const MLKEM768_CT_LEN: usize = 1088;
/// Length of the key epoch number that opens the client's message.
pub const KEY_EPOCH_LEN: usize = 4;
/// The client's message: `epoch ‖ X ‖ ct`.
pub const HS_INIT_LEN: usize = KEY_EPOCH_LEN + X25519_LEN + MLKEM768_CT_LEN;
/// The relay's answer: `Y ‖ auth`.
pub const HS_REPLY_LEN: usize = X25519_LEN + 32;

/// Handshake errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// Wrong message or key length.
    BadLength,
    /// Invalid ML-KEM encapsulation key.
    InvalidKey,
    /// Low-order X25519 point (zero Diffie-Hellman result).
    LowOrderPoint,
    /// The relay's authentication failed.
    AuthFailed,
    /// The client used a key epoch the relay no longer has (or never had).
    UnknownKeyEpoch,
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            CryptoError::BadLength => "wrong length",
            CryptoError::InvalidKey => "invalid ML-KEM key",
            CryptoError::LowOrderPoint => "low-order X25519 point",
            CryptoError::AuthFailed => "relay authentication failed",
            CryptoError::UnknownKeyEpoch => "unknown onion key epoch",
        })
    }
}

impl std::error::Error for CryptoError {}

/// Keys for both directions of a hop, derived from the handshake.
pub struct HopKeys {
    /// Client -> relay.
    pub fwd: DirKeys,
    /// Relay -> client.
    pub bwd: DirKeys,
}

/// Public part of a relay's onion key (published in the directory).
#[derive(Clone, PartialEq, Eq)]
pub struct RelayOnionPublic {
    /// Identifier of the relay (the hash of its identity keys, `mr-id`).
    pub relay_id: [u8; 32],
    /// Static X25519 key `B`.
    pub x25519: [u8; 32],
    /// ML-KEM-768 encapsulation key (1184 bytes).
    pub mlkem_ek: Vec<u8>,
    /// Epoch of these keys (grows with each rotation).
    pub key_epoch: u32,
}

impl RelayOnionPublic {
    /// Validates lengths and that the ML-KEM key can be decoded. The epoch stays at 0.
    pub fn from_parts(
        relay_id: [u8; 32],
        x25519: [u8; 32],
        mlkem_ek: Vec<u8>,
    ) -> Result<Self, CryptoError> {
        if mlkem_ek.len() != MLKEM768_EK_LEN {
            return Err(CryptoError::BadLength);
        }
        EncapsulationKey768::new_from_slice(&mlkem_ek).map_err(|_| CryptoError::InvalidKey)?;
        Ok(RelayOnionPublic { relay_id, x25519, mlkem_ek, key_epoch: 0 })
    }

    /// This public key with the given epoch.
    pub fn with_key_epoch(mut self, key_epoch: u32) -> Self {
        self.key_epoch = key_epoch;
        self
    }
}

/// Stable identifier of a relay from its seed.
pub fn relay_id_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("murimaru 2026 relay id v1", seed)
}

/// A relay's full onion key (secret).
pub struct RelayOnionSecret {
    relay_id: [u8; 32],
    key_epoch: u32,
    x_sk: [u8; 32],
    x_pk: [u8; 32],
    ek_bytes: Vec<u8>,
    ek_hash: [u8; 32],
    dk: DecapsulationKey768,
}

impl Drop for RelayOnionSecret {
    fn drop(&mut self) {
        // the ML-KEM key erases itself when dropped (`ZeroizeOnDrop` in `ml-kem`)
        self.x_sk.zeroize();
    }
}

impl RelayOnionSecret {
    /// Derives the onion keys from `seed` and `key_epoch`: the same input always gives the same keys;
    /// another epoch gives independent keys.
    pub fn from_seed(relay_id: [u8; 32], seed: &[u8; 32], key_epoch: u32) -> Self {
        let mut h = Hasher::new_derive_key("murimaru 2026 relay onion keys v1");
        h.update(seed);
        h.update(&key_epoch.to_be_bytes());
        let mut okm = [0u8; 96];
        h.finalize_xof().fill(&mut okm);
        let mut x_sk = [0u8; 32];
        x_sk.copy_from_slice(&okm[..32]);
        let mut kem_seed = [0u8; 64];
        kem_seed.copy_from_slice(&okm[32..]);
        okm.zeroize();

        let x_pk = x25519(x_sk, X25519_BASEPOINT_BYTES);
        let dk = DecapsulationKey768::from_seed(kem_seed.into());
        kem_seed.zeroize();
        let encoded = dk.encapsulation_key().to_bytes();
        let slice: &[u8] = encoded.as_ref();
        let ek_bytes = slice.to_vec();
        let ek_hash = *blake3::hash(&ek_bytes).as_bytes();
        RelayOnionSecret { relay_id, key_epoch, x_sk, x_pk, ek_bytes, ek_hash, dk }
    }

    /// Generates new keys with a random seed (epoch 0).
    pub fn generate(relay_id: [u8; 32]) -> Self {
        let mut seed = random_bytes::<32>();
        let secret = RelayOnionSecret::from_seed(relay_id, &seed, 0);
        seed.zeroize();
        secret
    }

    /// Epoch of these keys.
    pub fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// The public part, ready to publish.
    pub fn public(&self) -> RelayOnionPublic {
        RelayOnionPublic {
            relay_id: self.relay_id,
            x25519: self.x_pk,
            mlkem_ek: self.ek_bytes.clone(),
            key_epoch: self.key_epoch,
        }
    }
}

/// The client's state between sending the message and receiving the answer.
pub struct ClientHandshake {
    x_sk: [u8; 32],
    x_pk: [u8; 32],
    ss: [u8; 32],
    ct_hash: [u8; 32],
    relay: RelayOnionPublic,
}

impl Drop for ClientHandshake {
    fn drop(&mut self) {
        self.x_sk.zeroize();
        self.ss.zeroize();
    }
}

/// Key epoch an initial client message declares, if it is long enough.
pub fn init_key_epoch(init: &[u8]) -> Option<u32> {
    let head: [u8; KEY_EPOCH_LEN] = init.get(..KEY_EPOCH_LEN)?.try_into().ok()?;
    Some(u32::from_be_bytes(head))
}

fn transcript(
    key_epoch: u32,
    relay_id: &[u8; 32],
    b_pk: &[u8; 32],
    ek_hash: &[u8; 32],
    x_pk: &[u8; 32],
    ct_hash: &[u8; 32],
    y_pk: &[u8; 32],
) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"murimaru-hs-v2");
    h.update(&key_epoch.to_be_bytes());
    h.update(relay_id);
    h.update(b_pk);
    h.update(ek_hash);
    h.update(x_pk);
    h.update(ct_hash);
    h.update(y_pk);
    *h.finalize().as_bytes()
}

/// Derives the keys of both directions and the authentication key.
fn derive(dh1: &[u8; 32], dh2: &[u8; 32], ss: &[u8; 32], tr: &[u8; 32]) -> (HopKeys, [u8; 32]) {
    let mut h = Hasher::new_derive_key("murimaru 2026 circuit handshake v1");
    h.update(dh1);
    h.update(dh2);
    h.update(ss);
    h.update(tr);
    let mut okm = [0u8; 160];
    h.finalize_xof().fill(&mut okm);
    let take = |i: usize| -> [u8; 32] {
        let mut a = [0u8; 32];
        a.copy_from_slice(&okm[i * 32..(i + 1) * 32]);
        a
    };
    let keys = HopKeys {
        fwd: DirKeys::new(take(0), take(1)),
        bwd: DirKeys::new(take(2), take(3)),
    };
    let auth_key = take(4);
    okm.zeroize();
    (keys, auth_key)
}

fn auth_tag(auth_key: &[u8; 32], tr: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new_keyed(auth_key);
    h.update(b"murimaru-hs-auth-relay");
    h.update(tr);
    *h.finalize().as_bytes()
}

/// Step 1 (client): produces the message `epoch ‖ X ‖ ct` and the state to keep.
pub fn client_start(
    relay: &RelayOnionPublic,
) -> Result<(ClientHandshake, [u8; HS_INIT_LEN]), CryptoError> {
    let ek = EncapsulationKey768::new_from_slice(&relay.mlkem_ek)
        .map_err(|_| CryptoError::InvalidKey)?;
    let x_sk = random_bytes::<32>();
    let x_pk = x25519(x_sk, X25519_BASEPOINT_BYTES);
    let (ct, ss) = ek.encapsulate();
    let ct_slice: &[u8] = ct.as_ref();
    let ss_slice: &[u8] = ss.as_ref();
    if ct_slice.len() != MLKEM768_CT_LEN || ss_slice.len() != 32 {
        return Err(CryptoError::BadLength);
    }
    let mut init = [0u8; HS_INIT_LEN];
    init[..KEY_EPOCH_LEN].copy_from_slice(&relay.key_epoch.to_be_bytes());
    init[KEY_EPOCH_LEN..KEY_EPOCH_LEN + X25519_LEN].copy_from_slice(&x_pk);
    init[KEY_EPOCH_LEN + X25519_LEN..].copy_from_slice(ct_slice);
    let mut ss_arr = [0u8; 32];
    ss_arr.copy_from_slice(ss_slice);
    let hs = ClientHandshake {
        x_sk,
        x_pk,
        ss: ss_arr,
        ct_hash: *blake3::hash(ct_slice).as_bytes(),
        relay: relay.clone(),
    };
    Ok((hs, init))
}

/// Splits an initial message into `(epoch, X, ct)` and checks that the epoch is that of `sec`.
fn split_init<'a>(
    sec: &RelayOnionSecret,
    init: &'a [u8],
) -> Result<([u8; 32], &'a [u8]), CryptoError> {
    if init.len() != HS_INIT_LEN {
        return Err(CryptoError::BadLength);
    }
    if init_key_epoch(init) != Some(sec.key_epoch) {
        return Err(CryptoError::UnknownKeyEpoch);
    }
    let mut x_pk = [0u8; 32];
    x_pk.copy_from_slice(&init[KEY_EPOCH_LEN..KEY_EPOCH_LEN + X25519_LEN]);
    Ok((x_pk, &init[KEY_EPOCH_LEN + X25519_LEN..]))
}

/// Step 2 (relay): processes `epoch ‖ X ‖ ct`, returns the hop's keys and the answer `Y ‖ auth`. `sec`
/// must be the key of the epoch the message declares.
pub fn relay_respond(
    sec: &RelayOnionSecret,
    init: &[u8],
) -> Result<(HopKeys, [u8; HS_REPLY_LEN]), CryptoError> {
    let (x_pk, ct) = split_init(sec, init)?;

    let mut y_sk = random_bytes::<32>();
    let y_pk = x25519(y_sk, X25519_BASEPOINT_BYTES);
    let dh1 = x25519(y_sk, x_pk);
    y_sk.zeroize();
    let dh2 = x25519(sec.x_sk, x_pk);
    if is_zero(&dh1) || is_zero(&dh2) {
        return Err(CryptoError::LowOrderPoint);
    }
    // ML-KEM uses implicit rejection: a tampered ct gives a different key and the client's
    // authentication will fail, revealing nothing to the attacker.
    let ss = sec.dk.decapsulate_slice(ct).map_err(|_| CryptoError::BadLength)?;
    let ss_slice: &[u8] = ss.as_ref();
    let mut ss_arr = [0u8; 32];
    ss_arr.copy_from_slice(ss_slice);

    let ct_hash = *blake3::hash(ct).as_bytes();
    let tr = transcript(sec.key_epoch, &sec.relay_id, &sec.x_pk, &sec.ek_hash, &x_pk, &ct_hash, &y_pk);
    let (keys, mut auth_key) = derive(&dh1, &dh2, &ss_arr, &tr);
    ss_arr.zeroize();

    let mut reply = [0u8; HS_REPLY_LEN];
    reply[..X25519_LEN].copy_from_slice(&y_pk);
    reply[X25519_LEN..].copy_from_slice(&auth_tag(&auth_key, &tr));
    auth_key.zeroize();
    Ok((keys, reply))
}

/// Step 3 (client): verifies the relay's authentication and gets the hop's keys.
pub fn client_finish(hs: ClientHandshake, reply: &[u8]) -> Result<HopKeys, CryptoError> {
    if reply.len() != HS_REPLY_LEN {
        return Err(CryptoError::BadLength);
    }
    let mut y_pk = [0u8; 32];
    y_pk.copy_from_slice(&reply[..X25519_LEN]);
    let auth = &reply[X25519_LEN..];

    let dh1 = x25519(hs.x_sk, y_pk);
    let dh2 = x25519(hs.x_sk, hs.relay.x25519);
    if is_zero(&dh1) || is_zero(&dh2) {
        return Err(CryptoError::LowOrderPoint);
    }
    let ek_hash = *blake3::hash(&hs.relay.mlkem_ek).as_bytes();
    let tr = transcript(
        hs.relay.key_epoch,
        &hs.relay.relay_id,
        &hs.relay.x25519,
        &ek_hash,
        &hs.x_pk,
        &hs.ct_hash,
        &y_pk,
    );
    let (keys, mut auth_key) = derive(&dh1, &dh2, &hs.ss, &tr);
    let ok = ct_eq(&auth_tag(&auth_key, &tr), auth);
    auth_key.zeroize();
    if !ok {
        return Err(CryptoError::AuthFailed);
    }
    Ok(keys)
}

fn intro_transcript(
    key_epoch: u32,
    relay_id: &[u8; 32],
    b_pk: &[u8; 32],
    ek_hash: &[u8; 32],
    x_pk: &[u8; 32],
    ct_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"murimaru-intro-v2");
    h.update(&key_epoch.to_be_bytes());
    h.update(relay_id);
    h.update(b_pk);
    h.update(ek_hash);
    h.update(x_pk);
    h.update(ct_hash);
    *h.finalize().as_bytes()
}

fn derive_intro(dh2: &[u8; 32], ss: &[u8; 32], tr: &[u8; 32]) -> DirKeys {
    let mut h = Hasher::new_derive_key("murimaru 2026 introduce key v1");
    h.update(dh2);
    h.update(ss);
    h.update(tr);
    let mut okm = [0u8; 64];
    h.finalize_xof().fill(&mut okm);
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    enc.copy_from_slice(&okm[..32]);
    mac.copy_from_slice(&okm[32..]);
    okm.zeroize();
    DirKeys::new(enc, mac)
}

impl ClientHandshake {
    /// Single-use keys, derived **without waiting for the relay's answer**, to encrypt data travelling
    /// with the first message (in `INTRODUCE1`: rendezvous point and cookie). They depend on `DH(x, B)`,
    /// the ML-KEM secret, the epoch and the message; the relay gets them with [`relay_intro_keys`].
    pub fn intro_keys(&self) -> Result<DirKeys, CryptoError> {
        let dh2 = x25519(self.x_sk, self.relay.x25519);
        if is_zero(&dh2) {
            return Err(CryptoError::LowOrderPoint);
        }
        let ek_hash = *blake3::hash(&self.relay.mlkem_ek).as_bytes();
        let tr = intro_transcript(
            self.relay.key_epoch,
            &self.relay.relay_id,
            &self.relay.x25519,
            &ek_hash,
            &self.x_pk,
            &self.ct_hash,
        );
        Ok(derive_intro(&dh2, &self.ss, &tr))
    }
}

/// Relay (or service) side of [`ClientHandshake::intro_keys`].
pub fn relay_intro_keys(sec: &RelayOnionSecret, init: &[u8]) -> Result<DirKeys, CryptoError> {
    let (x_pk, ct) = split_init(sec, init)?;
    let dh2 = x25519(sec.x_sk, x_pk);
    if is_zero(&dh2) {
        return Err(CryptoError::LowOrderPoint);
    }
    let ss = sec.dk.decapsulate_slice(ct).map_err(|_| CryptoError::BadLength)?;
    let ss_slice: &[u8] = ss.as_ref();
    let mut ss_arr = [0u8; 32];
    ss_arr.copy_from_slice(ss_slice);
    let ct_hash = *blake3::hash(ct).as_bytes();
    let tr = intro_transcript(sec.key_epoch, &sec.relay_id, &sec.x_pk, &sec.ek_hash, &x_pk, &ct_hash);
    let keys = derive_intro(&dh2, &ss_arr, &tr);
    ss_arr.zeroize();
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layer::LayerCipher;

    fn relay(n: u8) -> RelayOnionSecret {
        RelayOnionSecret::generate([n; 32])
    }

    /// Encrypts with one layer and decrypts with the other: checks that the keys match.
    fn agree(a: DirKeys, b: DirKeys) -> bool {
        let (x, y) = (LayerCipher::new(a), LayerCipher::new(b));
        let mut buf = *b"key shared between both sides, with more than 32 bytes ok";
        x.encrypt_body(&mut buf);
        y.decrypt_body(&mut buf);
        &buf == b"key shared between both sides, with more than 32 bytes ok" && x.tag(b"t") == y.tag(b"t")
    }

    #[test]
    fn intro_keys_agree_before_any_reply_and_are_bound_to_the_relay() {
        let (a, b) = (relay(1), relay(2));
        let (hs, init) = client_start(&a.public()).unwrap();
        let client_keys = hs.intro_keys().unwrap();
        let relay_keys = relay_intro_keys(&a, &init).unwrap();
        assert!(agree(client_keys.clone(), relay_keys.clone()));
        // another relay (even with the same message) gets different keys
        assert!(!agree(client_keys.clone(), relay_intro_keys(&b, &init).unwrap()));
        // they are independent of the circuit keys of the same handshake
        let (hop, _reply) = relay_respond(&a, &init).unwrap();
        assert!(!agree(client_keys, hop.fwd));
        assert_eq!(relay_intro_keys(&a, &[0u8; 5]).err(), Some(CryptoError::BadLength));
    }

    #[test]
    fn sizes_are_as_documented() {
        assert_eq!(HS_INIT_LEN, 1124);
        assert_eq!(HS_REPLY_LEN, 64);
        let s = relay(1);
        assert_eq!(s.public().mlkem_ek.len(), MLKEM768_EK_LEN);
    }

    #[test]
    fn both_sides_derive_the_same_keys() {
        let sec = relay(1);
        let (hs, init) = client_start(&sec.public()).unwrap();
        let (relay_keys, reply) = relay_respond(&sec, &init).unwrap();
        let client_keys = client_finish(hs, &reply).unwrap();
        assert!(agree(client_keys.fwd, relay_keys.fwd));
        assert!(agree(relay_keys.bwd, client_keys.bwd));
    }

    #[test]
    fn two_handshakes_give_independent_keys() {
        let sec = relay(1);
        let (hs1, i1) = client_start(&sec.public()).unwrap();
        let (hs2, i2) = client_start(&sec.public()).unwrap();
        let (k1, r1) = relay_respond(&sec, &i1).unwrap();
        let (_k2, r2) = relay_respond(&sec, &i2).unwrap();
        let c1 = client_finish(hs1, &r1).unwrap();
        let c2 = client_finish(hs2, &r2).unwrap();
        assert!(agree(c1.fwd, k1.fwd.clone()));
        assert!(!agree(c2.fwd, k1.fwd));
    }

    #[test]
    fn wrong_relay_fails_authentication() {
        let (a, b) = (relay(1), relay(2));
        let (hs, init) = client_start(&a.public()).unwrap();
        let (_k, reply) = relay_respond(&b, &init).unwrap();
        assert_eq!(client_finish(hs, &reply).err(), Some(CryptoError::AuthFailed));
    }

    #[test]
    fn tampering_with_any_part_fails() {
        let sec = relay(1);
        for pos in [0usize, 3, 4, 35, 36, 500, HS_INIT_LEN - 1] {
            let (hs, mut init) = client_start(&sec.public()).unwrap();
            init[pos] ^= 0x01;
            match relay_respond(&sec, &init) {
                Ok((_k, reply)) => {
                    assert_eq!(client_finish(hs, &reply).err(), Some(CryptoError::AuthFailed), "pos {pos}")
                }
                Err(_) => {}
            }
        }
        let (hs, init) = client_start(&sec.public()).unwrap();
        let (_k, mut reply) = relay_respond(&sec, &init).unwrap();
        reply[40] ^= 1;
        assert_eq!(client_finish(hs, &reply).err(), Some(CryptoError::AuthFailed));
    }

    #[test]
    fn low_order_point_is_rejected() {
        let sec = relay(1);
        let (_hs, mut init) = client_start(&sec.public()).unwrap();
        init[KEY_EPOCH_LEN..KEY_EPOCH_LEN + X25519_LEN].fill(0);
        assert_eq!(relay_respond(&sec, &init).err(), Some(CryptoError::LowOrderPoint));
    }

    #[test]
    fn rejects_bad_lengths_and_keys() {
        let sec = relay(1);
        assert_eq!(relay_respond(&sec, &[0u8; 10]).err(), Some(CryptoError::BadLength));
        assert_eq!(
            RelayOnionPublic::from_parts([0; 32], [0; 32], vec![0u8; 10]).err(),
            Some(CryptoError::BadLength)
        );
        let (hs, _i) = client_start(&sec.public()).unwrap();
        assert_eq!(client_finish(hs, &[0u8; 3]).err(), Some(CryptoError::BadLength));
        let p = sec.public();
        assert!(RelayOnionPublic::from_parts(p.relay_id, p.x25519, p.mlkem_ek).is_ok());
    }

    #[test]
    fn keys_derive_deterministically_from_seed_and_epoch() {
        let id = relay_id_from_seed(&[2u8; 32]);
        assert_eq!(id, relay_id_from_seed(&[2u8; 32]));
        assert_ne!(id, relay_id_from_seed(&[3u8; 32]));
        let a = RelayOnionSecret::from_seed(id, &[2u8; 32], 0).public();
        let b = RelayOnionSecret::from_seed(id, &[2u8; 32], 0).public();
        let c = RelayOnionSecret::from_seed(id, &[2u8; 32], 1).public();
        assert!(a == b);
        assert_eq!(c.key_epoch, 1);
        assert!(a.x25519 != c.x25519 && a.mlkem_ek != c.mlkem_ek);
        assert_eq!(a.mlkem_ek.len(), MLKEM768_EK_LEN);
    }

    #[test]
    fn key_epoch_is_declared_checked_and_bound() {
        let sec = RelayOnionSecret::from_seed([5u8; 32], &[9u8; 32], 7);
        let mut public = sec.public();
        assert_eq!(public.key_epoch, 7);
        let (hs, init) = client_start(&public).unwrap();
        assert_eq!(init_key_epoch(&init), Some(7));
        let (_k, reply) = relay_respond(&sec, &init).unwrap();
        assert!(client_finish(hs, &reply).is_ok());
        // a client with an epoch the relay does not have is refused
        public.key_epoch = 8;
        let (_hs, init2) = client_start(&public).unwrap();
        assert_eq!(relay_respond(&sec, &init2).err(), Some(CryptoError::UnknownKeyEpoch));
        assert_eq!(relay_intro_keys(&sec, &init2).err(), Some(CryptoError::UnknownKeyEpoch));
        assert_eq!(init_key_epoch(&[1, 2]), None);
    }
}
