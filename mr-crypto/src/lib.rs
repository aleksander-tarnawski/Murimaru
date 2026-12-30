//! # mr-crypto
//!
//! Cryptographic primitives of Murimaru's circuits:
//!
//! * [`hybrid`]: hybrid X25519 + ML-KEM-768 handshake.
//! * [`layer`]: layered encryption (LIONESS, chained BLAKE3 MAC) with a per-hop counter.
//! * [`util`]: system randomness and constant-time comparison.
//!
//! Warning: `ml-kem` has not been independently audited. This crate is a prototype.
//! Long-lived secrets (onion keys, handshake state, layer keys) are erased when dropped; that is a
//! reasonable effort and not a guarantee, because Rust can leave temporary copies on the stack or in
//! registers.

#![forbid(unsafe_code)]

pub mod hybrid;
pub mod layer;
pub mod util;

pub use hybrid::{
    client_finish, client_start, init_key_epoch, relay_id_from_seed, relay_intro_keys,
    relay_respond, ClientHandshake, CryptoError, HopKeys, RelayOnionPublic, RelayOnionSecret,
    HS_INIT_LEN, HS_REPLY_LEN, KEY_EPOCH_LEN, MLKEM768_CT_LEN, MLKEM768_EK_LEN, X25519_LEN,
};
pub use layer::{DirKeys, LayerCipher, TAG_LEN};
pub use util::{ct_eq, random_bytes};
