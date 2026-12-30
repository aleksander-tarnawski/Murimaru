//! Format of the introduction and rendezvous messages.
//!
//! ```text
//! INTRODUCE1 = token(32) ‖ INTRODUCE2
//! INTRODUCE2 = handshake(1124) ‖ encrypted(rp_id(32) ‖ cookie(32)) ‖ tag(16)       (1204 bytes)
//! RENDEZVOUS1 = cookie(32) ‖ handshake_answer(64)                                  (96 bytes)
//! ```
//!
//! `encrypted` uses the single-use keys derived from the handshake (see
//! [`mr_crypto::ClientHandshake::intro_keys`]): the introduction point forwards the message without being
//! able to read the rendezvous point or the cookie. `INTRODUCE1` takes 1236 of the 1252 payload bytes of
//! a cell.

use mr_crypto::{
    client_start, ct_eq, relay_intro_keys, ClientHandshake, CryptoError, LayerCipher,
    RelayOnionPublic, RelayOnionSecret, HS_INIT_LEN, HS_REPLY_LEN, TAG_LEN,
};

use crate::cell::CellError;
use crate::relay::NodeId;

/// Length of what is encrypted: `rp_id ‖ cookie`.
pub const INTRO_BODY_LEN: usize = 64;
/// Length of `INTRODUCE2`.
pub const INTRODUCE2_LEN: usize = HS_INIT_LEN + INTRO_BODY_LEN + TAG_LEN;
/// Length of `INTRODUCE1`.
pub const INTRODUCE1_LEN: usize = 32 + INTRODUCE2_LEN;
/// Length of `RENDEZVOUS1`.
pub const RENDEZVOUS1_LEN: usize = 32 + HS_REPLY_LEN;

/// Content the service gets when opening an `INTRODUCE2`.
#[derive(Debug, PartialEq, Eq)]
pub struct IntroduceRequest {
    /// Rendezvous point chosen by the client.
    pub rp_id: NodeId,
    /// The client's cookie at that rendezvous point.
    pub cookie: [u8; 32],
    /// The client's handshake message (for `relay_respond`).
    pub init: Vec<u8>,
}

/// Builds the client's `INTRODUCE1`. Returns the payload and the handshake state, which has to be kept
/// until `RENDEZVOUS2` arrives.
pub fn build_introduce1(
    token: &[u8; 32],
    service: &RelayOnionPublic,
    rp_id: &NodeId,
    cookie: &[u8; 32],
) -> Result<(Vec<u8>, ClientHandshake), CellError> {
    let (hs, init) = client_start(service)?;
    let layer = LayerCipher::new(hs.intro_keys()?);
    let mut sealed = [0u8; INTRO_BODY_LEN];
    sealed[..32].copy_from_slice(rp_id);
    sealed[32..].copy_from_slice(cookie);
    layer.encrypt_body(&mut sealed);
    let tag = layer.tag(&sealed);
    let mut payload = Vec::with_capacity(INTRODUCE1_LEN);
    payload.extend_from_slice(token);
    payload.extend_from_slice(&init);
    payload.extend_from_slice(&sealed);
    payload.extend_from_slice(&tag);
    Ok((payload, hs))
}

/// Opens an `INTRODUCE2` (the payload received from the introduction point) with the service's keys.
pub fn open_introduce2(
    service: &RelayOnionSecret,
    payload: &[u8],
) -> Result<IntroduceRequest, CellError> {
    if payload.len() != INTRODUCE2_LEN {
        return Err(CellError::BadLength);
    }
    let init = &payload[..HS_INIT_LEN];
    let enc = &payload[HS_INIT_LEN..HS_INIT_LEN + INTRO_BODY_LEN];
    let tag = &payload[HS_INIT_LEN + INTRO_BODY_LEN..];
    let layer = LayerCipher::new(relay_intro_keys(service, init)?);
    if !ct_eq(&layer.tag(enc), tag) {
        return Err(CellError::Crypto(CryptoError::AuthFailed));
    }
    let mut plain = [0u8; INTRO_BODY_LEN];
    plain.copy_from_slice(enc);
    layer.decrypt_body(&mut plain);
    let mut rp_id = [0u8; 32];
    let mut cookie = [0u8; 32];
    rp_id.copy_from_slice(&plain[..32]);
    cookie.copy_from_slice(&plain[32..]);
    Ok(IntroduceRequest { rp_id, cookie, init: init.to_vec() })
}

/// Payload of `RENDEZVOUS1`: `cookie ‖ handshake answer`.
pub fn rendezvous1_payload(cookie: &[u8; 32], reply: &[u8; HS_REPLY_LEN]) -> Vec<u8> {
    let mut p = Vec::with_capacity(RENDEZVOUS1_LEN);
    p.extend_from_slice(cookie);
    p.extend_from_slice(reply);
    p
}
