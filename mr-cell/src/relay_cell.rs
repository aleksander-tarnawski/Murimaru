//! Body of a relay cell and its protection in layers.
//!
//! ```text
//! | slots (4 × 16) | relay_cmd (1) | recognized (8) = 0 | stream_id (2) | length (2) | payload | padding |
//!                  \______________________ part encrypted with LIONESS per hop _______________________/
//! ```
//!
//! Against *tagging* there are two defences, together:
//!
//! - **Wide block.** Each hop encrypts or decrypts the whole content part with LIONESS
//!   ([`mr_crypto::LayerCipher`]). If someone flips a bit, everything the next hop sees comes out random:
//!   an accomplice further on can neither undo the mark nor recognize it.
//! - **Per-hop MAC chain.** Each hop has its own tag in the slots, chained with the previous cell's, and
//!   checks it before forwarding. Forwards it covers the content and the slots that follow (the
//!   destination's, only the content): a touched cell is caught at the next honest hop, which closes the
//!   circuit, and since the tags are chained, no later cell is valid again. Backwards it covers the
//!   content and is checked by whoever originated the circuit.
//!
//! The slots work like Sphinx headers. Forwards, each hop decrypts its slots, takes the first (its tag),
//! shifts the rest one place and puts its own padding at the end; the client builds the slots knowing
//! those paddings. Backwards, each hop encrypts the slots it receives, shifts them one place and puts its
//! tag first; whoever originated the circuit removes them one by one. Each slot is permuted per hop, so a
//! slot cannot be marked and recognized further on either.
//!
//! `recognized` (8 zero bytes) says which hop is the destination: with the wide block, any other sees
//! random bytes.

use mr_crypto::{ct_eq, random_bytes, LayerCipher, TAG_LEN};

use crate::cell::{CellError, BODY_LEN};

/// Tag slots: hops a cell can go through, counting the end-to-end layer.
pub const SLOTS: usize = 4;
const SLOTS_LEN: usize = SLOTS * TAG_LEN;
/// Bytes of the body that are not payload: slots and relay header.
pub const RELAY_HDR_LEN: usize = SLOTS_LEN + 13;
/// Largest payload of a relay cell.
pub const MAX_RELAY_PAYLOAD: usize = BODY_LEN - RELAY_HDR_LEN;

const OFF_CMD: usize = SLOTS_LEN;
const OFF_RECOGNIZED: usize = SLOTS_LEN + 1;
const RECOGNIZED_LEN: usize = 8;
const OFF_STREAM: usize = SLOTS_LEN + 9;
const OFF_LEN: usize = SLOTS_LEN + 11;

/// Relay command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayCmd {
    /// Ask the last hop to extend the circuit (payload: `next_id ‖ handshake`).
    Extend = 1,
    /// Answer to `Extend` (payload: handshake answer).
    Extended = 2,
    /// Data of a stream.
    Data = 3,
    /// The service registers a token at an introduction point (payload: token, 32 bytes).
    EstablishIntro = 4,
    /// Acknowledgement of `EstablishIntro`.
    IntroEstablished = 5,
    /// The client introduces itself (payload: token ‖ handshake ‖ encrypted data ‖ tag).
    Introduce1 = 6,
    /// The introduction point hands the introduction to the service (payload: without the token).
    Introduce2 = 7,
    /// Acknowledgement to the client (payload: 1 byte, 0 = delivered, 1 = unknown token).
    IntroduceAck = 8,
    /// The client registers a cookie at a rendezvous point (payload: cookie, 32 bytes).
    EstablishRendezvous = 9,
    /// Acknowledgement of `EstablishRendezvous`.
    RendezvousEstablished = 10,
    /// The service shows up at the rendezvous point (payload: cookie ‖ handshake answer).
    Rendezvous1 = 11,
    /// The rendezvous point hands the answer to the client (payload: handshake answer).
    Rendezvous2 = 12,
    /// Publish a descriptor fragment (payload: position ‖ sequence ‖ total ‖ fragment).
    DirPut = 13,
    /// Ask for descriptor number `index` of a position (payload: position ‖ index).
    DirGet = 14,
    /// Fragment of the answer to `DirGet` (payload: index ‖ sequence ‖ total ‖ fragment).
    DirChunk = 15,
    /// Result of a complete publication (payload: 1 byte, 0 = stored, 1 = refused).
    DirAck = 16,
    /// Piece of a payment voucher for this hop (payload: index ‖ count ‖ piece; see [`pay_chunks`]).
    /// The whole voucher is opaque to the core: whoever gets paid interprets it.
    Pay = 17,
    /// Result of `Pay` (payload: 1 byte, 0 = accepted, 1 = refused).
    PayAck = 18,
    /// Ask a hop to return the payload as is: used to measure a circuit's speed.
    Echo = 19,
    /// Answer to `Echo` (payload: the same).
    EchoReply = 20,
    /// Bytes between the client and the relay's blockchain node, both ways (bootstrap gate). Empty: the
    /// client closes.
    Gate = 21,
}

impl RelayCmd {
    fn from_u8(v: u8) -> Option<RelayCmd> {
        match v {
            1 => Some(RelayCmd::Extend),
            2 => Some(RelayCmd::Extended),
            3 => Some(RelayCmd::Data),
            4 => Some(RelayCmd::EstablishIntro),
            5 => Some(RelayCmd::IntroEstablished),
            6 => Some(RelayCmd::Introduce1),
            7 => Some(RelayCmd::Introduce2),
            8 => Some(RelayCmd::IntroduceAck),
            9 => Some(RelayCmd::EstablishRendezvous),
            10 => Some(RelayCmd::RendezvousEstablished),
            11 => Some(RelayCmd::Rendezvous1),
            12 => Some(RelayCmd::Rendezvous2),
            13 => Some(RelayCmd::DirPut),
            14 => Some(RelayCmd::DirGet),
            15 => Some(RelayCmd::DirChunk),
            16 => Some(RelayCmd::DirAck),
            17 => Some(RelayCmd::Pay),
            18 => Some(RelayCmd::PayAck),
            19 => Some(RelayCmd::Echo),
            20 => Some(RelayCmd::EchoReply),
            21 => Some(RelayCmd::Gate),
            _ => None,
        }
    }
}

/// Builds a relay body in the clear (slots zeroed).
pub fn build_body(
    cmd: RelayCmd,
    stream_id: u16,
    payload: &[u8],
) -> Result<[u8; BODY_LEN], CellError> {
    if payload.len() > MAX_RELAY_PAYLOAD {
        return Err(CellError::PayloadTooLarge);
    }
    let mut b = [0u8; BODY_LEN];
    b[OFF_CMD] = cmd as u8;
    b[OFF_STREAM..OFF_STREAM + 2].copy_from_slice(&stream_id.to_be_bytes());
    b[OFF_LEN..OFF_LEN + 2].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    b[RELAY_HDR_LEN..RELAY_HDR_LEN + payload.len()].copy_from_slice(payload);
    Ok(b)
}

fn slot(body: &[u8; BODY_LEN], i: usize) -> [u8; TAG_LEN] {
    let mut s = [0u8; TAG_LEN];
    s.copy_from_slice(&body[i * TAG_LEN..(i + 1) * TAG_LEN]);
    s
}

fn set_slot(body: &mut [u8; BODY_LEN], i: usize, s: &[u8; TAG_LEN]) {
    body[i * TAG_LEN..(i + 1) * TAG_LEN].copy_from_slice(s);
}

/// What a tag covers forwards: the content and the slots of the following hops, or only the content if
/// it is for the destination. The first byte tells the two cases apart.
fn covered(front: &[u8], rest: &[[u8; TAG_LEN]]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + front.len() + rest.len() * TAG_LEN);
    v.push(if rest.is_empty() { b'd' } else { b's' });
    v.extend_from_slice(front);
    for s in rest {
        v.extend_from_slice(s);
    }
    v
}

fn recognized(body: &[u8; BODY_LEN]) -> bool {
    body[OFF_RECOGNIZED..OFF_RECOGNIZED + RECOGNIZED_LEN].iter().all(|b| *b == 0)
}

/// Wraps a clear body for the last hop of `layers` (the first is the first hop). Advances the layers it
/// goes through.
///
/// # Panics
/// With more layers than [`SLOTS`]: there are no slots for all of them.
pub fn wrap_forward(layers: &mut [&mut LayerCipher], body: &mut [u8; BODY_LEN]) {
    let k = layers.len();
    assert!((1..=SLOTS).contains(&k), "a cell goes through at most {SLOTS} layers");
    // Content as each hop receives it, and its tag.
    let mut fronts = vec![[0u8; BODY_LEN]; k];
    let mut front = *body;
    for i in (0..k).rev() {
        layers[i].encrypt_body(&mut front[SLOTS_LEN..]);
        fronts[i] = front;
    }
    // Slots at the end left by the paddings of the hops before the last, as they reach it.
    let mut junk: Vec<[u8; TAG_LEN]> = Vec::new();
    for layer in layers.iter().take(k - 1) {
        let start = SLOTS - junk.len();
        for (j, s) in junk.iter_mut().enumerate() {
            layer.decrypt_slot(start + j, s);
        }
        junk.push(layer.filler());
    }
    // What the last hop sees after decrypting: its tag, randomness and the paddings that will arrive.
    let mut view = [[0u8; TAG_LEN]; SLOTS];
    let random = random_bytes::<{ SLOTS_LEN }>();
    for (j, s) in view.iter_mut().enumerate().take(SLOTS - junk.len()).skip(1) {
        s.copy_from_slice(&random[j * TAG_LEN..(j + 1) * TAG_LEN]);
    }
    for (j, g) in junk.iter().enumerate() {
        let pos = SLOTS - junk.len() + j;
        view[pos] = *g;
        layers[k - 1].decrypt_slot(pos, &mut view[pos]);
    }
    // From the inside out: each hop sees its tag and, behind it, what the next will receive. The tag
    // covers the content and those slots.
    let mut tags = vec![[0u8; TAG_LEN]; k];
    let mut slots = [[0u8; TAG_LEN]; SLOTS];
    for i in (0..k).rev() {
        if i < k - 1 {
            view = [[0u8; TAG_LEN]; SLOTS];
            view[1..].copy_from_slice(&slots[..SLOTS - 1]);
        }
        // The destination has nobody behind it: its tag covers only the content. So it is also valid
        // after a splice, where the tail slots are lost.
        let rest: &[[u8; TAG_LEN]] = if i == k - 1 { &[] } else { &view[1..] };
        tags[i] = layers[i].tag(&covered(&fronts[i][SLOTS_LEN..], rest));
        view[0] = tags[i];
        for (j, s) in view.iter_mut().enumerate() {
            layers[i].encrypt_slot(j, s);
        }
        slots = view;
    }
    *body = fronts[0];
    for (j, s) in slots.iter().enumerate() {
        set_slot(body, j, s);
    }
    for (layer, tag) in layers.iter_mut().zip(tags) {
        layer.advance(tag);
    }
}

/// A relay processes a cell going forwards: checks its tag, removes its layer and shifts the slots.
/// Returns whether the cell is for it. If the tag is not valid, the cell was touched on the way:
/// [`CellError::Tampered`], and the circuit has to be closed.
pub fn relay_forward(layer: &mut LayerCipher, body: &mut [u8; BODY_LEN]) -> Result<bool, CellError> {
    let mut slots = [[0u8; TAG_LEN]; SLOTS];
    for (j, s) in slots.iter_mut().enumerate() {
        *s = slot(body, j);
        layer.decrypt_slot(j, s);
    }
    let tag = slots[0];
    let passing = ct_eq(&layer.tag(&covered(&body[SLOTS_LEN..], &slots[1..])), &tag);
    let last = !passing && ct_eq(&layer.tag(&covered(&body[SLOTS_LEN..], &[])), &tag);
    if !passing && !last {
        return Err(CellError::Tampered);
    }
    layer.decrypt_body(&mut body[SLOTS_LEN..]);
    if last && !recognized(body) {
        return Err(CellError::Tampered);
    }
    for j in 1..SLOTS {
        set_slot(body, j - 1, &slots[j]);
    }
    set_slot(body, SLOTS - 1, &layer.filler());
    layer.advance(tag);
    Ok(recognized(body))
}

/// A relay puts its layer on a cell going backwards: one it originates (with [`build_body`]) or one that
/// comes from the next hop or from the other side of a splice.
pub fn relay_backward(layer: &mut LayerCipher, body: &mut [u8; BODY_LEN]) {
    layer.encrypt_body(&mut body[SLOTS_LEN..]);
    let tag = layer.tag(&body[SLOTS_LEN..]);
    let mut slots = [[0u8; TAG_LEN]; SLOTS];
    slots[0] = tag;
    for j in 0..SLOTS - 1 {
        let mut s = slot(body, j);
        layer.encrypt_slot(j, &mut s);
        slots[j + 1] = s;
    }
    for (j, s) in slots.iter().enumerate() {
        set_slot(body, j, s);
    }
    layer.advance(tag);
}

/// Whoever originated the circuit removes a hop's layer from a returning cell: checks the tag and returns
/// whether that hop originated it.
pub fn peel_backward(layer: &mut LayerCipher, body: &mut [u8; BODY_LEN]) -> Result<bool, CellError> {
    let tag = slot(body, 0);
    if !ct_eq(&layer.tag(&body[SLOTS_LEN..]), &tag) {
        return Err(CellError::Tampered);
    }
    layer.decrypt_body(&mut body[SLOTS_LEN..]);
    for j in 0..SLOTS - 1 {
        let mut s = slot(body, j + 1);
        layer.decrypt_slot(j, &mut s);
        set_slot(body, j, &s);
    }
    set_slot(body, SLOTS - 1, &[0; TAG_LEN]);
    layer.advance(tag);
    Ok(recognized(body))
}

/// Reads a body already recognized: `(command, stream_id, payload)`.
pub fn parse(body: &[u8; BODY_LEN]) -> Result<(RelayCmd, u16, &[u8]), CellError> {
    let cmd = RelayCmd::from_u8(body[OFF_CMD]).ok_or(CellError::BadCommand)?;
    let stream = u16::from_be_bytes([body[OFF_STREAM], body[OFF_STREAM + 1]]);
    let len = u16::from_be_bytes([body[OFF_LEN], body[OFF_LEN + 1]]) as usize;
    if len > MAX_RELAY_PAYLOAD {
        return Err(CellError::BadLength);
    }
    Ok((cmd, stream, &body[RELAY_HDR_LEN..RELAY_HDR_LEN + len]))
}

/// Most pieces a voucher can have. A voucher signed with ML-DSA-44 takes two.
pub const MAX_PAY_CHUNKS: usize = 4;

/// Splits a voucher into `Pay` cell payloads: `index ‖ count ‖ piece`. An empty voucher, or one longer
/// than [`MAX_PAY_CHUNKS`] cells, cannot be sent.
pub fn pay_chunks(voucher: &[u8]) -> Result<Vec<Vec<u8>>, crate::CellError> {
    let room = MAX_RELAY_PAYLOAD - 2;
    let count = voucher.len().div_ceil(room);
    if count == 0 || count > MAX_PAY_CHUNKS {
        return Err(crate::CellError::PayloadTooLarge);
    }
    Ok(voucher
        .chunks(room)
        .enumerate()
        .map(|(i, c)| [&[i as u8, count as u8][..], c].concat())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mr_crypto::DirKeys;

    fn layer(n: u8) -> LayerCipher {
        LayerCipher::new(DirKeys::new([n; 32], [n + 100; 32]))
    }

    /// Both ends of `n` layers: the sender's and the hops'.
    fn pairs(n: u8) -> (Vec<LayerCipher>, Vec<LayerCipher>) {
        ((1..=n).map(layer).collect(), (1..=n).map(layer).collect())
    }

    fn send(sender: &mut [LayerCipher], body: &mut [u8; BODY_LEN]) {
        let mut refs: Vec<&mut LayerCipher> = sender.iter_mut().collect();
        wrap_forward(&mut refs, body);
    }

    #[test]
    fn forward_reaches_the_last_layer_through_any_number_of_hops() {
        for n in 1..=SLOTS as u8 {
            let (mut client, mut hops) = pairs(n);
            for round in 0..5 {
                let msg = format!("{n} hops, cell {round}");
                let mut body = build_body(RelayCmd::Data, 1, msg.as_bytes()).unwrap();
                send(&mut client, &mut body);
                for (i, hop) in hops.iter_mut().enumerate() {
                    let mine = relay_forward(hop, &mut body).unwrap();
                    assert_eq!(mine, i + 1 == n as usize, "{n} hops, hop {i}");
                }
                assert_eq!(parse(&body).unwrap().2, msg.as_bytes());
            }
        }
    }

    #[test]
    fn backward_from_any_hop_reaches_the_client() {
        let (mut client, mut hops) = pairs(3);
        for origin in 0..3 {
            let mut body = build_body(RelayCmd::Data, 1, b"back").unwrap();
            for hop in hops[..=origin].iter_mut().rev() {
                relay_backward(hop, &mut body);
            }
            let mut from = None;
            for (i, layer) in client.iter_mut().enumerate() {
                if peel_backward(layer, &mut body).unwrap() {
                    from = Some(i);
                    break;
                }
            }
            assert_eq!(from, Some(origin));
            assert_eq!(parse(&body).unwrap().2, b"back");
        }
    }

    #[test]
    fn a_cell_crosses_a_rendezvous_point_and_the_end_to_end_layer() {
        // Client -> 3 hops (the third is the rendezvous point) -> end-to-end layer. At the rendezvous point
        // the cell crosses to the service's circuit, which puts three layers backwards.
        let (mut client, mut client_hops) = pairs(4);
        let mut service_hops: Vec<LayerCipher> = (11..=13).map(layer).collect();
        let mut service: Vec<LayerCipher> = (11..=13).map(layer).collect();
        for round in 0..3 {
            let mut body = build_body(RelayCmd::Data, 1, b"to the service").unwrap();
            send(&mut client, &mut body);
            for hop in client_hops[..3].iter_mut() {
                assert!(!relay_forward(hop, &mut body).unwrap(), "cell {round}");
            }
            for hop in service_hops.iter_mut().rev() {
                relay_backward(hop, &mut body);
            }
            for layer in service.iter_mut() {
                assert!(!peel_backward(layer, &mut body).unwrap());
            }
            // The service receives with the end-to-end layer as if it were a hop forwards.
            assert!(relay_forward(&mut client_hops[3], &mut body).unwrap());
            assert_eq!(parse(&body).unwrap().2, b"to the service");
        }
    }

    #[test]
    fn any_change_is_caught_by_the_next_hop_and_a_replay_too() {
        for pos in [0, 17, 63, 64, 70, 1000, BODY_LEN - 1] {
            let (mut client, mut hops) = pairs(3);
            let mut body = build_body(RelayCmd::Data, 1, b"marked").unwrap();
            send(&mut client, &mut body);
            relay_forward(&mut hops[0], &mut body).unwrap();
            body[pos] ^= 0x10;
            assert_eq!(relay_forward(&mut hops[1], &mut body), Err(CellError::Tampered), "position {pos}");
        }
        let (mut client, mut hops) = pairs(2);
        let mut body = build_body(RelayCmd::Data, 1, b"once").unwrap();
        send(&mut client, &mut body);
        let copy = body;
        relay_forward(&mut hops[0], &mut body).unwrap();
        let mut again = copy;
        assert_eq!(relay_forward(&mut hops[0], &mut again), Err(CellError::Tampered));
    }

    /// Even if the middle relay checked nothing, the wide block is enough: the accomplice further on
    /// cannot undo the mark.
    #[test]
    fn a_mark_cannot_be_undone_after_an_honest_hop_even_without_tags() {
        let (mut client, mut hops) = pairs(3);
        let mut body = build_body(RelayCmd::Data, 1, b"message without a mark").unwrap();
        send(&mut client, &mut body);
        relay_forward(&mut hops[0], &mut body).unwrap();
        let mark = 700;
        body[mark] ^= 0x01; // the first relay marks
        // The middle one removes its layer without looking at the tag.
        hops[1].decrypt_body(&mut body[SLOTS_LEN..]);
        let mut slots = [[0u8; TAG_LEN]; SLOTS];
        for (j, s) in slots.iter_mut().enumerate() {
            *s = slot(&body, j);
            hops[1].decrypt_slot(j, s);
        }
        for j in 1..SLOTS {
            set_slot(&mut body, j - 1, &slots[j]);
        }
        set_slot(&mut body, SLOTS - 1, &hops[1].filler());
        body[mark] ^= 0x01; // the last one tries to undo it
        assert_eq!(relay_forward(&mut hops[2], &mut body), Err(CellError::Tampered));
        let mut plain = body;
        hops[2].decrypt_body(&mut plain[SLOTS_LEN..]);
        assert!(!recognized(&plain));
    }

    #[test]
    fn hops_cannot_tell_their_position_from_the_slots() {
        // The last hop sees, behind its tag, randomness and paddings: nothing that says how many hops there were.
        let (mut client, mut hops) = pairs(2);
        let mut body = build_body(RelayCmd::Data, 1, b"x").unwrap();
        send(&mut client, &mut body);
        relay_forward(&mut hops[0], &mut body).unwrap();
        let mut slots = [[0u8; TAG_LEN]; SLOTS];
        for (j, s) in slots.iter_mut().enumerate() {
            *s = slot(&body, j);
            hops[1].decrypt_slot(j, s);
        }
        assert!(slots[1..].iter().all(|s| *s != [0; TAG_LEN]));
    }
}
