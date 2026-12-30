//! A hop's layer in one direction: wide-block encryption, slot permutation and chained tag. See
//! `mr-cell::relay_cell` for how they combine.
//!
//! - **Body**: LIONESS (Anderson and Biham, 1996; the same one Sphinx uses) with BLAKE3 as stream and as
//!   hash. It is a permutation of the whole body: changing one bit makes everything the next hop sees
//!   random, so a mark cannot be undone further on (*tagging*).
//! - **Slots** of 16 bytes: one permutation per slot (an 8-round Feistel over BLAKE3), with the position
//!   and the counter as tweak. A slot cannot be marked and recognized later either.
//! - **Tag**: truncated BLAKE3 MAC of the body, with the counter and the layer's previous tag. If a cell
//!   is touched, the chain breaks and the circuit does not recover.
//!
//! Each direction of each hop has its state. The counter advances once per cell that goes through the
//! hop in that direction.

use zeroize::Zeroize;

/// Length of a tag, and of a slot.
pub const TAG_LEN: usize = 16;
/// Left half of LIONESS.
const LEFT: usize = 32;

/// Keys of one direction (encryption + MAC), as they come out of the handshake.
#[derive(Clone)]
pub struct DirKeys {
    enc: [u8; 32],
    mac: [u8; 32],
}

impl Drop for DirKeys {
    fn drop(&mut self) {
        self.enc.zeroize();
        self.mac.zeroize();
    }
}

impl DirKeys {
    /// Builds the keys of one direction.
    pub fn new(enc: [u8; 32], mac: [u8; 32]) -> Self {
        DirKeys { enc, mac }
    }
}

/// State of a layer: subkeys, cell counter and last tag.
pub struct LayerCipher {
    rounds: [[u8; 32]; 4],
    slot: [u8; 32],
    fill: [u8; 32],
    mac: [u8; 32],
    counter: u64,
    prev: [u8; TAG_LEN],
}

impl Drop for LayerCipher {
    fn drop(&mut self) {
        self.rounds.zeroize();
        self.slot.zeroize();
        self.fill.zeroize();
        self.mac.zeroize();
    }
}

fn subkey(context: &str, key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(context, key)
}

impl LayerCipher {
    /// New layer with the counter at zero.
    pub fn new(keys: DirKeys) -> Self {
        LayerCipher {
            rounds: [
                subkey("murimaru 2026 lioness round 1", &keys.enc),
                subkey("murimaru 2026 lioness round 2", &keys.enc),
                subkey("murimaru 2026 lioness round 3", &keys.enc),
                subkey("murimaru 2026 lioness round 4", &keys.enc),
            ],
            slot: subkey("murimaru 2026 slots", &keys.enc),
            fill: subkey("murimaru 2026 slot padding", &keys.enc),
            mac: keys.mac,
            counter: 0,
            prev: [0; TAG_LEN],
        }
    }

    /// Current counter (number of cells this layer has already processed).
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Moves on to the next cell: `tag` is the tag of the one just processed.
    pub fn advance(&mut self, tag: [u8; TAG_LEN]) {
        self.prev = tag;
        self.counter += 1;
    }

    fn stream(&self, round: usize, left: &[u8], right: &mut [u8]) {
        let mut h = blake3::Hasher::new_keyed(&self.rounds[round]);
        h.update(&self.counter.to_le_bytes());
        h.update(left);
        let mut xof = h.finalize_xof();
        let mut block = [0u8; 64];
        for chunk in right.chunks_mut(64) {
            xof.fill(&mut block[..chunk.len()]);
            for (b, k) in chunk.iter_mut().zip(block.iter()) {
                *b ^= *k;
            }
        }
    }

    fn hash(&self, round: usize, right: &[u8], left: &mut [u8]) {
        let mut h = blake3::Hasher::new_keyed(&self.rounds[round]);
        h.update(&self.counter.to_le_bytes());
        h.update(right);
        for (b, k) in left.iter_mut().zip(h.finalize().as_bytes()) {
            *b ^= *k;
        }
    }

    /// Encrypts the body with LIONESS, with the current counter. `buf` must have more than 32 bytes.
    pub fn encrypt_body(&self, buf: &mut [u8]) {
        let (left, right) = buf.split_at_mut(LEFT);
        self.stream(0, left, right);
        self.hash(1, right, left);
        self.stream(2, left, right);
        self.hash(3, right, left);
    }

    /// Decrypts the body with LIONESS, with the current counter.
    pub fn decrypt_body(&self, buf: &mut [u8]) {
        let (left, right) = buf.split_at_mut(LEFT);
        self.hash(3, right, left);
        self.stream(2, left, right);
        self.hash(1, right, left);
        self.stream(0, left, right);
    }

    fn feistel(&self, pos: usize, round: u8, half: &[u8]) -> [u8; 8] {
        let mut h = blake3::Hasher::new_keyed(&self.slot);
        h.update(&self.counter.to_le_bytes());
        h.update(&[pos as u8, round]);
        h.update(half);
        let mut out = [0u8; 8];
        out.copy_from_slice(&h.finalize().as_bytes()[..8]);
        out
    }

    /// Permutes a slot: the one at position `pos`, with the current counter.
    pub fn encrypt_slot(&self, pos: usize, slot: &mut [u8; TAG_LEN]) {
        let (mut l, mut r) = ([0u8; 8], [0u8; 8]);
        l.copy_from_slice(&slot[..8]);
        r.copy_from_slice(&slot[8..]);
        for round in 0..8u8 {
            let f = self.feistel(pos, round, &r);
            for i in 0..8 {
                l[i] ^= f[i];
            }
            core::mem::swap(&mut l, &mut r);
        }
        slot[..8].copy_from_slice(&l);
        slot[8..].copy_from_slice(&r);
    }

    /// Deshace [`LayerCipher::encrypt_slot`].
    pub fn decrypt_slot(&self, pos: usize, slot: &mut [u8; TAG_LEN]) {
        let (mut l, mut r) = ([0u8; 8], [0u8; 8]);
        l.copy_from_slice(&slot[..8]);
        r.copy_from_slice(&slot[8..]);
        for round in (0..8u8).rev() {
            core::mem::swap(&mut l, &mut r);
            let f = self.feistel(pos, round, &r);
            for i in 0..8 {
                l[i] ^= f[i];
            }
        }
        slot[..8].copy_from_slice(&l);
        slot[8..].copy_from_slice(&r);
    }

    /// Tag of the body `body` for the current cell, chained with the previous one.
    pub fn tag(&self, body: &[u8]) -> [u8; TAG_LEN] {
        let mut h = blake3::Hasher::new_keyed(&self.mac);
        h.update(b"murimaru-cell-tag-v2");
        h.update(&self.counter.to_le_bytes());
        h.update(&self.prev);
        h.update(body);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&h.finalize().as_bytes()[..TAG_LEN]);
        tag
    }

    /// Padding this hop puts in the last slot when forwarding.
    pub fn filler(&self) -> [u8; TAG_LEN] {
        let mut h = blake3::Hasher::new_keyed(&self.fill);
        h.update(&self.counter.to_le_bytes());
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(&h.finalize().as_bytes()[..TAG_LEN]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(n: u8) -> DirKeys {
        DirKeys::new([n; 32], [n.wrapping_add(1); 32])
    }

    #[test]
    fn body_cipher_round_trips_and_spreads_any_change() {
        let l = LayerCipher::new(keys(1));
        let original: Vec<u8> = (0..1275u32).map(|i| (i % 251) as u8).collect();
        let mut c = original.clone();
        l.encrypt_body(&mut c);
        assert_ne!(c, original);
        let mut p = c.clone();
        l.decrypt_body(&mut p);
        assert_eq!(p, original);
        // One bit changed anywhere changes everything decrypted, not just that bit.
        for pos in [0, 31, 32, 700, 1274] {
            let mut t = c.clone();
            t[pos] ^= 1;
            l.decrypt_body(&mut t);
            let same = t.iter().zip(&original).filter(|(a, b)| a == b).count();
            assert!(same < 40, "position {pos}: {same} equal bytes");
        }
    }

    #[test]
    fn slots_round_trip_and_depend_on_position_and_counter() {
        let mut l = LayerCipher::new(keys(2));
        let s = *b"0123456789abcdef";
        let (mut a, mut b) = (s, s);
        l.encrypt_slot(0, &mut a);
        l.encrypt_slot(1, &mut b);
        assert_ne!(a, b);
        let mut back = a;
        l.decrypt_slot(0, &mut back);
        assert_eq!(back, s);
        let mut flipped = a;
        flipped[3] ^= 0x80;
        l.decrypt_slot(0, &mut flipped);
        assert!(flipped.iter().zip(&s).filter(|(x, y)| x != y).count() > 4);
        l.advance([0; TAG_LEN]);
        let mut c = s;
        l.encrypt_slot(0, &mut c);
        assert_ne!(c, a);
    }

    #[test]
    fn tags_chain_and_depend_on_counter() {
        let (mut a, mut b) = (LayerCipher::new(keys(3)), LayerCipher::new(keys(3)));
        let t0 = a.tag(b"hello");
        assert_eq!(t0, b.tag(b"hello"));
        assert_ne!(t0, a.tag(b"holb"));
        a.advance(t0);
        b.advance([9; TAG_LEN]);
        assert_ne!(a.tag(b"hello"), b.tag(b"hello"), "another previous tag, another chain");
        assert_ne!(a.filler(), LayerCipher::new(keys(3)).filler());
    }
}
