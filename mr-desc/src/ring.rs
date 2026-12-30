//! Storage ring: which relays keep each descriptor.
//!
//! * Position of the descriptor: `BLAKE3("murimaru-ring" ‖ address_hash ‖ epoch)`.
//! * Position of a relay: `BLAKE3("murimaru-relay-ring" ‖ id ‖ epoch ‖ seed)`. The **epoch seed** (the
//!   chain's public randomness, unknown until the epoch starts) keeps an attacker from generating relay
//!   identities to fall next to a target service's position.
//! * Responsible: the `n` relays with position ≥ the descriptor's, in order and wrapping around.

use mr_addr::Address;

/// Position of a descriptor on the ring for an epoch.
pub fn ring_position(address: &Address, epoch: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"murimaru-ring");
    h.update(address.hash());
    h.update(&epoch.to_be_bytes());
    *h.finalize().as_bytes()
}

/// Position of a relay on the ring for an epoch and its seed.
pub fn relay_ring_position(relay_id: &[u8; 32], epoch: u64, seed: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"murimaru-relay-ring");
    h.update(relay_id);
    h.update(&epoch.to_be_bytes());
    h.update(seed);
    *h.finalize().as_bytes()
}

/// The `n` relays responsible for `position` in `epoch`. It does not depend on the input order and
/// drops repeated identifiers. Returns fewer than `n` if there are fewer relays.
pub fn responsible_relays(
    position: &[u8; 32],
    relay_ids: &[[u8; 32]],
    epoch: u64,
    seed: &[u8; 32],
    n: usize,
) -> Vec<[u8; 32]> {
    let mut ring: Vec<([u8; 32], [u8; 32])> = relay_ids
        .iter()
        .map(|id| (relay_ring_position(id, epoch, seed), *id))
        .collect();
    ring.sort();
    ring.dedup();
    if ring.is_empty() {
        return Vec::new();
    }
    let start = ring.partition_point(|(p, _)| p < position);
    let take = n.min(ring.len());
    (0..take).map(|i| ring[(start + i) % ring.len()].1).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mr_addr::Scheme;

    fn ids(k: usize) -> Vec<[u8; 32]> {
        (0..k).map(|i| *blake3::hash(&(i as u32).to_be_bytes()).as_bytes()).collect()
    }

    fn address(b: u8) -> Address {
        Address::from_public_key(Scheme::MlDsa44, &vec![b; 1312]).unwrap()
    }

    fn sorted_ring(relays: &[[u8; 32]], epoch: u64, seed: &[u8; 32]) -> Vec<[u8; 32]> {
        let mut r: Vec<([u8; 32], [u8; 32])> =
            relays.iter().map(|id| (relay_ring_position(id, epoch, seed), *id)).collect();
        r.sort();
        r.into_iter().map(|(_, id)| id).collect()
    }

    #[test]
    fn positions_depend_on_address_and_epoch() {
        let (a, b) = (address(1), address(2));
        assert_eq!(ring_position(&a, 5), ring_position(&a, 5));
        assert_ne!(ring_position(&a, 5), ring_position(&a, 6));
        assert_ne!(ring_position(&a, 5), ring_position(&b, 5));
    }

    #[test]
    fn responsible_relays_are_consecutive_on_the_ring() {
        let relays = ids(100);
        let seed = [9u8; 32];
        let order = sorted_ring(&relays, 5, &seed);
        for t in 0..200u32 {
            let pos = *blake3::hash(&t.to_le_bytes()).as_bytes();
            let got = responsible_relays(&pos, &relays, 5, &seed, 6);
            assert_eq!(got.len(), 6);
            let first = order.iter().position(|r| *r == got[0]).unwrap();
            for (i, g) in got.iter().enumerate() {
                assert_eq!(*g, order[(first + i) % order.len()]);
            }
        }
    }

    #[test]
    fn wraps_around_past_the_last_relay() {
        let relays = ids(50);
        let seed = [1u8; 32];
        let order = sorted_ring(&relays, 3, &seed);
        let got = responsible_relays(&[0xFF; 32], &relays, 3, &seed, 4);
        assert_eq!(got, order[..4].to_vec());
    }

    #[test]
    fn independent_of_input_order_and_duplicates() {
        let relays = ids(40);
        let seed = [4u8; 32];
        let pos = [0x10u8; 32];
        let mut rev = relays.clone();
        rev.reverse();
        rev.extend_from_slice(&relays[..5]);
        assert_eq!(
            responsible_relays(&pos, &relays, 8, &seed, 6),
            responsible_relays(&pos, &rev, 8, &seed, 6)
        );
    }

    #[test]
    fn rotates_with_epoch_and_seed() {
        let relays = ids(100);
        let a = address(1);
        let seed = [7u8; 32];
        let s1 = responsible_relays(&ring_position(&a, 10), &relays, 10, &seed, 6);
        let s2 = responsible_relays(&ring_position(&a, 11), &relays, 11, &seed, 6);
        assert_ne!(s1, s2);
        let s3 = responsible_relays(&ring_position(&a, 10), &relays, 10, &[8u8; 32], 6);
        assert_ne!(s1, s3);
    }

    #[test]
    fn handles_small_and_empty_rings() {
        let seed = [0u8; 32];
        assert_eq!(responsible_relays(&[5; 32], &ids(3), 1, &seed, 10).len(), 3);
        assert!(responsible_relays(&[5; 32], &[], 1, &seed, 6).is_empty());
    }
}
