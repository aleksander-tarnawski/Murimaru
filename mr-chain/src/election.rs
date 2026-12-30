//! Validation committee and producer election.
//!
//! The election weight uses the bandwidth **measured by the probes**, not the paid one. With the paid one,
//! a relay could self-traffic just enough to beat the others, get into the committee and earn more per
//! block than it burned (a finding of the simulator; `DECISIONES.md`, B).
//!
//! The chain uses Aura with the committee's weights (`pallet-mr-committee`), which take `u64` weights per
//! authority: exactly what [`committee`] gives. [`producer`] is the equivalent draw with a given
//! randomness, for simulation and tests.

use alloc::vec::Vec;

use crate::RelayId;

/// The `size` relays with the highest weight (those with weight 0 do not get in), highest first. Ties are
/// broken by identifier, so the result does not depend on the input order.
pub fn committee(weighted: Vec<(RelayId, u64)>, size: usize) -> Vec<(RelayId, u64)> {
    let mut chosen = Vec::new();
    for candidate in weighted {
        consider(&mut chosen, candidate, size);
    }
    chosen
}

/// Adds a candidate to the committee if it belongs. Lets it be elected in parts, without holding all the
/// relays in memory at once.
pub fn consider(committee: &mut Vec<(RelayId, u64)>, candidate: (RelayId, u64), size: usize) {
    let (id, w) = candidate;
    if w == 0 {
        return;
    }
    let at = committee.partition_point(|(i, x)| *x > w || (*x == w && *i < id));
    if at < size {
        committee.insert(at, candidate);
        committee.truncate(size);
    }
}

/// Producer of a block, with probability proportional to the weight. `None` if the committee is empty.
pub fn producer(committee: &[(RelayId, u64)], randomness: &[u8; 32]) -> Option<RelayId> {
    let total: u128 = committee.iter().map(|(_, w)| u128::from(*w)).sum();
    if total == 0 {
        return None;
    }
    let mut r = [0u8; 16];
    r.copy_from_slice(&randomness[..16]);
    // The modulo bias is < total / 2^128: negligible.
    let mut x = u128::from_be_bytes(r) % total;
    for (id, w) in committee {
        if x < u128::from(*w) {
            return Some(*id);
        }
        x -= u128::from(*w);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committee_takes_the_heaviest_regardless_of_order() {
        let v: Vec<_> = (0..10u8).map(|i| ([i; 32], u64::from(i % 5))).collect();
        let mut rev = v.clone();
        rev.reverse();
        let c = committee(v, 3);
        assert_eq!(c, [([4; 32], 4), ([9; 32], 4), ([3; 32], 3)]);
        assert_eq!(c, committee(rev, 3));
        assert!(committee(alloc::vec![([1; 32], 0)], 3).is_empty());
    }

    #[test]
    fn producer_frequency_follows_weight() {
        let c = [([1; 32], 1), ([2; 32], 3)];
        let n = 20_000u32;
        let hits = (0..n)
            .filter(|i| producer(&c, blake3::hash(&i.to_be_bytes()).as_bytes()) == Some([2; 32]))
            .count() as f64;
        assert!((hits / f64::from(n) - 0.75).abs() < 0.02, "{hits}");
        assert_eq!(producer(&[], &[0; 32]), None);
    }
}
