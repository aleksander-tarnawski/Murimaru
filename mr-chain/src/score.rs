//! Proof of Bandwidth score.
//!
//! ```text
//! B = min(EWMA(verified bandwidth), per-node cap) × availability × diversity
//! W = S^0.4 × B^0.6
//! ```
//!
//! **Two** averages are kept: the one measured by the probes, and the one paid by clients (bounded by what
//! the probes say the relay can carry). The probes' one splits the bootstrap emission, when there are no
//! receipts yet, and elects the committee; the paid one splits the demand-capped emission. Keeping them
//! apart prevents buying bootstrap emission or validator seats with self-traffic.

use alloc::vec::Vec;

use crate::math::{weight, Ppm};
use crate::params::Params;

/// Moving averages of a relay, in bytes per epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Score {
    /// Capacity measured by the probes.
    pub probed: u64,
    /// Paid traffic, bounded by the measured capacity.
    pub paid: u64,
}

impl Score {
    /// Takes in the measurements of an epoch.
    pub fn update(&mut self, alpha: Ppm, probed: u64, paid: u64) {
        self.probed = ewma(self.probed, probed, alpha);
        self.paid = ewma(self.paid, paid.min(probed), alpha);
    }
}

/// `previous · (1 − α) + new · α`. Always stays between both values.
pub fn ewma(previous: u64, sample: u64, alpha: Ppm) -> u64 {
    let a = u128::from(alpha.get());
    let one = u128::from(Ppm::ONE.get());
    ((u128::from(previous) * (one - a) + u128::from(sample) * a) / one) as u64
}

/// An active relay as it enters the weight calculation.
#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    /// Active bond.
    pub bond: u64,
    /// Moving average of bandwidth.
    pub bandwidth: u64,
    /// Availability × diversity of the epoch.
    pub quality: Ppm,
}

/// Per-node bandwidth cap in a network of `count` active relays adding up to `total`.
///
/// It is `node_cap` of the total, but never less than twice the average: without that floor, a small
/// network (fewer than `1/node_cap` relays) would have everyone at the cap and measuring would be useless.
pub fn bandwidth_cap(p: &Params, total: u128, count: u64) -> u64 {
    let twice_mean = 2 * total / u128::from(count.max(1));
    p.node_cap.of(total).max(twice_mean).min(u128::from(u64::MAX)) as u64
}

/// Weight `W` of a candidate with the given cap.
pub fn weight_of(c: &Candidate, cap: u64) -> u64 {
    weight(c.bond, c.quality.of64(c.bandwidth.min(cap)))
}

/// Weights `W` of all the candidates, in the same order.
pub fn weights(p: &Params, candidates: &[Candidate]) -> Vec<u64> {
    let total = candidates.iter().map(|c| u128::from(c.bandwidth)).sum();
    let cap = bandwidth_cap(p, total, candidates.len() as u64);
    candidates.iter().map(|c| weight_of(c, cap)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p() -> Params {
        Params::mainnet([1; 32], [2; 32])
    }

    fn c(bond: u64, bandwidth: u64) -> Candidate {
        Candidate { bond, bandwidth, quality: Ppm::ONE }
    }

    #[test]
    fn ewma_moves_towards_the_sample() {
        let a = Ppm::percent(20);
        assert_eq!(ewma(0, 1000, a), 200);
        assert_eq!(ewma(1000, 0, a), 800);
        assert_eq!(ewma(u64::MAX, u64::MAX, a), u64::MAX);
    }

    #[test]
    fn paid_traffic_is_capped_by_probed_capacity() {
        let mut s = Score::default();
        s.update(Ppm::ONE, 100, 5_000);
        assert_eq!(s, Score { probed: 100, paid: 100 });
    }

    #[test]
    fn node_cap_flattens_a_giant() {
        let mut v = alloc::vec![c(1_000_000, 1_000); 200];
        v.push(c(1_000_000, 100_000_000));
        let w = weights(&p(), &v);
        let equal = weights(&p(), &[c(1_000_000, 100_000_000); 1])[0];
        assert!(w[200] < equal / 10, "{} {}", w[200], equal);
    }

    #[test]
    fn quality_reduces_weight() {
        let mut half = c(1_000_000, 1_000_000);
        half.quality = Ppm::percent(50);
        let w = weights(&p(), &[c(1_000_000, 1_000_000), half]);
        assert!(w[1] < w[0]);
    }

    /// The exponents add up to 1: splitting bond and bandwidth among N identities gives the same total
    /// weight. The weight neither rewards nor punishes splitting up; the minimum bond and diversity are
    /// there against that.
    #[test]
    fn splitting_is_neutral_in_weight() {
        let whole = weight(1_000_000_000_000, 1_000_000_000_000);
        let parts: u64 = (0..100).map(|_| weight(10_000_000_000, 10_000_000_000)).sum();
        assert!(whole.abs_diff(parts) <= 100);
    }
}
