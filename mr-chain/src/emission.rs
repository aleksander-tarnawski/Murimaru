//! Scheduled emission by eras and unlocking of allocations.
//!
//! Era `k` emits `⌊R/2^k⌋ − ⌊R/2^(k+1)⌋`, so the series adds up to **exactly** `R`. Within an era the
//! emission is uniform; it is computed as a difference of running totals and loses no rounding.

use crate::params::{Params, Vesting};
use crate::{Balance, Epoch};

/// Emission accumulated before `epoch` starts.
pub fn scheduled_before(p: &Params, epoch: Epoch) -> Balance {
    let era = epoch / p.era_epochs;
    if era >= 128 {
        return p.rewards_total;
    }
    let left_start = p.rewards_total >> era;
    let left_end = left_start >> 1;
    let within = u128::from(epoch % p.era_epochs);
    p.rewards_total - left_start + (left_start - left_end) * within / u128::from(p.era_epochs)
}

/// Scheduled (maximum) emission of an epoch.
pub fn scheduled(p: &Params, epoch: Epoch) -> Balance {
    scheduled_before(p, epoch.saturating_add(1)) - scheduled_before(p, epoch)
}

/// Total unlocked of an allocation after `elapsed` epochs.
pub fn vested(v: &Vesting, elapsed: Epoch) -> Balance {
    if elapsed >= v.duration {
        return v.total;
    }
    let initial = v.at_genesis.of(v.total);
    if elapsed < v.cliff {
        return initial;
    }
    initial + (v.total - initial) * u128::from(elapsed) / u128::from(v.duration)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::UNIT;

    fn p() -> Params {
        Params::mainnet([1; 32], [2; 32])
    }

    #[test]
    fn eras_halve_and_sum_exactly_the_cap() {
        let p = p();
        let era = |k: u64| scheduled_before(&p, (k + 1) * 1461) - scheduled_before(&p, k * 1461);
        assert_eq!(p.rewards_total, 17_120_000 * UNIT);
        assert_eq!(era(0), 8_560_000 * UNIT);
        assert_eq!(era(1), 4_280_000 * UNIT);
        assert_eq!(era(2), 2_140_000 * UNIT);
        assert_eq!(scheduled_before(&p, 60 * 1461), p.rewards_total);
        assert_eq!(scheduled_before(&p, u64::MAX), p.rewards_total);
        // adding epoch by epoch gives the same
        assert_eq!((0..60 * 1461).map(|e| scheduled(&p, e)).sum::<u128>(), p.rewards_total);
        assert_eq!(scheduled(&p, u64::MAX), 0);
    }

    /// Vectors from `reference/chain_ref.py`.
    #[test]
    fn schedule_matches_reference() {
        let p = p();
        for (epoch, amount) in include!("../tests/vectors_emission.in") {
            assert_eq!(scheduled(&p, epoch), amount, "epoch {epoch}");
        }
    }

    #[test]
    fn vesting_respects_cliff_and_never_decreases() {
        let p = p();
        assert_eq!(vested(&p.treasury, 0), 0);
        assert_eq!(vested(&p.treasury, 364), 0);
        assert!(vested(&p.treasury, 365) > p.treasury.total / 5);
        assert_eq!(vested(&p.launch, 0), 214_000 * UNIT);
        for v in [&p.treasury, &p.launch] {
            assert!((0..1500).all(|e| vested(v, e) <= vested(v, e + 1)));
            assert_eq!(vested(v, 1461), 2_140_000 * UNIT);
            assert_eq!(vested(v, u64::MAX), v.total);
        }
    }
}
