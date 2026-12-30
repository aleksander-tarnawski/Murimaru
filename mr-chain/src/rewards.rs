//! Split of an epoch's emission.
//!
//! The scheduled emission `E` is divided into three parts:
//!
//! 1. **Producers** (`producer_share`): in proportion to the blocks produced.
//! 2. **Bootstrap**: a fraction `g` of the rest, falling linearly from 1 to 0 over `bootstrap_epochs`.
//!    Split by the weight measured with probes; it needs no receipts.
//! 3. **Demand**: a fraction `1 − g`. Split by the weight of paid traffic, and each relay gets at most
//!    `reward_per_burn` × what was burned **by its own traffic** in that epoch.
//!
//! The cap of part 3 is per relay and not only overall. With a global cap and sublinear weights
//! (`B^0.6`), an attacker with little self-traffic would get paid from what the others burn. Per relay,
//! the sum over any group of colluding identities is always less than what that group burned,
//! regardless of price, burn or weights.
//!
//! What is not split is added to the **demand** part of the next epoch: it is only earned with paid
//! traffic, capped by each relay's burn, and whatever is not earned either goes on to the next. Total
//! emission never exceeds the schedule.

use crate::math::{share, Ppm};
use crate::params::Params;
use crate::{Balance, Epoch};

/// Emission of an epoch divided into its three parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pools {
    /// For block producers.
    pub producers: Balance,
    /// Split by probes.
    pub bootstrap: Balance,
    /// Split by paid traffic, capped by the burn.
    pub demand: Balance,
}

/// Bootstrap fraction `g` in `epoch`.
pub fn bootstrap_fraction(p: &Params, epoch: Epoch) -> Ppm {
    let left = p.bootstrap_epochs.saturating_sub(epoch);
    if left == 0 {
        return Ppm::ZERO;
    }
    Ppm::ratio(u128::from(left), u128::from(p.bootstrap_epochs))
}

/// Divides the scheduled emission. The three parts add up to exactly `scheduled`.
pub fn split(p: &Params, epoch: Epoch, scheduled: Balance) -> Pools {
    let producers = p.producer_share.of(scheduled);
    let traffic = scheduled - producers;
    let bootstrap = bootstrap_fraction(p, epoch).of(traffic);
    Pools { producers, bootstrap, demand: traffic - bootstrap }
}

/// Like [`split`], with what was not split in the previous epoch added to the demand part.
pub fn split_with_carry(p: &Params, epoch: Epoch, scheduled: Balance, carried: Balance) -> Pools {
    let mut pools = split(p, epoch, scheduled);
    pools.demand = pools.demand.saturating_add(carried);
    pools
}

/// Reward of a relay for the blocks it produced.
pub fn for_blocks(p: &Params, pools: &Pools, blocks: u64) -> Balance {
    share(pools.producers, blocks, u128::from(p.epoch_blocks))
}

/// Weights of a relay, or their sum over the whole network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Weights<T> {
    /// By measured capacity.
    pub probed: T,
    /// By paid traffic.
    pub paid: T,
}

/// Reward of a relay for its traffic: `(bootstrap, demand)`. `burned` is what was burned by its own
/// traffic in the epoch.
pub fn for_traffic(
    p: &Params,
    pools: &Pools,
    own: Weights<u64>,
    total: Weights<u128>,
    burned: Balance,
) -> (Balance, Balance) {
    let demand = share(pools.demand, own.paid, total.paid).min(p.reward_per_burn.of(burned));
    (share(pools.bootstrap, own.probed, total.probed), demand)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::UNIT;

    fn p() -> Params {
        Params::mainnet([1; 32], [2; 32])
    }

    #[test]
    fn split_is_exact_and_shifts_from_probes_to_demand() {
        let p = p();
        assert_eq!(p.bootstrap_epochs, 214);
        for e in [0, 1, 107, 213, 214, 5000] {
            let s = split(&p, e, 468_720_054_757);
            assert_eq!(s.producers + s.bootstrap + s.demand, 468_720_054_757);
        }
        assert_eq!(split(&p, 0, 1000 * UNIT).demand, 0);
        assert_eq!(split(&p, 107, 1000 * UNIT).demand, 400 * UNIT);
        assert_eq!(split(&p, 214, 1000 * UNIT).bootstrap, 0);
    }
}
