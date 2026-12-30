//! Protocol parameters. **All the numbers live here.**
//!
//! The absolute amounts (bond, credit, names) are set in proportion to the supply (WP 7.1): if the cap
//! changes they have to be rescaled.
//!
//! Those marked "WP" are set by the whitepaper; the rest are provisional (see `DECISIONES.md`, B and C).

use alloc::vec;
use alloc::vec::Vec;

use crate::math::Ppm;
use crate::{AccountId, Balance, Block, ChainError, Epoch};

/// 1 MRMR in **vals**, the smallest unit (*valenaru*): 1 val = 0.00000001 MRMR (8 decimals).
pub const UNIT: Balance = 100_000_000;
/// Seconds per block.
pub const BLOCK_SECS: u64 = 6;
/// Bandwidth credit unit: 1 MiB forwarded by a relay.
pub const CREDIT_BYTES: u64 = 1 << 20;

/// Unlocking schedule of an allocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vesting {
    /// Account that receives what is unlocked.
    pub beneficiary: AccountId,
    /// Total of the allocation.
    pub total: Balance,
    /// Fraction available at genesis.
    pub at_genesis: Ppm,
    /// Cliff epochs: before `cliff` nothing more is unlocked.
    pub cliff: Epoch,
    /// Epochs until fully unlocked (linear, counted from genesis).
    pub duration: Epoch,
}

/// Parameters of the name registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameParams {
    /// Yearly price by length: position 0 = 1 character; the last one applies to longer names.
    pub yearly_price: Vec<Balance>,
    /// Price of the twin as a fraction of the base price (WP 6.1: reduced).
    pub twin_price: Ppm,
    /// Fraction of the payment that is burned; the rest goes to the treasury (WP 6.2).
    pub burn: Ppm,
    /// Blocks per year.
    pub year: Block,
    /// Most years that can be paid in advance.
    pub max_years: u32,
    /// Grace period after expiry.
    pub grace: Block,
    /// Shortest wait between commitment and registration.
    pub commit_min: Block,
    /// Expiry of the commitment.
    pub commit_max: Block,
    /// Up to this length the name is only obtainable at auction.
    pub auction_max_len: usize,
    /// Length of the auction.
    pub auction_length: Block,
    /// A late bid leaves at least this much time until the close.
    pub auction_extension: Block,
    /// Smallest raise over the previous bid.
    pub auction_step: Ppm,
}

/// All the parameters of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    /// Maximum supply.
    pub max_supply: Balance,
    /// Share for relay and validation rewards.
    pub rewards_total: Balance,
    /// Treasury.
    pub treasury: Vesting,
    /// Launch incentives.
    pub launch: Vesting,

    /// Blocks per epoch.
    pub epoch_blocks: Block,
    /// Epochs per era; each era emits half of the previous one (WP 7.3).
    pub era_epochs: Epoch,
    /// Transition epochs: the share of emission split by probes falls linearly from 100 % to 0.
    pub bootstrap_epochs: Epoch,

    /// Minimum bond to be active.
    pub min_bond: Balance,
    /// Epochs a withdrawn bond takes to come back (and during which it can still be penalized).
    pub unbonding_epochs: Epoch,
    /// Simultaneous pending withdrawals per relay.
    pub max_unbonding: usize,
    /// Epochs without rewards or election after a serious misbehaviour.
    pub jail_epochs: Epoch,
    /// Penalty for double signing.
    pub slash_equivocation: Ppm,
    /// Penalty for provably false receipts.
    pub slash_false_receipts: Ppm,
    /// Penalty for prolonged unavailability.
    pub slash_offline: Ppm,

    /// Weight of the new epoch in the exponential moving average.
    pub ewma_alpha: Ppm,
    /// Per-node cap, as a fraction of the network's total bandwidth.
    pub node_cap: Ppm,
    /// Size of the validation committee (WP: 100–300).
    pub committee_size: usize,
    /// Relays with block keys needed for the committee to replace the bootstrap authorities, and below
    /// which the previous set stays.
    pub min_committee: usize,

    /// Price of a credit ([`CREDIT_BYTES`] over one hop).
    pub credit_price: Balance,
    /// Share of the epoch's emission for the block producers.
    pub producer_share: Ppm,
    /// Most a relay earns per unit burned by **its** traffic. Below 100 %: this is what makes
    /// self-traffic always lose.
    pub reward_per_burn: Ppm,
    /// Fixed share of each bandwidth fee that is burned.
    pub bandwidth_burn: Ppm,

    /// Name registry.
    pub names: NameParams,
}

impl Params {
    /// Initial values: cap of 21,400,000 MRMR, 80/10/10 split, 6 s blocks and 24 h epochs.
    pub fn mainnet(treasury: AccountId, launch: AccountId) -> Params {
        let max_supply = 21_400_000 * UNIT;
        let tenth = max_supply / 10;
        let day: Block = 14_400;
        Params {
            max_supply,
            rewards_total: max_supply - 2 * tenth,
            treasury: Vesting {
                beneficiary: treasury,
                total: tenth,
                at_genesis: Ppm::ZERO,
                cliff: 365,
                duration: 1461,
            },
            // With a one-year cliff nobody would have MRMR for the bond and the network could not start.
            launch: Vesting {
                beneficiary: launch,
                total: tenth,
                at_genesis: Ppm::percent(10),
                cliff: 0,
                duration: 1461,
            },
            epoch_blocks: day,
            era_epochs: 1461,
            // About seven months: 214, for the 21.4 million.
            bootstrap_epochs: 214,
            min_bond: 150 * UNIT,
            unbonding_epochs: 21,
            max_unbonding: 16,
            jail_epochs: 30,
            slash_equivocation: Ppm::percent(20),
            slash_false_receipts: Ppm::percent(50),
            slash_offline: Ppm::percent(1),
            ewma_alpha: Ppm::percent(20),
            node_cap: Ppm::percent(1),
            committee_size: 100,
            min_committee: 20,
            credit_price: 10_000,
            producer_share: Ppm::percent(20),
            reward_per_burn: Ppm::percent(90),
            bandwidth_burn: Ppm::percent(10),
            names: NameParams {
                yearly_price: vec![
                    500 * UNIT,
                    200 * UNIT,
                    100 * UNIT,
                    50 * UNIT,
                    20 * UNIT,
                    5 * UNIT,
                ],
                twin_price: Ppm::percent(50),
                burn: Ppm::percent(50),
                year: 365 * day,
                max_years: 10,
                grace: 30 * day,
                commit_min: 10,
                commit_max: day,
                auction_max_len: 3,
                auction_length: 7 * day,
                auction_extension: 100,
                auction_step: Ppm::percent(5),
            },
        }
    }

    /// Checks consistency. [`crate::State::genesis`] requires it.
    pub fn validate(&self) -> Result<(), ChainError> {
        let ok = |c: bool, why| if c { Ok(()) } else { Err(ChainError::BadParams(why)) };
        ok(self.max_supply <= u128::from(u64::MAX), "max_supply must fit in 64 bits")?;
        ok(
            self.rewards_total
                .checked_add(self.treasury.total)
                .and_then(|x| x.checked_add(self.launch.total))
                == Some(self.max_supply),
            "the split must add up to the maximum supply",
        )?;
        for v in [&self.treasury, &self.launch] {
            ok(v.duration > 0 && v.cliff <= v.duration, "unlocking")?;
        }
        ok(self.epoch_blocks > 0 && self.era_epochs > 0, "epochs")?;
        ok(self.min_bond > 0 && self.unbonding_epochs > 0, "bond")?;
        ok(self.min_committee > 0, "min_committee")?;
        ok(self.credit_price > 0, "credit price")?;
        ok(self.reward_per_burn < Ppm::ONE, "reward_per_burn must be below 100 %")?;
        ok(self.bandwidth_burn > Ppm::ZERO, "burn")?;
        let n = &self.names;
        ok(!n.yearly_price.is_empty() && n.year > 0 && n.max_years > 0, "names")?;
        ok(n.commit_min > 0 && n.commit_min < n.commit_max, "commitment")?;
        ok(n.auction_extension <= n.auction_length, "auction")
    }
}
