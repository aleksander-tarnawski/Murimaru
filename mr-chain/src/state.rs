//! Full state of the chain and its calls.
//!
//! Invariant, after any call (checked by [`State::check_invariants`]):
//!
//! ```text
//! minted − burned = free balances + bonds and withdrawals + unredeemed credits + bids
//! minted ≤ maximum supply
//! ```

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use mr_addr::Address;

use crate::ledger::Ledger;
use crate::math::Ppm;
use crate::names::{Extension, Label, NameStore, Names};
use crate::params::{Params, CREDIT_BYTES};
use crate::relays::{Offence, RelayStore, Relays};
use crate::score::{weights, Candidate, Score};
use crate::rewards::{self, Weights};
use crate::{credits, election, emission};
use crate::{AccountId, Balance, Block, ChainError, Epoch, RelayId};

/// Measurement of a relay in an epoch, already verified (probes and cross receipts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    /// Relay measured.
    pub relay: RelayId,
    /// Capacity measured by the probes, extrapolated to the epoch, in bytes.
    pub probed_bytes: u64,
    /// Availability.
    pub uptime: Ppm,
    /// Diversity factor.
    pub diversity: Ppm,
}

/// What the outer layer brings when closing an epoch.
#[derive(Clone, Debug, Default)]
pub struct EpochInput {
    /// Measurements. A relay without a measurement counts as down in that epoch.
    pub observations: Vec<Observation>,
    /// Blocks produced by each relay.
    pub blocks: Vec<(RelayId, u64)>,
}

/// Result of closing an epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochReport {
    /// Epoch closed.
    pub epoch: Epoch,
    /// Scheduled emission.
    pub scheduled: Balance,
    /// Not split in the previous epoch, added to this one.
    pub carried: Balance,
    /// Paid to producers.
    pub to_producers: Balance,
    /// Paid for measured capacity (bootstrap).
    pub to_bootstrap: Balance,
    /// Paid for paid traffic.
    pub to_demand: Balance,
    /// Fees charged in the epoch.
    pub fees: Balance,
    /// Share of those fees burned.
    pub fees_burned: Balance,
}

/// Activity of a relay: its score and what it accumulated in the current epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Activity {
    /// Moving averages of bandwidth.
    pub score: Score,
    /// Credits redeemed in the epoch.
    pub credits: u64,
    /// Burned by its traffic in the epoch.
    pub burned: Balance,
}

/// State of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    params: Params,
    epoch: Epoch,
    ledger: Ledger,
    relays: Relays,
    activity: BTreeMap<RelayId, Activity>,
    names: Names,
    committee: Vec<(RelayId, u64)>,
    credits_sold: u64,
    epoch_fees: Balance,
    unissued: Balance,
}

impl State {
    /// Initial state; mints what each allocation unlocks at genesis.
    pub fn genesis(params: Params) -> Result<State, ChainError> {
        params.validate()?;
        let mut ledger = Ledger::default();
        for v in [&params.treasury, &params.launch] {
            ledger.mint(&v.beneficiary, emission::vested(v, 0));
        }
        Ok(State {
            params,
            epoch: 0,
            ledger,
            relays: Relays::default(),
            activity: BTreeMap::new(),
            names: Names::default(),
            committee: Vec::new(),
            credits_sold: 0,
            epoch_fees: 0,
            unissued: 0,
        })
    }

    /// Parameters.
    pub fn params(&self) -> &Params {
        &self.params
    }
    /// Current epoch.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
    /// Balances.
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }
    /// Activity of a relay (zero if it has none).
    pub fn activity(&self, id: &RelayId) -> Activity {
        self.activity.get(id).copied().unwrap_or_default()
    }
    /// Relays.
    pub fn relays(&self) -> &Relays {
        &self.relays
    }
    /// Names.
    pub fn names(&self) -> &Names {
        &self.names
    }
    /// Committee of the current epoch, from highest to lowest weight.
    pub fn committee(&self) -> &[(RelayId, u64)] {
        &self.committee
    }
    /// Emission not split, added to the next epoch.
    pub fn unissued(&self) -> Balance {
        self.unissued
    }
    /// Units in circulation, including those held in bonds and deposits.
    pub fn issuance(&self) -> Balance {
        self.ledger.minted() - self.ledger.burned()
    }

    /// Transfer.
    pub fn transfer(&mut self, from: &AccountId, to: &AccountId, amount: Balance) -> Result<(), ChainError> {
        self.ledger.transfer(from, to, amount)
    }

    // --- relays ---

    /// Registers a relay with its bond.
    pub fn register_relay(&mut self, owner: AccountId, id: RelayId, bond: Balance) -> Result<(), ChainError> {
        self.relays.register(&self.params, &mut self.ledger, owner, id, bond)
    }

    /// Adds bond.
    pub fn bond_more(&mut self, who: &AccountId, id: &RelayId, amount: Balance) -> Result<(), ChainError> {
        self.relays.bond_more(&self.params, &mut self.ledger, who, id, amount)
    }

    /// Starts the delayed withdrawal of bond.
    pub fn unbond(&mut self, who: &AccountId, id: &RelayId, amount: Balance) -> Result<(), ChainError> {
        self.relays.unbond(&self.params, who, id, amount, self.epoch)
    }

    /// Penalizes a proven misbehaviour. Returns what was burned.
    pub fn slash(&mut self, id: &RelayId, offence: Offence, offence_epoch: Epoch) -> Result<Balance, ChainError> {
        let burned =
            self.relays.slash(&self.params, &mut self.ledger, id, offence, offence_epoch, self.epoch)?;
        // A suspended relay, or one left without the minimum bond, leaves the committee at once.
        let (relays, p, epoch) = (&self.relays, &self.params, self.epoch);
        self.committee.retain(|(id, _)| relays.get(id).is_some_and(|r| r.is_active(p, epoch)));
        Ok(burned)
    }

    // --- bandwidth ---

    /// Buys bandwidth credits (1 credit = 1 MiB over one hop). The payment stays in deposit.
    pub fn buy_credits(&mut self, who: &AccountId, credits: u64) -> Result<(), ChainError> {
        let sold = self.credits_sold.checked_add(credits).ok_or(ChainError::BadAmount)?;
        if credits == 0 {
            return Err(ChainError::BadAmount);
        }
        let cost = credits::price(&self.params, credits)?;
        self.ledger.take(who, cost)?;
        self.credits_sold = sold;
        Ok(())
    }

    /// A relay redeems a batch of credits **already verified** (blind signature and unused nullifier). The
    /// set share is burned and the rest goes to its holder.
    pub fn redeem_credits(&mut self, id: &RelayId, credits: u64) -> Result<(), ChainError> {
        let left = self.credits_sold.checked_sub(credits).ok_or(ChainError::NotEnoughCredits)?;
        let owner = self.relays.get(id).ok_or(ChainError::UnknownRelay)?.owner;
        let (fee, burned) = credits::settle(&self.params, &mut self.ledger, &owner, credits)?;
        let a = self.activity.entry(*id).or_default();
        a.credits = a.credits.saturating_add(credits);
        a.burned += burned;
        self.credits_sold = left;
        self.epoch_fees += fee;
        Ok(())
    }

    // --- names ---

    /// Publishes the registration commitment (see [`crate::names::commitment`]).
    pub fn commit_name(&mut self, who: AccountId, hash: [u8; 32], now: Block) {
        self.names.commit(&self.params, who, hash, now);
    }

    /// Registers a name, or both twins with `both`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_name(
        &mut self,
        who: AccountId,
        label: Label,
        primary: Extension,
        both: bool,
        years: u32,
        salt: &[u8; 32],
        now: Block,
    ) -> Result<(), ChainError> {
        self.names.register(&self.params, &mut self.ledger, who, label, primary, both, years, salt, now)
    }

    /// Claims the twin of an own name.
    pub fn claim_twin(&mut self, who: &AccountId, label: &Label, now: Block) -> Result<(), ChainError> {
        self.names.claim_twin(&self.params, &mut self.ledger, who, label, now)
    }

    /// Renews an own name.
    pub fn renew_name(&mut self, who: &AccountId, label: &Label, years: u32, now: Block) -> Result<(), ChainError> {
        self.names.renew(&self.params, &mut self.ledger, who, label, years, now)
    }

    /// Points a name at the address of a service, or leaves it without a target.
    pub fn set_target(
        &mut self,
        who: &AccountId,
        label: &Label,
        ext: Extension,
        target: Option<Address>,
        now: Block,
    ) -> Result<(), ChainError> {
        self.names.set_target(&self.params, who, label, ext, target, now)
    }

    /// Transfers a name (with its twin).
    pub fn transfer_name(&mut self, who: &AccountId, label: &Label, to: AccountId, now: Block) -> Result<(), ChainError> {
        self.names.transfer(&self.params, who, label, to, now)
    }

    /// Bids for a short name.
    pub fn bid_name(
        &mut self,
        who: AccountId,
        label: Label,
        ext: Extension,
        amount: Balance,
        now: Block,
    ) -> Result<(), ChainError> {
        self.names.bid(&self.params, &mut self.ledger, who, label, ext, amount, now)
    }

    /// Awards a finished auction.
    pub fn settle_auction(&mut self, label: &Label, now: Block) -> Result<(), ChainError> {
        self.names.settle_auction(&self.params, &mut self.ledger, label, now)
    }

    // --- epoch close ---

    /// Closes the current epoch: scores, splits, elects the committee, unlocks allocations and returns
    /// matured bonds. `now` is the current block.
    pub fn end_epoch(&mut self, input: &EpochInput, now: Block) -> Result<EpochReport, ChainError> {
        let measured = self.check_input(input)?;
        let p = &self.params;
        let epoch = self.epoch;

        // 1. Score.
        let mut active: Vec<(RelayId, Candidate, Candidate)> = Vec::new();
        for (id, r) in self.relays.iter() {
            let (probed, quality) = measured.get(id).copied().unwrap_or((0, Ppm::ZERO));
            let a = self.activity.entry(*id).or_default();
            a.score.update(p.ewma_alpha, probed, a.credits.saturating_mul(CREDIT_BYTES));
            if r.is_active(p, epoch) {
                let bond = u64::try_from(r.bond).unwrap_or(u64::MAX);
                let c = |bandwidth| Candidate { bond, bandwidth, quality };
                active.push((*id, c(a.score.probed), c(a.score.paid)));
            }
        }
        let by_probe = weights(p, &active.iter().map(|a| a.1).collect::<Vec<_>>());
        let by_paid = weights(p, &active.iter().map(|a| a.2).collect::<Vec<_>>());
        let sum = |w: &[u64]| w.iter().map(|w| u128::from(*w)).sum();
        let total = Weights { probed: sum(&by_probe), paid: sum(&by_paid) };

        // 2. Split.
        let scheduled = emission::scheduled(p, epoch);
        let carried = self.unissued;
        let budget = scheduled + carried;
        let pools = rewards::split_with_carry(p, epoch, scheduled, carried);
        let mut report = EpochReport { epoch, scheduled, carried, fees: self.epoch_fees, ..Default::default() };
        for (id, blocks) in &input.blocks {
            if let Some(r) = self.relays.get(id).filter(|r| r.is_active(p, epoch)) {
                let reward = rewards::for_blocks(p, &pools, *blocks);
                self.ledger.mint(&r.owner, reward);
                report.to_producers += reward;
            }
        }
        for (i, (id, _, _)) in active.iter().enumerate() {
            let (Some(r), Some(a)) = (self.relays.get(id), self.activity.get(id)) else { continue };
            let own = Weights { probed: by_probe[i], paid: by_paid[i] };
            let (bootstrap, demand) = rewards::for_traffic(p, &pools, own, total, a.burned);
            self.ledger.mint(&r.owner, bootstrap + demand);
            report.to_bootstrap += bootstrap;
            report.to_demand += demand;
        }
        self.unissued = budget - report.to_producers - report.to_bootstrap - report.to_demand;

        // 3. Epoch counters.
        for a in self.activity.values_mut() {
            report.fees_burned += a.burned;
            a.credits = 0;
            a.burned = 0;
        }
        self.epoch_fees = 0;
        let next = epoch + 1;

        // 4. Committee, by measured capacity: paid traffic can be bought by oneself.
        let candidates = active.iter().zip(&by_probe).map(|(a, w)| (a.0, *w)).collect();
        self.committee = election::committee(candidates, p.committee_size);

        // 5. Unlocks, matured withdrawals and names.
        for v in [&p.treasury, &p.launch] {
            self.ledger.mint(&v.beneficiary, emission::vested(v, next) - emission::vested(v, epoch));
        }
        self.epoch = next;
        self.relays.release_matured(p, &mut self.ledger, next);
        let relays = &self.relays;
        self.activity.retain(|id, _| relays.get(id).is_some());
        self.names.sweep(p, &mut self.ledger, now);
        Ok(report)
    }

    /// Validates the epoch data without touching the state.
    fn check_input(&self, input: &EpochInput) -> Result<BTreeMap<RelayId, (u64, Ppm)>, ChainError> {
        let mut measured = BTreeMap::new();
        for o in &input.observations {
            let quality = Ppm::new(o.uptime.of(u128::from(o.diversity.get())) as u32);
            if measured.insert(o.relay, (o.probed_bytes, quality)).is_some() {
                return Err(ChainError::BadEpochInput);
            }
        }
        let mut seen = BTreeSet::new();
        let mut blocks = 0u64;
        for (id, n) in &input.blocks {
            blocks = blocks.checked_add(*n).ok_or(ChainError::BadEpochInput)?;
            if !seen.insert(*id) {
                return Err(ChainError::BadEpochInput);
            }
        }
        if blocks > self.params.epoch_blocks {
            return Err(ChainError::BadEpochInput);
        }
        Ok(measured)
    }

    /// Checks the supply invariant (for tests and for `try-runtime`).
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        let credits = credits::price(&self.params, self.credits_sold).map_err(|_| "credits out of range")?;
        let held = self.ledger.total_free() + self.relays.total_held() + credits + self.names.total_held();
        if held != self.issuance() {
            return Err("the balances do not match minted - burned");
        }
        if self.ledger.minted() > self.params.max_supply {
            return Err("the maximum supply was exceeded");
        }
        let vested = emission::vested(&self.params.treasury, self.epoch) + emission::vested(&self.params.launch, self.epoch);
        if self.ledger.minted() + self.unissued != vested + emission::scheduled_before(&self.params, self.epoch) {
            return Err("the emission does not match the schedule");
        }
        Ok(())
    }
}
