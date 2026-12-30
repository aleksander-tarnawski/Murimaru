//! Relay bonds: deposit, delayed withdrawal and penalties.
//!
//! Withdrawal is not immediate so that whoever misbehaves cannot take the bond out before it is found:
//! what is withdrawn in epoch `e` can still be penalized, for misbehaviour in `e` or earlier, until it is
//! returned in `e + unbonding_epochs`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::ledger::{Bank, Ledger};
use crate::params::Params;
use crate::{AccountId, Balance, ChainError, Epoch, RelayId};

/// Misbehaviour that can be penalized. The proof is verified by whoever wraps this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Offence {
    /// Double signing as a validator.
    Equivocation,
    /// Provably false receipts.
    FalseReceipts,
    /// Prolonged unavailability (does not lead to suspension).
    Offline,
}

/// Part of the bond being withdrawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unbonding {
    /// Amount left.
    pub amount: Balance,
    /// Epoch in which it was asked for.
    pub since: Epoch,
}

/// State of a relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relay {
    /// Account that provides the bond and gets paid.
    pub owner: AccountId,
    /// Active bond.
    pub bond: Balance,
    /// Pending withdrawals, oldest to newest.
    pub unbonding: Vec<Unbonding>,
    /// Suspended while `epoch < jailed_until`.
    pub jailed_until: Epoch,
}

impl Relay {
    /// Does it count for rewards and election in `epoch`?
    pub fn is_active(&self, p: &Params, epoch: Epoch) -> bool {
        self.bond >= p.min_bond && epoch >= self.jailed_until
    }

    /// Active bond plus pending withdrawals.
    pub fn held(&self) -> Balance {
        self.bond + self.unbonding.iter().map(|u| u.amount).sum::<Balance>()
    }
}

/// Set of relays.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Relays {
    map: BTreeMap<RelayId, Relay>,
    /// Misbehaviour already punished (epoch first, to prune by range).
    punished: BTreeSet<(Epoch, RelayId, Offence)>,
}

impl Relays {
    /// Relay by identifier.
    pub fn get(&self, id: &RelayId) -> Option<&Relay> {
        self.map.get(id)
    }

    /// All the relays, in identifier order.
    pub fn iter(&self) -> impl Iterator<Item = (&RelayId, &Relay)> {
        self.map.iter()
    }

    /// Total held in bonds and pending withdrawals.
    pub fn total_held(&self) -> Balance {
        self.map.values().map(Relay::held).sum()
    }

    /// Returns the matured withdrawals when `epoch` starts, forgets relays with no funds held and prunes
    /// old misbehaviour.
    pub(crate) fn release_matured(&mut self, p: &Params, ledger: &mut Ledger, epoch: Epoch) {
        let ids: Vec<RelayId> = self.map.keys().copied().collect();
        for id in ids {
            let _ = self.release(p, ledger, &id, epoch);
        }
        self.punished.retain(|(e, _, _)| epoch.saturating_sub(*e) < p.unbonding_epochs);
    }
}

impl RelayStore for Relays {
    fn relay(&self, id: &RelayId) -> Option<Relay> {
        self.map.get(id).cloned()
    }
    fn set_relay(&mut self, id: &RelayId, relay: Option<Relay>) {
        match relay {
            Some(r) => self.map.insert(*id, r),
            None => self.map.remove(id),
        };
    }
    fn is_punished(&self, id: &RelayId, offence: Offence, epoch: Epoch) -> bool {
        self.punished.contains(&(epoch, *id, offence))
    }
    fn mark_punished(&mut self, id: &RelayId, offence: Offence, epoch: Epoch) {
        self.punished.insert((epoch, *id, offence));
    }
}

/// Where relays are kept. As in [`crate::names::NameStore`], the **rules** are the methods with a body
/// and are shared by the in-memory state and the pallet.
pub trait RelayStore {
    /// Relay by identifier.
    fn relay(&self, id: &RelayId) -> Option<Relay>;
    /// Writes or deletes a relay.
    fn set_relay(&mut self, id: &RelayId, relay: Option<Relay>);
    /// Has this misbehaviour been punished already?
    fn is_punished(&self, id: &RelayId, offence: Offence, epoch: Epoch) -> bool;
    /// Notes a punished misbehaviour.
    fn mark_punished(&mut self, id: &RelayId, offence: Offence, epoch: Epoch);

    /// Relay whose holder is `who`.
    fn owned(&self, id: &RelayId, who: &AccountId) -> Result<Relay, ChainError> {
        let r = self.relay(id).ok_or(ChainError::UnknownRelay)?;
        if r.owner != *who {
            return Err(ChainError::NotOwner);
        }
        Ok(r)
    }

    /// Registers a relay. The caller already checked that `owner` holds the key of `id`.
    fn register(
        &mut self,
        p: &Params,
        bank: &mut impl Bank,
        owner: AccountId,
        id: RelayId,
        bond: Balance,
    ) -> Result<(), ChainError> {
        if self.relay(&id).is_some() {
            return Err(ChainError::RelayExists);
        }
        if bond < p.min_bond {
            return Err(ChainError::BondTooLow);
        }
        bank.take(&owner, bond)?;
        self.set_relay(&id, Some(Relay { owner, bond, unbonding: Vec::new(), jailed_until: 0 }));
        Ok(())
    }

    /// Adds bond. It must reach the minimum (also after a penalty).
    fn bond_more(
        &mut self,
        p: &Params,
        bank: &mut impl Bank,
        who: &AccountId,
        id: &RelayId,
        amount: Balance,
    ) -> Result<(), ChainError> {
        let mut r = self.owned(id, who)?;
        if amount == 0 {
            return Err(ChainError::BadAmount);
        }
        let bond = r.bond.checked_add(amount).ok_or(ChainError::BadAmount)?;
        if bond < p.min_bond {
            return Err(ChainError::BondTooLow);
        }
        bank.take(who, amount)?;
        r.bond = bond;
        self.set_relay(id, Some(r));
        Ok(())
    }

    /// Asks to withdraw bond: what is left must be zero or at least the minimum.
    fn unbond(
        &mut self,
        p: &Params,
        who: &AccountId,
        id: &RelayId,
        amount: Balance,
        epoch: Epoch,
    ) -> Result<(), ChainError> {
        let mut r = self.owned(id, who)?;
        if amount == 0 {
            return Err(ChainError::BadAmount);
        }
        let left = r.bond.checked_sub(amount).ok_or(ChainError::BadAmount)?;
        if left != 0 && left < p.min_bond {
            return Err(ChainError::BondTooLow);
        }
        let full = r.unbonding.len() >= p.max_unbonding;
        match r.unbonding.last_mut() {
            Some(u) if u.since == epoch => u.amount += amount,
            _ if full => return Err(ChainError::TooManyUnbonding),
            _ => r.unbonding.push(Unbonding { amount, since: epoch }),
        }
        r.bond = left;
        self.set_relay(id, Some(r));
        Ok(())
    }

    /// Penalizes and burns. Reaches the active bond and the withdrawals asked for in the epoch of the
    /// misbehaviour or later. Returns what was burned.
    fn slash(
        &mut self,
        p: &Params,
        bank: &mut impl Bank,
        id: &RelayId,
        offence: Offence,
        offence_epoch: Epoch,
        epoch: Epoch,
    ) -> Result<Balance, ChainError> {
        if offence_epoch > epoch || epoch - offence_epoch >= p.unbonding_epochs {
            return Err(ChainError::OffenceOutOfWindow);
        }
        let mut r = self.relay(id).ok_or(ChainError::UnknownRelay)?;
        if self.is_punished(id, offence, offence_epoch) {
            return Err(ChainError::DuplicateOffence);
        }
        let (rate, jail) = match offence {
            Offence::Equivocation => (p.slash_equivocation, true),
            Offence::FalseReceipts => (p.slash_false_receipts, true),
            Offence::Offline => (p.slash_offline, false),
        };
        let mut total = rate.of(r.bond);
        r.bond -= total;
        for u in r.unbonding.iter_mut().filter(|u| u.since >= offence_epoch) {
            let cut = rate.of(u.amount);
            u.amount -= cut;
            total += cut;
        }
        if jail {
            r.jailed_until = r.jailed_until.max(epoch + 1 + p.jail_epochs);
        }
        bank.burn(total)?;
        self.set_relay(id, Some(r));
        self.mark_punished(id, offence, offence_epoch);
        Ok(total)
    }

    /// Pays the holder the matured withdrawals and forgets the relay if it has nothing held.
    /// Returns what was paid.
    fn release(
        &mut self,
        p: &Params,
        bank: &mut impl Bank,
        id: &RelayId,
        epoch: Epoch,
    ) -> Result<Balance, ChainError> {
        let mut r = self.relay(id).ok_or(ChainError::UnknownRelay)?;
        let mut paid = 0;
        r.unbonding.retain(|u| {
            let due = epoch >= u.since.saturating_add(p.unbonding_epochs);
            if due {
                paid += u.amount;
            }
            !due
        });
        if paid > 0 {
            bank.put(&r.owner, paid)?;
        }
        let relay = if r.held() > 0 { Some(r) } else { None };
        self.set_relay(id, relay);
        Ok(paid)
    }
}
