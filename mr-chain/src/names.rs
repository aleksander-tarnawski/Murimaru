//! Registry of `.muri` / `.maru` names.
//!
//! * There is **one record per label**, not per domain: that nobody else can hold the twin is not a rule
//!   to check, it comes from the structure.
//! * An unclaimed twin does not resolve and nobody can register it. It expires and is transferred together
//!   with the main one.
//! * Registration with a prior commitment (*commit-reveal*): nobody gets ahead by seeing the transaction.
//! * Short names are only obtainable at an ascending auction.
//! * On expiry it stops resolving and the grace period starts, in which only its holder can renew it;
//!   after that it is free.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use mr_addr::Address;

use crate::ledger::{Bank, Ledger};
use crate::params::{NameParams, Params};
use crate::{AccountId, Balance, Block, ChainError};

/// Longest label.
pub const MAX_LABEL: usize = 32;

const COMMIT_DOMAIN: &[u8] = b"murimaru-name-commit-v1";

/// Names that cannot be registered: technical ones of the protocol and suffixes of other networks.
const RESERVED: &[&str] = &[
    "b32", "exit", "i2p", "invalid", "local", "localhost", "loki", "maru", "maru32", "muri", "muri32",
    "murimaru", "onion", "test", "wpad", "www",
];

/// Extension of a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Extension {
    /// `.muri`
    Muri,
    /// `.maru`
    Maru,
}

impl Extension {
    /// The other extension.
    pub const fn twin(self) -> Extension {
        match self {
            Extension::Muri => Extension::Maru,
            Extension::Maru => Extension::Muri,
        }
    }
}

/// Valid label in canonical form: 1 to 32 characters `a-z`, `0-9` and `-`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Label(String);

impl Label {
    /// Validates and lower-cases. ASCII only (avoids names confusable with other alphabets), no hyphen at
    /// the start or end, and no two hyphens at positions 3 and 4 (the *punycode* prefix).
    pub fn parse(s: &str) -> Result<Label, ChainError> {
        let b = s.as_bytes();
        let ok = (1..=MAX_LABEL).contains(&b.len())
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
            && b.get(2..4) != Some(b"--");
        if !ok {
            return Err(ChainError::BadLabel);
        }
        let label = s.to_ascii_lowercase();
        if RESERVED.contains(&label.as_str()) {
            return Err(ChainError::ReservedName);
        }
        Ok(Label(label))
    }

    /// Canonical text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A registered label, with its two possible extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameRecord {
    /// Holder account.
    pub owner: AccountId,
    /// Extension registered first.
    pub primary: Extension,
    /// Has the other one been claimed too?
    pub twin_claimed: bool,
    /// Target of `.muri`.
    pub muri: Option<Address>,
    /// Target of `.maru`.
    pub maru: Option<Address>,
    /// First block in which it is no longer valid.
    pub expires: Block,
}

impl NameRecord {
    fn has(&self, ext: Extension) -> bool {
        ext == self.primary || self.twin_claimed
    }
}

/// Auction in progress. The highest bid is deposited; outbid ones are returned at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Auction {
    /// Highest bidder.
    pub bidder: AccountId,
    /// Extension it will register.
    pub extension: Extension,
    /// Its bid: pays the first year.
    pub amount: Balance,
    /// First block in which bids are no longer accepted.
    pub ends: Block,
}

/// Name registry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Names {
    records: BTreeMap<Label, NameRecord>,
    commits: BTreeMap<(AccountId, [u8; 32]), Block>,
    auctions: BTreeMap<Label, Auction>,
}

/// Commitment published before registering. It includes the account: copying it is useless.
pub fn commitment(
    owner: &AccountId,
    label: &Label,
    primary: Extension,
    both: bool,
    salt: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(COMMIT_DOMAIN);
    h.update(owner);
    h.update(salt);
    h.update(&[primary as u8, u8::from(both), label.0.len() as u8]);
    h.update(label.0.as_bytes());
    *h.finalize().as_bytes()
}

/// Yearly price of a label with one or both extensions.
pub fn yearly_price(n: &NameParams, label: &Label, both: bool) -> Balance {
    let i = label.0.len().min(n.yearly_price.len()) - 1;
    let base = n.yearly_price[i];
    if both { base + n.twin_price.of(base) } else { base }
}

fn pay(p: &Params, ledger: &mut impl Bank, amount: Balance) -> Result<(), ChainError> {
    let burned = p.names.burn.of(amount);
    ledger.burn(burned)?;
    ledger.put(&p.treasury.beneficiary, amount - burned)
}

impl Names {
    /// Record of a label, even if expired.
    pub fn get(&self, label: &Label) -> Option<&NameRecord> {
        self.records.get(label)
    }

    /// Auction of a label.
    pub fn auction(&self, label: &Label) -> Option<&Auction> {
        self.auctions.get(label)
    }

    /// Total deposited in auctions.
    pub fn total_held(&self) -> Balance {
        self.auctions.values().map(|a| a.amount).sum()
    }

    pub(crate) fn commit(&mut self, p: &Params, who: AccountId, hash: [u8; 32], now: Block) {
        // While it is still valid the first one counts; an expired one is replaced.
        let at = self.commits.entry((who, hash)).or_insert(now);
        if now > at.saturating_add(p.names.commit_max) {
            *at = now;
        }
    }

    /// Upkeep: awards closed auctions and deletes expired commitments and free names.
    pub(crate) fn sweep(&mut self, p: &Params, ledger: &mut Ledger, now: Block) {
        let ended: Vec<Label> =
            self.auctions.iter().filter(|(_, a)| now >= a.ends).map(|(l, _)| l.clone()).collect();
        for label in ended {
            let _ = self.settle_auction(p, ledger, &label, now);
        }
        self.commits.retain(|_, at| now <= at.saturating_add(p.names.commit_max));
        self.records.retain(|_, r| now < r.expires.saturating_add(p.names.grace));
    }
}

/// Where names are kept. The **rules** are the methods with a body and are the same for the in-memory
/// state ([`Names`]) and for the Substrate pallet, which only provide the storage.
///
/// If a call fails after moving money, whoever wraps it must undo it (in Substrate the storage
/// transaction does; in memory, `put` and `burn` do not fail).
pub trait NameStore {
    /// Record of a label, even if expired.
    fn record(&self, label: &Label) -> Option<NameRecord>;
    /// Writes the record of a label.
    fn set_record(&mut self, label: &Label, record: NameRecord);
    /// Auction of a label.
    fn auction_of(&self, label: &Label) -> Option<Auction>;
    /// Writes or deletes the auction of a label.
    fn set_auction(&mut self, label: &Label, auction: Option<Auction>);
    /// Block in which `who` published a commitment.
    fn commit_block(&self, who: &AccountId, hash: &[u8; 32]) -> Option<Block>;
    /// Deletes a commitment already used.
    fn remove_commit(&mut self, who: &AccountId, hash: &[u8; 32]);

    /// Address of the service a current name points to.
    fn resolve(&self, label: &Label, ext: Extension, now: Block) -> Option<Address> {
        let r = self.record(label).filter(|r| now < r.expires && r.has(ext))?;
        match ext {
            Extension::Muri => r.muri,
            Extension::Maru => r.maru,
        }
    }

    /// Is it free? (does not exist, or expired and the grace period is over)
    fn is_available(&self, p: &Params, label: &Label, now: Block) -> bool {
        self.record(label).is_none_or(|r| now >= r.expires.saturating_add(p.names.grace))
    }

    /// Registers a name with a prior commitment.
    #[allow(clippy::too_many_arguments)]
    fn register(
        &mut self,
        p: &Params,
        ledger: &mut impl Bank,
        who: AccountId,
        label: Label,
        primary: Extension,
        both: bool,
        years: u32,
        salt: &[u8; 32],
        now: Block,
    ) -> Result<(), ChainError> {
        let n = &p.names;
        if label.0.len() <= n.auction_max_len {
            return Err(ChainError::AuctionOnly);
        }
        if years == 0 || years > n.max_years {
            return Err(ChainError::BadPeriod);
        }
        let hash = commitment(&who, &label, primary, both, salt);
        let age = self.commit_block(&who, &hash).and_then(|at| now.checked_sub(at));
        if !age.is_some_and(|a| a >= n.commit_min && a <= n.commit_max) {
            return Err(ChainError::BadCommitment);
        }
        if !self.is_available(p, &label, now) {
            return Err(ChainError::NameTaken);
        }
        let cost = yearly_price(n, &label, both) * u128::from(years);
        ledger.take(&who, cost)?;
        pay(p, ledger, cost)?;
        self.remove_commit(&who, &hash);
        let expires = now + n.year * u64::from(years);
        self.set_record(
            &label,
            NameRecord { owner: who, primary, twin_claimed: both, muri: None, maru: None, expires },
        );
        Ok(())
    }

    /// Record whose holder is `who` and that still belongs to them; `grace` also accepts expired ones.
    fn owned(
        &self,
        p: &Params,
        who: &AccountId,
        label: &Label,
        now: Block,
        grace: bool,
    ) -> Result<NameRecord, ChainError> {
        if self.is_available(p, label, now) {
            return Err(ChainError::UnknownName);
        }
        let r = self.record(label).ok_or(ChainError::UnknownName)?;
        if r.owner != *who {
            return Err(ChainError::NotOwner);
        }
        if now >= r.expires && !grace {
            return Err(ChainError::NameExpired);
        }
        Ok(r)
    }

    /// Claims the twin at a reduced price, prorated by the time the name has left.
    fn claim_twin(
        &mut self,
        p: &Params,
        ledger: &mut impl Bank,
        who: &AccountId,
        label: &Label,
        now: Block,
    ) -> Result<(), ChainError> {
        let mut r = self.owned(p, who, label, now, false)?;
        if r.twin_claimed {
            return Err(ChainError::BadExtension);
        }
        let n = &p.names;
        let yearly = yearly_price(n, label, true) - yearly_price(n, label, false);
        let cost = (yearly * u128::from(r.expires - now)).div_ceil(u128::from(n.year));
        ledger.take(who, cost)?;
        pay(p, ledger, cost)?;
        r.twin_claimed = true;
        self.set_record(label, r);
        Ok(())
    }

    /// Extends the validity from the current expiry, also during the grace period.
    fn renew(
        &mut self,
        p: &Params,
        ledger: &mut impl Bank,
        who: &AccountId,
        label: &Label,
        years: u32,
        now: Block,
    ) -> Result<(), ChainError> {
        let n = &p.names;
        let mut r = self.owned(p, who, label, now, true)?;
        if years == 0 || years > n.max_years {
            return Err(ChainError::BadPeriod);
        }
        let expires = r.expires + n.year * u64::from(years);
        if expires <= now || expires - now > n.year * u64::from(n.max_years) {
            return Err(ChainError::BadPeriod);
        }
        let cost = yearly_price(n, label, r.twin_claimed) * u128::from(years);
        ledger.take(who, cost)?;
        pay(p, ledger, cost)?;
        r.expires = expires;
        self.set_record(label, r);
        Ok(())
    }

    /// Points an extension at a service.
    fn set_target(
        &mut self,
        p: &Params,
        who: &AccountId,
        label: &Label,
        ext: Extension,
        target: Option<Address>,
        now: Block,
    ) -> Result<(), ChainError> {
        let mut r = self.owned(p, who, label, now, false)?;
        if !r.has(ext) {
            return Err(ChainError::BadExtension);
        }
        match ext {
            Extension::Muri => r.muri = target,
            Extension::Maru => r.maru = target,
        }
        self.set_record(label, r);
        Ok(())
    }

    /// Hands over the name and its twin.
    fn transfer(
        &mut self,
        p: &Params,
        who: &AccountId,
        label: &Label,
        to: AccountId,
        now: Block,
    ) -> Result<(), ChainError> {
        let mut r = self.owned(p, who, label, now, false)?;
        r.owner = to;
        self.set_record(label, r);
        Ok(())
    }

    /// Opens the auction of a short name or raises the current bid.
    #[allow(clippy::too_many_arguments)]
    fn bid(
        &mut self,
        p: &Params,
        ledger: &mut impl Bank,
        who: AccountId,
        label: Label,
        extension: Extension,
        amount: Balance,
        now: Block,
    ) -> Result<(), ChainError> {
        let n = &p.names;
        if label.0.len() > n.auction_max_len {
            return Err(ChainError::NotAuctionable);
        }
        let Some(a) = self.auction_of(&label) else {
            if !self.is_available(p, &label, now) {
                return Err(ChainError::NameTaken);
            }
            if amount < yearly_price(n, &label, false) {
                return Err(ChainError::BidTooLow);
            }
            ledger.take(&who, amount)?;
            let ends = now + n.auction_length;
            self.set_auction(&label, Some(Auction { bidder: who, extension, amount, ends }));
            return Ok(());
        };
        if now >= a.ends {
            return Err(ChainError::AuctionEnded);
        }
        if amount < a.amount + n.auction_step.of(a.amount).max(1) {
            return Err(ChainError::BidTooLow);
        }
        if a.bidder == who {
            ledger.take(&who, amount - a.amount)?;
        } else {
            ledger.take(&who, amount)?;
            ledger.put(&a.bidder, a.amount)?;
        }
        let ends = a.ends.max(now + n.auction_extension);
        self.set_auction(&label, Some(Auction { bidder: who, extension, amount, ends }));
        Ok(())
    }

    /// Awards a finished auction. Anyone can call it; the year counts from the close.
    fn settle_auction(
        &mut self,
        p: &Params,
        ledger: &mut impl Bank,
        label: &Label,
        now: Block,
    ) -> Result<(), ChainError> {
        let a = self.auction_of(label).filter(|a| now >= a.ends).ok_or(ChainError::AuctionNotEnded)?;
        self.set_auction(label, None);
        pay(p, ledger, a.amount)?;
        let record = NameRecord {
            owner: a.bidder,
            primary: a.extension,
            twin_claimed: false,
            muri: None,
            maru: None,
            expires: a.ends + p.names.year,
        };
        self.set_record(label, record);
        Ok(())
    }
}

impl NameStore for Names {
    fn record(&self, label: &Label) -> Option<NameRecord> {
        self.records.get(label).cloned()
    }
    fn set_record(&mut self, label: &Label, record: NameRecord) {
        self.records.insert(label.clone(), record);
    }
    fn auction_of(&self, label: &Label) -> Option<Auction> {
        self.auctions.get(label).cloned()
    }
    fn set_auction(&mut self, label: &Label, auction: Option<Auction>) {
        match auction {
            Some(a) => self.auctions.insert(label.clone(), a),
            None => self.auctions.remove(label),
        };
    }
    fn commit_block(&self, who: &AccountId, hash: &[u8; 32]) -> Option<Block> {
        self.commits.get(&(*who, *hash)).copied()
    }
    fn remove_commit(&mut self, who: &AccountId, hash: &[u8; 32]) {
        self.commits.remove(&(*who, *hash));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_normalised_and_restricted() {
        assert_eq!(Label::parse("My-Site9").unwrap().as_str(), "my-site9");
        assert!(Label::parse(&"a".repeat(32)).is_ok());
        let long = "a".repeat(33);
        for bad in ["", "-a", "a-", "a.b", "a b", "a_b", "señal", "xn--abc", "аpple", long.as_str()] {
            assert_eq!(Label::parse(bad), Err(ChainError::BadLabel), "{bad}");
        }
        assert_eq!(Label::parse("MURI32"), Err(ChainError::ReservedName));
    }

    #[test]
    fn commitment_binds_every_field() {
        let l = Label::parse("example").unwrap();
        let base = commitment(&[1; 32], &l, Extension::Muri, false, &[7; 32]);
        assert_ne!(base, commitment(&[2; 32], &l, Extension::Muri, false, &[7; 32]));
        assert_ne!(base, commitment(&[1; 32], &l, Extension::Maru, false, &[7; 32]));
        assert_ne!(base, commitment(&[1; 32], &l, Extension::Muri, true, &[7; 32]));
        assert_ne!(base, commitment(&[1; 32], &l, Extension::Muri, false, &[8; 32]));
    }
}
