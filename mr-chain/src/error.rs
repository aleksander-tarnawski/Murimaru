//! Errors of the chain logic. A call that returns an error does not modify the state.

use core::fmt;

/// Reason a call is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// Inconsistent parameters.
    BadParams(&'static str),
    /// Insufficient balance.
    InsufficientBalance,
    /// Zero amount, or out of range.
    BadAmount,
    /// The relay already exists.
    RelayExists,
    /// The relay does not exist.
    UnknownRelay,
    /// The caller is not the holder.
    NotOwner,
    /// The bond would fall below the minimum (or does not reach it).
    BondTooLow,
    /// Too many pending withdrawals at once.
    TooManyUnbonding,
    /// Misbehaviour already punished.
    DuplicateOffence,
    /// Misbehaviour in the future or too old.
    OffenceOutOfWindow,
    /// More credits are redeemed than were sold.
    NotEnoughCredits,
    /// Inconsistent epoch data.
    BadEpochInput,
    /// Invalid name label.
    BadLabel,
    /// Name reserved by the protocol.
    ReservedName,
    /// The name belongs to someone (or is still in its grace period).
    NameTaken,
    /// The name does not exist or was already released.
    UnknownName,
    /// The name has expired: it only accepts renewal.
    NameExpired,
    /// The twin is already claimed, or the extension is not registered.
    BadExtension,
    /// There is no previous commitment, it is too recent or it expired.
    BadCommitment,
    /// Number of years not accepted.
    BadPeriod,
    /// The name is short and only obtainable at auction.
    AuctionOnly,
    /// The name is not auctioned.
    NotAuctionable,
    /// Bid below the minimum.
    BidTooLow,
    /// The auction ended and has to be settled.
    AuctionEnded,
    /// The auction does not exist or is still open.
    AuctionNotEnded,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl core::error::Error for ChainError {}
