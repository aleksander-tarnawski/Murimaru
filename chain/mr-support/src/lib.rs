//! Common pieces of the Murimaru pallets.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

use core::marker::PhantomData;

use frame_support::traits::fungible::Mutate;
use frame_support::traits::tokens::{Fortitude, Precision, Preservation};
use mr_chain::ledger::Bank;
use mr_chain::{Balance, ChainError, RelayId};

/// Notice that a relay withdrew completely, so other pallets forget what they kept about it.
pub trait OnRelayRemoved {
    /// The relay no longer exists.
    fn on_removed(relay: &RelayId);
}

impl OnRelayRemoved for () {
    fn on_removed(_: &RelayId) {}
}

impl<A: OnRelayRemoved, B: OnRelayRemoved> OnRelayRemoved for (A, B) {
    fn on_removed(relay: &RelayId) {
        A::on_removed(relay);
        B::on_removed(relay);
    }
}

/// The private reserve (Himemaru), for the pallets that charge or refund through it.
pub trait PrivateFunds<AccountId> {
    /// Fee of a funding, which the reserve charges from the same spend: whoever funds does not sign with an account.
    fn fee() -> Balance;
    /// Checks a funding to the fingerprint `binding` without applying it. Returns what would arrive, without
    /// the fee, and the serial numbers it spends.
    fn check_fund(record: &[u8], binding: &[u8; 32]) -> Result<(Balance, [[u8; 32]; 2]), frame_support::pallet_prelude::DispatchError>;
    /// Applies a funding: the reserve charges the fee and passes the rest to `to`. Returns that rest.
    fn fund(record: &[u8], binding: &[u8; 32], to: &AccountId) -> Result<Balance, frame_support::pallet_prelude::DispatchError>;
    /// Weight of checking and applying a funding.
    fn fund_weight() -> frame_support::weights::Weight;
    /// Whether a note key is valid and nobody used it or set it aside.
    fn key_free(key: &[u8]) -> bool;
    /// Sets a note key aside for a future refund: nobody else can use it.
    fn reserve_key(key: &[u8]) -> frame_support::pallet_prelude::DispatchResult;
    /// `from` passes `amount` to the reserve, in a new note with the key set aside and the amount in the open.
    fn refund(from: &AccountId, key: &[u8], amount: Balance) -> frame_support::pallet_prelude::DispatchResult;
}

/// Without a private reserve: every funding is refused.
impl<AccountId> PrivateFunds<AccountId> for () {
    fn fee() -> Balance {
        0
    }
    fn check_fund(_: &[u8], _: &[u8; 32]) -> Result<(Balance, [[u8; 32]; 2]), frame_support::pallet_prelude::DispatchError> {
        Err(frame_support::pallet_prelude::DispatchError::Other("no private reserve"))
    }
    fn fund(_: &[u8], _: &[u8; 32], _: &AccountId) -> Result<Balance, frame_support::pallet_prelude::DispatchError> {
        Err(frame_support::pallet_prelude::DispatchError::Other("no private reserve"))
    }
    fn fund_weight() -> frame_support::weights::Weight {
        frame_support::weights::Weight::zero()
    }
    fn key_free(_: &[u8]) -> bool {
        false
    }
    fn reserve_key(_: &[u8]) -> frame_support::pallet_prelude::DispatchResult {
        Err(frame_support::pallet_prelude::DispatchError::Other("no private reserve"))
    }
    fn refund(_: &AccountId, _: &[u8], _: Balance) -> frame_support::pallet_prelude::DispatchResult {
        Err(frame_support::pallet_prelude::DispatchError::Other("no private reserve"))
    }
}

/// [`Bank`] over the runtime balances, with a deposit account of the pallet.
///
/// The account must receive the existential deposit at genesis and never goes below it; whoever pays
/// also keeps theirs.
pub struct PotBank<C, A> {
    pot: A,
    currency: PhantomData<C>,
}

impl<C, A> PotBank<C, A> {
    /// Bank with its deposit in `pot`.
    pub fn new(pot: A) -> Self {
        PotBank { pot, currency: PhantomData }
    }
}

impl<A: Eq + From<[u8; 32]>, C: Mutate<A, Balance = Balance>> Bank for PotBank<C, A> {
    fn take(&mut self, who: &[u8; 32], amount: Balance) -> Result<(), ChainError> {
        C::transfer(&(*who).into(), &self.pot, amount, Preservation::Preserve)
            .map(|_| ())
            .map_err(|_| ChainError::InsufficientBalance)
    }
    fn put(&mut self, who: &[u8; 32], amount: Balance) -> Result<(), ChainError> {
        C::transfer(&self.pot, &(*who).into(), amount, Preservation::Preserve)
            .map(|_| ())
            .map_err(|_| ChainError::BadAmount)
    }
    fn burn(&mut self, amount: Balance) -> Result<(), ChainError> {
        C::burn_from(&self.pot, amount, Preservation::Preserve, Precision::Exact, Fortitude::Polite)
            .map(|_| ())
            .map_err(|_| ChainError::BadAmount)
    }
}
