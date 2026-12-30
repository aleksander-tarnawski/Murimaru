//! Automatic punishment of double signing.
//!
//! Two different blocks sealed in the same turn, or two contradictory finality votes, prove themselves
//! with the ML-DSA signatures. No proofs of membership in a session are needed: the chain remembers whose
//! each registered key is while it can still punish, and whoever signs twice in the same turn is guilty
//! whether or not it was in the committee.

use codec::Decode;
use frame_support::traits::Get;
use frame_system::pallet_prelude::HeaderFor;
use mr_block_key::aura::AuraId;
use mr_chain::{Epoch, RelayId};
use pallet_mr_relays::{Fault, Pallet as Relays, Punished};
use sp_consensus_aura::AURA_ENGINE_ID;
use sp_runtime::traits::Header as _;
use sp_runtime::{DigestItem, DispatchError, DispatchResult};

use crate::pallet::key_hash;
use crate::{Config, Error, Event, Pallet};

/// Relay and epoch to which the misbehaviour is attributed, if it can still be punished.
fn pending<T: Config>(relay: Option<RelayId>, epoch: Option<Epoch>) -> Option<(RelayId, Epoch)> {
    let (relay, epoch) = (relay?, epoch?);
    let recent = epoch + T::Params::get().unbonding_epochs > Relays::<T>::epoch();
    let done = Punished::<T>::contains_key(epoch, (relay, Fault::Equivocation));
    (recent && !done).then_some((relay, epoch))
}

/// Punishes, if it still can.
pub(crate) fn punish<T: Config>(relay: RelayId, epoch: Epoch) -> DispatchResult {
    let (relay, epoch) = pending::<T>(Some(relay), Some(epoch)).ok_or(Error::<T>::BadEvidence)?;
    Relays::<T>::punish(relay, Fault::Equivocation, epoch)?;
    Pallet::<T>::deposit_event(Event::EquivocationPunished { relay, epoch });
    Ok(())
}

/// Turn and signature of a block sealed by Aura, if the seal is `key`'s.
fn sealed_slot<T: Config>(key: &AuraId, header: &HeaderFor<T>) -> Option<u64> {
    let mut header = header.clone();
    let seal = header.digest_mut().pop()?;
    let DigestItem::Seal(AURA_ENGINE_ID, sig) = seal else { return None };
    let slot = header.digest().logs().iter().find_map(|d| match d {
        DigestItem::PreRuntime(AURA_ENGINE_ID, raw) => u64::decode(&mut &raw[..]).ok(),
        _ => None,
    })?;
    mr_block_key::verify(key.as_ref(), header.hash().as_ref(), &sig).then_some(slot)
}

/// Checks the report of two blocks in the same turn: returns relay and epoch.
pub(crate) fn double_block<T: Config>(
    key: &AuraId,
    first: &HeaderFor<T>,
    second: &HeaderFor<T>,
) -> Result<(RelayId, Epoch), DispatchError> {
    let bad = || -> DispatchError { Error::<T>::BadEvidence.into() };
    ensure_ne(first.hash(), second.hash()).ok_or_else(bad)?;
    let slot = sealed_slot::<T>(key, first).ok_or_else(bad)?;
    (sealed_slot::<T>(key, second) == Some(slot)).then_some(()).ok_or_else(bad)?;
    let relay = Pallet::<T>::key_owner(key_hash(key));
    pending::<T>(relay, Pallet::<T>::epoch_of_slot(slot)).ok_or_else(bad)
}

fn ensure_ne<H: PartialEq>(a: H, b: H) -> Option<()> {
    (a != b).then_some(())
}

/// Double finality votes are punished with the same bond.
impl<T: Config> pallet_mr_finality::OnEquivocation for Pallet<T> {
    fn punishable(key: &[u8; 32], set: u32) -> bool {
        pending::<T>(Pallet::<T>::key_owner(*key), Pallet::<T>::epoch_of_set(set)).is_some()
    }

    fn punish(key: &[u8; 32], set: u32) -> DispatchResult {
        let bad = || -> DispatchError { Error::<T>::BadEvidence.into() };
        let relay = Pallet::<T>::key_owner(*key).ok_or_else(bad)?;
        let epoch = Pallet::<T>::epoch_of_set(set).ok_or_else(bad)?;
        punish::<T>(relay, epoch)
    }
}
