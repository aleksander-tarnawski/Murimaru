//! # mr-chain
//!
//! Pure logic of the Murimaru chain, without Substrate, without a clock, without randomness of its own and
//! without `std`. Everything is integers: two nodes applying the same calls reach the same state.
//!
//! * [`params`]: every number of the protocol, in one place.
//! * [`amount`]: amounts in MRMR and in vals, as a person reads and writes them.
//! * [`ledger`]: balances, minting and burning.
//! * [`emission`]: emission by eras and unlocking of the treasury and launch allocations.
//! * [`relays`]: bonds, delayed withdrawal and penalties.
//! * [`audit`]: how relays are measured: sealed-envelope voting, median and network groups.
//! * [`score`]: PoB score (EWMA, per-node cap) and weight `W = S^0.4 × B^0.6`.
//! * [`rewards`]: split per epoch, capped by demand.
//! * [`credits`]: credit charging and direct payment vouchers.
//! * [`election`]: committee and block producer.
//! * [`names`]: `.muri` / `.maru` registry.
//! * [`state`]: joins everything and keeps the supply invariant.
//!
//! What it does **not** do, and whoever wraps it (the pallets) must guarantee: verifying signatures, that
//! whoever registers a `relay_id` holds its key, blind credits and their nullifiers, misbehaviour proofs,
//! the probes' traffic and VRF randomness.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod amount;
pub mod audit;
pub mod credits;
pub mod election;
pub mod emission;
pub mod error;
pub mod ledger;
pub mod math;
pub mod names;
pub mod params;
pub mod relays;
pub mod rewards;
pub mod score;
pub mod state;

pub use amount::Amount;
pub use error::ChainError;
pub use math::Ppm;
pub use names::{Extension, Label};
pub use params::Params;
pub use relays::Offence;
pub use state::{EpochInput, Observation, State};

/// Amount in vals (1 MRMR = 100,000,000 val).
pub type Balance = u128;
/// Account (hash of the wallet's public key).
pub type AccountId = [u8; 32];
/// Relay identifier (the same as in `mr-cell` / `mr-node`).
pub type RelayId = [u8; 32];
/// Block number.
pub type Block = u64;
/// Epoch number.
pub type Epoch = u64;
