//! # pallet-mr-network
//!
//! Which Murimaru network this chain is, written in the genesis (DECISIONS B102):
//!
//! - **Main**: the main network.
//! - **Test**: a public test network (TesutonettoWAN, ticker tMRMR1). It runs in **rounds**: every round is a
//!   new chain whose genesis holds the round number and the moment the round ends, so each round has its
//!   own genesis hash. Once that moment comes, no block is valid any more and the chain stops; nodes then
//!   start the next round on their own, from the clock (see the node's chain spec).
//! - **Dev**: development and demos, with short epochs.
//!
//! The runtime reads the kind of network to pick its protocol parameters, so one runtime serves all three.

#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;

#[cfg(test)]
mod tests;

/// The kind of network.
#[derive(
    Clone, Copy, PartialEq, Eq, Debug, Default, codec::Encode, codec::Decode, codec::DecodeWithMemTracking,
    codec::MaxEncodedLen, scale_info::TypeInfo, serde::Serialize, serde::Deserialize,
)]
pub enum Kind {
    /// The main network.
    #[default]
    Main,
    /// A public test network, in rounds.
    Test,
    /// Development and demos.
    Dev,
}

#[frame_support::pallet]
pub mod pallet {
    use super::Kind;
    use frame_support::pallet_prelude::*;
    use frame_system::pallet_prelude::*;

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::config]
    pub trait Config: frame_system::Config + pallet_timestamp::Config<Moment = u64> {}

    /// Which network this is.
    #[pallet::storage]
    pub type Network<T> = StorageValue<_, Kind, ValueQuery>;

    /// Round number of a test network (0 elsewhere).
    #[pallet::storage]
    pub type Round<T> = StorageValue<_, u32, ValueQuery>;

    /// When this round ends, in milliseconds since the Unix epoch. `None`: it never ends.
    #[pallet::storage]
    pub type EndsAt<T> = StorageValue<_, u64, OptionQuery>;

    #[pallet::genesis_config]
    #[derive(frame_support::DefaultNoBound)]
    pub struct GenesisConfig<T: Config> {
        pub network: Kind,
        pub round: u32,
        pub ends_at: Option<u64>,
        #[serde(skip)]
        pub _config: core::marker::PhantomData<T>,
    }

    #[pallet::genesis_build]
    impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
        fn build(&self) {
            Network::<T>::put(self.network);
            Round::<T>::put(self.round);
            if let Some(end) = self.ends_at {
                EndsAt::<T>::put(end);
            }
        }
    }

    #[pallet::hooks]
    impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
        fn on_finalize(_: BlockNumberFor<T>) {
            // The timestamp inherent has already run: this is the block's own time.
            if let Some(end) = EndsAt::<T>::get() {
                let now = pallet_timestamp::Now::<T>::get();
                assert!(now < end, "this test network round is over; the next round has a new genesis");
            }
        }
    }

    impl<T: Config> Pallet<T> {
        /// Which network this is.
        pub fn kind() -> Kind {
            Network::<T>::get()
        }
    }
}
