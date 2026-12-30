//! Murimaru's runtime: the whole chain.
//!
//! **It is a development version.** Blocks are produced by the committee `pallet-mr-bandwidth` elects,
//! in turns (Aura) and with checkpoint finality (`pallet-mr-finality`), all signed with ML-DSA-44 keys;
//! until it gathers relays with block keys, by some bootstrap authorities. The same committee measures
//! the relays' bandwidth. There is an administrator account (`sudo`), which will go before the main network.

#![cfg_attr(not(feature = "std"), no_std)]
// The FRAME macros generate very nested constructions.
#![recursion_limit = "256"]

#[cfg(feature = "std")]
include!(concat!(env!("OUT_DIR"), "/wasm_binary.rs"));

extern crate alloc;

pub mod apis;
pub mod configs;
pub mod genesis;
pub mod signature;

use alloc::vec::Vec;
use sp_runtime::{
    generic, impl_opaque_keys,
    traits::{BlakeTwo256, IdentifyAccount, Verify},
    MultiAddress,
};
use sp_version::RuntimeVersion;

/// Opaque types for the node, which does not need to know the runtime's details.
pub mod opaque {
    use super::*;
    pub use sp_runtime::OpaqueExtrinsic as UncheckedExtrinsic;

    /// Header.
    pub type Header = generic::Header<BlockNumber, BlakeTwo256>;
    /// Block.
    pub type Block = generic::Block<Header, UncheckedExtrinsic>;
}

impl_opaque_keys! {
    pub struct SessionKeys {
        pub aura: Aura,
    }
}

#[sp_version::runtime_version]
pub const VERSION: RuntimeVersion = RuntimeVersion {
    spec_name: alloc::borrow::Cow::Borrowed("murimaru"),
    impl_name: alloc::borrow::Cow::Borrowed("murimaru"),
    authoring_version: 1,
    spec_version: 15,
    impl_version: 1,
    apis: apis::RUNTIME_API_VERSIONS,
    transaction_version: 7,
    system_version: 1,
};

/// Block time: 6 seconds.
pub const SLOT_DURATION: u64 = 6_000;
/// Existential deposit: 100 val.
pub const EXISTENTIAL_DEPOSIT: Balance = 100;

/// Transaction signature: Ed25519 and ML-DSA-44 together.
pub type Signature = signature::HybridSignature;
/// Account.
pub type AccountId = <<Signature as Verify>::Signer as IdentifyAccount>::AccountId;
/// Amount in vals (1 MRMR = 100,000,000 val).
pub type Balance = u128;
/// Transaction counter of an account.
pub type Nonce = u32;
/// Hash.
pub type Hash = sp_core::H256;
/// Block number.
pub type BlockNumber = u32;
/// Address of an account in transactions.
pub type Address = MultiAddress<AccountId, ()>;
/// Header.
pub type Header = generic::Header<BlockNumber, BlakeTwo256>;
/// Block.
pub type Block = generic::Block<Header, UncheckedExtrinsic>;

/// Checks that come with every transaction.
pub type TxExtension = (
    frame_system::AuthorizeCall<Runtime>,
    frame_system::CheckNonZeroSender<Runtime>,
    frame_system::CheckSpecVersion<Runtime>,
    frame_system::CheckTxVersion<Runtime>,
    frame_system::CheckGenesis<Runtime>,
    frame_system::CheckEra<Runtime>,
    frame_system::CheckNonce<Runtime>,
    frame_system::CheckWeight<Runtime>,
    pallet_transaction_payment::ChargeTransactionPayment<Runtime>,
    frame_metadata_hash_extension::CheckMetadataHash<Runtime>,
    frame_system::WeightReclaim<Runtime>,
);

/// Transaction.
pub type UncheckedExtrinsic = generic::UncheckedExtrinsic<Address, RuntimeCall, Signature, TxExtension>;

// To send the votes and double-signing proofs unsigned, since they already carry their own signatures.
impl<C> frame_system::offchain::CreateTransactionBase<C> for Runtime
where
    RuntimeCall: From<C>,
{
    type Extrinsic = UncheckedExtrinsic;
    type RuntimeCall = RuntimeCall;
}
impl<C> frame_system::offchain::CreateBare<C> for Runtime
where
    RuntimeCall: From<C>,
{
    fn create_bare(call: RuntimeCall) -> UncheckedExtrinsic {
        UncheckedExtrinsic::new_bare(call)
    }
}

/// Block execution.
pub type Executive = frame_executive::Executive<
    Runtime,
    Block,
    frame_system::ChainContext<Runtime>,
    Runtime,
    AllPalletsWithSystem,
>;

#[frame_support::runtime]
mod runtime {
    #[runtime::runtime]
    #[runtime::derive(
        RuntimeCall,
        RuntimeEvent,
        RuntimeError,
        RuntimeOrigin,
        RuntimeFreezeReason,
        RuntimeHoldReason,
        RuntimeSlashReason,
        RuntimeLockId,
        RuntimeTask,
        RuntimeViewFunction
    )]
    pub struct Runtime;

    #[runtime::pallet_index(0)]
    pub type System = frame_system;
    #[runtime::pallet_index(1)]
    pub type Timestamp = pallet_timestamp;
    #[runtime::pallet_index(2)]
    pub type Aura = pallet_aura;
    #[runtime::pallet_index(4)]
    pub type Balances = pallet_balances;
    #[runtime::pallet_index(5)]
    pub type TransactionPayment = pallet_transaction_payment;
    #[runtime::pallet_index(6)]
    pub type Sudo = pallet_sudo;
    // Before the Murimaru pallets: their genesis already reads the protocol parameters, which depend on
    // the kind of network (and on the Sudo key, which is built above).
    #[runtime::pallet_index(17)]
    pub type Network = pallet_mr_network;

    #[runtime::pallet_index(10)]
    pub type Relays = pallet_mr_relays;
    #[runtime::pallet_index(11)]
    pub type Bandwidth = pallet_mr_bandwidth;
    #[runtime::pallet_index(12)]
    pub type Names = pallet_mr_names;
    // After Aura and Bandwidth: it uses the block's turn and the committee just elected. Before
    // Finality, which notes which set votes on each checkpoint.
    #[runtime::pallet_index(13)]
    pub type Producers = pallet_mr_committee;

    #[runtime::pallet_index(14)]
    pub type Himemaru = pallet_mr_himemaru;

    #[runtime::pallet_index(15)]
    pub type Finality = pallet_mr_finality;

    #[runtime::pallet_index(16)]
    pub type Beacon = pallet_mr_beacon;
}
