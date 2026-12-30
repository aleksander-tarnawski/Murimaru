//! Configuration of the pallets.

use frame_support::{
    derive_impl,
    dispatch::DispatchClass,
    parameter_types,
    traits::{ConstBool, ConstU128, fungible::{Balanced, Credit}, ConstU32, ConstU64, ConstU8, ConstU16, Get, OnUnbalanced},
    weights::{
        constants::{ParityDbWeight, WEIGHT_REF_TIME_PER_MICROS, WEIGHT_REF_TIME_PER_SECOND},
        Weight, WeightToFee,
    },
    PalletId,
};
use frame_system::{
    limits::{BlockLength, BlockWeights},
    EnsureRoot,
};
use mr_chain::Params;
use pallet_transaction_payment::{ConstFeeMultiplier, FungibleAdapter, Multiplier};
use sp_runtime::{traits::One, Perbill};
use sp_version::RuntimeVersion;

use super::*;

const NORMAL_DISPATCH_RATIO: Perbill = Perbill::from_percent(75);
/// Verifying a transaction's hybrid signature inside the runtime: measured at 585 µs (DECISIONS B79).
pub const SIGNATURE_WEIGHT: Weight = Weight::from_parts(600 * WEIGHT_REF_TIME_PER_MICROS, 0);

parameter_types! {
    pub const BlockHashCount: BlockNumber = 2400;
    pub const Version: RuntimeVersion = VERSION;
    /// 2 seconds of computation for every 6-second block. Each transaction also pays for verifying its signature.
    pub RuntimeBlockWeights: BlockWeights = {
        let block = Weight::from_parts(2u64 * WEIGHT_REF_TIME_PER_SECOND, u64::MAX);
        let normal = NORMAL_DISPATCH_RATIO * block;
        BlockWeights::builder()
            .for_class(DispatchClass::all(), |w| {
                w.base_extrinsic = frame_support::weights::constants::ExtrinsicBaseWeight::get() + SIGNATURE_WEIGHT;
            })
            .for_class(DispatchClass::Normal, |w| w.max_total = normal.into())
            .for_class(DispatchClass::Operational, |w| {
                w.max_total = block.into();
                w.reserved = (block - normal).into();
            })
            .avg_block_initialization(Perbill::from_percent(10))
            .build_or_panic()
    };
    pub RuntimeBlockLength: BlockLength = BlockLength::builder()
        .max_length(5 * 1024 * 1024)
        .modify_max_length_for_class(DispatchClass::Normal, |m| *m = NORMAL_DISPATCH_RATIO * *m)
        .build();
}

#[derive_impl(frame_system::config_preludes::SolochainDefaultConfig)]
impl frame_system::Config for Runtime {
    type Block = Block;
    type BlockWeights = RuntimeBlockWeights;
    type BlockLength = RuntimeBlockLength;
    type AccountId = AccountId;
    type Nonce = Nonce;
    type Hash = Hash;
    type BlockHashCount = BlockHashCount;
    type DbWeight = ParityDbWeight;
    type Version = Version;
    type AccountData = pallet_balances::AccountData<Balance>;
    /// Murimaru's network prefix in the SS58 registry (polkadot.js). Murimaru's own addresses are T/tT.
    type SS58Prefix = ConstU16<214>;
    type MaxConsumers = ConstU32<16>;
    type ExtensionsWeightInfo = ExtensionsWeight;
}

/// Weights of the transaction extensions: Substrate's defaults, except decoding.
///
/// Substrate charges 124.5 ns per transaction byte, a generic figure that with large records (a Himemaru
/// payment is 100 KB) weighs more than the real computation. Copying and hashing a byte inside the runtime
/// costs a few ns: 30 are charged, with margin. Provisional until the benchmarks.
pub struct ExtensionsWeight;
type SubstrateExtensions = <frame_system::config_preludes::SolochainDefaultConfig as frame_system::DefaultConfig>::ExtensionsWeightInfo;
impl frame_system::ExtensionsWeightInfo for ExtensionsWeight {
    fn check_genesis() -> Weight { SubstrateExtensions::check_genesis() }
    fn check_mortality_mortal_transaction() -> Weight { SubstrateExtensions::check_mortality_mortal_transaction() }
    fn check_mortality_immortal_transaction() -> Weight { SubstrateExtensions::check_mortality_immortal_transaction() }
    fn check_non_zero_sender() -> Weight { SubstrateExtensions::check_non_zero_sender() }
    fn check_nonce() -> Weight { SubstrateExtensions::check_nonce() }
    fn check_spec_version() -> Weight { SubstrateExtensions::check_spec_version() }
    fn check_tx_version() -> Weight { SubstrateExtensions::check_tx_version() }
    fn check_weight() -> Weight { SubstrateExtensions::check_weight() }
    fn weight_reclaim() -> Weight { SubstrateExtensions::weight_reclaim() }
    fn decode_extrinsic(len: u32) -> Weight { Weight::from_parts(30_000, 0).saturating_mul(len.into()) }
}

/// Producers that fit, the same as in the committee.
type MaxAuthorities = ConstU32<{ pallet_mr_bandwidth::MAX_COMMITTEE }>;

impl pallet_aura::Config for Runtime {
    type AuthorityId = mr_block_key::aura::AuraId;
    type MaxAuthorities = MaxAuthorities;
    type DisabledValidators = ();
    type AllowMultipleBlocksPerSlot = ConstBool<false>;
    type SlotDuration = ConstU64<SLOT_DURATION>;
}

impl pallet_mr_beacon::Config for Runtime {}

/// Blocks between finality checkpoints: 5 minutes, or 30 seconds in development.
pub struct CheckpointBlocks;
impl Get<u32> for CheckpointBlocks {
    fn get() -> u32 {
        if Network::kind() == pallet_mr_network::Kind::Dev { 5 } else { 50 }
    }
}

/// Blocks per session: one hour, or one minute in development.
pub struct SessionBlocks;
impl Get<u32> for SessionBlocks {
    fn get() -> u32 {
        if Network::kind() == pallet_mr_network::Kind::Dev { 10 } else { 600 }
    }
}

impl pallet_mr_network::Config for Runtime {}

impl pallet_mr_finality::Config for Runtime {
    type Interval = CheckpointBlocks;
    type Offences = Producers;
}

impl pallet_mr_committee::Config for Runtime {
    type SessionKeys = SessionKeys;
    type SessionLength = SessionBlocks;
}

impl pallet_timestamp::Config for Runtime {
    type Moment = u64;
    type OnTimestampSet = Aura;
    type MinimumPeriod = ConstU64<{ SLOT_DURATION / 2 }>;
    type WeightInfo = ();
}

impl pallet_balances::Config for Runtime {
    type MaxLocks = ConstU32<50>;
    type MaxReserves = ();
    type ReserveIdentifier = [u8; 8];
    type Balance = Balance;
    type RuntimeEvent = RuntimeEvent;
    type DustRemoval = ();
    type ExistentialDeposit = ConstU128<EXISTENTIAL_DEPOSIT>;
    type AccountStore = System;
    type WeightInfo = pallet_balances::weights::SubstrateWeight<Runtime>;
    type RuntimeHoldReason = RuntimeHoldReason;
    type RuntimeFreezeReason = RuntimeFreezeReason;
    type DoneSlashHandler = ();
}

/// Fee for computation: a transfer costs about 0.0003 MRMR. Provisional.
pub struct ComputeFee;
impl WeightToFee for ComputeFee {
    type Balance = Balance;
    fn weight_to_fee(weight: &Weight) -> Balance {
        Balance::from(weight.ref_time() / 10_000)
    }
}

/// Fee for size: 10 val per byte. Provisional.
pub struct LengthFee;
impl WeightToFee for LengthFee {
    type Balance = Balance;
    fn weight_to_fee(length: &Weight) -> Balance {
        Balance::from(length.ref_time()) * 10
    }
}

parameter_types! {
    pub FeeMultiplier: Multiplier = Multiplier::one();
}

/// Fees go to the holder of the relay that produces the block. If a bootstrap authority produces it,
/// they are burned.
pub struct FeesToProducer;
impl OnUnbalanced<Credit<AccountId, Balances>> for FeesToProducer {
    fn on_nonzero_unbalanced(fees: Credit<AccountId, Balances>) {
        if let Some(owner) = Producers::author_account() {
            // If they cannot be credited, they are burned too.
            let _ = Balances::resolve(&owner, fees);
        }
    }
}

impl pallet_transaction_payment::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type OnChargeTransaction = FungibleAdapter<Balances, FeesToProducer>;
    type OperationalFeeMultiplier = ConstU8<5>;
    type WeightToFee = ComputeFee;
    type LengthToFee = LengthFee;
    type FeeMultiplierUpdate = ConstFeeMultiplier<FeeMultiplier>;
    type WeightInfo = pallet_transaction_payment::weights::SubstrateWeight<Runtime>;
}

impl pallet_sudo::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type RuntimeCall = RuntimeCall;
    type WeightInfo = pallet_sudo::weights::SubstrateWeight<Runtime>;
}

/// Protocol parameters, by kind of network (DECISIONS B102).
///
/// - Development: Alice receives the launch allocation and Bob the treasury; 50-block epochs (5 minutes)
///   and a committee from 4 relays, to see the whole cycle quickly.
/// - Test network: the administrator (the Sudo key) receives both, for the faucet; one-day epochs, a
///   committee from 5 relays (there are few volunteers) and a bond of 15 test coins.
/// - Main network: still the administrator until the treasury and launch accounts are decided.
pub struct Protocol;
impl Get<Params> for Protocol {
    fn get() -> Params {
        use pallet_mr_network::Kind;
        let admin = || pallet_sudo::Key::<Runtime>::get().map(|k| k.into()).unwrap_or([0; 32]);
        match Network::kind() {
            Kind::Dev => Params {
                epoch_blocks: 50,
                min_committee: 4,
                ..Params::mainnet(mr_account::dev::BOB, mr_account::dev::ALICE)
            },
            // A relay's bond fits in one faucet request (20 tMRMR1).
            Kind::Test => Params { min_committee: 5, min_bond: 15 * mr_chain::params::UNIT, ..Params::mainnet(admin(), admin()) },
            Kind::Main => Params::mainnet(admin(), admin()),
        }
    }
}

parameter_types! {
    pub const RelaysPot: PalletId = PalletId(*b"mr/relay");
    pub const BandwidthPot: PalletId = PalletId(*b"mr/bandw");
    pub const NamesPot: PalletId = PalletId(*b"mr/names");
    pub const HimemaruPot: PalletId = PalletId(*b"mr/himem");
}

impl pallet_mr_relays::Config for Runtime {
    type Currency = Balances;
    type Params = Protocol;
    type PalletId = RelaysPot;
    type SlashOrigin = EnsureRoot<AccountId>;
    type OnRemoved = (Bandwidth, Producers);
}

impl pallet_mr_bandwidth::Config for Runtime {
    type BandwidthPalletId = BandwidthPot;
    // The bootstrap authorities are not relays: their share of the emission stays unissued.
    type Author = pallet_mr_committee::AuthorRelay<Runtime>;
    // Purses are funded from Himemaru.
    type Private = Himemaru;
}

impl pallet_mr_names::Config for Runtime {
    type Currency = Balances;
    type Params = Protocol;
    type PalletId = NamesPot;
}

/// Holder of the relay that produces the block: gets the fees of the fundings, like the rest.
pub struct ProducerAccount;
impl Get<Option<AccountId>> for ProducerAccount {
    fn get() -> Option<AccountId> {
        Producers::author_account()
    }
}

impl pallet_mr_himemaru::Config for Runtime {
    type Currency = Balances;
    type PalletId = HimemaruPot;
    type PauseOrigin = EnsureRoot<AccountId>;
    // The same as a signed private payment costs (about 0.031 MRMR).
    type FundFee = ConstU128<3_100_000>;
    type FeeTo = ProducerAccount;
}
