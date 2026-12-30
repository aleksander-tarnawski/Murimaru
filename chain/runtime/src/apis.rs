//! Runtime API the node queries (from Substrate's official template, in the public domain).

use alloc::vec::Vec;
use frame_support::{
	genesis_builder_helper::{build_state, get_preset},
	weights::Weight,
};
use sp_api::impl_runtime_apis;
use sp_core::{crypto::KeyTypeId, OpaqueMetadata};
use sp_runtime::{
	traits::Block as BlockT,
	transaction_validity::{TransactionSource, TransactionValidity},
	ApplyExtrinsicResult,
};
use sp_session::OpaqueGeneratedSessionKeys;
use sp_version::RuntimeVersion;

// Local module imports
use super::{
	AccountId, Aura, Balance, Block, BlockNumber, Executive, Finality, Hash, InherentDataExt, Nonce, Runtime,
	RuntimeCall, RuntimeGenesisConfig, SessionKeys, System, TransactionPayment, VERSION,
};

/// An active relay, ready to build circuits through it.
#[derive(Clone, Debug, PartialEq, Eq, codec::Encode, codec::Decode, scale_info::TypeInfo)]
pub struct RelayInfo {
	/// Identifier.
	pub relay: [u8; 32],
	/// Ed25519 key, from which its `PeerId` comes.
	pub ed25519: [u8; 32],
	/// Network address (binary multiaddr).
	pub addr: Vec<u8>,
	/// Epoch of the onion keys.
	pub key_epoch: u32,
	/// Onion keys: X25519 ‖ ML-KEM-768.
	pub onion: Vec<u8>,
}

/// Who produces the blocks: relay (`None` for a bootstrap authority) and weight.
pub type ProducerList = Vec<(Option<[u8; 32]>, u64)>;

/// Audit of the current epoch, in block numbers.
#[derive(Clone, Debug, PartialEq, Eq, codec::Encode, codec::Decode, scale_info::TypeInfo)]
pub struct AuditInfo {
	/// Epoch.
	pub epoch: u64,
	/// First block.
	pub start: u64,
	/// First block in which readings open and commitments are no longer accepted.
	pub opens: u64,
	/// First block of the next epoch.
	pub end: u64,
	/// Auditors: relay, if it is one, and the account that signs (`None` if it withdrew).
	pub auditors: Vec<(Option<[u8; 32]>, Option<AccountId>)>,
}

/// Most relays examined per query.
pub const RELAYS_PAGE: u32 = 256;

sp_api::decl_runtime_apis! {
	/// What the private network needs from the chain.
	pub trait MurimaruApi {
		/// Current epoch and blocks per epoch.
		fn epoch() -> (u64, u64);
		/// Active relays with a published contact, in pages: examines at most `limit` relays after
		/// `after` and returns where to continue, or `None` if none are left.
		fn relays(after: Option<[u8; 32]>, limit: u32) -> (Vec<RelayInfo>, Option<[u8; 32]>);
		/// Address (35 bytes) a current name points to.
		fn resolve(label: Vec<u8>, extension: pallet_mr_names::Ext) -> Option<Vec<u8>>;
		/// Current session, who produces in it and who in the next one.
		fn producers() -> (u32, ProducerList, ProducerList);
		/// Current audit; `None` while the previous epoch closes.
		fn audit() -> Option<AuditInfo>;
	}
}

impl_runtime_apis! {
	impl self::MurimaruApi<Block> for Runtime {
		fn epoch() -> (u64, u64) {
			(super::Relays::epoch(), <crate::configs::Protocol as frame_support::traits::Get<mr_chain::Params>>::get().epoch_blocks)
		}

		fn relays(after: Option<[u8; 32]>, limit: u32) -> (Vec<RelayInfo>, Option<[u8; 32]>) {
			use pallet_mr_relays::{Contacts, PeerKey};
			let limit = limit.clamp(1, RELAYS_PAGE) as usize;
			let from = after.map(Contacts::<Runtime>::hashed_key_for).unwrap_or_default();
			let mut found = Vec::new();
			let (mut seen, mut last) = (0, None);
			let page = if after.is_some() { Contacts::<Runtime>::iter_from(from) } else { Contacts::<Runtime>::iter() };
			for (relay, c) in page.take(limit) {
				(seen, last) = (seen + 1, Some(relay));
				let Some(ed25519) = PeerKey::<Runtime>::get(relay) else { continue };
				if super::Relays::is_active(&relay) {
					found.push(RelayInfo {
						relay,
						ed25519,
						addr: c.addr.into_inner(),
						key_epoch: c.key_epoch,
						onion: c.onion.into_inner(),
					});
				}
			}
			(found, last.filter(|_| seen == limit))
		}

		fn resolve(label: Vec<u8>, extension: pallet_mr_names::Ext) -> Option<Vec<u8>> {
			let label = core::str::from_utf8(&label).ok()?;
			super::Names::resolve(label, extension).map(|a| a.as_bytes().to_vec())
		}

		fn producers() -> (u32, ProducerList, ProducerList) {
			use pallet_mr_committee::{Current, Queued, Session};
			let list = super::Producers::summary;
			(Session::<Runtime>::get(), list(Current::<Runtime>::get()), list(Queued::<Runtime>::get()))
		}

		fn audit() -> Option<AuditInfo> {
			let (epoch, _) = super::Bandwidth::audit_window()?;
			let p = <crate::configs::Protocol as frame_support::traits::Get<mr_chain::Params>>::get();
			let start = epoch * p.epoch_blocks;
			Some(AuditInfo {
				epoch,
				start,
				opens: start + mr_chain::audit::commit_blocks(&p),
				end: start + p.epoch_blocks,
				auditors: super::Bandwidth::auditor_accounts(),
			})
		}
	}

	impl sp_api::Core<Block> for Runtime {
		fn version() -> RuntimeVersion {
			VERSION
		}

		fn execute_block(block: <Block as BlockT>::LazyBlock) {
			Executive::execute_block(block);
		}

		fn initialize_block(header: &<Block as BlockT>::Header) -> sp_runtime::ExtrinsicInclusionMode {
			Executive::initialize_block(header)
		}
	}

	impl sp_api::Metadata<Block> for Runtime {
		fn metadata() -> OpaqueMetadata {
			OpaqueMetadata::new(Runtime::metadata().into())
		}

		fn metadata_at_version(version: u32) -> Option<OpaqueMetadata> {
			Runtime::metadata_at_version(version)
		}

		fn metadata_versions() -> Vec<u32> {
			Runtime::metadata_versions()
		}
	}

	impl frame_support::view_functions::runtime_api::RuntimeViewFunction<Block> for Runtime {
		fn execute_view_function(id: frame_support::view_functions::ViewFunctionId, input: Vec<u8>) -> Result<Vec<u8>, frame_support::view_functions::ViewFunctionDispatchError> {
			Runtime::execute_view_function(id, input)
		}
	}

	impl sp_block_builder::BlockBuilder<Block> for Runtime {
		fn apply_extrinsic(extrinsic: <Block as BlockT>::Extrinsic) -> ApplyExtrinsicResult {
			Executive::apply_extrinsic(extrinsic)
		}

		fn finalize_block() -> <Block as BlockT>::Header {
			Executive::finalize_block()
		}

		fn inherent_extrinsics(data: sp_inherents::InherentData) -> Vec<<Block as BlockT>::Extrinsic> {
			data.create_extrinsics()
		}

		fn check_inherents(
			block: <Block as BlockT>::LazyBlock,
			data: sp_inherents::InherentData,
		) -> sp_inherents::CheckInherentsResult {
			data.check_extrinsics(&block)
		}
	}

	impl sp_transaction_pool::runtime_api::TaggedTransactionQueue<Block> for Runtime {
		fn validate_transaction(
			source: TransactionSource,
			tx: <Block as BlockT>::Extrinsic,
			block_hash: <Block as BlockT>::Hash,
		) -> TransactionValidity {
			Executive::validate_transaction(source, tx, block_hash)
		}
	}

	impl sp_offchain::OffchainWorkerApi<Block> for Runtime {
		fn offchain_worker(header: &<Block as BlockT>::Header) {
			Executive::offchain_worker(header)
		}
	}

	impl sp_consensus_aura::AuraApi<Block, mr_block_key::aura::AuraId> for Runtime {
		fn slot_duration() -> sp_consensus_aura::SlotDuration {
			sp_consensus_aura::SlotDuration::from_millis(Aura::slot_duration())
		}

		fn authorities() -> Vec<mr_block_key::aura::AuraId> {
			pallet_aura::Authorities::<Runtime>::get().into_inner()
		}
	}

	impl pallet_mr_beacon::BeaconApi<Block> for Runtime {
		fn duty(key: [u8; 32]) -> pallet_mr_beacon::Duty {
			pallet_mr_beacon::Pallet::<Runtime>::duty(key)
		}
	}

	impl pallet_mr_finality::FinalityApi<Block, BlockNumber, Hash> for Runtime {
		fn finalized() -> pallet_mr_finality::Checkpoint<BlockNumber, Hash> {
			pallet_mr_finality::Finalized::<Runtime>::get()
		}

		fn next_vote() -> Option<(u32, pallet_mr_finality::Checkpoint<BlockNumber, Hash>, pallet_mr_finality::Checkpoint<BlockNumber, Hash>)> {
			Finality::next_vote()
		}

		fn voters(set: u32) -> Vec<mr_block_key::aura::AuraId> {
			pallet_mr_finality::Voters::<Runtime>::get(set).map(|v| v.into_inner()).unwrap_or_default()
		}
	}

	impl sp_session::SessionKeys<Block> for Runtime {
		fn generate_session_keys(owner: Vec<u8>, seed: Option<Vec<u8>>) -> OpaqueGeneratedSessionKeys {
			SessionKeys::generate(&owner, seed).into()
		}

		fn decode_session_keys(
			encoded: Vec<u8>,
		) -> Option<Vec<(Vec<u8>, KeyTypeId)>> {
			SessionKeys::decode_into_raw_public_keys(&encoded)
		}
	}

	impl frame_system_rpc_runtime_api::AccountNonceApi<Block, AccountId, Nonce> for Runtime {
		fn account_nonce(account: AccountId) -> Nonce {
			System::account_nonce(account)
		}
	}

	impl pallet_transaction_payment_rpc_runtime_api::TransactionPaymentApi<Block, Balance> for Runtime {
		fn query_info(
			uxt: <Block as BlockT>::Extrinsic,
			len: u32,
		) -> pallet_transaction_payment_rpc_runtime_api::RuntimeDispatchInfo<Balance> {
			TransactionPayment::query_info(uxt, len)
		}
		fn query_fee_details(
			uxt: <Block as BlockT>::Extrinsic,
			len: u32,
		) -> pallet_transaction_payment::FeeDetails<Balance> {
			TransactionPayment::query_fee_details(uxt, len)
		}
		fn query_weight_to_fee(weight: Weight) -> Balance {
			TransactionPayment::weight_to_fee(weight)
		}
		fn query_length_to_fee(length: u32) -> Balance {
			TransactionPayment::length_to_fee(length)
		}
	}

	impl pallet_transaction_payment_rpc_runtime_api::TransactionPaymentCallApi<Block, Balance, RuntimeCall>
		for Runtime
	{
		fn query_call_info(
			call: RuntimeCall,
			len: u32,
		) -> pallet_transaction_payment::RuntimeDispatchInfo<Balance> {
			TransactionPayment::query_call_info(call, len)
		}
		fn query_call_fee_details(
			call: RuntimeCall,
			len: u32,
		) -> pallet_transaction_payment::FeeDetails<Balance> {
			TransactionPayment::query_call_fee_details(call, len)
		}
		fn query_weight_to_fee(weight: Weight) -> Balance {
			TransactionPayment::weight_to_fee(weight)
		}
		fn query_length_to_fee(length: u32) -> Balance {
			TransactionPayment::length_to_fee(length)
		}
	}

	impl sp_genesis_builder::GenesisBuilder<Block> for Runtime {
		fn build_state(config: Vec<u8>) -> sp_genesis_builder::Result {
			build_state::<RuntimeGenesisConfig>(config)
		}

		fn get_preset(id: &Option<sp_genesis_builder::PresetId>) -> Option<Vec<u8>> {
			get_preset::<RuntimeGenesisConfig>(id, crate::genesis::get_preset)
		}

		fn preset_names() -> Vec<sp_genesis_builder::PresetId> {
			crate::genesis::preset_names()
		}
	}
}
