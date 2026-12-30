//! Development networks.

use murimaru_runtime::WASM_BINARY;
use sc_service::{ChainType, Properties};

/// Chain specification.
pub type ChainSpec = sc_service::GenericChainSpec;

fn spec(name: &str, id: &str, kind: ChainType, preset: &str) -> Result<ChainSpec, String> {
	let wasm = WASM_BINARY.ok_or("the runtime was built without wasm (SKIP_WASM_BUILD)")?;
	let mut properties = Properties::new();
	// "t" for test: this coin is worth nothing
	properties.insert("tokenSymbol".into(), "tMRMR".into());
	properties.insert("tokenDecimals".into(), 8.into());
	properties.insert("ss58Format".into(), 214.into());
	Ok(ChainSpec::builder(wasm, None)
		.with_name(name)
		.with_id(id)
		.with_protocol_id("mrmr")
		.with_chain_type(kind)
		.with_properties(properties)
		.with_genesis_config_preset_name(preset)
		.build())
}

/// A single node (`--dev`): Alice produces.
pub fn development_chain_spec() -> Result<ChainSpec, String> {
	spec("Murimaru Development", "murimaru_dev", ChainType::Development, sp_genesis_builder::DEV_RUNTIME_PRESET)
}

/// Two nodes on the same machine: Alice and Bob.
pub fn local_chain_spec() -> Result<ChainSpec, String> {
	spec("Murimaru Local", "murimaru_local", ChainType::Local, sp_genesis_builder::LOCAL_TESTNET_RUNTIME_PRESET)
}
