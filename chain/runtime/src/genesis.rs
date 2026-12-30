//! Genesis configurations: development presets and the rounds of a public test network.
//!
//! No extra money is handed out: everything comes from what the launch allocation unlocks at genesis
//! (214,000 MRMR, which Alice receives in development and the administrator on a test network).
//!
//! The development accounts sign with Ed25519 and ML-DSA-44, like all of them (`mr_account::dev`), and the
//! bootstrap authorities produce and vote with ML-DSA-44 block keys (`mr_block_key::dev`): the node
//! started with `--alice` has Alice's.

use alloc::{vec, vec::Vec};
use frame_support::build_struct_json_patch;
use serde_json::Value;
use sp_genesis_builder::{PresetId, DEV_RUNTIME_PRESET, LOCAL_TESTNET_RUNTIME_PRESET};
use mr_account::dev;
use mr_block_key::dev_aura;

use crate::{
    AccountId, AuraConfig, Bandwidth, BandwidthConfig, FinalityConfig, Himemaru, Names, NetworkConfig,
    ProducersConfig, Relays, RuntimeGenesisConfig, SudoConfig,
};

/// A bootstrap authority: name of its block key and the account that measures until there is a committee.
type Authority = (&'static str, [u8; 32]);

fn genesis(authorities: &[Authority]) -> Value {
    build_struct_json_patch!(RuntimeGenesisConfig {
        aura: AuraConfig { authorities: authorities.iter().map(|(n, _)| dev_aura(n)).collect::<Vec<_>>() },
        producers: ProducersConfig { authorities: authorities.iter().map(|(n, _)| dev_aura(n)).collect::<Vec<_>>() },
        finality: FinalityConfig { voters: authorities.iter().map(|(n, _)| dev_aura(n)).collect::<Vec<_>>() },
        sudo: SudoConfig { key: Some(dev::ALICE.into()) },
        network: NetworkConfig { network: pallet_mr_network::Kind::Dev },
        bandwidth: BandwidthConfig {
            pots: vec![Relays::pot(), Bandwidth::pot(), Names::pot(), Himemaru::pot()],
            // They measure until there is a committee.
            auditors: authorities.iter().map(|(_, account)| AccountId::from(*account)).collect::<Vec<_>>(),
        },
    })
}

/// Genesis of one round of a public test network (DECISIONS B102). The node builds it from its template:
/// one authority produces, votes and measures until there is a committee, and the administrator (Sudo) holds
/// the launch allocation that feeds the faucet.
pub fn test_round(
    authority: mr_block_key::aura::AuraId,
    auditor: AccountId,
    admin: AccountId,
    round: u32,
    ends_at: u64,
) -> Value {
    build_struct_json_patch!(RuntimeGenesisConfig {
        aura: AuraConfig { authorities: vec![authority.clone()] },
        producers: ProducersConfig { authorities: vec![authority.clone()] },
        finality: FinalityConfig { voters: vec![authority] },
        sudo: SudoConfig { key: Some(admin) },
        network: NetworkConfig { network: pallet_mr_network::Kind::Test, round: round, ends_at: Some(ends_at) },
        bandwidth: BandwidthConfig {
            pots: vec![Relays::pot(), Bandwidth::pot(), Names::pot(), Himemaru::pot()],
            auditors: vec![auditor],
        },
    })
}

/// Preset configuration in JSON.
pub fn get_preset(id: &PresetId) -> Option<Vec<u8>> {
    let alice = ("Alice", dev::ALICE);
    let bob = ("Bob", dev::BOB);
    let patch = match id.as_ref() {
        DEV_RUNTIME_PRESET => genesis(&[alice]),
        LOCAL_TESTNET_RUNTIME_PRESET => genesis(&[alice, bob]),
        _ => return None,
    };
    serde_json::to_vec(&patch).ok()
}

/// Available configurations.
pub fn preset_names() -> Vec<PresetId> {
    vec![PresetId::from(DEV_RUNTIME_PRESET), PresetId::from(LOCAL_TESTNET_RUNTIME_PRESET)]
}
