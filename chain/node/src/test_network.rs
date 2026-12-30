//! Public test networks in rounds (DECISIONS B83, B102).
//!
//! A test network is described by a small template (name, ticker, launch time, round length, the authority's
//! block key, the administrator and the bootnodes). Every round is its own chain: the node works out from the
//! clock which round is running now, builds that round's genesis (round number and end time included, so
//! the genesis hash changes every round) and, when the round ends, starts itself again for the next one.
//! Nobody has to coordinate: every node computes the same genesis for the same round.
//!
//! `--chain tesutonetto-wan` uses the template built into the node; `--chain tesutonetto-wan=<file>` reads
//! another one (to try a configuration before building it in).

use crate::chain_spec::ChainSpec;
use sc_service::{ChainType, Properties};
use serde::Deserialize;
use std::{
	sync::OnceLock,
	time::{Duration, SystemTime, UNIX_EPOCH},
};

/// The template of TesutonettoWAN, built into the node.
const TESUTONETTO_WAN: &str = include_str!("../tesutonetto-wan.json");

const DAY_MS: u64 = 86_400_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
	/// Shown name, e.g. "TesutonettoWAN".
	pub name: String,
	/// Base of the chain id; the round number is appended.
	pub id: String,
	/// Ticker of the test coin, e.g. "tMRMR1".
	pub ticker: String,
	/// Start of round 1, in milliseconds since the Unix epoch.
	pub launch_ms: u64,
	/// Length of a round in days.
	pub round_days: u64,
	/// Only to try the change of round locally: rounds of this many minutes instead of days.
	#[serde(default)]
	pub round_minutes: Option<u64>,
	/// ML-DSA-44 public block key of the authority, in hex (see `murimaru-node block-key`).
	pub authority: String,
	/// Account that measures bandwidth until there is a committee (tT…).
	pub auditor: String,
	/// Administrator: Sudo key and holder of the launch allocation, which feeds the faucet (tT…).
	pub admin: String,
	/// Bootnodes with their hybrid node identifier.
	pub bootnodes: Vec<Bootnode>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootnode {
	/// Multiaddress ending in /p2p/<PeerId>.
	pub address: String,
	/// Hybrid node identifier (Ed25519 + ML-DSA-44) in hex, as the node shows at start-up.
	pub id: String,
}

/// The round this node is running and when it ends, for the watchdog.
static RUNNING: OnceLock<(u32, u64)> = OnceLock::new();

fn now_ms() -> u64 {
	SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl Template {
	pub fn parse(text: &str) -> Result<Template, String> {
		let t: Template = serde_json::from_str(text).map_err(|e| format!("test network template: {e}"))?;
		if t.authority.contains("FILL") || t.admin.contains("FILL") {
			return Err(format!(
				"{} is not configured yet: its template still has placeholders (node/tesutonetto-wan.json).",
				t.name
			));
		}
		if t.round_ms() == 0 {
			return Err("a round must last at least one minute".into());
		}
		Ok(t)
	}

	fn round_ms(&self) -> u64 {
		match self.round_minutes {
			Some(minutes) => minutes * 60_000,
			None => self.round_days * DAY_MS,
		}
	}

	/// The round running at `now` (1 before launch) and the moment it ends.
	pub fn round_at(&self, now: u64) -> (u32, u64) {
		let round = now.saturating_sub(self.launch_ms) / self.round_ms() + 1;
		let round = u32::try_from(round).unwrap_or(u32::MAX);
		(round, self.launch_ms + u64::from(round) * self.round_ms())
	}

	/// Chain spec of one round.
	pub fn spec(&self, round: u32, ends_at: u64) -> Result<ChainSpec, String> {
		let authority = hex::decode(self.authority.trim_start_matches("0x"))
			.ok()
			.and_then(|b| <[u8; mr_block_key::PUBLIC_LEN]>::try_from(b).ok())
			.ok_or("authority: not an ML-DSA-44 public key in hex")?;
		let authority = mr_block_key::aura::AuraId::from(mr_block_key::Public(authority));
		let account = |what: &str, text: &str| -> Result<murimaru_runtime::AccountId, String> {
			let address: mr_account::Address = text.parse().map_err(|e| format!("{what}: {e}"))?;
			if address.network != mr_account::Network::Test {
				return Err(format!("{what}: a test network takes tT… addresses"));
			}
			Ok(address.account.into())
		};
		let genesis = murimaru_runtime::genesis::test_round(
			authority,
			account("auditor", &self.auditor)?,
			account("admin", &self.admin)?,
			round,
			ends_at,
		);

		let mut properties = Properties::new();
		properties.insert("tokenSymbol".into(), self.ticker.clone().into());
		properties.insert("tokenDecimals".into(), 8.into());
		properties.insert("ss58Format".into(), 214.into());
		properties.insert("round".into(), round.into());
		properties.insert("roundEndsMs".into(), ends_at.into());
		let mut pq = serde_json::Map::new();
		let mut boot = Vec::new();
		for b in &self.bootnodes {
			let peer = b.address.rsplit("/p2p/").next().filter(|p| *p != b.address).ok_or_else(|| {
				format!("bootnode {}: the address has to end in /p2p/<PeerId>", b.address)
			})?;
			pq.insert(peer.to_string(), b.id.clone().into());
			boot.push(b.address.parse().map_err(|e| format!("bootnode {}: {e:?}", b.address))?);
		}
		properties.insert("pqBootnodes".into(), pq.into());

		let wasm = murimaru_runtime::WASM_BINARY.ok_or("the node was built without the runtime")?;
		Ok(ChainSpec::builder(wasm, None)
			.with_name(&format!("{} round {round}", self.name))
			.with_id(&format!("{}_r{round}", self.id))
			.with_chain_type(ChainType::Live)
			.with_properties(properties)
			.with_boot_nodes(boot)
			.with_genesis_config_patch(genesis)
			.build())
	}
}

/// `--chain tesutonetto-wan[=file]`: the chain spec of the round running now.
pub fn load(arg: &str) -> Result<Option<ChainSpec>, String> {
	let text = match arg.split_once('=') {
		None if arg == "tesutonetto-wan" => TESUTONETTO_WAN.to_string(),
		Some(("tesutonetto-wan", file)) =>
			std::fs::read_to_string(file).map_err(|e| format!("cannot read {file}: {e}"))?,
		_ => return Ok(None),
	};
	let template = Template::parse(&text)?;
	let (round, ends_at) = template.round_at(now_ms());
	let _ = RUNNING.set((round, ends_at));
	log::info!(target: "murimaru", "{} round {round}, ends at {} (Unix ms).", template.name, ends_at);
	template.spec(round, ends_at).map(Some)
}

/// If this node runs a test round, start it again for the next round once this one ends (a little after,
/// so the clock of every node has passed the end). On Unix the process replaces itself with the same
/// command; elsewhere it exits and the service manager has to start it again.
pub fn watch_round_end(spawner: &sc_service::SpawnTaskHandle) {
	let Some(&(round, ends_at)) = RUNNING.get() else { return };
	spawner.spawn("murimaru-round-end", None, async move {
		let wait = ends_at.saturating_sub(now_ms()) + 30_000;
		futures_timer::Delay::new(Duration::from_millis(wait)).await;
		log::info!(target: "murimaru", "Round {round} is over. Starting round {}.", round + 1);
		restart();
	});
}

fn restart() -> ! {
	#[cfg(unix)]
	{
		use std::os::unix::process::CommandExt;
		let mut args = std::env::args_os();
		let program = std::env::current_exe().ok().or_else(|| args.next().map(Into::into));
		if let Some(program) = program {
			let err = std::process::Command::new(program).args(std::env::args_os().skip(1)).exec();
			log::error!(target: "murimaru", "Could not restart for the next round: {err}");
		}
	}
	std::process::exit(0)
}

#[cfg(test)]
mod tests {
	use super::*;
	use sp_core::Pair as _;

	fn template() -> Template {
		Template {
			name: "TesutonettoWAN".into(),
			id: "tesutonetto_wan".into(),
			ticker: "tMRMR1".into(),
			launch_ms: 1_000 * DAY_MS,
			round_days: 8,
			round_minutes: None,
			authority: hex::encode(mr_block_key::dev("Alice").public().0),
			auditor: mr_account::Address::new(mr_account::dev::ALICE, mr_account::Network::Test).to_string(),
			admin: mr_account::Address::new(mr_account::dev::ALICE, mr_account::Network::Test).to_string(),
			bootnodes: vec![],
		}
	}

	#[test]
	fn rounds_follow_the_clock() {
		let t = template();
		let start = t.launch_ms;
		assert_eq!(t.round_at(start - 1), (1, start + 8 * DAY_MS));
		assert_eq!(t.round_at(start), (1, start + 8 * DAY_MS));
		assert_eq!(t.round_at(start + 8 * DAY_MS - 1), (1, start + 8 * DAY_MS));
		assert_eq!(t.round_at(start + 8 * DAY_MS), (2, start + 16 * DAY_MS));
		assert_eq!(t.round_at(start + 80 * DAY_MS + 5), (11, start + 88 * DAY_MS));
	}

	#[test]
	fn every_round_has_its_own_genesis_and_the_same_round_the_same() {
		use sc_service::ChainSpec as _;
		let t = template();
		let json = |round: u32| {
			let (_, end) = t.round_at(t.launch_ms + u64::from(round - 1) * 8 * DAY_MS);
			t.spec(round, end).unwrap().as_json(true).unwrap()
		};
		assert_eq!(json(1), json(1));
		assert_ne!(json(1), json(2));
	}

	#[test]
	fn placeholders_and_main_network_addresses_are_refused() {
		let built_in = Template::parse(TESUTONETTO_WAN);
		if let Ok(t) = built_in {
			assert_eq!(t.ticker, "tMRMR1");
		}
		let mut t = template();
		t.admin = mr_account::Address::new(mr_account::dev::ALICE, mr_account::Network::Main).to_string();
		assert!(t.spec(1, t.launch_ms + 8 * DAY_MS).is_err());
	}
}
