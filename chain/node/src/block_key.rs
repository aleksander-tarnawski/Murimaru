//! `murimaru-node block-key`: create the ML-DSA-44 block key of an authority (DECISIONS B102).
//!
//! The key goes into the keystore folder the node will use (`--keystore-path`), and its public part is
//! printed: that is what the test network template takes as `authority`. On a test network in rounds every
//! round has its own chain folder, so the keystore must be a fixed folder given with `--keystore-path`.

use sp_core::Pair as _;
use sp_keystore::Keystore;
use std::path::PathBuf;

#[derive(Debug, clap::Parser)]
pub struct BlockKeyCmd {
	/// Keystore folder; the same one the node is started with (`--keystore-path`).
	#[arg(long)]
	pub keystore_path: PathBuf,

	/// Create a new key even if the folder already has one.
	#[arg(long)]
	pub new: bool,
}

impl BlockKeyCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let aura = sp_core::crypto::key_types::AURA;
		std::fs::create_dir_all(&self.keystore_path)?;
		let store = mr_block_key::keystore::MlDsaKeystore::new(
			sp_keystore::testing::MemoryKeystore::new(),
			Some(self.keystore_path.clone()),
		);
		let existing = store.keys(aura).map_err(|e| sc_cli::Error::Input(format!("{e:?}")))?;
		if let (Some(public), false) = (existing.first(), self.new) {
			println!("This keystore already has a block key. Public key (authority):");
			println!("{}", hex::encode(public));
			return Ok(());
		}

		let mut seed = [0u8; 32];
		getrandom::fill(&mut seed).map_err(|e| sc_cli::Error::Input(format!("no randomness: {e}")))?;
		let pair = mr_block_key::Pair::from_seed(&seed);
		seed.iter_mut().for_each(|b| *b = 0);
		let raw = pair.to_raw_vec();
		let suri = format!("0x{}", hex::encode(&raw));
		store
			.insert(aura, &suri, &pair.public().0)
			.map_err(|_| sc_cli::Error::Input("could not write the key to the keystore".into()))?;
		println!("Block key created in {}. Public key (authority):", self.keystore_path.display());
		println!("{}", hex::encode(pair.public().0));
		println!("Keep that folder safe: whoever has it can produce blocks as this authority.");
		Ok(())
	}
}
