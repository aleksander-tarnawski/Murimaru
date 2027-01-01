//! Terumaru accounts: `mr-account` keys (Ed25519 and ML-DSA-44 together) that sign the transactions, and
//! their `T…` and `tT…` addresses.

use std::path::Path;
use std::str::FromStr;

use mr_account::{Address, Keypair, Network};
use mr_node::{from_hex, to_hex};
use subxt::config::{Config, DefaultTransactionExtensions, HashFor, SubstrateConfig};
use subxt::metadata::ArcMetadata;
use subxt::utils::{AccountId32, MultiAddress};

use crate::store;

/// subxt configuration for Murimaru: Substrate's, with the signature of Murimaru accounts.
#[derive(Debug, Clone, Default)]
pub struct MurimaruConfig(SubstrateConfig);

impl Config for MurimaruConfig {
    type AccountId = AccountId32;
    type Address = MultiAddress<AccountId32, ()>;
    // Scheme ‖ Ed25519 key ‖ ML-DSA-44 key ‖ Ed25519 signature ‖ ML-DSA-44 signature (`HybridSignature`).
    type Signature = Vec<u8>;
    type Hasher = <SubstrateConfig as Config>::Hasher;
    type Header = <SubstrateConfig as Config>::Header;
    type AssetId = <SubstrateConfig as Config>::AssetId;
    type TransactionExtensions = DefaultTransactionExtensions<Self>;

    fn genesis_hash(&self) -> Option<HashFor<Self>> {
        self.0.genesis_hash()
    }

    fn spec_and_transaction_version_for_block_number(&self, block: u64) -> Option<(u32, u32)> {
        self.0.spec_and_transaction_version_for_block_number(block)
    }

    // Keep the metadata: without this it would be fetched on every query.
    fn metadata_for_spec_version(&self, spec_version: u32) -> Option<ArcMetadata> {
        self.0.metadata_for_spec_version(spec_version)
    }

    fn set_metadata_for_spec_version(&self, spec_version: u32, metadata: ArcMetadata) {
        self.0.set_metadata_for_spec_version(spec_version, metadata)
    }
}

/// The account this program signs with.
pub struct Signer(Keypair);

impl Signer {
    /// Account.
    pub fn account(&self) -> [u8; 32] {
        self.0.account_id()
    }

    /// An account made up on the spot and never saved: for reading the chain without signing anything.
    pub fn throwaway() -> Signer {
        Signer(Keypair::from_seed(&mr_crypto::random_bytes::<32>()))
    }

    /// Himemaru wallet of the account: its keys come from the same seed.
    pub fn himemaru(&self) -> mr_himemaru::wallet::Wallet {
        mr_himemaru::wallet::Wallet::from_account_seed(self.0.seed())
    }
}

impl crate::gates::Signs for Signer {
    fn keys(&self) -> (&[u8; mr_account::ED25519_LEN], &[u8; mr_account::ML_DSA_LEN]) {
        (self.0.ed25519(), self.0.ml_dsa())
    }

    fn sign(&self, msg: &[u8]) -> [u8; mr_account::SIG_LEN] {
        self.0.sign(msg)
    }
}

impl subxt::tx::Signer<MurimaruConfig> for Signer {
    fn account_id(&self) -> AccountId32 {
        AccountId32(self.account())
    }

    fn sign(&self, payload: &[u8]) -> Vec<u8> {
        [&[0u8][..], self.0.ed25519(), self.0.ml_dsa(), &self.0.sign(payload)].concat()
    }
}

/// Reads the account from `path`, or creates a new one. The file holds a `0x…` seed of 32 bytes or, in
/// development, the name of a test account (`//Alice`, `//Bob`…).
pub fn load(path: &Path, create: bool) -> Result<Signer, String> {
    if create && !path.exists() {
        store::write_private(path, &format!("0x{}\n", to_hex(&mr_crypto::random_bytes::<32>())))?;
        println!("{}", t!("New account saved in {}. Whoever has that file has the funds.", "Cuenta nueva guardada en {}. Quien tenga ese archivo tiene los fondos.", path.display()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The reason is not shown: it could quote the content.
    let bad = || t!("{}: does not hold a valid account (a 0x… seed of 32 bytes, or //Alice)", "{}: no contiene una cuenta válida (una semilla 0x… de 32 bytes, o //Alice)", path.display());
    let text = text.trim();
    if let Some(name) = text.strip_prefix("//") {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(bad());
        }
        return Ok(Signer(Keypair::dev(name)));
    }
    let seed: [u8; 32] = text.strip_prefix("0x").and_then(from_hex).and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
    Ok(Signer(Keypair::from_seed(&seed)))
}

/// Address of `account` to show, on the matching network.
pub fn show(account: [u8; 32], network: Network) -> String {
    Address::new(account, network).to_string()
}

/// Reads an account written as a Murimaru address (`T…`, `tT…`) or, for compatibility with Polkadot.js,
/// in SS58 (`5…`). An address of the other network is refused.
pub fn parse(s: &str, network: Network) -> Result<[u8; 32], String> {
    match Address::from_str(s) {
        Ok(a) if a.network == network => Ok(a.account),
        Ok(_) => Err(t!("{s} is an address of another network", "{s} es una dirección de otra red")),
        Err(e) if s.trim_start().starts_with(['T', 't']) => Err(format!("{s}: {e}")),
        Err(_) => AccountId32::from_str(s.trim()).map(|a| a.0).map_err(|_| t!("{s} is not a valid account", "{s} no es una cuenta válida")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn development_names_and_seeds_are_read() {
        let dir = std::env::temp_dir().join(format!("murimaru-account-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("account");
        std::fs::write(&file, "//Alice\n").unwrap();
        assert_eq!(load(&file, false).unwrap().account(), mr_account::dev::ALICE);
        std::fs::write(&file, format!("0x{}", "11".repeat(32))).unwrap();
        assert_eq!(load(&file, false).unwrap().account(), Keypair::from_seed(&[0x11; 32]).account_id());
        for bad in ["//", "//Ali ce", "0x1234", "any old phrase"] {
            std::fs::write(&file, bad).unwrap();
            assert!(load(&file, false).is_err(), "{bad}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn addresses_of_both_kinds_are_read() {
        let alice = mr_account::dev::ALICE;
        let test = show(alice, Network::Test);
        assert!(test.starts_with("tT"));
        assert_eq!(parse(&test, Network::Test), Ok(alice));
        assert!(parse(&test, Network::Main).unwrap_err().contains("another network"));
        assert_eq!(parse(&AccountId32(alice).to_string(), Network::Test), Ok(alice));
        assert!(parse("tTabc", Network::Test).is_err());
        assert!(parse("anything", Network::Test).is_err());
    }
}
