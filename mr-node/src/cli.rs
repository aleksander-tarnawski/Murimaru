//! Helpers for the binaries: `--key value` arguments and seeds in a file.

use std::collections::HashMap;
use std::path::Path;

use mr_crypto::random_bytes;

use crate::directory::{from_hex, to_hex};

/// Command line arguments of the form `--key value`.
pub struct Args {
    map: HashMap<String, String>,
}

impl Args {
    /// Reads the process arguments.
    pub fn parse() -> Result<Args, String> {
        Args::from_args(std::env::args().skip(1))
    }

    /// Reads the arguments from a sequence (useful in tests).
    pub fn from_args<I: IntoIterator<Item = String>>(it: I) -> Result<Args, String> {
        let mut map = HashMap::new();
        let mut it = it.into_iter();
        while let Some(k) = it.next() {
            let key = k
                .strip_prefix("--")
                .ok_or(format!("unexpected argument: {k}"))?
                .to_string();
            let value = it.next().ok_or(format!("--{key} is missing its value"))?;
            map.insert(key, value);
        }
        Ok(Args { map })
    }

    /// Optional value.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.map.get(key).map(|s| s.as_str())
    }

    /// Required value.
    pub fn require(&self, key: &str) -> Result<&str, String> {
        self.get(key).ok_or(format!("--{key} is missing"))
    }

    /// Integer with a default value.
    pub fn get_u64(&self, key: &str, default: u64) -> Result<u64, String> {
        match self.get(key) {
            None => Ok(default),
            Some(v) => v.parse().map_err(|_| format!("--{key} must be an integer")),
        }
    }
}

/// Reads a 32-byte seed (64 hex characters) from `path`, or creates a random one if it does not exist.
pub fn load_or_create_seed(path: &Path) -> Result<[u8; 32], String> {
    if path.exists() {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let bytes = from_hex(text.trim()).ok_or("invalid seed (64 hex characters expected)")?;
        return bytes
            .try_into()
            .map_err(|_| "invalid seed (64 hex characters expected)".to_string());
    }
    let seed = random_bytes::<32>();
    std::fs::write(path, format!("{}\n", to_hex(&seed)))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Result<Args, String> {
        Args::from_args(v.iter().map(|s| s.to_string()))
    }

    #[test]
    fn parses_pairs_and_defaults() {
        let a = args(&["--listen", "/ip4/1.2.3.4/tcp/9", "--epoch", "12"]).unwrap();
        assert_eq!(a.require("listen").unwrap(), "/ip4/1.2.3.4/tcp/9");
        assert_eq!(a.get_u64("epoch", 1).unwrap(), 12);
        assert_eq!(a.get_u64("replicas", 3).unwrap(), 3);
        assert!(a.require("missing").is_err());
        assert!(a.get("missing").is_none());
    }

    #[test]
    fn rejects_malformed_arguments() {
        assert!(args(&["listen", "x"]).is_err());
        assert!(args(&["--listen"]).is_err());
        let a = args(&["--epoch", "abc"]).unwrap();
        assert!(a.get_u64("epoch", 1).is_err());
    }

    #[test]
    fn seed_file_is_created_once_and_reused() {
        let path = std::env::temp_dir().join(format!("mr-seed-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let a = load_or_create_seed(&path).unwrap();
        let b = load_or_create_seed(&path).unwrap();
        assert_eq!(a, b);
        std::fs::write(&path, "not hex\n").unwrap();
        assert!(load_or_create_seed(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
