//! The signed list of bootstrap gates (DECISIONS B108).
//!
//! The faucet of a network probes the registered relays and lists those whose bootstrap gate actually
//! opens onto a node of the right chain. It signs the list with its account: Ed25519 and ML-DSA-44
//! together, the same signature as transactions. `murimaru` pins only that account (its `tT…` address) and
//! accepts any gate the list names, so a volunteer who opens a gate is used without a new build. The list
//! still travels over classical TLS, but a forged or altered one does not verify (B98 holds).
//!
//! ```text
//! murimaru-gates 1
//! chain <genesis, hex>
//! signed <unix seconds>
//! relay ...                       (the same directory lines as relays.txt)
//! key <ed25519, hex> <ml-dsa-44, hex>
//! signature <hex>
//! ```
//!
//! The signature covers a domain tag and every byte before the `signature` line.

use mr_account::{ED25519_LEN, ML_DSA_LEN, SIG_LEN};
use mr_node::{from_hex, to_hex, RelayEntry};

const HEADER: &str = "murimaru-gates 1";
const DOMAIN: &[u8] = b"murimaru-gates-v1\n";
/// A list older than this is refused: onion keys rotate every day.
pub const MAX_AGE_SECS: u64 = 36 * 3600;
/// Tolerance for a clock ahead of ours.
const FUTURE_SECS: u64 = 600;

/// A list that verified.
pub struct Gates {
    /// The chain whose gates these are.
    pub genesis: [u8; 32],
    /// The gates.
    pub relays: Vec<RelayEntry>,
}

/// Something that signs like an account: Ed25519 key, ML-DSA-44 key, and a hybrid signature of `msg`.
pub trait Signs {
    fn keys(&self) -> (&[u8; ED25519_LEN], &[u8; ML_DSA_LEN]);
    fn sign(&self, msg: &[u8]) -> [u8; SIG_LEN];
}

/// Writes and signs a list.
pub fn write(genesis: [u8; 32], signed: u64, relays: &[RelayEntry], signer: &impl Signs) -> String {
    let mut body = format!("{HEADER}\nchain {}\nsigned {signed}\n", to_hex(&genesis));
    for r in relays {
        body.push_str(&r.to_line());
        body.push('\n');
    }
    let (ed, ml) = signer.keys();
    body.push_str(&format!("key {} {}\n", to_hex(ed), to_hex(ml)));
    let sig = signer.sign(&[DOMAIN, body.as_bytes()].concat());
    body.push_str(&format!("signature {}\n", to_hex(&sig)));
    body
}

/// Reads a list and checks that `account` signed it and that it is recent (`now`, unix seconds).
pub fn read(text: &str, account: [u8; 32], now: u64) -> Result<Gates, String> {
    let bad = |why: &str| t!("the list of gates is not valid: {why}", "la lista de puertas no es válida: {why}");
    let at = text.find("\nsignature ").ok_or_else(|| bad("no signature"))? + 1;
    let (body, last) = text.split_at(at);
    let sig: [u8; SIG_LEN] = last
        .trim()
        .strip_prefix("signature ")
        .and_then(from_hex)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| bad("bad signature line"))?;
    let mut lines = body.lines();
    if lines.next() != Some(HEADER) {
        return Err(bad("unknown format"));
    }
    let mut genesis = None;
    let mut signed = None;
    let mut key = None;
    let mut relays = Vec::new();
    for line in lines {
        let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
        match kind {
            "chain" => genesis = from_hex(rest).and_then(|b| <[u8; 32]>::try_from(b).ok()),
            "signed" => signed = rest.parse::<u64>().ok(),
            "relay" => relays.push(RelayEntry::from_line(line).map_err(|_| bad("bad relay line"))?),
            "key" => {
                let (ed, ml) = rest.split_once(' ').ok_or_else(|| bad("bad key line"))?;
                let ed: [u8; ED25519_LEN] = from_hex(ed).and_then(|b| b.try_into().ok()).ok_or_else(|| bad("bad key line"))?;
                let ml: [u8; ML_DSA_LEN] = from_hex(ml).and_then(|b| b.try_into().ok()).ok_or_else(|| bad("bad key line"))?;
                key = Some((ed, ml));
            }
            _ => return Err(bad("unexpected line")),
        }
    }
    let (ed, ml) = key.ok_or_else(|| bad("no key"))?;
    if mr_account::account_id(&ed, &ml) != account {
        return Err(bad("signed by another account"));
    }
    if !mr_account::verify(&ed, &ml, &[DOMAIN, body.as_bytes()].concat(), &sig) {
        return Err(bad("the signature does not match"));
    }
    let genesis = genesis.ok_or_else(|| bad("no chain"))?;
    let signed = signed.ok_or_else(|| bad("no date"))?;
    if signed > now + FUTURE_SECS {
        return Err(bad("signed in the future (is this computer's clock right?)"));
    }
    if now.saturating_sub(signed) > MAX_AGE_SECS {
        return Err(bad("too old"));
    }
    Ok(Gates { genesis, relays })
}

/// Seconds since 1970, by this computer's clock.
pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mr_account::Keypair;

    struct K(Keypair);
    impl Signs for K {
        fn keys(&self) -> (&[u8; ED25519_LEN], &[u8; ML_DSA_LEN]) {
            (self.0.ed25519(), self.0.ml_dsa())
        }
        fn sign(&self, msg: &[u8]) -> [u8; SIG_LEN] {
            self.0.sign(msg)
        }
    }

    #[test]
    fn a_signed_list_verifies_and_a_changed_one_does_not() {
        let k = K(Keypair::from_seed(&[7; 32]));
        let account = k.0.account_id();
        let text = write([1; 32], 1_000_000, &[], &k);
        let g = read(&text, account, 1_000_100).unwrap();
        assert_eq!((g.genesis, g.relays.len()), ([1; 32], 0));
        // Another account, a changed line, too old, from the future.
        assert!(read(&text, Keypair::from_seed(&[8; 32]).account_id(), 1_000_100).is_err());
        assert!(read(&text.replace("signed 1000000", "signed 1000001"), account, 1_000_100).is_err());
        assert!(read(&text, account, 1_000_000 + MAX_AGE_SECS + 1).is_err());
        assert!(read(&text, account, 1_000_000 - FUTURE_SECS - 1).is_err());
        // A key that is not the signer's cannot be swapped in either.
        let other = K(Keypair::from_seed(&[9; 32]));
        let forged = write([1; 32], 1_000_000, &[], &other);
        assert!(read(&forged, account, 1_000_100).is_err());
    }
}
