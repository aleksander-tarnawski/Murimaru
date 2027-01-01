//! The networks `murimaru` knows by name, so that nobody has to pass a node address or a file to reach
//! them (DECISIONS B106).
//!
//! Without `--node`, the program uses the node on this machine if there is one. If not, it reaches the
//! chain through the bootstrap gate of one of the network's relays, over the Murimaru network itself:
//! X25519MLKEM768 links and a hybrid handshake, as everywhere else (B98).
//!
//! To build that one-hop circuit it needs the relay's current address and onion keys, which rotate every
//! day. It takes them from the network's faucet, over HTTPS:
//!
//! - `gates.txt` (B108): the relays whose gate the faucet has seen open, signed by the faucet's account with
//!   Ed25519 and ML-DSA-44. Only that account is pinned here, so any volunteer gate is used without a new
//!   build. The client then asks several gates and compares what they say about the chain (`access.rs`).
//! - If that list cannot be had, `relays.txt` (B106) with the relays pinned here by their `relay_id`.
//!
//! Both travel over classical TLS, and neither has to be trusted: a forged signed list does not verify,
//! pinned relays are checked by the link itself (ML-DSA-44 signature over the session, B100). A forged list
//! can make the connection fail, never send it elsewhere.

use mr_node::RelayEntry;

/// A network known by name.
pub struct Known {
    /// Shown name.
    pub name: &'static str,
    /// Names accepted by `--network`.
    pub aliases: &'static [&'static str],
    /// HTTPS address of the list of registered relays (`relay ...` lines).
    pub relays_url: &'static str,
    /// `relay_id` (hex) of the relays whose bootstrap gate is used if there is no signed list.
    pub gates: &'static [&'static str],
    /// HTTPS address of the signed list of gates.
    pub gates_url: &'static str,
    /// Account (`tT…`) that signs that list.
    pub gates_signer: &'static str,
}

/// Gates found, and the chain they belong to if a signed list said so.
pub struct Found {
    pub relays: Vec<RelayEntry>,
    pub genesis: Option<[u8; 32]>,
}

/// The first public test network (B102).
pub const TESUTONETTO_WAN: Known = Known {
    name: "TesutonettoWAN",
    aliases: &["tesutonetto-wan", "wan", "test"],
    relays_url: "https://faucet.murimaru.xyz/relays.txt",
    gates: &["3bd9edfc7aec7f0536a7776edede498c464003d9506bd02d2a71482d2ed267ac"],
    gates_url: "https://faucet.murimaru.xyz/gates.txt",
    // The faucet's account, the auditor of the genesis.
    gates_signer: "tTgvjpwagk3g4ml4kexokbnwrqzg667hguuo3j5mrn24p4cv37g3oafhqc",
};

/// Every known network.
pub const ALL: &[&Known] = &[&TESUTONETTO_WAN];

/// The network `--network` names, or the default: TesutonettoWAN, while there is no main network.
pub fn chosen(name: Option<&str>) -> Result<&'static Known, String> {
    match name {
        None => Ok(&TESUTONETTO_WAN),
        Some(n) => ALL.iter().copied().find(|k| k.aliases.contains(&n.to_ascii_lowercase().as_str())).ok_or_else(|| {
            t!("unknown network \"{n}\"; known: tesutonetto-wan", "red desconocida «{n}»; conocidas: tesutonetto-wan")
        }),
    }
}

/// Reads `url` over HTTPS (at most 4 MiB).
async fn fetch(url: &'static str) -> Result<String, String> {
    tokio::task::spawn_blocking(move || -> Result<String, String> {
        let answer = ureq::get(url).timeout(std::time::Duration::from_secs(30)).call().map_err(|e| e.to_string())?;
        let mut body = String::new();
        std::io::Read::read_to_string(&mut std::io::Read::take(answer.into_reader(), 4 << 20), &mut body).map_err(|e| e.to_string())?;
        Ok(body)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// An address from the environment, or the built-in one.
fn url(var: &str, built_in: &'static str) -> &'static str {
    match std::env::var(var) {
        Ok(u) => Box::leak(u.into_boxed_str()),
        Err(_) => built_in,
    }
}

/// The gates of the signed list, if it can be had and it verifies.
async fn signed_gates(known: &'static Known) -> Result<Found, String> {
    // MURIMARU_GATES_SIGNER and MURIMARU_GATES_URL replace them, to try a network of one's own.
    let signer_text = url("MURIMARU_GATES_SIGNER", known.gates_signer);
    let signer = crate::account::parse(signer_text, mr_account::Network::Test)
        .or_else(|_| crate::account::parse(signer_text, mr_account::Network::Main))?;
    let url = url("MURIMARU_GATES_URL", known.gates_url);
    let text = fetch(url).await?;
    let list = crate::gates::read(&text, signer, crate::gates::now())?;
    if list.relays.is_empty() {
        return Err(crate::lang::ts("the signed list names no gate", "la lista firmada no nombra ninguna puerta").into());
    }
    Ok(Found { relays: list.relays, genesis: Some(list.genesis) })
}

/// The pinned gates: the built-in ones, or those of `MURIMARU_GATES` (hex, separated by commas) if set.
fn pinned(known: &Known) -> Vec<String> {
    match std::env::var("MURIMARU_GATES") {
        Ok(list) => list.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect(),
        Err(_) => known.gates.iter().map(|s| s.to_ascii_lowercase()).collect(),
    }
}

/// From the text of `relays.txt`, the entries of the pinned gates.
pub fn gates_in(text: &str, pins: &[String]) -> Vec<RelayEntry> {
    text.lines()
        .map(str::trim)
        .filter(|l| l.starts_with("relay "))
        .filter_map(|l| RelayEntry::from_line(l).ok())
        .filter(|r| pins.contains(&mr_node::to_hex(&r.relay_id)))
        .collect()
}

/// The current gates of `known`: from the signed list (B108) or, failing that, the pinned ones (B106).
/// With `MURIMARU_GATES` set, only those.
pub async fn gates(known: &'static Known) -> Result<Found, String> {
    if std::env::var("MURIMARU_GATES").is_err() {
        match signed_gates(known).await {
            Ok(found) => return Ok(found),
            Err(e) => eprintln!(
                "{}",
                t!("No signed list of gates ({e}); using the built-in gates.", "No hay lista firmada de puertas ({e}); uso las puertas de fábrica.")
            ),
        }
    }
    let pins = pinned(known);
    if pins.is_empty() {
        return Err(t!(
            "this build knows no bootstrap gate of {} yet: start a node on this machine or use --node",
            "esta versión todavía no conoce ninguna puerta de arranque de {}: arrancá un nodo en esta máquina o usá --node",
            known.name
        ));
    }
    // MURIMARU_RELAYS_URL replaces the list's address, to try a network of one's own.
    let url = url("MURIMARU_RELAYS_URL", known.relays_url);
    let text = fetch(url)
        .await
        .map_err(|e| t!("cannot read the list of relays ({url}): {e}", "no se puede leer la lista de relevos ({url}): {e}"))?;
    let found = gates_in(&text, &pins);
    if found.is_empty() {
        return Err(t!(
            "none of the bootstrap gates of {} is registered right now; try again in a while",
            "ninguna puerta de arranque de {} está registrada ahora; probá de nuevo en un rato",
            known.name
        ));
    }
    Ok(Found { relays: found, genesis: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_choose_a_network() {
        assert_eq!(chosen(None).unwrap().name, "TesutonettoWAN");
        assert_eq!(chosen(Some("WAN")).unwrap().name, "TesutonettoWAN");
        assert!(chosen(Some("mainnet")).is_err());
    }

    #[test]
    fn the_signer_address_is_valid() {
        for k in ALL {
            assert!(crate::account::parse(k.gates_signer, mr_account::Network::Test).is_ok(), "{}", k.name);
        }
    }

    #[test]
    fn only_pinned_relays_are_kept() {
        let text = "garbage\nrelay 01 02\n";
        assert!(gates_in(text, &["01".to_string()]).is_empty());
    }
}
