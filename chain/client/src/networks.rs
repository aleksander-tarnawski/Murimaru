//! The networks `murimaru` knows by name, so that nobody has to pass a node address or a file to reach
//! them (DECISIONS B106).
//!
//! Without `--node`, the program uses the node on this machine if there is one. If not, it reaches the
//! chain through the bootstrap gate of one of the network's relays, over the Murimaru network itself:
//! X25519MLKEM768 links and a hybrid handshake, as everywhere else (B98).
//!
//! To build that one-hop circuit it needs the relay's current address and onion keys, which rotate every
//! day. It takes them from a list the network's faucet serves over HTTPS (`relays.txt`, read from the
//! chain). That list is classical TLS, but nothing in it has to be trusted: only the relays pinned here by
//! their `relay_id` are used, and the link itself proves which relay is at the other end (ML-DSA-44
//! signature over the session, B100). A forged list can make the connection fail, never send it elsewhere.

use mr_node::RelayEntry;

/// A network known by name.
pub struct Known {
    /// Shown name.
    pub name: &'static str,
    /// Names accepted by `--network`.
    pub aliases: &'static [&'static str],
    /// HTTPS address of the list of registered relays (`relay ...` lines).
    pub relays_url: &'static str,
    /// `relay_id` (hex) of the relays whose bootstrap gate is used.
    pub gates: &'static [&'static str],
}

/// The first public test network (B102).
pub const TESUTONETTO_WAN: Known = Known {
    name: "TesutonettoWAN",
    aliases: &["tesutonetto-wan", "wan", "test"],
    relays_url: "https://faucet.murimaru.xyz/relays.txt",
    gates: &["3bd9edfc7aec7f0536a7776edede498c464003d9506bd02d2a71482d2ed267ac"],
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

/// The current entries of `known`'s gates.
pub async fn gates(known: &'static Known) -> Result<Vec<RelayEntry>, String> {
    let pins = pinned(known);
    if pins.is_empty() {
        return Err(t!(
            "this build knows no bootstrap gate of {} yet: start a node on this machine or use --node",
            "esta versión todavía no conoce ninguna puerta de arranque de {}: arrancá un nodo en esta máquina o usá --node",
            known.name
        ));
    }
    // MURIMARU_RELAYS_URL replaces the list's address, to try a network of one's own.
    let url: &'static str = match std::env::var("MURIMARU_RELAYS_URL") {
        Ok(u) => Box::leak(u.into_boxed_str()),
        Err(_) => known.relays_url,
    };
    let text = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let answer = ureq::get(url).timeout(std::time::Duration::from_secs(30)).call().map_err(|e| e.to_string())?;
        let mut body = String::new();
        std::io::Read::read_to_string(&mut std::io::Read::take(answer.into_reader(), 4 << 20), &mut body).map_err(|e| e.to_string())?;
        Ok(body)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| t!("cannot read the list of relays ({url}): {e}", "no se puede leer la lista de relevos ({url}): {e}"))?;
    let found = gates_in(&text, &pins);
    if found.is_empty() {
        return Err(t!(
            "none of the bootstrap gates of {} is registered right now; try again in a while",
            "ninguna puerta de arranque de {} está registrada ahora; probá de nuevo en un rato",
            known.name
        ));
    }
    Ok(found)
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
    fn only_pinned_relays_are_kept() {
        let text = "garbage\nrelay 01 02\n";
        assert!(gates_in(text, &["01".to_string()]).is_empty());
    }
}
