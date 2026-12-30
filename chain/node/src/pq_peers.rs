//! Which ML-DSA-44 key is accepted from each peer of the blockchain's network (DECISIONS B101).
//!
//! litep2p, with Murimaru's patch, ends each connection with a post-quantum step: the peer signs the
//! session with an ML-DSA-44 key, and its Ed25519 key and that key give its hybrid identifier. Here it is
//! decided whether that identifier is the right one for its `PeerId`:
//!
//! - **Bootnodes**: the chain spec lists them with their identifier in the `pqBootnodes` property
//!   (`{ "<PeerId>": "<identifier in hex>" }`). It has to match.
//! - **Everyone else**: the first time a peer is seen its identifier is noted in `pq-peers.txt`, in the
//!   node's network folder; if it later shows up with another, it is cut off. Like SSH's `known_hosts`.

use std::{
	collections::HashMap,
	io::Write,
	path::PathBuf,
	sync::Mutex,
};

/// File with the noted identifiers, in the node's network folder.
pub const FILE: &str = "pq-peers.txt";
/// Most peers noted; enough for every node a network of this size will have.
const MAX_NOTED: usize = 20_000;

fn parse_id(text: &str) -> Option<[u8; 32]> {
	let bytes = hex::decode(text.trim().trim_start_matches("0x")).ok()?;
	bytes.try_into().ok()
}

/// Bootnodes with their hybrid identifier, taken from the chain spec's properties.
pub fn bootnodes(properties: &sc_service::Properties) -> Result<HashMap<String, [u8; 32]>, String> {
	let Some(value) = properties.get("pqBootnodes") else { return Ok(HashMap::new()) };
	let map = value.as_object().ok_or("pqBootnodes has to be an object { PeerId: identifier }")?;
	map.iter()
		.map(|(peer, id)| {
			let id = id
				.as_str()
				.and_then(parse_id)
				.ok_or_else(|| format!("pqBootnodes: invalid identifier for {peer}"))?;
			Ok((peer.clone(), id))
		})
		.collect()
}

fn load(path: &PathBuf) -> HashMap<String, [u8; 32]> {
	let Ok(text) = std::fs::read_to_string(path) else { return HashMap::new() };
	text.lines()
		.filter_map(|line| {
			let (peer, id) = line.split_once(' ')?;
			Some((peer.to_string(), parse_id(id)?))
		})
		.collect()
}

struct Book {
	bootnodes: HashMap<String, [u8; 32]>,
	seen: HashMap<String, [u8; 32]>,
	file: Option<PathBuf>,
}

impl Book {
	fn check(&mut self, peer: String, id: &[u8; 32]) -> Result<(), String> {
		if let Some(want) = self.bootnodes.get(&peer) {
			return if want == id {
				Ok(())
			} else {
				log::warn!(target: "murimaru::net", "Bootnode {peer} with an ML-DSA key that is not the one in the chain spec: refused.");
				Err("bootnode with another ML-DSA key".into())
			};
		}
		match self.seen.get(&peer) {
			Some(want) if want == id => Ok(()),
			Some(_) => {
				log::warn!(target: "murimaru::net", "Peer {peer} came back with a different ML-DSA key: refused (see {FILE}).");
				Err("peer with another ML-DSA key".into())
			},
			// Anyone can connect with a new key pair each time: past a limit new peers are let in without
			// being noted, so the record (in memory and on disk) cannot be made to grow without end.
			None if self.seen.len() >= MAX_NOTED => Ok(()),
			None => {
				if let Some(path) = &self.file {
					let line = format!("{peer} {}\n", hex::encode(id));
					let written = std::fs::OpenOptions::new()
						.create(true)
						.append(true)
						.open(path)
						.and_then(|mut f| f.write_all(line.as_bytes()));
					if let Err(e) = written {
						log::warn!(target: "murimaru::net", "Could not write {}: {e}", path.display());
					}
				}
				self.seen.insert(peer, *id);
				Ok(())
			},
		}
	}
}

/// Installs the check in litep2p, once per process.
pub fn install(config: &sc_service::Configuration) -> Result<(), String> {
	let bootnodes = bootnodes(&config.chain_spec.properties())?;
	let file = config.network.net_config_path.as_ref().map(|dir| dir.join(FILE));
	if let Some(dir) = &config.network.net_config_path {
		let _ = std::fs::create_dir_all(dir);
	}
	let seen = file.as_ref().map(load).unwrap_or_default();
	log::info!(
		target: "murimaru::net",
		"Post-quantum links: {} bootnodes with known ML-DSA keys, {} peers noted.",
		bootnodes.len(),
		seen.len()
	);
	let book = Mutex::new(Book { bootnodes, seen, file });
	litep2p::murimaru::set_peer_check(Box::new(move |peer, id| {
		book.lock().map_err(|_| "peer record unusable".to_string())?.check(peer.to_string(), id)
	}));
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	fn book(file: Option<PathBuf>) -> Book {
		let mut bootnodes = HashMap::new();
		bootnodes.insert("boot".to_string(), [1; 32]);
		let seen = file.as_ref().map(load).unwrap_or_default();
		Book { bootnodes, seen, file }
	}

	#[test]
	fn bootnodes_must_match_the_chain_spec() {
		let mut b = book(None);
		assert!(b.check("boot".into(), &[1; 32]).is_ok());
		assert!(b.check("boot".into(), &[2; 32]).is_err());
	}

	#[test]
	fn other_peers_are_noted_once_and_held_to_it_after_a_restart() {
		let dir = std::env::temp_dir().join(format!("mr-pq-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let path = dir.join(FILE);
		let _ = std::fs::remove_file(&path);

		let mut b = book(Some(path.clone()));
		assert!(b.check("p".into(), &[7; 32]).is_ok());
		assert!(b.check("p".into(), &[7; 32]).is_ok());
		assert!(b.check("p".into(), &[8; 32]).is_err());

		// Another start of the node reads what was noted.
		let mut again = book(Some(path.clone()));
		assert!(again.check("p".into(), &[8; 32]).is_err());
		assert!(again.check("p".into(), &[7; 32]).is_ok());
		std::fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn the_chain_spec_property_is_read() {
		let mut props = sc_service::Properties::new();
		props.insert("pqBootnodes".into(), serde_json::json!({ "12D3Koo": hex::encode([3u8; 32]) }));
		assert_eq!(bootnodes(&props).unwrap().get("12D3Koo"), Some(&[3u8; 32]));
		props.insert("pqBootnodes".into(), serde_json::json!({ "12D3Koo": "zz" }));
		assert!(bootnodes(&props).is_err());
	}
}
