//! Static relay directory (stands in for the chain), with a text format on disk.
//!
//! ```text
//! # murimaru directory v1
//! genesis <64 hex>
//! relay <relay_id 64 hex> <PeerId> <multiaddr> <x25519 64 hex> <ML-KEM-768 ek 2368 hex> [epoch]
//! ```
//!
//! One line per relay; `genesis` and the key epoch are optional (0 by default). If the same relay appears
//! several times, the highest key epoch wins. The source can be a file or a **folder** (all its files are
//! read, except hidden ones): each relay writes its own line when it starts and when it rotates, and
//! whoever reads rereads the folder periodically.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use mr_cell::NodeId;
use mr_crypto::{random_bytes, RelayOnionPublic};
use mr_net::{Multiaddr, PeerId};
use tokio::task::JoinHandle;

/// Default epoch seed (only for tests and demos).
pub const DEFAULT_GENESIS: [u8; 32] = [0x4d; 32];

/// Time during which a relay that did not answer is avoided.
const AVOID: Duration = Duration::from_secs(600);

/// Lower-case hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decodes hexadecimal; `None` if the length is odd or there are invalid characters.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| s.get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect()
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    from_hex(s)?.try_into().ok()
}

/// A relay of the directory.
#[derive(Clone)]
pub struct RelayEntry {
    /// Relay identifier.
    pub relay_id: NodeId,
    /// Link identity.
    pub peer: PeerId,
    /// Address it listens on.
    pub addr: Multiaddr,
    /// Public onion keys.
    pub onion: RelayOnionPublic,
}

impl RelayEntry {
    /// Text line of the directory.
    pub fn to_line(&self) -> String {
        format!(
            "relay {} {} {} {} {} {}",
            to_hex(&self.relay_id),
            self.peer,
            self.addr,
            to_hex(&self.onion.x25519),
            to_hex(&self.onion.mlkem_ek),
            self.onion.key_epoch
        )
    }

    /// Strict parsing of a `relay ...` line.
    pub fn from_line(line: &str) -> Result<RelayEntry, String> {
        let t: Vec<&str> = line.split_whitespace().collect();
        if (t.len() != 6 && t.len() != 7) || t[0] != "relay" {
            return Err("invalid relay line".to_string());
        }
        let relay_id = hex32(t[1]).ok_or("invalid relay_id")?;
        let peer = PeerId::from_str(t[2]).map_err(|e| format!("invalid PeerId: {e}"))?;
        let addr = Multiaddr::from_str(t[3]).map_err(|e| format!("invalid address: {e}"))?;
        let x25519 = hex32(t[4]).ok_or("invalid X25519 key")?;
        let ek = from_hex(t[5]).ok_or("invalid ML-KEM key")?;
        let key_epoch = match t.get(6) {
            Some(v) => v.parse::<u32>().map_err(|_| "invalid key epoch")?,
            None => 0,
        };
        let onion = RelayOnionPublic::from_parts(relay_id, x25519, ek)
            .map_err(|e| format!("invalid onion keys: {e}"))?
            .with_key_epoch(key_epoch);
        Ok(RelayEntry { relay_id, peer, addr, onion })
    }
}

/// Directory shared between tasks.
pub type SharedDirectory = Arc<RwLock<Directory>>;

/// Link identifier of a peer that is not a relay of the directory (a client).
pub fn client_link_id(peer: &PeerId) -> NodeId {
    let mut h = blake3::Hasher::new();
    h.update(b"murimaru-link");
    h.update(&peer.to_bytes());
    *h.finalize().as_bytes()
}

/// List of relays and epoch seed.
pub struct Directory {
    genesis: [u8; 32],
    /// Seeds the chain gave, by epoch. Without one, the seed comes from the genesis.
    seeds: HashMap<u64, [u8; 32]>,
    order: Vec<NodeId>,
    by_id: HashMap<NodeId, RelayEntry>,
    /// Relays that did not answer, and when.
    down: HashMap<NodeId, Instant>,
}

impl Directory {
    /// Empty directory. `genesis` gives the epoch seed (stands in for the chain's randomness).
    pub fn new(genesis: [u8; 32]) -> Directory {
        Directory { genesis, seeds: HashMap::new(), order: Vec::new(), by_id: HashMap::new(), down: HashMap::new() }
    }

    /// Creates an empty shared directory.
    pub fn shared(genesis: [u8; 32]) -> SharedDirectory {
        Arc::new(RwLock::new(Directory::new(genesis)))
    }

    /// Adds a relay.
    pub fn insert(&mut self, entry: RelayEntry) {
        if !self.by_id.contains_key(&entry.relay_id) {
            self.order.push(entry.relay_id);
        }
        self.by_id.insert(entry.relay_id, entry);
    }

    /// Adds the relay if it is new or its key epoch is higher than the one there.
    /// Returns `true` if the directory changed.
    pub fn insert_if_newer(&mut self, entry: RelayEntry) -> bool {
        let newer = match self.by_id.get(&entry.relay_id) {
            Some(old) => entry.onion.key_epoch > old.onion.key_epoch,
            None => true,
        };
        if newer {
            self.insert(entry);
        }
        newer
    }

    /// Leaves exactly these relays. Returns `true` if the set of identifiers changed.
    pub fn replace(&mut self, entries: Vec<RelayEntry>) -> bool {
        let before: HashSet<NodeId> = self.by_id.keys().copied().collect();
        self.order.clear();
        self.by_id.clear();
        for e in entries {
            self.insert(e);
        }
        before != self.by_id.keys().copied().collect()
    }

    /// Relay by identifier.
    pub fn get(&self, id: &NodeId) -> Option<&RelayEntry> {
        self.by_id.get(id)
    }

    /// Relay whose link identity is `peer`.
    pub fn relay_of(&self, peer: &PeerId) -> Option<NodeId> {
        self.by_id.values().find(|e| e.peer == *peer).map(|e| e.relay_id)
    }

    /// What the link must demand of each peer: the `relay_id` its ML-DSA key gives, if it is a relay of
    /// this directory.
    pub fn link_expect(dir: &SharedDirectory) -> mr_net::tls::Expect {
        let dir = dir.clone();
        std::sync::Arc::new(move |peer: &PeerId| dir.read().ok()?.relay_of(peer))
    }

    /// Identifiers in the order they were added.
    pub fn ids(&self) -> Vec<NodeId> {
        self.order.clone()
    }

    /// Number of relays.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// `true` if there are no relays.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Notes the seed the chain gave for an epoch (`pallet-mr-beacon`). Returns `true` if it changed.
    pub fn set_seed(&mut self, epoch: u64, seed: [u8; 32]) -> bool {
        let changed = self.seeds.insert(epoch, seed) != Some(seed);
        if self.seeds.len() > 16 {
            let newest = self.seeds.keys().copied().max().unwrap_or(0);
            self.seeds.retain(|e, _| e + 16 > newest);
        }
        changed
    }

    /// Seed of an epoch: the chain's if known; otherwise one that comes from the genesis (good for tests
    /// without a chain, but predictable).
    pub fn epoch_seed(&self, epoch: u64) -> [u8; 32] {
        if let Some(seed) = self.seeds.get(&epoch) {
            return *seed;
        }
        let mut h = blake3::Hasher::new();
        h.update(b"murimaru-epoch-seed");
        h.update(&self.genesis);
        h.update(&epoch.to_be_bytes());
        *h.finalize().as_bytes()
    }

    fn pick_index(len: usize) -> usize {
        (u64::from_le_bytes(random_bytes::<8>()) as usize) % len
    }

    /// Notes that a relay did not answer: it is avoided for a while when choosing paths.
    pub fn mark_down(&mut self, id: &NodeId) {
        self.down.insert(*id, Instant::now());
    }

    /// Did it stop answering recently?
    pub fn is_down(&self, id: &NodeId) -> bool {
        self.down.get(id).is_some_and(|t| t.elapsed() < AVOID)
    }

    /// A random relay (of those that answer, if any).
    pub fn random_relay(&self) -> Option<NodeId> {
        let up: Vec<&NodeId> = self.order.iter().filter(|id| !self.is_down(id)).collect();
        match (up.len(), self.order.len()) {
            (0, 0) => None,
            (0, n) => Some(self.order[Directory::pick_index(n)]),
            (n, _) => Some(*up[Directory::pick_index(n)]),
        }
    }

    /// Path of `hops` different relays ending at `last` (the earlier ones at random among those that
    /// answer; only if they are not enough are the rest tried).
    pub fn random_path(&self, last: &NodeId, hops: usize) -> Option<Vec<NodeId>> {
        if hops == 0 {
            return None;
        }
        let others = || self.order.iter().copied().filter(|id| id != last);
        let mut pool: Vec<NodeId> = others().filter(|id| !self.is_down(id)).collect();
        if pool.len() < hops - 1 {
            pool = others().collect();
        }
        if pool.len() < hops - 1 {
            return None;
        }
        let mut path = Vec::with_capacity(hops);
        for _ in 0..hops - 1 {
            let i = Directory::pick_index(pool.len());
            path.push(pool.swap_remove(i));
        }
        path.push(*last);
        Some(path)
    }

    /// Text serialization (format v1).
    pub fn to_text(&self) -> String {
        let mut out = String::from("# murimaru directory v1\n");
        out.push_str(&format!("genesis {}\n", to_hex(&self.genesis)));
        for id in &self.order {
            if let Some(e) = self.by_id.get(id) {
                out.push_str(&e.to_line());
                out.push('\n');
            }
        }
        out
    }

    /// Strict parsing of a directory in text.
    pub fn from_text(text: &str) -> Result<Directory, String> {
        let mut dir = Directory::new(DEFAULT_GENESIS);
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("genesis ") {
                dir.genesis = hex32(rest.trim()).ok_or(format!("line {}: invalid genesis", n + 1))?;
            } else if line.starts_with("relay ") {
                let entry = RelayEntry::from_line(line).map_err(|e| format!("line {}: {}", n + 1, e))?;
                dir.insert(entry);
            } else {
                return Err(format!("line {}: not recognized", n + 1));
            }
        }
        Ok(dir)
    }

    /// Takes in the relays of `text` that are new or bring a higher key epoch (invalid lines are
    /// ignored). Returns how many changes there were. Does not change the seed.
    pub fn merge_text(&mut self, text: &str) -> usize {
        let mut added = 0;
        for raw in text.lines() {
            let line = raw.trim();
            if !line.starts_with("relay ") {
                continue;
            }
            if let Ok(entry) = RelayEntry::from_line(line) {
                if self.insert_if_newer(entry) {
                    added += 1;
                }
            }
        }
        added
    }
}

/// Reads the source of a directory: a file, or all the files (not hidden, in name order) of a folder.
pub fn read_directory_source(path: &Path) -> std::io::Result<String> {
    if !path.is_dir() {
        return std::fs::read_to_string(path);
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(path)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name().and_then(|n| n.to_str()).map_or(false, |n| !n.starts_with('.'))
        })
        .collect();
    files.sort();
    let mut out = String::new();
    for f in files {
        if let Ok(text) = std::fs::read_to_string(&f) {
            out.push_str(&text);
            if !text.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    Ok(out)
}

/// Rereads `path` every 500 ms and takes in new relays or those with newer keys.
pub fn spawn_directory_watcher(path: PathBuf, dir: SharedDirectory) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Ok(text) = read_directory_source(&path) {
                dir.write().expect("directory").merge_text(&text);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mr_cell::RelayNode;

    fn entry() -> RelayEntry {
        let node = RelayNode::new();
        RelayEntry {
            relay_id: node.id(),
            peer: PeerId::random(),
            addr: "/ip4/127.0.0.1/tcp/9001".parse().unwrap(),
            onion: node.public(),
        }
    }

    #[test]
    fn newer_key_epoch_replaces_and_older_or_equal_is_ignored() {
        let mut node = RelayNode::from_seed([4u8; 32], 0);
        let peer = PeerId::random();
        let mk = |n: &RelayNode| RelayEntry {
            relay_id: n.id(),
            peer,
            addr: "/ip4/127.0.0.1/tcp/9001".parse().unwrap(),
            onion: n.public(),
        };
        let e0 = mk(&node);
        assert!(node.rotate(1));
        let e1 = mk(&node);
        assert_eq!(e0.relay_id, e1.relay_id);
        let mut d = Directory::new([0u8; 32]);
        assert!(d.insert_if_newer(e0.clone()));
        assert!(d.insert_if_newer(e1.clone()));
        assert!(!d.insert_if_newer(e0.clone()));
        assert!(!d.insert_if_newer(e1.clone()));
        assert_eq!(d.len(), 1);
        assert_eq!(d.get(&e1.relay_id).unwrap().onion.key_epoch, 1);
        // in text, the line with the higher epoch wins even if it comes first
        let mut d2 = Directory::new([0u8; 32]);
        assert_eq!(d2.merge_text(&format!("{}\n{}\n", e1.to_line(), e0.to_line())), 1);
        assert_eq!(d2.get(&e1.relay_id).unwrap().onion.key_epoch, 1);
        // and the epoch survives a round trip through text
        let parsed = RelayEntry::from_line(&e1.to_line()).unwrap();
        assert_eq!(parsed.onion.key_epoch, 1);
        assert!(parsed.onion == e1.onion);
    }

    #[test]
    fn directory_folder_merges_files_and_skips_hidden_ones() {
        let dir = std::env::temp_dir().join(format!("mr-dir-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (entry(), entry());
        std::fs::write(dir.join("a.entry"), format!("{}\n", a.to_line())).unwrap();
        std::fs::write(dir.join("b.entry"), b.to_line()).unwrap(); // no final line break
        std::fs::write(dir.join(".c.entry.tmp"), "relay half-written junk").unwrap();
        let text = read_directory_source(&dir).unwrap();
        assert_eq!(Directory::from_text(&text).unwrap().len(), 2);
        assert_eq!(read_directory_source(&dir.join("a.entry")).unwrap().trim(), a.to_line());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn epoch_seeds_are_stable_and_distinct() {
        let a = Directory::new([1u8; 32]);
        let b = Directory::new([2u8; 32]);
        assert_eq!(a.epoch_seed(5), a.epoch_seed(5));
        assert_ne!(a.epoch_seed(5), a.epoch_seed(6));
        assert_ne!(a.epoch_seed(5), b.epoch_seed(5));
    }

    #[test]
    fn seeds_from_the_chain_replace_the_genesis_ones() {
        let mut d = Directory::new([1u8; 32]);
        let fallback = d.epoch_seed(5);
        assert!(d.set_seed(5, [9; 32]));
        assert!(!d.set_seed(5, [9; 32]), "the same seed is not a change");
        assert_eq!(d.epoch_seed(5), [9; 32]);
        assert_ne!(d.epoch_seed(5), fallback);
        assert_eq!(d.epoch_seed(6), Directory::new([1u8; 32]).epoch_seed(6));
        for e in 0..40 {
            d.set_seed(e, [e as u8; 32]);
        }
        assert_eq!(d.epoch_seed(39), [39; 32]);
        assert_eq!(d.epoch_seed(5), Directory::new([1u8; 32]).epoch_seed(5), "old ones are forgotten");
    }

    #[test]
    fn replace_reports_membership_changes_only() {
        let (a, b) = (entry(), entry());
        let mut d = Directory::new([0u8; 32]);
        assert!(d.replace(vec![a.clone(), b.clone()]));
        let moved = RelayEntry { addr: "/ip4/127.0.0.1/tcp/9002".parse().unwrap(), ..a.clone() };
        assert!(!d.replace(vec![b.clone(), moved.clone()]));
        assert_eq!(d.get(&a.relay_id).unwrap().addr, moved.addr);
        assert!(d.replace(vec![b.clone()]));
        assert!(d.get(&a.relay_id).is_none() && d.ids() == vec![b.relay_id]);
    }

    #[test]
    fn hex_roundtrip_and_rejections() {
        assert_eq!(from_hex(&to_hex(&[0, 1, 254, 255])).unwrap(), vec![0, 1, 254, 255]);
        assert!(from_hex("abc").is_none());
        assert!(from_hex("zz").is_none());
        assert!(from_hex("é1").is_none());
    }

    #[test]
    fn text_roundtrip_preserves_entries_and_genesis() {
        let mut d = Directory::new([7u8; 32]);
        let (a, b) = (entry(), entry());
        d.insert(a.clone());
        d.insert(b.clone());
        let parsed = Directory::from_text(&d.to_text()).unwrap();
        assert_eq!(parsed.ids(), d.ids());
        assert_eq!(parsed.epoch_seed(3), d.epoch_seed(3));
        let got = parsed.get(&a.relay_id).unwrap();
        assert_eq!(got.peer, a.peer);
        assert_eq!(got.addr, a.addr);
        assert!(got.onion == a.onion);
    }

    #[test]
    fn parsing_is_strict_and_merge_is_lenient() {
        assert!(Directory::from_text("junk\n").is_err());
        assert!(Directory::from_text("relay 00 00 00 00 00\n").is_err());
        let line = entry().to_line();
        let mut d = Directory::new([0u8; 32]);
        let added = d.merge_text(&format!("# c\nmalformed\n{line}\n{line}\n"));
        assert_eq!(added, 1);
        assert_eq!(d.len(), 1);
        assert_eq!(d.merge_text(&line), 0);
    }

    #[test]
    fn random_paths_are_distinct_and_end_at_the_target() {
        let mut d = Directory::new([0u8; 32]);
        for _ in 0..6 {
            d.insert(entry());
        }
        let ids = d.ids();
        for _ in 0..50 {
            let last = ids[3];
            let p = d.random_path(&last, 3).unwrap();
            assert_eq!(p.len(), 3);
            assert_eq!(p[2], last);
            assert!(p[0] != p[1] && p[0] != last && p[1] != last);
            assert!(p.iter().all(|x| ids.contains(x)));
        }
        // those that do not answer are avoided while the rest are enough
        d.mark_down(&ids[0]);
        d.mark_down(&ids[1]);
        for _ in 0..50 {
            assert!(!d.random_path(&ids[3], 3).unwrap().iter().any(|x| d.is_down(x)));
            assert!(!d.is_down(&d.random_relay().unwrap()));
        }
        ids.iter().for_each(|id| d.mark_down(id));
        assert!(d.random_path(&ids[3], 3).is_some() && d.random_relay().is_some());
        let mut small = Directory::new([0u8; 32]);
        small.insert(entry());
        let only = small.ids()[0];
        assert!(small.random_path(&only, 3).is_none());
        assert!(d.random_relay().is_some() && Directory::new([0u8; 32]).random_relay().is_none());
    }
}
