//! Reaching the chain through the Murimaru network: `--node <address>.muri32`.
//!
//! In two steps, because to use the relays you have to pay them and to pay you have to reach the chain:
//!
//! 1. **Bootstrap gate.** One of the relays in `--bootstrap` (a file with their directory lines,
//!    `relay ...`) lets you through to its node, without charging, over a one-hop circuit: a link with
//!    X25519MLKEM768 and a hybrid handshake. Through it the public data is read (the relays and the epoch
//!    seeds) and an **access purse** is opened, which only pays the circuits to the node. That relay sees
//!    the IP and that purse, nothing else.
//! 2. **The node's site.** The access purse pays the circuits to the site that publishes the access to
//!    the node (`murimaru service --node-rpc`). Everything else, opening the purse used for browsing
//!    included, goes that way, without being linked to the IP.
//!
//! The two purses use different keys, for the channels too: the chain cannot link them.

use std::path::Path;
use std::sync::Arc;

use mr_addr::Address;
use mr_cell::NodeId;
use mr_crypto::random_bytes;
use mr_node::{Directory, NetClient, RelayEntry, DEFAULT_GENESIS};
use tokio::sync::watch;

use crate::account;
use crate::chain::{follow, Chain, Tide};
use crate::tunnel::{bridge, Link};
use crate::visit::Visitor;
use crate::wallet;

/// Whether `node` is the address of a site and not that of a node.
pub fn is_site(node: &str) -> bool {
    node.ends_with(".muri32") || node.ends_with(".maru32")
}

/// Bootstrap relays: the `relay ...` lines of the file.
pub fn bootstrap(path: &Path) -> Result<Vec<RelayEntry>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| t!("{}: {e}. The list of bootstrap relays is needed (--bootstrap)", "{}: {e}. Hace falta la lista de relevos de arranque (--bootstrap)", path.display()))?;
    let relays: Vec<RelayEntry> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("relay "))
        .map(RelayEntry::from_line)
        .collect::<Result<_, _>>()?;
    if relays.is_empty() {
        return Err(t!("{} has no \"relay ...\" line", "{} no tiene ninguna línea «relay ...»", path.display()));
    }
    Ok(relays)
}

/// Connects to the chain through the gate of one of `relays`, picked at random: only the first step. The
/// gate relay sees the IP and what is asked; enough to read a balance or send a transaction.
pub async fn connect_gate(
    relays: Vec<RelayEntry>,
    genesis: Option<[u8; 32]>,
    account_file: &Path,
    create: bool,
) -> Result<Arc<Chain>, String> {
    if relays.is_empty() {
        return Err(crate::lang::ts("there is no bootstrap gate to try", "no hay ninguna puerta de arranque para probar").into());
    }
    // The account file is created here, once, and not by each attempt at the same time.
    drop(account::load(account_file, create)?);
    // A few gates at random, all at once (B108).
    let mut order = relays.clone();
    shuffle(&mut order);
    order.truncate(TRY_GATES);
    let mut attempts = tokio::task::JoinSet::new();
    for r in &order {
        let (relays, relay_id, file) = (relays.clone(), r.relay_id, account_file.to_path_buf());
        attempts.spawn(async move { through_gate(relays, relay_id, account::load(&file, false)?).await });
    }
    let mut reached = Vec::new();
    let mut last_error = String::new();
    while let Some(done) = attempts.join_next().await {
        match done.map_err(|e| e.to_string()).and_then(|r| r) {
            // A gate onto another chain (an old round, or a lie) does not count.
            Ok(chain) if genesis.is_some_and(|g| g != chain.genesis()) => {
                last_error = crate::lang::ts("a gate answered from another chain", "una puerta contestó desde otra cadena").into();
            }
            Ok(chain) => {
                reached.push(Arc::new(chain));
                if reached.len() >= CHECK_GATES {
                    break;
                }
            }
            Err(e) => last_error = e,
        }
    }
    attempts.abort_all();
    if reached.is_empty() {
        return Err(t!(
            "{last_error}. Does the bootstrap relay have its gate open (murimaru relay --gateway yes)?",
            "{last_error}. ¿El relevo de arranque tiene la puerta abierta (murimaru relay --gateway yes)?"
        ));
    }
    agree(&reached).await?;
    if reached.len() > 1 {
        eprintln!(
            "{}",
            t!(
                "Reached the chain through the gates of {} relays, which agree on it.",
                "Llegué a la cadena por las puertas de {} relevos, que coinciden en ella.",
                reached.len()
            )
        );
    } else {
        eprintln!("{}", crate::lang::ts("Reached the chain through the gate of a bootstrap relay.", "Llegué a la cadena por la puerta de un relevo de arranque."));
    }
    Ok(reached.swap_remove(0))
}

/// Reaches the node behind the gate of `relay_id` (one of `relays`), signing with `signer`.
async fn through_gate(relays: Vec<RelayEntry>, relay_id: NodeId, signer: account::Signer) -> Result<Chain, String> {
    let once = async {
        let gates = Directory::shared(DEFAULT_GENESIS);
        gates.write().expect("directory").replace(relays);
        let net = NetClient::start(random_bytes::<32>(), gates).await.map_err(|e| e.to_string())?;
        let url = bridge(Link::gate(net, relay_id)).await?;
        Chain::connect(&url, signer).await
    };
    match tokio::time::timeout(GATE_TIMEOUT, once).await {
        Ok(result) => result,
        Err(_) => Err(crate::lang::ts("no answer in time", "no contestó a tiempo").into()),
    }
}

/// Whether the gate of `relay_id` opens onto a node of the chain `genesis` (the faucet's probe, B108).
pub async fn gate_opens(relays: Vec<RelayEntry>, relay_id: NodeId, genesis: [u8; 32]) -> bool {
    matches!(through_gate(relays, relay_id, account::Signer::throwaway()).await, Ok(chain) if chain.genesis() == genesis)
}

/// Gates tried at once.
const TRY_GATES: usize = 6;
/// Gates whose answers are compared, when there are that many.
const CHECK_GATES: usize = 3;
/// Time for one gate to answer.
const GATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Checks that every connection sees the same chain: the same genesis, and the same block at the height all
/// of them already consider final. A gate that lies on its own is caught here; to deceive, every gate asked
/// would have to lie the same way.
async fn agree(chains: &[Arc<Chain>]) -> Result<(), String> {
    if chains.len() < 2 {
        return Ok(());
    }
    let disagree = || {
        crate::lang::ts(
            "the gates do not agree about the chain: one of them is lying or is on a fork. Not going on; try again, or use a node of your own (--node)",
            "las puertas no coinciden sobre la cadena: alguna miente o está en una bifurcación. No sigo; probá de nuevo o usá un nodo propio (--node)",
        )
        .to_string()
    };
    if chains.iter().any(|c| c.genesis() != chains[0].genesis()) {
        return Err(disagree());
    }
    let mut height = u64::MAX;
    for c in chains {
        height = height.min(c.finalized().await?);
    }
    let mut hash = None;
    for c in chains {
        let at = c.at_number(height).await?.ok_or_else(disagree)?;
        let h = at.block_hash().0;
        if *hash.get_or_insert(h) != h {
            return Err(disagree());
        }
    }
    Ok(())
}

/// Fisher-Yates with the system's randomness.
fn shuffle<T>(items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let r = u64::from_le_bytes(random_bytes::<8>());
        items.swap(i, (r % (i as u64 + 1)) as usize);
    }
}

/// Connects to the chain through the site `node`, starting from the relays in `boot`. `account_file` is
/// the account, as in the other commands.
pub async fn connect(dir: &Path, node: &str, boot: &Path, account_file: &Path, create: bool) -> Result<Arc<Chain>, String> {
    let address: Address = node.parse().map_err(|_| t!("{node} is not a .muri32 address", "{node} no es una dirección .muri32"))?;

    // 1) Through the gate of a bootstrap relay.
    let gate = connect_gate(bootstrap(boot)?, None, account_file, create).await?;

    // The public data: relays and epoch seeds, just once.
    let directory = Directory::shared(gate.genesis());
    let epoch = gate.epoch().await?;
    {
        let relays = gate.relays().await?;
        let mut seeds = Vec::new();
        for e in [epoch, epoch + 1] {
            if let Some(seed) = gate.epoch_seed(e).await? {
                seeds.push((e, seed));
            }
        }
        // The lock is taken only once everything is read: it is not held across an await.
        let mut d = directory.write().expect("directory");
        d.replace(relays);
        for (e, seed) in seeds {
            d.set_seed(e, seed);
        }
    }
    let (tide_tx, tide) = watch::channel(Tide { epoch, members: 0 });

    // 2) Through the node's site, paying with the access purse.
    let payer = wallet::start_named(gate.clone(), dir, wallet::ACCESS).await?;
    let mut net = NetClient::start(random_bytes::<32>(), directory.clone()).await.map_err(|e| e.to_string())?;
    net.set_payer(payer);
    let url = bridge(Link::site(Visitor::bare(net, directory.clone(), tide, address))).await?;
    let chain = Arc::new(Chain::connect(&url, account::load(account_file, create)?).await?);
    if chain.genesis() != gate.genesis() {
        return Err(crate::lang::ts("the node's site is on another chain than the bootstrap relay", "el sitio del nodo es de otra cadena que el relevo de arranque").to_string());
    }
    eprintln!("{}", t!("Connected to the chain through the Murimaru network ({node}).", "Conectado a la cadena por la red de Murimaru ({node})."));

    // From here on, the directory is kept up to date through the node's site, not through the gate.
    let mut news = follow(chain.clone(), directory).await?;
    tokio::spawn(async move {
        while news.changed().await.is_ok() {
            let now = *news.borrow();
            if tide_tx.send(now).is_err() {
                return;
            }
        }
    });
    Ok(chain)
}
