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
pub async fn connect_gate(relays: Vec<RelayEntry>, account_file: &Path, create: bool) -> Result<Arc<Chain>, String> {
    let gates = Directory::shared(DEFAULT_GENESIS);
    gates.write().expect("directory").replace(relays.clone());
    let net = NetClient::start(random_bytes::<32>(), gates).await.map_err(|e| e.to_string())?;
    let pick = relays[usize::from(random_bytes::<1>()[0]) % relays.len()].relay_id;
    let url = bridge(Link::gate(net, pick)).await?;
    let gate = Arc::new(Chain::connect(&url, account::load(account_file, create)?).await.map_err(|e| {
        t!("{e}. Does the bootstrap relay have its gate open (murimaru relay --gateway yes)?", "{e}. ¿El relevo de arranque tiene la puerta abierta (murimaru relay --gateway yes)?")
    })?);
    eprintln!("{}", crate::lang::ts("Reached the chain through the gate of a bootstrap relay.", "Llegué a la cadena por la puerta de un relevo de arranque."));
    Ok(gate)
}

/// Connects to the chain through the site `node`, starting from the relays in `boot`. `account_file` is
/// the account, as in the other commands.
pub async fn connect(dir: &Path, node: &str, boot: &Path, account_file: &Path, create: bool) -> Result<Arc<Chain>, String> {
    let address: Address = node.parse().map_err(|_| t!("{node} is not a .muri32 address", "{node} no es una dirección .muri32"))?;

    // 1) Through the gate of a bootstrap relay.
    let gate = connect_gate(bootstrap(boot)?, account_file, create).await?;

    // The public data: relays and epoch seeds, just once.
    let directory = Directory::shared(gate.genesis());
    let epoch = gate.epoch().await?;
    {
        let relays = gate.relays().await?;
        let mut d = directory.write().expect("directory");
        d.replace(relays);
        for e in [epoch, epoch + 1] {
            if let Some(seed) = gate.epoch_seed(e).await? {
                d.set_seed(e, seed);
            }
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
