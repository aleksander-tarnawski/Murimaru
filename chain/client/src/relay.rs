//! `murimaru relay`: registers the relay, publishes its contact, carries circuits and gets paid. If it is
//! in the committee, it measures the others. With `--blocks yes` it also offers the node to produce
//! blocks.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mr_chain::Balance;
use mr_id::RelayIdentity;
use mr_net::Multiaddr;
use mr_node::cli::load_or_create_seed;
use mr_node::{spawn_charging_relay, to_hex, Directory, RelayEntry};
use subxt::dynamic::Value;

use crate::chain::{bytes, follow, Call, Chain, Contact};
use crate::till::Till;
use crate::{audit, wallet};

/// Options of a relay.
pub struct Options {
    /// Where it listens.
    pub listen: Multiaddr,
    /// Address it publishes, if not the same.
    pub advertise: Option<Multiaddr>,
    /// Bond it registers with.
    pub bond: Balance,
    /// Seconds between key rotations.
    pub rotate: u64,
    /// Credits collected before cashing in a voucher.
    pub redeem_credits: u64,
    /// Seconds between cash-ins.
    pub redeem_secs: u64,
    /// Produce blocks when the committee picks the relay.
    pub blocks: bool,
    /// Speed cap in KiB/s adding both directions; 0 means no cap.
    pub max_speed: u32,
    /// Access to the node (`host:port`) for the bootstrap gate, if it opens.
    pub gateway: Option<String>,
}

fn key_epoch(period: u64) -> u32 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    (now / period) as u32
}

/// Publishes the contact if it is not the one already on the chain.
async fn announce(chain: &Chain, entry: &RelayEntry) -> Result<(), String> {
    let contact = Contact {
        addr: entry.addr.to_vec(),
        key_epoch: entry.onion.key_epoch,
        onion: [&entry.onion.x25519[..], &entry.onion.mlkem_ek].concat(),
    };
    if chain.contact(entry.relay_id).await?.as_ref() == Some(&contact) {
        return Ok(());
    }
    let args = vec![
        bytes(entry.relay_id),
        bytes(&contact.addr),
        Value::u128(contact.key_epoch.into()),
        bytes(&contact.onion),
    ];
    chain.call(Call("Relays", "announce", args)).await?;
    println!("{}", t!("Contact published: {} (key epoch {})", "Contacto publicado: {} (época de clave {})", entry.addr, contact.key_epoch));
    Ok(())
}

/// Registers the node's block keys, unless they already are the relay's.
async fn offer_blocks(chain: &Chain, id: [u8; 32]) -> Result<(), String> {
    if !chain.node_can_author().await? {
        return Err(crate::lang::ts("the node cannot produce blocks: start it with --validator", "el nodo no puede producir bloques: arrancalo con --validator").to_string());
    }
    if let Some(keys) = chain.block_keys(id).await? {
        if chain.node_has(&keys).await? {
            println!("{}", crate::lang::ts("The node already has this relay's block keys.", "El nodo ya tiene las claves de bloque de este relevo."));
            return Ok(());
        }
        println!("{}", crate::lang::ts("The registered block keys are not on this node: replacing them.", "Las claves de bloque registradas no están en este nodo: se cambian por otras."));
    }
    let (keys, proof) = chain.new_block_keys(id).await?;
    let keys = Value::named_composite([("aura", bytes(keys.key))]);
    chain.call(Call("Producers", "set_keys", vec![bytes(id), keys, bytes(proof)])).await?;
    println!("{}", crate::lang::ts("Block keys registered. It will produce when the committee picks it.", "Claves de bloque registradas. Producirá cuando el comité lo elija."));
    Ok(())
}

/// Runs the relay until it is stopped.
pub async fn run(chain: Arc<Chain>, dir: &Path, o: Options) -> Result<(), String> {
    if o.rotate == 0 || o.redeem_secs == 0 {
        return Err(crate::lang::ts("the seconds must be greater than zero", "los segundos deben ser mayores que cero").to_string());
    }
    let unreachable = |a: &Multiaddr| a.to_string().contains("/0.0.0.0/") || a.to_string().contains("/::/");
    if o.advertise.is_none() && unreachable(&o.listen) {
        return Err(crate::lang::ts("give the relay's public address with --advertise", "indicá con --advertise la dirección pública del relevo").to_string());
    }
    let seed = load_or_create_seed(&dir.join("relay.seed"))?;
    let identity = RelayIdentity::from_seed(&seed);
    let id = identity.relay_id();
    println!("{}", t!("Relay {}", "Relevo {}", to_hex(&id)));
    match chain.relay(id).await? {
        Some(r) if r.owner == chain.account() => {}
        Some(_) => return Err(crate::lang::ts("this relay is registered to another account", "este relevo está registrado a nombre de otra cuenta").to_string()),
        None => {
            let proof = identity.prove(&chain.genesis(), &chain.account());
            let args =
                vec![bytes(identity.ed25519()), bytes(identity.ml_dsa()), bytes(proof), Value::u128(o.bond)];
            chain.call(Call("Relays", "register", args)).await?;
            println!("{}", t!("Registered with a bond of {}", "Registrado con una fianza de {}", crate::money::Money(o.bond)));
        }
    }

    if o.blocks {
        offer_blocks(&chain, id).await?;
    }

    let directory = Directory::shared(chain.genesis());
    let _tide = follow(chain.clone(), directory.clone()).await?;
    let mut handle = spawn_charging_relay(seed, o.listen, directory.clone(), key_epoch(o.rotate))
        .await
        .map_err(|e| e.to_string())?;
    handle.limit(o.max_speed);
    let till = Till::open(chain.clone(), id, dir).await?;
    let payments = std::mem::replace(&mut handle.payments, tokio::sync::mpsc::unbounded_channel().1);
    till.attend(payments, handle.settler());

    let mut entry = handle.entry.clone();
    if let Some(a) = &o.advertise {
        entry.addr = a.clone();
    }
    announce(&chain, &entry).await?;
    if let Some(rpc) = o.gateway.clone() {
        let keeper = handle.open_gateway();
        let gates = std::mem::replace(&mut handle.gates, tokio::sync::mpsc::unbounded_channel().1);
        tokio::spawn(crate::tunnel::gateway(gates, keeper, rpc));
        println!("{}", t!("Bootstrap gate open. Line for --bootstrap:\n{}", "Puerta de arranque abierta. Línea para --bootstrap:\n{}", entry.to_line()));
    }
    println!("{}", crate::lang::ts("Ready. Carrying traffic (Ctrl+C to stop).", "Listo. Cursando tráfico (Ctrl+C para detener)."));

    // If the committee picks it, it has to measure the others.
    let payer = wallet::start(chain.clone(), dir).await?;
    let auditor = tokio::spawn({
        let (chain, dir) = (chain.clone(), dir.to_path_buf());
        async move { audit::run(chain, directory, payer, &dir, Some(id)).await }
    });

    let mut keys = tokio::time::interval(Duration::from_secs(1));
    let mut published = true;
    let collector = {
        let till = till.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(o.redeem_secs)).await;
                match till.redeem(o.redeem_credits).await {
                    Ok(0) => {}
                    Ok(n) => println!("{}", t!("Cashed in {n} credits", "Cobrados {n} créditos")),
                    Err(e) => eprintln!("{}", t!("could not cash in: {e}", "no se pudo cobrar: {e}")),
                }
            }
        })
    };
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = keys.tick() => {}
        }
        if let Some(rotated) = handle.rotate(key_epoch(o.rotate)).await {
            entry.onion = rotated.onion;
            published = false;
        }
        // Clients can keep using the previous key meanwhile.
        if !published {
            match announce(&chain, &entry).await {
                Ok(()) => published = true,
                Err(e) => {
                    eprintln!("{}", t!("could not publish the new keys, retrying: {e}", "no se pudieron publicar las claves nuevas, se reintenta: {e}"));
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
            }
        }
    }
    collector.abort();
    auditor.abort();
    println!("{}", crate::lang::ts("Cashing in what is pending...", "Cobrando lo pendiente..."));
    println!("{}", t!("Cashed in {} credits", "Cobrados {} créditos", till.redeem(o.redeem_credits).await?));
    handle.stop();
    Ok(())
}
