//! Demo client: connects to a hidden service, sends a message and shows the answer.
//!
//! Usage:
//!   mr-client --directory ./directory --address <address>.muri32 [--epoch 10]
//!             [--message "hello"] [--replicas 3]

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use mr_addr::Address;
use mr_cell::{ClientEvent, NodeId, RelayCmd};
use mr_hs::{fetch_plan, pick_descriptor, prepare_introduction};
use mr_node::cli::Args;
use mr_node::{read_directory_source, Directory, NetClient, SharedDirectory};

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse()?;
    let dir_path = PathBuf::from(args.require("directory")?);
    let text = read_directory_source(&dir_path)
        .map_err(|e| format!("could not read {}: {e}", dir_path.display()))?;
    let directory: SharedDirectory = Arc::new(RwLock::new(Directory::from_text(&text)?));
    let address: Address = args
        .require("address")?
        .parse()
        .map_err(|e| format!("invalid address: {e}"))?;
    let epoch = args.get_u64("epoch", 10)?;
    let replicas = args.get_u64("replicas", 3)? as usize;
    let message = args.get("message").unwrap_or("hello").to_string();

    let ids: Vec<NodeId> = directory.read().expect("directory").ids();
    if ids.len() < 6 {
        return Err("the directory needs at least 6 relays".to_string());
    }
    let mut net = NetClient::start(mr_crypto::random_bytes::<32>(), directory.clone())
        .await
        .map_err(|e| e.to_string())?;

    // 1) find the descriptor with the address alone
    let seed = directory.read().expect("directory").epoch_seed(epoch);
    let plan = fetch_plan(&address, epoch, &ids, &seed, replicas);
    let mut found = None;
    for relay in &plan.relays {
        let path = directory
            .read()
            .expect("directory")
            .random_path(relay, 3)
            .ok_or("not enough relays")?;
        match net.dir_get_all(&path, &plan.position).await {
            Ok(blobs) => {
                if let Some(d) = pick_descriptor(&blobs, &address, epoch) {
                    found = Some(d);
                    break;
                }
            }
            Err(e) => eprintln!("query failed: {e}"),
        }
    }
    let desc = found.ok_or("descriptor not found")?;
    println!(
        "Descriptor found: revision {}, {} introduction points",
        desc.body.revision,
        desc.body.intro_points.len()
    );

    // 2) introduction and rendezvous, trying each introduction point until one works
    for idx in 0..desc.body.intro_points.len() {
        let rp = directory.read().expect("directory").random_relay().ok_or("empty directory")?;
        let intro = prepare_introduction(&desc, idx, &rp).map_err(|e| e.to_string())?;

        let rp_path = directory
            .read()
            .expect("directory")
            .random_path(&rp, 3)
            .ok_or("not enough relays")?;
        let c_rp = net.open_circuit(&rp_path).await.map_err(|e| e.to_string())?;
        net.send_cmd(c_rp, 2, RelayCmd::EstablishRendezvous, 0, &intro.cookie)
            .await
            .map_err(|e| e.to_string())?;
        net.wait_event(c_rp, |e| {
            matches!(e, ClientEvent::Command { cmd: RelayCmd::RendezvousEstablished, .. })
        })
        .await
        .map_err(|e| e.to_string())?;

        let i_path = directory
            .read()
            .expect("directory")
            .random_path(&intro.intro_relay, 3)
            .ok_or("not enough relays")?;
        let c_i = net.open_circuit(&i_path).await.map_err(|e| e.to_string())?;
        net.send_cmd(c_i, 2, RelayCmd::Introduce1, 0, &intro.payload)
            .await
            .map_err(|e| e.to_string())?;
        let ack = net
            .wait_event(c_i, |e| {
                matches!(e, ClientEvent::Command { cmd: RelayCmd::IntroduceAck, .. })
            })
            .await
            .map_err(|e| e.to_string())?;
        let delivered = matches!(&ack, ClientEvent::Command { payload, .. } if payload == &vec![0u8]);
        if !delivered {
            eprintln!("introduction point {idx} does not know the service");
            continue;
        }

        let r2 = net
            .wait_for(
                c_rp,
                |e| matches!(e, ClientEvent::Command { cmd: RelayCmd::Rendezvous2, .. }),
                Duration::from_secs(30),
            )
            .await
            .map_err(|e| e.to_string())?;
        let reply = match r2 {
            ClientEvent::Command { payload, .. } => payload,
            _ => return Err("unexpected rendezvous answer".to_string()),
        };
        let keys = intro.finish(&reply).map_err(|e| e.to_string())?;
        net.add_hop(c_rp, keys.fwd, keys.bwd).map_err(|e| e.to_string())?;
        println!("Connected to the service (end to end, 6 hops).");

        // 3) message and answer
        net.send_data(c_rp, message.as_bytes()).await.map_err(|e| e.to_string())?;
        let ev = net
            .wait_for(c_rp, |e| matches!(e, ClientEvent::Data { .. }), Duration::from_secs(20))
            .await
            .map_err(|e| e.to_string())?;
        if let ClientEvent::Data { data, .. } = ev {
            println!("Service answer: {}", String::from_utf8_lossy(&data));
        }
        return Ok(());
    }
    Err("no introduction point worked".to_string())
}
