//! Demo hidden service: publishes its descriptor and answers with an echo.
//!
//! Usage:
//!   mr-service --directory ./directory --identity-file service.id [--epoch 10] [--epochs 2]
//!              [--intro 2] [--replicas 3]
//!
//! The identity (and so the `.muri32` address) is kept in `--identity-file`.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use mr_cell::{rendezvous1_payload, ClientEvent, NodeId, RelayCmd};
use mr_crypto::random_bytes;
use mr_desc::ServiceKeys;
use mr_hs::Service;
use mr_node::cli::{load_or_create_seed, Args};
use mr_node::{
    read_directory_source, spawn_directory_watcher, ClientError, Directory, NetClient,
    SharedDirectory,
};

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn handle_introduction(
    net: &mut NetClient,
    svc: &Service,
    dir: &SharedDirectory,
    payload: &[u8],
) -> Result<u32, String> {
    let accepted = svc.accept_introduction(payload).map_err(|e| e.to_string())?;
    let path = dir
        .read()
        .expect("directory")
        .random_path(&accepted.request.rp_id, 3)
        .ok_or("not enough relays")?;
    let cid = net.open_circuit(&path).await.map_err(|e| e.to_string())?;
    let p = rendezvous1_payload(&accepted.request.cookie, &accepted.reply);
    net.send_cmd(cid, 2, RelayCmd::Rendezvous1, 0, &p).await.map_err(|e| e.to_string())?;
    net.add_hop(cid, accepted.keys.bwd, accepted.keys.fwd).map_err(|e| e.to_string())?;
    Ok(cid)
}

async fn run() -> Result<(), String> {
    let args = Args::parse()?;
    let dir_path = PathBuf::from(args.require("directory")?);
    let text = read_directory_source(&dir_path)
        .map_err(|e| format!("could not read {}: {e}", dir_path.display()))?;
    let directory: SharedDirectory = Arc::new(RwLock::new(Directory::from_text(&text)?));
    let _watcher = spawn_directory_watcher(dir_path.clone(), directory.clone());
    let identity = load_or_create_seed(&PathBuf::from(args.require("identity-file")?))?;
    let epoch = args.get_u64("epoch", 10)?;
    let epochs = args.get_u64("epochs", 2)?.max(1);
    let intro_n = args.get_u64("intro", 2)? as usize;
    let replicas = args.get_u64("replicas", 3)? as usize;

    let ids: Vec<NodeId> = directory.read().expect("directory").ids();
    if ids.len() < 6 {
        return Err("the directory needs at least 6 relays".to_string());
    }
    if intro_n == 0 || intro_n > ids.len() {
        return Err("--intro out of range".to_string());
    }

    let mut net = NetClient::start(random_bytes::<32>(), directory.clone())
        .await
        .map_err(|e| e.to_string())?;
    let keys = ServiceKeys::from_seed(&identity).map_err(|e| e.to_string())?;
    let mut svc = Service::new(keys);
    println!("Address: {}.muri32", svc.address());

    // introduction points
    let mut intro_circuits: HashSet<u32> = HashSet::new();
    let mut chosen: Vec<NodeId> = Vec::new();
    while chosen.len() < intro_n {
        let candidate = directory.read().expect("directory").random_relay().ok_or("empty directory")?;
        if chosen.contains(&candidate) {
            continue;
        }
        let token = svc.add_intro_point(candidate).map_err(|e| e.to_string())?;
        let path = directory
            .read()
            .expect("directory")
            .random_path(&candidate, 3)
            .ok_or("not enough relays")?;
        let cid = net.open_circuit(&path).await.map_err(|e| e.to_string())?;
        net.send_cmd(cid, 2, RelayCmd::EstablishIntro, 0, &token).await.map_err(|e| e.to_string())?;
        net.wait_event(cid, |e| {
            matches!(e, ClientEvent::Command { cmd: RelayCmd::IntroEstablished, .. })
        })
        .await
        .map_err(|e| e.to_string())?;
        intro_circuits.insert(cid);
        chosen.push(candidate);
    }
    println!("Introduction points: {}", chosen.len());

    // descriptor
    let desc = svc.build_descriptor(epoch, epoch + epochs - 1).map_err(|e| e.to_string())?;
    let plan = svc
        .publication_plan(&desc, &ids, |e| directory.read().expect("directory").epoch_seed(e), replicas)
        .map_err(|e| e.to_string())?;
    let mut stored = 0;
    for p in &plan {
        let path = directory
            .read()
            .expect("directory")
            .random_path(&p.relay, 3)
            .ok_or("not enough relays")?;
        match net.dir_put(&path, &p.position, &p.blob).await {
            Ok(0) => stored += 1,
            Ok(s) => eprintln!("a relay refused the publication (status {s})"),
            Err(e) => eprintln!("publication failed: {e}"),
        }
    }
    println!("Published: {stored}/{} replicas (epochs {}..={})", plan.len(), epoch, epoch + epochs - 1);
    println!("Ready. Waiting for clients (Ctrl+C to stop).");

    // service loop
    let mut rendezvous: HashSet<u32> = HashSet::new();
    loop {
        match net.next_event(Duration::from_secs(3600)).await {
            Ok((cid, ClientEvent::Command { cmd: RelayCmd::Introduce2, payload, .. }))
                if intro_circuits.contains(&cid) =>
            {
                match handle_introduction(&mut net, &svc, &directory, &payload).await {
                    Ok(c) => {
                        rendezvous.insert(c);
                        eprintln!("client connected (circuit {c})");
                    }
                    Err(e) => eprintln!("introduction failed: {e}"),
                }
            }
            Ok((cid, ClientEvent::Data { data, .. })) if rendezvous.contains(&cid) => {
                let reply = format!("eco: {}", String::from_utf8_lossy(&data));
                if let Err(e) = net.send_data(cid, reply.as_bytes()).await {
                    eprintln!("could not answer: {e}");
                }
            }
            Ok(_) => {}
            Err(ClientError::Timeout) => {}
            Err(ClientError::Cell(e)) => eprintln!("cell dropped: {e}"),
            Err(e) => return Err(e.to_string()),
        }
    }
}
