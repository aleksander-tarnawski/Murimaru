//! Murimaru relay.
//!
//! Usage:
//!   mr-relay --listen /ip4/127.0.0.1/tcp/9101 --seed-file relay.seed --directory ./directory \
//!            --entry-out ./directory/relay1.entry [--advertise /ip4/203.0.113.5/tcp/9101] \
//!            [--rotate-secs 86400]
//!
//!   mr-relay --seed-file relay.seed --prove-owner <account, 64 hex> --genesis <hash, 64 hex>
//!
//! The second form starts nothing: it prints the data with which that account can register the relay on
//! the chain (`pallet-mr-relays`, call `register`).
//!
//! The relay's identity (and its link identity) come from the seed, so they are kept across restarts.
//! At start-up it prints and writes its directory line. `--directory` can be a file or a folder; the relay
//! rereads it every 500 ms. With `--rotate-secs N` it rotates its onion keys every N seconds (the key
//! epoch is `clock / N`, growing even across restarts) and rewrites its line; the current epoch and the
//! previous one are accepted.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mr_node::cli::{load_or_create_seed, Args};
use mr_node::{
    from_hex, to_hex,
    read_directory_source, spawn_directory_watcher, spawn_relay_with, Directory, DEFAULT_GENESIS,
};

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn now_epoch(period: u64) -> u32 {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    (secs / period) as u32
}

/// Writes the entry atomically (hidden temporary file + rename).
fn write_entry(path: &str, line: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("entry");
    let tmp = p.with_file_name(format!(".{name}.tmp"));
    std::fs::write(&tmp, format!("{line}\n")).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, p).map_err(|e| format!("{path}: {e}"))
}

async fn run() -> Result<(), String> {
    let args = Args::parse()?;
    if let Some(owner) = args.get("prove-owner") {
        let hex32 = |name: &str, v: &str| -> Result<[u8; 32], String> {
            let bytes = from_hex(v.trim_start_matches("0x")).and_then(|b| b.try_into().ok());
            bytes.ok_or(format!("--{name} must have 64 hexadecimal characters"))
        };
        let owner = hex32("prove-owner", owner)?;
        let genesis = hex32("genesis", args.require("genesis")?)?;
        let seed = load_or_create_seed(&PathBuf::from(args.require("seed-file")?))?;
        let identity = mr_id::RelayIdentity::from_seed(&seed);
        println!("relay_id 0x{}", to_hex(&identity.relay_id()));
        println!("ed25519 0x{}", to_hex(&identity.ed25519()));
        println!("ml_dsa 0x{}", to_hex(identity.ml_dsa()));
        println!("proof 0x{}", to_hex(&identity.prove(&genesis, &owner)));
        return Ok(());
    }
    let listen = args
        .require("listen")?
        .parse::<mr_net::Multiaddr>()
        .map_err(|e| format!("invalid --listen: {e}"))?;
    let dir_path = PathBuf::from(args.require("directory")?);
    let seed = load_or_create_seed(&PathBuf::from(args.require("seed-file")?))?;

    let directory = Directory::shared(DEFAULT_GENESIS);
    if let Ok(text) = read_directory_source(&dir_path) {
        directory.write().expect("directory").merge_text(&text);
    }

    let rotate_secs = args.get_u64("rotate-secs", 0)?;
    let key_epoch = if rotate_secs > 0 { now_epoch(rotate_secs) } else { 0 };
    let advertise: Option<mr_net::Multiaddr> = match args.get("advertise") {
        Some(a) => Some(a.parse().map_err(|e| format!("invalid --advertise: {e}"))?),
        None => None,
    };

    let handle = spawn_relay_with(seed, listen, directory.clone(), key_epoch)
        .await
        .map_err(|e| e.to_string())?;
    let mut entry = handle.entry.clone();
    if let Some(a) = &advertise {
        entry.addr = a.clone();
    }
    let line = entry.to_line();
    println!("{line}");
    if let Some(out) = args.get("entry-out") {
        write_entry(out, &line)?;
    }
    eprintln!("relay running at {} (key epoch {key_epoch}; Ctrl+C to stop)", entry.addr);

    let _watcher = spawn_directory_watcher(dir_path, directory);
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = ticker.tick(), if rotate_secs > 0 => {
                let epoch = now_epoch(rotate_secs);
                if let Some(mut rotated) = handle.rotate(epoch).await {
                    if let Some(a) = &advertise {
                        rotated.addr = a.clone();
                    }
                    if let Some(out) = args.get("entry-out") {
                        write_entry(out, &rotated.to_line())?;
                    }
                    eprintln!("onion keys rotated to epoch {epoch}");
                }
            }
        }
    }
    handle.stop();
    Ok(())
}
