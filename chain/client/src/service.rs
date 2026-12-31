//! `murimaru service`: publishes a folder as a site of the private network and, with `--node-rpc`, the
//! access to a blockchain node: that is how the chain is reached through the Murimaru network ([`crate::tunnel`]).

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mr_cell::{rendezvous1_payload, ClientEvent, NodeId, RelayCmd};
use mr_crypto::random_bytes;
use mr_desc::ServiceKeys;
use mr_hs::Service;
use mr_node::cli::load_or_create_seed;
use mr_node::{ClientError, Directory, NetClient, SharedDirectory};

use crate::chain::{follow, Chain, Tide};
use crate::site::{self, Ask, Page, Sending, Tell, PIPE_CHUNK, WINDOW};
use crate::wallet;

const INTRO_POINTS: usize = 2;
/// Relays that keep each descriptor.
pub const REPLICAS: usize = 3;
/// Relays needed for circuits to have something to choose from.
pub const MIN_RELAYS: usize = 6;
/// Visitors at a time. The service pays its half of each one's circuit.
const MAX_VISITORS: usize = 64;
/// Paths tried to the same relay.
pub const TRIES: u32 = 4;
const IDLE: Duration = Duration::from_secs(600);
/// How often to check whether to publish again.
const TICK: Duration = Duration::from_secs(3);
/// Wait between events while pipes are open: how long what the node answered takes to go out.
const PIPE_TICK: Duration = Duration::from_millis(15);
/// Answers of the node waiting for a visitor's confirmation before its pipe is cut.
const PIPE_BACKLOG: usize = 4096;

/// Service key saved in `dir`: its address comes from it.
pub fn identity(dir: &std::path::Path) -> Result<ServiceKeys, String> {
    ServiceKeys::from_seed(&load_or_create_seed(&dir.join("service.seed"))?).map_err(|e| e.to_string())
}

/// Path of three relays ending at `last`.
pub fn path_to(dir: &SharedDirectory, last: &NodeId) -> Result<Vec<NodeId>, String> {
    dir.read().expect("directory").random_path(last, 3).ok_or("not enough relays".to_string())
}

/// The same path, or a new one if any of its relays stopped answering.
pub fn refresh(dir: &SharedDirectory, path: Vec<NodeId>) -> Result<Vec<NodeId>, String> {
    let stale = {
        let d = dir.read().expect("directory");
        path.iter().any(|r| d.is_down(r))
    };
    match path.last() {
        Some(last) if stale => path_to(dir, last),
        _ => Ok(path),
    }
}

/// Opens a circuit of three relays to `last`. If one does not answer, tries another path.
pub async fn open_to(net: &mut NetClient, dir: &SharedDirectory, last: &NodeId) -> Result<u32, String> {
    let mut error = String::new();
    for _ in 0..TRIES {
        match net.open_circuit(&path_to(dir, last)?).await {
            Ok(cid) => return Ok(cid),
            Err(e) => error = e.to_string(),
        }
        if dir.read().expect("directory").is_down(last) {
            break;
        }
    }
    Err(error)
}

struct Visitor {
    sending: Option<Sending>,
    pipe: Option<Pipe>,
    seen: Instant,
}

/// A visitor's pipe to the blockchain node.
struct Pipe {
    to_node: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    reader: tokio::task::JoinHandle<()>,
    /// Messages for the visitor waiting for room in the window.
    out: VecDeque<Vec<u8>>,
    sent: u32,
    acked: u32,
}

impl Drop for Pipe {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

struct Host {
    net: NetClient,
    svc: Service,
    dir: SharedDirectory,
    folder: Option<PathBuf>,
    node_rpc: Option<String>,
    from_node: (
        tokio::sync::mpsc::UnboundedSender<(u32, Vec<u8>)>,
        tokio::sync::mpsc::UnboundedReceiver<(u32, Vec<u8>)>,
    ),
    intro: HashMap<u32, NodeId>,
    visitors: HashMap<u32, Visitor>,
}

/// Publishes `folder`, the access to the node `node_rpc` (`host:port`), or both, until stopped.
pub async fn run(
    chain: Arc<Chain>,
    dir: &std::path::Path,
    folder: Option<PathBuf>,
    node_rpc: Option<String>,
) -> Result<(), String> {
    match &folder {
        Some(f) if !f.is_dir() => return Err(t!("{} is not a folder", "{} no es una carpeta", f.display())),
        None if node_rpc.is_none() => return Err(crate::lang::ts("--folder, --node-rpc or both are missing", "falta --folder, --node-rpc o los dos").to_string()),
        _ => {}
    }
    if let Some(rpc) = &node_rpc {
        println!("{}", t!("Also publishes access to the node {rpc}: reach it with --node <address>.muri32", "Publica también el acceso al nodo {rpc}: se llega con --node <dirección>.muri32"));
    }
    let svc = Service::new(identity(dir)?);
    println!("{}", t!("Address: {}.muri32", "Dirección: {}.muri32", svc.address()));
    let directory = Directory::shared(chain.genesis());
    let mut tide = follow(chain.clone(), directory.clone()).await?;
    let mut net = NetClient::start(random_bytes::<32>(), directory.clone()).await.map_err(|e| e.to_string())?;
    net.set_payer(wallet::start(chain, dir).await?);
    let mut host = Host {
        net,
        svc,
        dir: directory,
        folder,
        node_rpc,
        from_node: tokio::sync::mpsc::unbounded_channel(),
        intro: HashMap::new(),
        visitors: HashMap::new(),
    };

    let mut published: Option<Tide> = None;
    let mut retry = Instant::now();
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    loop {
        let now = *tide.borrow_and_update();
        host.intro.retain(|cid, _| host.net.is_open(*cid));
        let stale = published != Some(now) || host.intro.len() < INTRO_POINTS;
        if stale && Instant::now() >= retry {
            match host.publish(now.epoch).await {
                Ok(stored) => {
                    println!("{}", t!("Published: {stored} copies (epoch {}). Waiting for visits.", "Publicado: {stored} copias (época {}). Esperando visitas.", now.epoch));
                    published = Some(now);
                }
                Err(e) => {
                    eprintln!("{}", t!("could not publish yet: {e}", "todavía no se pudo publicar: {e}"));
                    retry = Instant::now() + Duration::from_secs(10);
                }
            }
        }
        tokio::select! {
            _ = &mut stop => return Ok(()),
            // It can be interrupted at any point: that only happens when the service stops.
            r = host.attend() => r?,
        }
    }
}

impl Host {
    /// Makes sure of the introduction points and publishes the descriptor for this epoch and the next.
    async fn publish(&mut self, epoch: u64) -> Result<usize, String> {
        let ids = self.dir.read().expect("directory").ids();
        if ids.len() < MIN_RELAYS {
            return Err(t!("there are {} relays and {MIN_RELAYS} are needed", "hay {} relevos y hacen falta {MIN_RELAYS}", ids.len()));
        }
        if self.intro.len() < INTRO_POINTS || self.intro.values().any(|r| !ids.contains(r)) {
            self.introduce().await?;
        }
        let desc = self.svc.build_descriptor(epoch, epoch + 1).map_err(|e| e.to_string())?;
        let plan = {
            let d = self.dir.read().expect("directory");
            self.svc.publication_plan(&desc, &ids, |e| d.epoch_seed(e), REPLICAS).map_err(|e| e.to_string())?
        };
        let mut stored = 0;
        for p in &plan {
            for _ in 0..TRIES {
                if self.dir.read().expect("directory").is_down(&p.relay) {
                    break; // the other copies are enough
                }
                let path = path_to(&self.dir, &p.relay)?;
                match self.net.dir_put(&path, &p.position, &p.blob).await {
                    Ok(0) => stored += 1,
                    Ok(_) => eprintln!("{}", crate::lang::ts("a relay did not accept the descriptor", "un relevo no aceptó el descriptor")),
                    Err(e) => {
                        eprintln!("{}", t!("a relay did not answer: {e}", "un relevo no respondió: {e}"));
                        continue;
                    }
                }
                break;
            }
        }
        if stored == 0 { Err(crate::lang::ts("no relay kept the descriptor", "ningún relevo guardó el descriptor").to_string()) } else { Ok(stored) }
    }

    /// Picks new introduction points.
    async fn introduce(&mut self) -> Result<(), String> {
        for cid in std::mem::take(&mut self.intro).into_keys() {
            let _ = self.net.close_circuit(cid).await;
        }
        self.svc.clear_intro_points();
        for _ in 0..4 * INTRO_POINTS {
            if self.intro.len() == INTRO_POINTS {
                break;
            }
            let relay = self.dir.read().expect("directory").random_relay().ok_or("there are no relays")?;
            if self.intro.values().any(|r| *r == relay) {
                continue;
            }
            let opened = match open_to(&mut self.net, &self.dir, &relay).await {
                Ok(cid) => cid,
                Err(e) => {
                    eprintln!("{}", t!("an introduction point did not answer: {e}", "un punto de introducción no respondió: {e}"));
                    continue;
                }
            };
            let token = self.svc.add_intro_point(relay).map_err(|e| e.to_string())?;
            let ready = |e: &ClientEvent| {
                matches!(e, ClientEvent::Command { cmd: RelayCmd::IntroEstablished, .. })
            };
            self.net
                .send_cmd(opened, 2, RelayCmd::EstablishIntro, 0, &token)
                .await
                .map_err(|e| e.to_string())?;
            self.net.wait_event(opened, ready).await.map_err(|e| e.to_string())?;
            self.intro.insert(opened, relay);
        }
        if self.intro.is_empty() { Err(crate::lang::ts("no introduction point answered", "ningún punto de introducción respondió").to_string()) } else { Ok(()) }
    }

    /// Handles one network event, or nothing if none arrives for a while.
    async fn attend(&mut self) -> Result<(), String> {
        let tick = if self.visitors.values().any(|v| v.pipe.is_some()) { PIPE_TICK } else { TICK };
        match self.net.next_event(tick).await {
            Ok((cid, ClientEvent::Command { cmd: RelayCmd::Introduce2, payload, .. }))
                if self.intro.contains_key(&cid) =>
            {
                if let Err(e) = self.welcome(&payload).await {
                    eprintln!("{}", t!("could not receive a visitor: {e}", "no se pudo recibir a un visitante: {e}"));
                }
            }
            Ok((cid, ClientEvent::Data { data, .. })) => self.hear(cid, &data).await,
            Ok(_) | Err(ClientError::Timeout) => {}
            Err(ClientError::Closed) => return Err("the transport closed".to_string()),
            Err(e) => eprintln!("{}", t!("event dropped: {e}", "suceso descartado: {e}")),
        }
        // What the node answered, for each visitor.
        while let Ok((cid, bytes)) = self.from_node.1.try_recv() {
            if let Some(v) = self.visitors.get_mut(&cid) {
                if let Some(pipe) = v.pipe.as_mut() {
                    pipe.out.push_back(Tell::pipe(&bytes));
                    // A visitor that stops confirming would make the queue grow with every answer of
                    // the node (subscriptions never stop): past a limit the pipe is cut.
                    if pipe.out.len() > PIPE_BACKLOG {
                        v.pipe = None;
                    }
                }
            }
        }
        let piped: Vec<u32> = self.visitors.iter().filter(|(_, v)| v.pipe.is_some()).map(|(c, _)| *c).collect();
        for cid in piped {
            self.flush(cid).await;
        }
        let gone: Vec<u32> = self
            .visitors
            .iter()
            .filter(|(cid, v)| !self.net.is_open(**cid) || v.seen.elapsed() > IDLE)
            .map(|(cid, _)| *cid)
            .collect();
        for cid in gone {
            self.visitors.remove(&cid);
            let _ = self.net.close_circuit(cid).await;
        }
        Ok(())
    }

    async fn welcome(&mut self, payload: &[u8]) -> Result<(), String> {
        if self.visitors.len() >= MAX_VISITORS {
            return Err("there are too many already".to_string());
        }
        let accepted = self.svc.accept_introduction(payload).map_err(|e| e.to_string())?;
        let cid = open_to(&mut self.net, &self.dir, &accepted.request.rp_id).await?;
        let reply = rendezvous1_payload(&accepted.request.cookie, &accepted.reply);
        self.net.send_cmd(cid, 2, RelayCmd::Rendezvous1, 0, &reply).await.map_err(|e| e.to_string())?;
        self.net.add_hop(cid, accepted.keys.bwd, accepted.keys.fwd).map_err(|e| e.to_string())?;
        self.visitors.insert(cid, Visitor { sending: None, pipe: None, seen: Instant::now() });
        Ok(())
    }

    async fn hear(&mut self, cid: u32, data: &[u8]) {
        let Some(v) = self.visitors.get_mut(&cid) else { return };
        v.seen = Instant::now();
        match Ask::from_bytes(data) {
            Some(Ask::Get(path)) => {
                let page = match &self.folder {
                    Some(folder) => site::read(folder, &path),
                    None => Page { status: 404, mime: "text/plain".to_string(), body: b"404\n".to_vec() },
                };
                v.sending = Some(Sending::new(page));
            }
            Some(Ask::Ack(n)) => {
                if let Some(s) = &mut v.sending {
                    s.ack(n);
                }
            }
            Some(Ask::Pipe(bytes)) => {
                let Some(rpc) = &self.node_rpc else { return };
                if v.pipe.is_none() {
                    let Ok(tcp) = tokio::net::TcpStream::connect(rpc).await else {
                        eprintln!("{}", t!("the pipe does not reach the node {rpc}", "el caño no llega al nodo {rpc}"));
                        return;
                    };
                    let back = self.from_node.0.clone();
                    let (to_node, reader) =
                        crate::tunnel::pipe_to(tcp, rpc.clone(), move |b| drop(back.send((cid, b))), PIPE_CHUNK);
                    v.pipe = Some(Pipe { to_node, reader, out: VecDeque::new(), sent: 0, acked: 0 });
                }
                if let Some(p) = &v.pipe {
                    let _ = p.to_node.send(bytes);
                }
                return;
            }
            Some(Ask::PipeAck(n)) => {
                if let Some(p) = &mut v.pipe {
                    if n <= p.sent {
                        p.acked = p.acked.max(n);
                    }
                }
                self.flush(cid).await;
                return;
            }
            None => return,
        }
        while let Some(message) = v.sending.as_mut().and_then(Sending::next) {
            if self.net.send_data(cid, &message).await.is_err() {
                return; // the circuit closed; it is cleaned up on the next round
            }
        }
    }

    /// Sends whatever fits in the window of `cid`'s pipe: the visitor never pays for more than it confirmed.
    async fn flush(&mut self, cid: u32) {
        loop {
            let Some(p) = self.visitors.get_mut(&cid).and_then(|v| v.pipe.as_mut()) else { return };
            if p.sent - p.acked >= WINDOW {
                return;
            }
            let Some(message) = p.out.pop_front() else { return };
            let closed = message.len() == 1;
            p.sent += 1;
            if self.net.send_data(cid, &message).await.is_err() {
                return;
            }
            if closed {
                // The node closed: the visitor knows, and the pipe can be opened again.
                if let Some(v) = self.visitors.get_mut(&cid) {
                    v.pipe = None;
                }
                return;
            }
        }
    }
}
