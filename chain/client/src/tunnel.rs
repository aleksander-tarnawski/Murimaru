//! Byte pipes over circuits, to reach the chain without connecting to a node in the clear.
//!
//! - **Bootstrap gate** (`murimaru relay --gateway yes`): a relay passes the bytes of a circuit to its
//!   blockchain node and back. It does not charge for that circuit, because whoever comes this way has
//!   nothing to pay with yet, but it has a cap ([`mr_cell::FREE_GATE_CELLS`]).
//! - **Site**: a node publishes its access as a hidden site (`murimaru service --node-rpc`) and the pipe
//!   goes over the six-hop circuit ([`crate::site`]).
//!
//! On the program's side, [`bridge`] leaves a local port on `127.0.0.1` that the blockchain client uses
//! as if it were the node. If the circuit drops, the local connection is cut, the blockchain client
//! reconnects on its own and the bridge builds a new circuit.

use std::collections::HashMap;
use std::time::Duration;

use mr_cell::{ClientEvent, NodeId, RelayCmd, MAX_RELAY_PAYLOAD};
use mr_node::{ClientError, GateBytes, Gatekeeper, NetClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::site::{Ask, Tell, ACK_EVERY, PIPE_CHUNK};
use crate::visit::Visitor;

/// Limit of each wait for circuit events: at most how long what the local program wrote meanwhile
/// takes to go out.
const POLL: Duration = Duration::from_millis(15);
/// Circuits at a time through a relay's gate.
const MAX_GATES: usize = 64;
/// A gate circuit that brings nothing for this long is closed. A client that is following the chain asks
/// something every block; an idle one builds another circuit when it needs it.
const GATE_IDLE: Duration = Duration::from_secs(30 * 60);

/// Which way a pipe goes.
pub enum Link {
    /// Through a relay's bootstrap gate, in a one-hop circuit.
    Gate { net: NetClient, relay: NodeId, cid: Option<u32> },
    /// Through a hidden site that publishes access to a node.
    Site { visitor: Box<Visitor>, cid: Option<u32>, received: u32 },
}

impl Link {
    /// Pipe through `relay`'s gate.
    pub fn gate(net: NetClient, relay: NodeId) -> Link {
        Link::Gate { net, relay, cid: None }
    }

    /// Pipe through `visitor`'s site.
    pub fn site(visitor: Visitor) -> Link {
        Link::Site { visitor: Box::new(visitor), cid: None, received: 0 }
    }

    async fn open(&mut self) -> Result<(), String> {
        match self {
            Link::Gate { net, relay, cid } => {
                if cid.is_none_or(|c| !net.is_open(c)) {
                    *cid = Some(net.open_circuit(&[*relay]).await.map_err(|e| e.to_string())?);
                }
            }
            Link::Site { visitor, cid, received } => {
                if cid.is_none_or(|c| !visitor.net().is_open(c)) {
                    *cid = Some(visitor.connect().await?);
                    *received = 0;
                }
            }
        }
        Ok(())
    }

    async fn close(&mut self) {
        match self {
            Link::Gate { net, cid, .. } => {
                if let Some(c) = cid.take() {
                    let _ = net.close_circuit(c).await;
                }
            }
            Link::Site { visitor, cid, .. } => {
                if let Some(c) = cid.take() {
                    let _ = visitor.net().close_circuit(c).await;
                }
            }
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        let text = |e: ClientError| e.to_string();
        match self {
            Link::Gate { net, cid: Some(c), .. } => {
                for chunk in bytes.chunks(MAX_RELAY_PAYLOAD) {
                    net.send_cmd(*c, 0, RelayCmd::Gate, 0, chunk).await.map_err(text)?;
                }
            }
            Link::Site { visitor, cid: Some(c), .. } => {
                for chunk in bytes.chunks(PIPE_CHUNK) {
                    visitor.net().send_data(*c, &Ask::Pipe(chunk.to_vec()).to_bytes()).await.map_err(text)?;
                }
            }
            _ => return Err("the pipe is not open".to_string()),
        }
        Ok(())
    }

    /// Bytes that arrived, if anything arrived. `Ok(Some(empty))` means the other side closed.
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, String> {
        let text = |e: ClientError| e.to_string();
        let (net, c) = match self {
            Link::Gate { net, cid: Some(c), .. } => (net, *c),
            Link::Site { visitor, cid: Some(c), .. } => (visitor.net(), *c),
            _ => return Err("the pipe is not open".to_string()),
        };
        let ev = match net.next_event(POLL).await {
            Ok((cid, ev)) if cid == c => ev,
            Ok(_) | Err(ClientError::Timeout) => return Ok(None),
            Err(e) => return Err(text(e)),
        };
        match (self, ev) {
            (Link::Gate { .. }, ClientEvent::Command { cmd: RelayCmd::Gate, payload, .. }) => Ok(Some(payload)),
            (Link::Site { visitor, received, .. }, ClientEvent::Data { data, .. }) => match Tell::from_bytes(&data) {
                Some(Tell::Pipe(b)) => {
                    *received += 1;
                    if received.is_multiple_of(ACK_EVERY) {
                        visitor.net().send_data(c, &Ask::PipeAck(*received).to_bytes()).await.map_err(text)?;
                    }
                    Ok(Some(b))
                }
                _ => Err("the site sent something that is not for the pipe".to_string()),
            },
            _ => Ok(None),
        }
    }
}

/// A link left on a local port. Dropping it closes the port and the link: whoever connects through it keeps
/// it alive (the faucet's probes used to leave their circuits open forever, and a gate fills up at 64).
pub struct Bridge {
    pub url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Leaves `link` on a local port and returns the address for the blockchain client.
pub async fn bridge(mut link: Link) -> Result<Bridge, String> {
    // The first path is built right away: it may take a while (channels to open), and errors show here.
    link.open().await?;
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let task = tokio::spawn(async move {
        loop {
            let (tcp, _) = crate::http::accept(&listener).await;
            if let Err(e) = link.open().await {
                eprintln!("{}", t!("could not open the path to the chain: {e}", "no se pudo abrir el camino a la cadena: {e}"));
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue; // when the local connection closes, the blockchain client tries again
            }
            if let Err(e) = carry(&mut link, tcp).await {
                eprintln!("{}", t!("the path to the chain was cut, building another: {e}", "se cortó el camino a la cadena, se arma otro: {e}"));
                link.close().await;
            }
        }
    });
    Ok(Bridge { url: format!("ws://127.0.0.1:{port}"), task })
}

/// Passes bytes between the local connection and the pipe until one of them closes.
async fn carry(link: &mut Link, tcp: TcpStream) -> Result<(), String> {
    let (mut read, mut write) = tcp.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let result = async {
        loop {
            // What the local program wrote goes out first; then wait a little for the circuit.
            loop {
                match rx.try_recv() {
                    Ok(bytes) => link.send(&bytes).await?,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => return Ok(()),
                }
            }
            match link.recv().await? {
                Some(b) if b.is_empty() => return Err("the node closed the connection".to_string()),
                Some(b) => write.write_all(&b).await.map_err(|e| e.to_string())?,
                None => {}
            }
        }
    }
    .await;
    reader.abort();
    result
}

/// `host:port` of a node's access, from its `ws://` address.
pub fn rpc_address(url: &str) -> Result<String, String> {
    let rest = url.strip_prefix("ws://").ok_or("the gate and the pipe need a ws:// node on the same machine")?;
    Ok(rest.trim_end_matches('/').to_string())
}

/// Serves a relay's bootstrap gate: each circuit, one connection to the node `rpc`.
pub async fn gateway(mut gates: mpsc::UnboundedReceiver<GateBytes>, keeper: Gatekeeper, rpc: String) {
    // Each circuit's pipe and the task that reads the node's answers. Dropping the sender alone would only
    // half-close the connection to the node: the reader is aborted too, so the connection really closes.
    let mut open: HashMap<(NodeId, u32), (mpsc::UnboundedSender<Vec<u8>>, tokio::task::JoinHandle<()>)> = HashMap::new();
    // When each circuit last brought something: a circuit idle for long is closed, so that clients that
    // vanish without closing (or a misbehaving one) cannot fill the gate.
    let mut last: HashMap<(NodeId, u32), std::time::Instant> = HashMap::new();
    while let Some(GateBytes { circuit, data }) = gates.recv().await {
        last.retain(|_, seen| seen.elapsed() < GATE_IDLE);
        open.retain(|key, (tx, reader)| {
            let alive = !tx.is_closed() && !reader.is_finished() && last.contains_key(key);
            if !alive {
                reader.abort();
            }
            alive
        });
        if data.is_empty() {
            // the circuit closed: the connection to the node is cut
            if let Some((_, reader)) = open.remove(&circuit) {
                reader.abort();
            }
            last.remove(&circuit);
            continue;
        }
        last.insert(circuit, std::time::Instant::now());
        if !open.contains_key(&circuit) {
            if open.len() >= MAX_GATES {
                keeper.reply(circuit, Vec::new());
                continue;
            }
            match TcpStream::connect(&rpc).await {
                Ok(tcp) => {
                    let keeper = keeper.clone();
                    let pipe = pipe_to(tcp, rpc.clone(), move |b| keeper.reply(circuit, b), MAX_RELAY_PAYLOAD);
                    open.insert(circuit, pipe);
                }
                Err(e) => {
                    eprintln!("{}", t!("the gate does not reach the node {rpc}: {e}", "la puerta no llega al nodo {rpc}: {e}"));
                    keeper.reply(circuit, Vec::new());
                    continue;
                }
            }
        }
        if let Some((tx, _)) = open.get(&circuit) {
            let _ = tx.send(data);
        }
    }
}

/// Largest request head kept while looking for its end; past it, the bytes go as they are.
const MAX_HEAD: usize = 16 * 1024;

/// Joins a connection to the node `host` (`host:port`) with a pipe: what arrives through the returned
/// channel goes to the node, and what the node answers goes out through `back`, in pieces of `chunk`. When
/// the node closes it says so with an empty piece. Aborting the returned task cuts the connection.
///
/// The `Host` of the first request is set to the node's own: the program on the other end wrote that of
/// its local port, and a node that is not in development mode refuses any `Host` but its own.
pub fn pipe_to(
    tcp: TcpStream,
    host: String,
    back: impl Fn(Vec<u8>) + Send + 'static,
    chunk: usize,
) -> (mpsc::UnboundedSender<Vec<u8>>, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (mut read, mut write) = tcp.into_split();
    let writer = tokio::spawn(async move {
        let mut head = Some(Vec::new());
        while let Some(data) = rx.recv().await {
            let data = match head.as_mut() {
                None => data,
                Some(buf) => {
                    buf.extend_from_slice(&data);
                    match buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        Some(end) => {
                            let mut out = with_host(&buf[..end + 4], &host);
                            out.extend_from_slice(&buf[end + 4..]);
                            head = None;
                            out
                        }
                        None if buf.len() > MAX_HEAD => head.take().unwrap_or_default(),
                        None => continue,
                    }
                }
            };
            if write.write_all(&data).await.is_err() {
                break;
            }
        }
    });
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; chunk];
        loop {
            match read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => back(buf[..n].to_vec()),
            }
        }
        back(Vec::new());
        writer.abort();
    });
    (tx, reader)
}

/// The request head `head` (ending in an empty line) with its `Host` set to `host`.
fn with_host(head: &[u8], host: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let mut out = String::with_capacity(head.len() + host.len());
    for line in text.split_inclusive("\r\n") {
        if line.len() >= 5 && line[..5].eq_ignore_ascii_case("host:") {
            out.push_str("Host: ");
            out.push_str(host);
            out.push_str("\r\n");
        } else {
            out.push_str(line);
        }
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_becomes_the_nodes_own() {
        let head = b"GET / HTTP/1.1\r\nhost: 127.0.0.1:41234\r\nUpgrade: websocket\r\n\r\n";
        let fixed = with_host(head, "127.0.0.1:9944");
        assert_eq!(fixed, b"GET / HTTP/1.1\r\nHost: 127.0.0.1:9944\r\nUpgrade: websocket\r\n\r\n");
    }

    #[test]
    fn rpc_address_comes_from_a_local_ws_url() {
        assert_eq!(rpc_address("ws://127.0.0.1:9944").unwrap(), "127.0.0.1:9944");
        assert_eq!(rpc_address("ws://127.0.0.1:9944/").unwrap(), "127.0.0.1:9944");
        assert!(rpc_address("wss://node.example:443").is_err());
    }
}
