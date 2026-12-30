//! A running relay: transport + core, with onion key rotation on the fly.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mr_cell::{NodeId, Out, RelayNode};
use mr_net::{Dir, Frame, Incoming, Multiaddr, NetError, PeerId, Transport};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::directory::{client_link_id, Directory, RelayEntry, SharedDirectory};

const MAX_ERRORS: usize = 200;
/// Exit data kept while nobody reads it.
const EXIT_QUEUE: usize = 256;

enum Control {
    Rotate { epoch: u32, reply: oneshot::Sender<Option<RelayEntry>> },
    Settle { payment: (NodeId, u32), cells: u64 },
    Limit(u32),
    OpenGate,
    Gate { circuit: (NodeId, u32), data: Vec<u8> },
}

/// Cells a relay carries per credit (1 MiB).
pub const CREDIT_CELLS: u64 = (1 << 20) / mr_cell::CELL_LEN as u64;
/// Free cells of a circuit at a charging relay: enough to build it and pay.
pub const FREE_CELLS: u64 = 32;

/// Voucher received for a circuit, waiting to be checked.
pub struct Payment {
    circuit: (NodeId, u32),
    /// Voucher, as the client sent it.
    pub voucher: Vec<u8>,
}

/// Bytes of the bootstrap gate: from a circuit towards the blockchain node. Empty: the circuit closed.
/// Answered with [`Gatekeeper::reply`].
pub struct GateBytes {
    /// Circuit: previous link and identifier.
    pub circuit: (NodeId, u32),
    /// Bytes.
    pub data: Vec<u8>,
}

/// Answers through the bootstrap gate of a running relay.
#[derive(Clone)]
pub struct Gatekeeper(mpsc::UnboundedSender<Control>);

impl Gatekeeper {
    /// Sends `data` to the circuit's client.
    pub fn reply(&self, circuit: (NodeId, u32), data: Vec<u8>) {
        let _ = self.0.send(Control::Gate { circuit, data });
    }
}

/// Credits payments at a running relay.
#[derive(Clone)]
pub struct Settler(mpsc::UnboundedSender<Control>);

impl Settler {
    /// Answers `payment` with `cells` more cells for its circuit; 0 refuses it.
    pub fn settle(&self, payment: &Payment, cells: u64) {
        let _ = self.0.send(Control::Settle { payment: payment.circuit, cells });
    }
}

/// Handle of a running relay.
pub struct RelayHandle {
    /// The relay's data for the directory, as it was at start-up.
    pub entry: RelayEntry,
    /// Data that ended at this relay as exit: (stream, data). Bounded: if nobody reads it, what does not
    /// fit is dropped, so a client cannot fill the relay's memory by sending it data.
    pub exits: mpsc::Receiver<(u16, Vec<u8>)>,
    /// Vouchers received. Each one must be answered with [`Settler::settle`].
    pub payments: mpsc::UnboundedReceiver<Payment>,
    /// What reaches the bootstrap gate, if it was opened ([`RelayHandle::open_gateway`]).
    pub gates: mpsc::UnboundedReceiver<GateBytes>,
    circuits: Arc<AtomicUsize>,
    errors: Arc<Mutex<Vec<String>>>,
    ctl: mpsc::UnboundedSender<Control>,
    task: JoinHandle<()>,
}

impl RelayHandle {
    /// Active circuits at the relay.
    pub fn circuit_count(&self) -> usize {
        self.circuits.load(Ordering::Relaxed)
    }

    /// Protocol errors seen (cells dropped), oldest first.
    pub fn errors(&self) -> Vec<String> {
        self.errors.lock().expect("error lock").clone()
    }

    /// Rotates the onion keys to `epoch` (must be higher than the current one). Returns the new directory
    /// entry, or `None` if it did not rotate. Existing circuits are not affected and the previous epoch is
    /// still accepted for building new circuits.
    pub async fn rotate(&self, epoch: u32) -> Option<RelayEntry> {
        let (tx, rx) = oneshot::channel();
        self.ctl.send(Control::Rotate { epoch, reply: tx }).ok()?;
        rx.await.ok().flatten()
    }

    /// Caps what the relay carries at `kib_per_sec` KiB/s adding both directions; 0 removes the cap.
    pub fn limit(&self, kib_per_sec: u32) {
        let _ = self.ctl.send(Control::Limit(kib_per_sec));
    }

    /// To credit the payments.
    pub fn settler(&self) -> Settler {
        Settler(self.ctl.clone())
    }

    /// Opens the bootstrap gate: the bytes arrive through [`RelayHandle::gates`].
    pub fn open_gateway(&self) -> Gatekeeper {
        let _ = self.ctl.send(Control::OpenGate);
        Gatekeeper(self.ctl.clone())
    }

    /// Stops the relay.
    pub fn stop(self) {
        self.task.abort();
    }
}

/// Starts a relay with epoch-0 keys. See [`spawn_relay_with`].
pub async fn spawn_relay(
    seed: [u8; 32],
    listen: Multiaddr,
    directory: SharedDirectory,
) -> Result<RelayHandle, NetError> {
    spawn_relay_with(seed, listen, directory, 0).await
}

/// Starts a relay. The link identity and the relay's ([`mr_id`]) come from `seed`, so restarting with the
/// same seed keeps both; the onion keys also depend on `key_epoch`.
/// The caller must publish `handle.entry` in the directory before others use it.
pub async fn spawn_relay_with(
    seed: [u8; 32],
    listen: Multiaddr,
    directory: SharedDirectory,
    key_epoch: u32,
) -> Result<RelayHandle, NetError> {
    start(seed, listen, directory, key_epoch, None).await
}

/// Like [`spawn_relay_with`], but every circuit has to pay: after [`FREE_CELLS`] cells without an
/// accepted voucher, it is closed. The vouchers come out through [`RelayHandle::payments`].
pub async fn spawn_charging_relay(
    seed: [u8; 32],
    listen: Multiaddr,
    directory: SharedDirectory,
    key_epoch: u32,
) -> Result<RelayHandle, NetError> {
    start(seed, listen, directory, key_epoch, Some(FREE_CELLS)).await
}

async fn start(
    seed: [u8; 32],
    listen: Multiaddr,
    directory: SharedDirectory,
    key_epoch: u32,
    free_cells: Option<u64>,
) -> Result<RelayHandle, NetError> {
    let mut transport = Transport::start_with(seed, listen, Directory::link_expect(&directory)).await?;
    let id = mr_id::RelayIdentity::from_seed(&seed).relay_id();
    let mut node = RelayNode::with_id(id, seed, key_epoch);
    if let Some(free) = free_cells {
        node.charge_circuits(free);
    }
    let peer_id = transport.peer_id();
    let listen_addr = transport.listen_addr().clone();
    let entry = RelayEntry {
        relay_id: node.id(),
        peer: peer_id,
        addr: listen_addr.clone(),
        onion: node.public(),
    };
    let sender = transport.sender();
    let (exit_tx, exits) = mpsc::channel(EXIT_QUEUE);
    let (pay_tx, payments) = mpsc::unbounded_channel();
    let (gate_tx, gates) = mpsc::unbounded_channel();
    let (ctl, mut ctl_rx) = mpsc::unbounded_channel::<Control>();
    let circuits = Arc::new(AtomicUsize::new(0));
    let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let task = {
        let circuits = circuits.clone();
        let errors = errors.clone();
        tokio::spawn(async move {
            // link -> PeerId, to be able to answer back to whoever spoke to us
            let mut clients: HashMap<NodeId, PeerId> = HashMap::new();
            // relays we extended circuits to
            let mut dialed: HashMap<PeerId, NodeId> = HashMap::new();
            let note = |msg: String| {
                let mut e = errors.lock().expect("error lock");
                if e.len() < MAX_ERRORS {
                    e.push(msg);
                }
            };
            let mut ctl_open = true;
            // Time it takes to send each cell at the requested cap, and when another can be sent.
            let mut per_cell = Duration::ZERO;
            let mut free_at = Instant::now();
            loop {
                let outs = tokio::select! {
                    event = transport.next() => {
                        let (peer, frame) = match event {
                            Some(Incoming::Frame(peer, frame)) => (peer, Some(frame)),
                            Some(Incoming::Gone(peer)) => (peer, None),
                            None => break,
                        };
                        let link = client_link_id(&peer);
                        let result = match frame.map(|f| (f.dir, f.cell)) {
                            None => {
                                clients.remove(&link);
                                Ok(node.link_lost(link, dialed.remove(&peer)))
                            }
                            // Forwards the link is opaque. It does not depend on the directory, which can
                            // change with circuits open.
                            Some((Dir::Forward, cell)) => {
                                clients.insert(link, peer);
                                node.handle_from_prev(link, cell)
                            }
                            // Backwards only whoever we chose as next hop may answer.
                            Some((Dir::Backward, cell)) => match dialed.get(&peer) {
                                Some(id) => node.handle_from_next(*id, cell),
                                None => {
                                    note("answer from a neighbour nobody spoke to".to_string());
                                    continue;
                                }
                            },
                        };
                        circuits.store(node.circuit_count(), Ordering::Relaxed);
                        match result {
                            Ok(outs) => outs,
                            Err(e) => {
                                note(format!("{e}"));
                                continue;
                            }
                        }
                    }
                    cmd = ctl_rx.recv(), if ctl_open => {
                        match cmd {
                            Some(Control::Rotate { epoch, reply }) => {
                                let changed = node.rotate(epoch);
                                let entry = if changed {
                                    Some(RelayEntry {
                                        relay_id: node.id(),
                                        peer: peer_id,
                                        addr: listen_addr.clone(),
                                        onion: node.public(),
                                    })
                                } else {
                                    None
                                };
                                let _ = reply.send(entry);
                                Vec::new()
                            }
                            Some(Control::Settle { payment: (prev, circ_id), cells }) => {
                                let outs = node.settle_payment(prev, circ_id, cells);
                                circuits.store(node.circuit_count(), Ordering::Relaxed);
                                outs
                            }
                            Some(Control::OpenGate) => {
                                node.open_gateway();
                                Vec::new()
                            }
                            Some(Control::Gate { circuit: (prev, circ_id), data }) => {
                                let outs = node.reply_gate(prev, circ_id, &data);
                                circuits.store(node.circuit_count(), Ordering::Relaxed);
                                outs
                            }
                            Some(Control::Limit(kib)) => {
                                per_cell = match kib {
                                    0 => Duration::ZERO,
                                    _ => Duration::from_secs_f64(mr_cell::CELL_LEN as f64 / 1024.0 / f64::from(kib)),
                                };
                                Vec::new()
                            }
                            None => {
                                ctl_open = false;
                                Vec::new()
                            }
                        }
                    }
                };
                if !per_cell.is_zero() && !outs.is_empty() {
                    // Wait before reading more: the neighbours notice they have to slow down.
                    let now = Instant::now();
                    if free_at > now + Duration::from_millis(5) {
                        tokio::time::sleep_until(free_at).await;
                    }
                    free_at = free_at.max(now) + per_cell * outs.len() as u32;
                }
                for out in outs {
                    match out {
                        Out::ToPrev { prev, cell } => match clients.get(&prev) {
                            Some(&p) => {
                                let _ = sender.send(p, None, Frame::new(Dir::Backward, cell)).await;
                            }
                            None => note("ToPrev towards an unknown link".to_string()),
                        },
                        Out::ToNext { node: next, cell } => {
                            let target = directory
                                .read()
                                .expect("directory")
                                .get(&next)
                                .map(|e| (e.peer, Some(e.addr.clone())))
                                // a relay that left the directory keeps its circuits
                                .or_else(|| dialed.iter().find(|(_, id)| **id == next).map(|(p, _)| (*p, None)));
                            match target {
                                Some((p, addr)) => {
                                    dialed.insert(p, next);
                                    let _ = sender.send(p, addr, Frame::new(Dir::Forward, cell)).await;
                                }
                                None => note("next hop outside the directory".to_string()),
                            }
                        }
                        Out::Pay { prev, circ_id, voucher } => {
                            let _ = pay_tx.send(Payment { circuit: (prev, circ_id), voucher });
                        }
                        Out::Exit { stream_id, data } => {
                            let _ = exit_tx.try_send((stream_id, data));
                        }
                        Out::Gate { prev, circ_id, data } => {
                            let _ = gate_tx.send(GateBytes { circuit: (prev, circ_id), data });
                        }
                    }
                }
            }
        })
    };

    Ok(RelayHandle { entry, exits, payments, gates, circuits, errors, ctl, task })
}
