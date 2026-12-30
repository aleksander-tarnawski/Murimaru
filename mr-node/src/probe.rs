//! Probes: measuring a relay with traffic whose shape cannot be told apart from a client's.
//!
//! The measured relay always sits **in the middle** of three-hop circuits, so it only sees encrypted cells
//! going back and forth. The last hop returns what it receives. The other two relays change on every
//! attempt: if one is slow or malicious, it only spoils that attempt.
//!
//! What is measured is what a user would get through that relay. **Known limit:** several relays sharing
//! one connection are measured one at a time and each seems to have all of it.

use std::sync::Arc;
use std::time::Duration;

use mr_cell::{ClientEvent, NodeId, RelayCmd, CELL_LEN};
use mr_crypto::random_bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::client::{ClientError, NetClient, VoucherRequest};
use crate::directory::SharedDirectory;
use crate::relay::CREDIT_CELLS;

/// Simultaneous circuits of a measurement: a single one would be limited by distance more than speed.
const FLOWS: usize = 3;
/// Cells on the way per circuit.
const WINDOW: u64 = 256;
/// Credits paid at each hop of each circuit.
const CREDITS: u64 = 4;
/// Echoes of each circuit: what those credits cover, there and back, without renewing the payment.
const ECHOES: u64 = (CREDITS * CREDIT_CELLS - 600) / 2;
/// Longest duration of the sending.
const LONGEST: Duration = Duration::from_secs(10);
/// Payload of each echo.
const PAYLOAD: usize = 1200;
/// Attempts, through different relays when possible, before giving up the measured one as down.
const TRIES: usize = 3;

/// Who pays for the probes ([`NetClient::set_payer`]).
pub type Payer = mpsc::UnboundedSender<VoucherRequest>;

/// Path with `target` in the middle and two random relays. Avoids `me`, the auditor's own, if there are
/// others.
fn path(dir: &SharedDirectory, target: NodeId, me: Option<NodeId>) -> Option<[NodeId; 3]> {
    let d = dir.read().expect("directory");
    let mut pool: Vec<NodeId> = d.ids().into_iter().filter(|id| *id != target).collect();
    for unwanted in [|_: &_, id: &NodeId, me| Some(*id) == me, |d: &crate::Directory, id: &NodeId, _| d.is_down(id)] {
        let better: Vec<NodeId> = pool.iter().copied().filter(|id| !unwanted(&*d, id, me)).collect();
        if better.len() >= 2 {
            pool = better;
        }
    }
    if pool.len() < 2 {
        return None;
    }
    let mut pick = || pool.swap_remove(u64::from_le_bytes(random_bytes::<8>()) as usize % pool.len());
    let first = pick();
    Some([first, target, pick()])
}

/// A new client each time: with another link identity, the auditor is not recognized from one probe to the next.
async fn client(dir: &SharedDirectory) -> Result<NetClient, ClientError> {
    Ok(NetClient::start(random_bytes::<32>(), Arc::clone(dir)).await?)
}

/// Does `target` answer? Spends nothing: building a circuit fits in the free cells.
/// `None` if there are no relays to reach it.
pub async fn reach(dir: &SharedDirectory, target: NodeId, me: Option<NodeId>) -> Option<bool> {
    for _ in 0..TRIES {
        let path = path(dir, target, me)?;
        let Ok(mut net) = client(dir).await else { continue };
        // Reaching the second hop is enough.
        if let Ok(cid) = net.open_circuit(&path[..2]).await {
            let _ = net.close_circuit(cid).await;
            return Some(true);
        }
    }
    Some(false)
}

/// Speed of `target` in KiB/s, adding both directions. `None` if it answered in no attempt.
pub async fn speed(
    dir: &SharedDirectory,
    target: NodeId,
    me: Option<NodeId>,
    payer: Option<&Payer>,
) -> Option<u32> {
    for _ in 0..TRIES {
        if let Ok(kib) = run(dir, target, me, payer).await {
            return Some(kib);
        }
    }
    None
}

async fn run(
    dir: &SharedDirectory,
    target: NodeId,
    me: Option<NodeId>,
    payer: Option<&Payer>,
) -> Result<u32, ClientError> {
    let mut net = client(dir).await?;
    if let Some(p) = payer {
        net.set_payer(p.clone());
        net.set_prepay(CREDITS);
    }
    let mut flows = Vec::new();
    for _ in 0..FLOWS {
        let path = path(dir, target, me).ok_or(ClientError::UnknownRelay)?;
        flows.push(Flow { cid: net.open_circuit(&path).await?, sent: 0, back: 0 });
    }
    // Random and not zeros, so nobody can answer without having received.
    let mut noise = [0u8; PAYLOAD];
    for part in noise.chunks_mut(32) {
        part.copy_from_slice(&random_bytes::<32>()[..part.len()]);
    }

    let start = Instant::now();
    for f in &mut flows {
        for _ in 0..WINDOW.min(ECHOES) {
            f.send(&mut net, &mut noise).await?;
        }
    }
    let rate = |flows: &[Flow]| {
        let cells: u64 = flows.iter().map(|f| 2 * f.back).sum();
        (cells * CELL_LEN as u64) as f64 / 1024.0 / start.elapsed().as_secs_f64().max(0.001)
    };
    // Each time a circuit finishes, what **all** of them carried so far is looked at, and the best moment
    // counts. So a slow neighbour does not drag the other circuits down, and serving them one at a time
    // inflates nothing.
    let (mut best, mut done) = (0.0_f64, 0);
    while done + 1 < FLOWS && flows.iter().any(|f| net.is_open(f.cid)) && start.elapsed() < LONGEST {
        let left = LONGEST.saturating_sub(start.elapsed()).min(Duration::from_secs(1));
        let (cid, event) = match net.next_event(left).await {
            Ok(e) => e,
            Err(ClientError::Timeout) => continue,
            Err(e) => return Err(e),
        };
        let Some(f) = flows.iter_mut().find(|f| f.cid == cid) else { continue };
        let ClientEvent::Command { hop: 2, cmd: RelayCmd::EchoReply, payload, .. } = event else { continue };
        noise[..8].copy_from_slice(&f.back.to_be_bytes());
        if payload != noise {
            return Err(ClientError::Cell(mr_cell::CellError::Protocol("echo differs")));
        }
        f.back += 1;
        if f.sent < ECHOES {
            // if the circuit closed, the others go on
            let _ = f.send(&mut net, &mut noise).await;
        } else if f.back == ECHOES {
            done += 1;
            best = best.max(rate(&flows));
        }
    }
    if done == 0 {
        best = rate(&flows); // too slow to finish, or cut off: the whole wait counts
    }
    for f in &flows {
        let _ = net.close_circuit(f.cid).await;
    }
    if best == 0.0 {
        return Err(ClientError::Timeout);
    }
    Ok(best.min(f64::from(u32::MAX)) as u32)
}

struct Flow {
    cid: u32,
    sent: u64,
    back: u64,
}

impl Flow {
    async fn send(&mut self, net: &mut NetClient, noise: &mut [u8; PAYLOAD]) -> Result<(), ClientError> {
        noise[..8].copy_from_slice(&self.sent.to_be_bytes());
        net.send_cmd(self.cid, 2, RelayCmd::Echo, 0, &noise[..]).await?;
        self.sent += 1;
        Ok(())
    }
}
