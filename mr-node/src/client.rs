//! Circuit originator over the real transport (used by clients and services).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::time::Duration;

use mr_cell::{
    dir_get_payload, dir_put_payloads, BlobAssembler, Cell, CellError, ClientCircuit, ClientEvent,
    DirReply, NodeId, RelayCmd, DIR_MAX_PER_POSITION,
};
use mr_crypto::DirKeys;
use mr_net::{Dir, Frame, Incoming, Multiaddr, NetError, PeerId, Sender, Transport};
use tokio::sync::{mpsc, oneshot};

use crate::directory::{Directory, SharedDirectory};
use crate::relay::CREDIT_CELLS;

/// Longest wait per step (handshake, a relay's answer).
const DEFAULT_STEP: Duration = Duration::from_secs(20);
/// Longest wait per hop when building a circuit.
const BUILD_STEP: Duration = Duration::from_secs(8);

/// Errors of the network client.
#[derive(Debug)]
pub enum ClientError {
    /// Transport failure.
    Net(NetError),
    /// Cell or protocol failure.
    Cell(CellError),
    /// A voucher could not be obtained, or the relay of the given hop refused it.
    Unpaid(usize),
    /// Relay missing from the directory.
    UnknownRelay,
    /// Circuit that does not exist.
    UnknownCircuit,
    /// The wait ran out.
    Timeout,
    /// The transport closed.
    Closed,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for ClientError {}

impl From<NetError> for ClientError {
    fn from(e: NetError) -> Self {
        ClientError::Net(e)
    }
}

impl From<CellError> for ClientError {
    fn from(e: CellError) -> Self {
        ClientError::Cell(e)
    }
}

/// Paid cells below which a circuit's payment is renewed. It must comfortably exceed whatever may be on
/// the way ([`crate::FREE_CELLS`] does not cover a download).
const RENEW_BELOW: u64 = 512;
/// Credits of each payment, per hop, unless asked otherwise.
const CREDITS_PER_PAYMENT: u64 = 1;

/// Request for a voucher to whoever keeps the payment channels.
pub struct VoucherRequest {
    /// Relay that will get paid.
    pub relay: NodeId,
    /// Credits the voucher adds. With 0 the channel is only prepared, nothing is spent.
    pub credits: u64,
    /// Answer: the voucher, or `None` if it could not be made.
    pub reply: oneshot::Sender<Option<Vec<u8>>>,
}

struct Circ {
    circuit: ClientCircuit,
    first_peer: PeerId,
    first_addr: Multiaddr,
    path: Vec<NodeId>,
    /// Paid cells it has left.
    paid: u64,
}

/// Network client: handles several circuits over one transport.
pub struct NetClient {
    transport: Transport,
    sender: Sender,
    dir: SharedDirectory,
    circuits: HashMap<u32, Circ>,
    pending: VecDeque<(u32, ClientEvent)>,
    next_circ: u32,
    step: Duration,
    payer: Option<mpsc::UnboundedSender<VoucherRequest>>,
    prepay: u64,
}

impl NetClient {
    /// Starts a client with a link identity derived from `seed`.
    pub async fn start(seed: [u8; 32], dir: SharedDirectory) -> Result<NetClient, NetError> {
        let transport =
            Transport::start_with(seed, "/ip4/127.0.0.1/tcp/0".parse().expect("address"), Directory::link_expect(&dir)).await?;
        let sender = transport.sender();
        Ok(NetClient {
            transport,
            sender,
            dir,
            circuits: HashMap::new(),
            pending: VecDeque::new(),
            next_circ: 1,
            step: DEFAULT_STEP,
            payer: None,
            prepay: CREDITS_PER_PAYMENT,
        })
    }

    /// Changes the longest wait per step (20 s by default).
    pub fn set_step(&mut self, step: Duration) {
        self.step = step;
    }

    /// From now on pays the circuits with the vouchers `payer` hands over.
    pub fn set_payer(&mut self, payer: mpsc::UnboundedSender<VoucherRequest>) {
        self.payer = Some(payer);
    }

    /// Credits paid at once at each hop (1 by default).
    pub fn set_prepay(&mut self, credits: u64) {
        self.prepay = credits;
    }

    /// Is the circuit still open?
    pub fn is_open(&self, cid: u32) -> bool {
        self.circuits.contains_key(&cid)
    }

    /// Asks for a voucher of `credits` credits for each relay at once. `Err` carries the first that failed.
    async fn vouchers(&self, relays: &[NodeId], credits: u64) -> Result<Vec<Vec<u8>>, ClientError> {
        let Some(payer) = &self.payer else { return Ok(Vec::new()) };
        let mut waiting = Vec::new();
        for &relay in relays {
            let (reply, rx) = oneshot::channel();
            let _ = payer.send(VoucherRequest { relay, credits, reply });
            waiting.push(rx);
        }
        let mut got = Vec::new();
        for (hop, rx) in waiting.into_iter().enumerate() {
            got.push(rx.await.ok().flatten().ok_or(ClientError::Unpaid(hop))?);
        }
        Ok(got)
    }

    /// Opens at once the payment channels missing with `relays`, so as not to wait a block for each
    /// circuit. Spends nothing.
    pub async fn prepare_payments(&self, relays: &[NodeId]) -> Result<(), ClientError> {
        self.vouchers(relays, 0).await.map(|_| ())
    }

    /// Pays all the relays of a circuit in advance and waits for their acknowledgement.
    async fn pay(&mut self, cid: u32) -> Result<(), ClientError> {
        let path = self.circuits.get(&cid).ok_or(ClientError::UnknownCircuit)?.path.clone();
        let vouchers = self.vouchers(&path, self.prepay).await?;
        for (hop, v) in vouchers.iter().enumerate() {
            // An ML-DSA voucher does not fit in a cell: it travels in pieces.
            for chunk in mr_cell::pay_chunks(v).map_err(|_| ClientError::Unpaid(hop))? {
                self.send_cmd(cid, hop, RelayCmd::Pay, 0, &chunk).await?;
            }
        }
        for hop in 0..vouchers.len() {
            let ack = |e: &ClientEvent| {
                matches!(e, ClientEvent::Command { hop: h, cmd: RelayCmd::PayAck, .. } if *h == hop)
            };
            match self.wait_without_paying(cid, ack, self.step).await? {
                ClientEvent::Command { payload, .. } if payload == [0] => {}
                _ => return Err(ClientError::Unpaid(hop)),
            }
        }
        if let Some(c) = self.circuits.get_mut(&cid) {
            c.paid += self.prepay * CREDIT_CELLS;
        }
        Ok(())
    }

    /// Renews the payment of the circuits that are running low. One that cannot be paid is closed.
    async fn renew(&mut self) -> Result<(), ClientError> {
        if self.payer.is_none() {
            return Ok(());
        }
        let low: Vec<u32> =
            self.circuits.iter().filter(|(_, c)| c.paid < RENEW_BELOW).map(|(id, _)| *id).collect();
        for cid in low {
            if self.pay(cid).await.is_err() && self.is_open(cid) {
                self.close_circuit(cid).await?;
            }
        }
        Ok(())
    }

    /// Builds a circuit through the relays `path` (identifiers) and waits for each extension.
    pub async fn open_circuit(&mut self, path: &[NodeId]) -> Result<u32, ClientError> {
        let first = path.first().ok_or(ClientError::UnknownRelay)?;
        let (first_peer, first_addr) = {
            let d = self.dir.read().expect("directory");
            let e = d.get(first).ok_or(ClientError::UnknownRelay)?;
            (e.peer, e.addr.clone())
        };
        let cid = self.next_circ;
        self.next_circ += 1;
        // The channels first: opening them waits a block, and relays do not wait that long.
        self.prepare_payments(path).await?;
        let circuit = ClientCircuit::new(cid);
        // `paid` stays at the maximum while building: until all hops are there, there is nobody to pay.
        let circ = Circ { circuit, first_peer, first_addr, path: path.to_vec(), paid: u64::MAX };
        self.circuits.insert(cid, circ);
        if let Err(e) = self.build(cid, path).await {
            // What was built is closed; if the first relay does not answer, never mind.
            let _ = self.close_circuit(cid).await;
            self.circuits.remove(&cid);
            return Err(e);
        }
        Ok(cid)
    }

    async fn build(&mut self, cid: u32, path: &[NodeId]) -> Result<(), ClientError> {
        for (i, id) in path.iter().enumerate() {
            let public = {
                let d = self.dir.read().expect("directory");
                d.get(id).ok_or(ClientError::UnknownRelay)?.onion.clone()
            };
            let cell = self.circuits.get_mut(&cid).expect("circuit").circuit.begin(&public)?;
            self.send_cell(cid, cell).await?;
            let want = i + 1;
            let step = self.step.min(BUILD_STEP);
            if let Err(e) = self.wait_for(cid, |e| *e == ClientEvent::HopAdded(want), step).await {
                self.dir.write().expect("directory").mark_down(id);
                return Err(e);
            }
        }
        if self.payer.is_some() {
            self.circuits.get_mut(&cid).ok_or(ClientError::UnknownCircuit)?.paid = 0;
            self.pay(cid).await?;
        }
        Ok(())
    }

    async fn send_cell(&mut self, cid: u32, cell: Cell) -> Result<(), ClientError> {
        let c = self.circuits.get_mut(&cid).ok_or(ClientError::UnknownCircuit)?;
        c.paid = c.paid.saturating_sub(1);
        self.sender
            .send(c.first_peer, Some(c.first_addr.clone()), Frame::new(Dir::Forward, cell))
            .await?;
        Ok(())
    }

    /// Sends a relay command to hop `hop` of circuit `cid`.
    pub async fn send_cmd(
        &mut self,
        cid: u32,
        hop: usize,
        cmd: RelayCmd,
        stream_id: u16,
        payload: &[u8],
    ) -> Result<(), ClientError> {
        let cell = self
            .circuits
            .get_mut(&cid)
            .ok_or(ClientError::UnknownCircuit)?
            .circuit
            .send_cmd(hop, cmd, stream_id, payload)?;
        self.send_cell(cid, cell).await
    }

    /// Sends data to the last hop (including the end-to-end layer, if there is one).
    pub async fn send_data(&mut self, cid: u32, data: &[u8]) -> Result<(), ClientError> {
        let cell = self
            .circuits
            .get_mut(&cid)
            .ok_or(ClientError::UnknownCircuit)?
            .circuit
            .send_data(data)?;
        self.send_cell(cid, cell).await
    }

    /// Adds a hop with keys already agreed (end-to-end layer).
    pub fn add_hop(&mut self, cid: u32, fwd: DirKeys, bwd: DirKeys) -> Result<(), ClientError> {
        self.circuits
            .get_mut(&cid)
            .ok_or(ClientError::UnknownCircuit)?
            .circuit
            .add_hop(fwd, bwd);
        Ok(())
    }

    /// Closes a circuit (the relays delete it hop by hop).
    pub async fn close_circuit(&mut self, cid: u32) -> Result<(), ClientError> {
        let cell = self.circuits.get(&cid).ok_or(ClientError::UnknownCircuit)?.circuit.destroy();
        self.send_cell(cid, cell).await?;
        self.circuits.remove(&cid);
        Ok(())
    }

    /// Reads a frame from the transport and keeps the resulting event, if any.
    async fn pump_one(&mut self, within: Duration) -> Result<(), ClientError> {
        let event = tokio::time::timeout(within, self.transport.next())
            .await
            .map_err(|_| ClientError::Timeout)?
            .ok_or(ClientError::Closed)?;
        let frame = match event {
            Incoming::Frame(_, frame) => frame,
            Incoming::Gone(peer) => {
                self.circuits.retain(|_, c| c.first_peer != peer);
                return Ok(());
            }
        };
        let cid = frame.cell.circ_id;
        let circ = match self.circuits.get_mut(&cid) {
            Some(c) => c,
            None => return Ok(()), // cell of a circuit already closed: ignored
        };
        circ.paid = circ.paid.saturating_sub(1);
        match circ.circuit.recv(frame.cell) {
            Ok(ev) => self.pending.push_back((cid, ev)),
            Err(CellError::Destroyed) => {
                self.circuits.remove(&cid);
            }
            Err(e) => return Err(ClientError::Cell(e)),
        }
        Ok(())
    }

    /// Waits for an event of circuit `cid` that meets `pred`; the others are kept. Fails at once if the
    /// circuit closes.
    pub async fn wait_for<F>(
        &mut self,
        cid: u32,
        pred: F,
        within: Duration,
    ) -> Result<ClientEvent, ClientError>
    where
        F: Fn(&ClientEvent) -> bool,
    {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            // Bit by bit, to renew payments during a long wait with a lot of traffic too.
            self.renew().await?;
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.wait_some(cid, &pred, left).await? {
                Some(ev) => return Ok(ev),
                None => continue,
            }
        }
    }

    async fn wait_without_paying<F>(
        &mut self,
        cid: u32,
        pred: F,
        within: Duration,
    ) -> Result<ClientEvent, ClientError>
    where
        F: Fn(&ClientEvent) -> bool,
    {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if let Some(ev) = self.wait_some(cid, &pred, left).await? {
                return Ok(ev);
            }
        }
    }

    /// Looks for the event among those kept and, if it is not there, reads **one** frame.
    async fn wait_some<F>(
        &mut self,
        cid: u32,
        pred: &F,
        left: Duration,
    ) -> Result<Option<ClientEvent>, ClientError>
    where
        F: Fn(&ClientEvent) -> bool,
    {
        if let Some(i) = self.pending.iter().position(|(c, e)| *c == cid && pred(e)) {
            return Ok(self.pending.remove(i).map(|(_, ev)| ev));
        }
        if !self.is_open(cid) {
            return Err(ClientError::Cell(CellError::Destroyed));
        }
        if left.is_zero() {
            return Err(ClientError::Timeout);
        }
        self.pump_one(left).await?;
        Ok(None)
    }

    /// Next event of any circuit (kept ones first). For service loops.
    pub async fn next_event(&mut self, within: Duration) -> Result<(u32, ClientEvent), ClientError> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            self.renew().await?;
            if let Some(ev) = self.pending.pop_front() {
                return Ok(ev);
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(ClientError::Timeout);
            }
            self.pump_one(left).await?;
        }
    }

    /// Waits for a data or command event with the default wait.
    pub async fn wait_event<F>(&mut self, cid: u32, pred: F) -> Result<ClientEvent, ClientError>
    where
        F: Fn(&ClientEvent) -> bool,
    {
        self.wait_for(cid, pred, self.step).await
    }

    /// Publishes `blob` at the last relay of `path` (last element) and returns the `DirAck` status
    /// (0 = stored, 1 = refused).
    pub async fn dir_put(
        &mut self,
        path: &[NodeId],
        position: &[u8; 32],
        blob: &[u8],
    ) -> Result<u8, ClientError> {
        let cid = self.open_circuit(path).await?;
        let last = path.len() - 1;
        for p in dir_put_payloads(position, blob)? {
            self.send_cmd(cid, last, RelayCmd::DirPut, 0, &p).await?;
        }
        let ev = self
            .wait_for(
                cid,
                |e| matches!(e, ClientEvent::Command { cmd: RelayCmd::DirAck, .. }),
                self.step,
            )
            .await?;
        self.close_circuit(cid).await?;
        match ev {
            ClientEvent::Command { payload, .. } => {
                payload.first().copied().ok_or(ClientError::Cell(CellError::BadLength))
            }
            _ => Err(ClientError::Cell(CellError::BadState)),
        }
    }

    /// Asks the last relay of `path` for all the descriptors of `position`.
    pub async fn dir_get_all(
        &mut self,
        path: &[NodeId],
        position: &[u8; 32],
    ) -> Result<Vec<Vec<u8>>, ClientError> {
        let cid = self.open_circuit(path).await?;
        let last = path.len() - 1;
        let mut blobs = Vec::new();
        for index in 0..DIR_MAX_PER_POSITION as u8 {
            let req = dir_get_payload(position, index);
            self.send_cmd(cid, last, RelayCmd::DirGet, 0, &req).await?;
            let mut asm = BlobAssembler::new();
            let reply = loop {
                let ev = self
                    .wait_for(
                        cid,
                        |e| matches!(e, ClientEvent::Command { cmd: RelayCmd::DirChunk, .. }),
                        self.step,
                    )
                    .await?;
                if let ClientEvent::Command { payload, .. } = ev {
                    if let Some(r) = asm.push(&payload)? {
                        break r;
                    }
                }
            };
            match reply {
                DirReply::Blob(b) => blobs.push(b),
                DirReply::NoMore => break,
            }
        }
        self.close_circuit(cid).await?;
        Ok(blobs)
    }
}
