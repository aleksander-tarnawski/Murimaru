//! Relay side of a telescoping circuit (pure core: no network, no threads).
//!
//! The relay opens no connections: `handle_*` returns [`Out`] and whoever uses it (a simulator, or the
//! `libp2p` network layer) delivers each cell to the given destination.
//!
//! Circuits are identified by `(previous_link, circ_id)`: two different links may use the same
//! `circ_id`. The identifiers towards the next hop (`out_id`) are assigned by the relay itself and are
//! unique in it.
//!
//! Besides forwarding, a relay can act as an **introduction point** (tokens), a **rendezvous point**
//! (cookies and the splice of two circuits) or a data exit.

use std::collections::{HashMap, VecDeque};

use mr_crypto::{
    init_key_epoch, random_bytes, relay_id_from_seed, relay_respond, CryptoError, LayerCipher,
    RelayOnionPublic, RelayOnionSecret, HS_INIT_LEN, HS_REPLY_LEN,
};
use zeroize::Zeroize;

use crate::cell::{Cell, CellCmd, CellError, BODY_LEN};
use crate::dir::{
    DIR_ACK_OK, DIR_ACK_REJECTED, DIR_BLOB_LEN, DIR_GET_CHUNK_LEN, DIR_MAX_PER_POSITION,
    DIR_MAX_POSITIONS, DIR_PUT_HDR_LEN,
};
use crate::relay_cell::{build_body, parse, relay_backward, relay_forward, RelayCmd};

/// Identifier of a relay, or of a client's link (32 bytes).
pub type NodeId = [u8; 32];

/// Key of a circuit at a relay: (previous link, `circ_id` on that link).
type CircKey = (NodeId, u32);

/// Result of processing a cell.
#[derive(Debug, PartialEq, Eq)]
pub enum Out {
    /// Send backwards, to the link `prev` (a relay or a client), with the `circ_id` already adjusted.
    ToPrev {
        /// Destination link.
        prev: NodeId,
        /// Cell to deliver.
        cell: Cell,
    },
    /// Send to the relay `node` (next hop), with the `circ_id` already adjusted.
    ToNext {
        /// Destination relay.
        node: NodeId,
        /// Cell to deliver.
        cell: Cell,
    },
    /// Payment voucher received by the circuit `(prev, circ_id)`. Whoever uses the core checks it and
    /// calls [`RelayNode::settle_payment`].
    Pay {
        /// Previous link of the circuit.
        prev: NodeId,
        /// Identifier of the circuit on that link.
        circ_id: u32,
        /// Voucher.
        voucher: Vec<u8>,
    },
    /// Bootstrap gate bytes towards the relay's blockchain node, from the circuit `(prev, circ_id)`.
    /// Empty: the circuit closed. Answered with [`RelayNode::reply_gate`].
    Gate {
        /// Previous link of the circuit.
        prev: NodeId,
        /// Identifier of the circuit on that link.
        circ_id: u32,
        /// Bytes.
        data: Vec<u8>,
    },
    /// Data that ends at this relay (circuit exit).
    Exit {
        /// Stream.
        stream_id: u16,
        /// Payload.
        data: Vec<u8>,
    },
}

struct RelayCircuit {
    fwd: LayerCipher,
    bwd: LayerCipher,
    next: Option<(NodeId, u32)>,
    extended: bool,
    /// Cells it can still carry (only counts if the relay charges).
    cells_left: u64,
    /// Pieces received of the voucher in progress.
    pay: Vec<u8>,
    /// Next piece expected.
    pay_next: u8,
    /// Uses the bootstrap gate: does not pay, but has a cap of cells.
    gate: bool,
}

/// Cells of a circuit through the bootstrap gate (about 13 MB): enough to read the chain's public data and
/// open an access purse. The gate does not charge because whoever uses it has nothing to pay with yet.
pub const FREE_GATE_CELLS: u64 = 10_000;

fn empty_cell(circ_id: u32, cmd: CellCmd) -> Cell {
    Cell { circ_id, cmd, body: [0u8; BODY_LEN] }
}

fn take32(p: &[u8]) -> Result<[u8; 32], CellError> {
    if p.len() != 32 {
        return Err(CellError::BadLength);
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(p);
    Ok(a)
}

/// Publication of a descriptor in progress on a circuit.
struct Upload {
    position: [u8; 32],
    total: u8,
    next: u8,
    buf: Vec<u8>,
}

enum UploadState {
    Bad,
    More,
    Done,
}

/// A relay: identity, onion keys and active circuits.
pub struct RelayNode {
    id: NodeId,
    seed: [u8; 32],
    /// Current onion keys, the newest first (the current one and the previous one).
    secrets: Vec<RelayOnionSecret>,
    circuits: HashMap<CircKey, RelayCircuit>,
    out_to_in: HashMap<(NodeId, u32), CircKey>,
    next_out_id: u32,
    intro: HashMap<[u8; 32], CircKey>,
    rend: HashMap<[u8; 32], CircKey>,
    splice: HashMap<CircKey, CircKey>,
    blob_len: usize,
    store: HashMap<[u8; 32], Vec<Vec<u8>>>,
    /// Positions in the order they were first stored, to drop the oldest when the store is full.
    store_order: VecDeque<[u8; 32]>,
    uploads: HashMap<CircKey, Upload>,
    /// Free cells of each new circuit; `None` = no charging.
    free_cells: Option<u64>,
    /// Circuit that ran out of paid cells during the current operation.
    unpaid: Option<CircKey>,
    /// Whether it offers the bootstrap gate towards its blockchain node.
    gateway: bool,
}

impl RelayNode {
    /// New relay with random identity and onion keys (key epoch 0).
    pub fn new() -> Self {
        RelayNode::from_seed(random_bytes::<32>(), 0)
    }

    /// Relay with identity and keys derived from `seed`: the same seed always gives the same identifier;
    /// the onion keys also depend on the epoch.
    pub fn from_seed(seed: [u8; 32], key_epoch: u32) -> Self {
        RelayNode::with_id(relay_id_from_seed(&seed), seed, key_epoch)
    }

    /// Same as [`RelayNode::from_seed`] with a given identifier: the one it has on the chain.
    pub fn with_id(id: NodeId, seed: [u8; 32], key_epoch: u32) -> Self {
        RelayNode {
            id,
            secrets: vec![RelayOnionSecret::from_seed(id, &seed, key_epoch)],
            seed,
            circuits: HashMap::new(),
            out_to_in: HashMap::new(),
            next_out_id: 0,
            intro: HashMap::new(),
            rend: HashMap::new(),
            splice: HashMap::new(),
            blob_len: DIR_BLOB_LEN,
            store: HashMap::new(),
            store_order: VecDeque::new(),
            uploads: HashMap::new(),
            free_cells: None,
            unpaid: None,
            gateway: false,
        }
    }

    /// Offers the bootstrap gate ([`RelayCmd::Gate`]): whoever has nothing to pay with yet reaches the
    /// chain this way.
    pub fn open_gateway(&mut self) {
        self.gateway = true;
    }

    /// Starts charging: each new circuit has `free` cells to build itself and pay.
    /// Relay cells count in both directions. When they run out, the circuit is closed.
    pub fn charge_circuits(&mut self, free: u64) {
        self.free_cells = Some(free);
    }

    /// Result of checking a voucher ([`Out::Pay`]): adds `cells` cells to the circuit (0 = voucher
    /// refused) and returns the answer for the client, if the circuit still exists.
    pub fn settle_payment(&mut self, prev: NodeId, circ_id: u32, cells: u64) -> Vec<Out> {
        let key = (prev, circ_id);
        if let Some(c) = self.circuits.get_mut(&key) {
            c.cells_left = c.cells_left.saturating_add(cells);
        }
        let ack = self.originate(key, RelayCmd::PayAck, 0, &[u8::from(cells == 0)]).map(|o| vec![o]);
        self.cut_if_unpaid(ack).unwrap_or_default()
    }

    /// Takes one cell from the circuit. Fails, and marks it to be closed, if it has none left.
    fn charge(&mut self, key: CircKey) -> Result<(), CellError> {
        let charging = self.free_cells.is_some();
        let c = self.circuits.get_mut(&key).ok_or(CellError::UnknownCircuit)?;
        if !charging && !c.gate {
            return Ok(());
        }
        match c.cells_left.checked_sub(1) {
            Some(left) => c.cells_left = left,
            None => {
                self.unpaid = Some(key);
                return Err(CellError::Unpaid);
            }
        }
        Ok(())
    }

    /// If the operation left a circuit unpaid, closes it and tells both sides.
    fn cut_if_unpaid(&mut self, result: Result<Vec<Out>, CellError>) -> Result<Vec<Out>, CellError> {
        let Some(key) = self.unpaid.take() else { return result };
        let mut outs = self.remove_circuit(key);
        outs.push(Out::ToPrev { prev: key.0, cell: empty_cell(key.1, CellCmd::Destroy) });
        Ok(outs)
    }

    /// Identifier of the relay.
    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Current public onion key (the one that would go to the directory).
    pub fn public(&self) -> RelayOnionPublic {
        self.secrets[0].public()
    }

    /// Epoch of the current onion key.
    pub fn key_epoch(&self) -> u32 {
        self.secrets[0].key_epoch()
    }

    /// Rotates to the keys of `key_epoch`, which must be higher than the current one. The previous one is
    /// kept (clients with a slightly old directory can still build circuits) and any older one is
    /// destroyed. Returns `false` if it did not rotate.
    pub fn rotate(&mut self, key_epoch: u32) -> bool {
        if key_epoch <= self.key_epoch() {
            return false;
        }
        let fresh = RelayOnionSecret::from_seed(self.id, &self.seed, key_epoch);
        self.secrets.insert(0, fresh);
        self.secrets.truncate(2);
        true
    }

    /// Descriptors kept at a position of the ring.
    pub fn stored_count(&self, position: &[u8; 32]) -> usize {
        self.store.get(position).map_or(0, |v| v.len())
    }

    /// Stores a blob. Idempotent; capped per position and overall, dropping the oldest in both cases.
    /// Positions change every epoch, so old ones are of no use: refusing new ones once full would leave
    /// the relay unable to store anything after a while. With no publication cost, an attacker can still
    /// push a descriptor out by flooding positions (known limitation).
    fn store_blob(&mut self, position: [u8; 32], blob: Vec<u8>) -> bool {
        if !self.store.contains_key(&position) {
            while self.store.len() >= DIR_MAX_POSITIONS {
                match self.store_order.pop_front() {
                    Some(old) => {
                        self.store.remove(&old);
                    }
                    None => break,
                }
            }
            self.store_order.push_back(position);
        }
        let entry = self.store.entry(position).or_default();
        if entry.contains(&blob) {
            return true;
        }
        if entry.len() >= DIR_MAX_PER_POSITION {
            entry.remove(0);
        }
        entry.push(blob);
        true
    }

    /// Number of active circuits (for tests and metrics).
    pub fn circuit_count(&self) -> usize {
        self.circuits.len()
    }

    /// Processes a cell that arrives from the link `from` (previous hop or client).
    pub fn handle_from_prev(&mut self, from: NodeId, cell: Cell) -> Result<Vec<Out>, CellError> {
        let result = self.process_from_prev(from, cell);
        self.cut_if_unpaid(result)
    }

    fn process_from_prev(&mut self, from: NodeId, cell: Cell) -> Result<Vec<Out>, CellError> {
        let key: CircKey = (from, cell.circ_id);
        match cell.cmd {
            CellCmd::Create => {
                if self.circuits.contains_key(&key) {
                    return Err(CellError::DuplicateCircuit);
                }
                let init = &cell.body[..HS_INIT_LEN];
                let epoch = init_key_epoch(init).ok_or(CellError::BadLength)?;
                let (keys, reply) = {
                    let secret = self
                        .secrets
                        .iter()
                        .find(|s| s.key_epoch() == epoch)
                        .ok_or(CellError::Crypto(CryptoError::UnknownKeyEpoch))?;
                    relay_respond(secret, init)?
                };
                self.circuits.insert(
                    key,
                    RelayCircuit {
                        fwd: LayerCipher::new(keys.fwd),
                        bwd: LayerCipher::new(keys.bwd),
                        next: None,
                        extended: false,
                        cells_left: self.free_cells.unwrap_or(0),
                        pay: Vec::new(),
                        pay_next: 0,
                        gate: false,
                    },
                );
                Ok(vec![Out::ToPrev {
                    prev: from,
                    cell: Cell::new(cell.circ_id, CellCmd::Created, &reply)?,
                }])
            }
            CellCmd::Relay => {
                self.charge(key)?;
                let mut body = cell.body;
                let seen = {
                    let circ = self.circuits.get_mut(&key).ok_or(CellError::UnknownCircuit)?;
                    relay_forward(&mut circ.fwd, &mut body)
                };
                match seen {
                    Ok(true) => self.handle_recognized(key, &body),
                    Ok(false) => self.forward_unrecognized(key, body),
                    // A cell touched on the way: the circuit cannot recover. It is closed towards both sides.
                    Err(CellError::Tampered) => {
                        let mut outs = self.remove_circuit(key);
                        outs.push(Out::ToPrev { prev: key.0, cell: empty_cell(key.1, CellCmd::Destroy) });
                        Ok(outs)
                    }
                    Err(e) => Err(e),
                }
            }
            CellCmd::Destroy => Ok(self.remove_circuit(key)),
            CellCmd::Created => Err(CellError::Protocol("CREATED from the previous hop")),
        }
    }

    /// Cell not meant for this hop: go on along the circuit or cross the splice.
    fn forward_unrecognized(
        &mut self,
        key: CircKey,
        mut body: [u8; BODY_LEN],
    ) -> Result<Vec<Out>, CellError> {
        let circ = self.circuits.get(&key).ok_or(CellError::UnknownCircuit)?;
        if let Some((node, out_id)) = circ.next {
            if circ.extended {
                return Ok(vec![Out::ToNext {
                    node,
                    cell: Cell { circ_id: out_id, cmd: CellCmd::Relay, body },
                }]);
            }
        }
        let other = *self.splice.get(&key).ok_or(CellError::NotRecognized)?;
        self.charge(other)?;
        let other_circ = self.circuits.get_mut(&other).ok_or(CellError::UnknownCircuit)?;
        relay_backward(&mut other_circ.bwd, &mut body);
        Ok(vec![Out::ToPrev {
            prev: other.0,
            cell: Cell { circ_id: other.1, cmd: CellCmd::Relay, body },
        }])
    }

    fn handle_recognized(
        &mut self,
        key: CircKey,
        body: &[u8; BODY_LEN],
    ) -> Result<Vec<Out>, CellError> {
        let (cmd, stream_id, payload) = parse(body)?;
        match cmd {
            RelayCmd::Extend => {
                if payload.len() != 32 + HS_INIT_LEN {
                    return Err(CellError::BadLength);
                }
                let next = take32(&payload[..32])?;
                let init = payload[32..].to_vec();
                let circ = self.circuits.get_mut(&key).ok_or(CellError::UnknownCircuit)?;
                if circ.next.is_some() {
                    return Err(CellError::Protocol("circuit already extended"));
                }
                self.next_out_id += 1;
                let out_id = self.next_out_id;
                circ.next = Some((next, out_id));
                circ.extended = false;
                self.out_to_in.insert((next, out_id), key);
                Ok(vec![Out::ToNext {
                    node: next,
                    cell: Cell::new(out_id, CellCmd::Create, &init)?,
                }])
            }
            RelayCmd::Data => Ok(vec![Out::Exit { stream_id, data: payload.to_vec() }]),
            RelayCmd::Gate if self.gateway => {
                let c = self.circuits.get_mut(&key).ok_or(CellError::UnknownCircuit)?;
                if !c.gate {
                    // From now on the circuit does not pay: it has a cap, also if the relay does not charge.
                    (c.gate, c.cells_left) = (true, FREE_GATE_CELLS);
                }
                Ok(vec![Out::Gate { prev: key.0, circ_id: key.1, data: payload.to_vec() }])
            }
            RelayCmd::Gate => Err(CellError::Protocol("this relay does not offer the bootstrap gate")),
            RelayCmd::Pay => {
                let [index, count, chunk @ ..] = payload else {
                    return Err(CellError::Protocol("voucher piece without a header"));
                };
                let (index, count) = (*index, *count);
                if count == 0 || usize::from(count) > crate::MAX_PAY_CHUNKS || index >= count {
                    return Err(CellError::Protocol("voucher piece out of range"));
                }
                let circ = self.circuits.get_mut(&key).ok_or(CellError::UnknownCircuit)?;
                if index == 0 {
                    circ.pay.clear();
                } else if index != circ.pay_next {
                    circ.pay.clear();
                    circ.pay_next = 0;
                    return Err(CellError::Protocol("voucher piece out of order"));
                }
                circ.pay.extend_from_slice(chunk);
                circ.pay_next = index + 1;
                if index + 1 < count {
                    return Ok(vec![]);
                }
                circ.pay_next = 0;
                let voucher = std::mem::take(&mut circ.pay);
                Ok(vec![Out::Pay { prev: key.0, circ_id: key.1, voucher }])
            }
            RelayCmd::Echo => Ok(vec![self.originate(key, RelayCmd::EchoReply, stream_id, payload)?]),
            RelayCmd::EstablishIntro => {
                let token = take32(payload)?;
                if self.intro.contains_key(&token) {
                    return Err(CellError::Protocol("token already registered"));
                }
                self.intro.insert(token, key);
                Ok(vec![self.originate(key, RelayCmd::IntroEstablished, 0, &[])?])
            }
            RelayCmd::Introduce1 => {
                if payload.len() < 32 {
                    return Err(CellError::BadLength);
                }
                let token = take32(&payload[..32])?;
                let rest = payload[32..].to_vec();
                let service = self
                    .intro
                    .get(&token)
                    .copied()
                    .filter(|k| self.circuits.contains_key(k));
                match service {
                    Some(svc) => {
                        let to_service = self.originate(svc, RelayCmd::Introduce2, 0, &rest)?;
                        let ack = self.originate(key, RelayCmd::IntroduceAck, 0, &[0])?;
                        Ok(vec![to_service, ack])
                    }
                    None => Ok(vec![self.originate(key, RelayCmd::IntroduceAck, 0, &[1])?]),
                }
            }
            RelayCmd::EstablishRendezvous => {
                let cookie = take32(payload)?;
                if self.rend.contains_key(&cookie) {
                    return Err(CellError::Protocol("cookie already registered"));
                }
                self.rend.insert(cookie, key);
                Ok(vec![self.originate(key, RelayCmd::RendezvousEstablished, 0, &[])?])
            }
            RelayCmd::Rendezvous1 => {
                if payload.len() != 32 + HS_REPLY_LEN {
                    return Err(CellError::BadLength);
                }
                let cookie = take32(&payload[..32])?;
                let reply = payload[32..].to_vec();
                let client = self
                    .rend
                    .remove(&cookie)
                    .ok_or(CellError::Protocol("unknown cookie"))?;
                if client == key || !self.circuits.contains_key(&client) {
                    return Err(CellError::Protocol("invalid rendezvous circuit"));
                }
                self.splice.insert(key, client);
                self.splice.insert(client, key);
                Ok(vec![self.originate(client, RelayCmd::Rendezvous2, 0, &reply)?])
            }
            RelayCmd::DirPut => {
                if payload.len() < DIR_PUT_HDR_LEN {
                    return Err(CellError::BadLength);
                }
                let position = take32(&payload[..32])?;
                let (seq, total) = (payload[32], payload[33]);
                let chunk = &payload[DIR_PUT_HDR_LEN..];
                if total == 0 || seq >= total {
                    return Err(CellError::Protocol("invalid fragment"));
                }
                if seq == 0 {
                    self.uploads.insert(key, Upload { position, total, next: 0, buf: Vec::new() });
                }
                let blob_len = self.blob_len;
                let state = match self.uploads.get_mut(&key) {
                    Some(u)
                        if u.position == position
                            && u.total == total
                            && u.next == seq
                            && u.buf.len() + chunk.len() <= blob_len =>
                    {
                        u.buf.extend_from_slice(chunk);
                        u.next += 1;
                        if u.next == u.total {
                            UploadState::Done
                        } else {
                            UploadState::More
                        }
                    }
                    _ => UploadState::Bad,
                };
                match state {
                    UploadState::More => Ok(Vec::new()),
                    UploadState::Done => {
                        let up = self.uploads.remove(&key).ok_or(CellError::BadState)?;
                        let ok = up.buf.len() == blob_len && self.store_blob(up.position, up.buf);
                        let status = if ok { DIR_ACK_OK } else { DIR_ACK_REJECTED };
                        Ok(vec![self.originate(key, RelayCmd::DirAck, 0, &[status])?])
                    }
                    UploadState::Bad => {
                        self.uploads.remove(&key);
                        Ok(vec![self.originate(key, RelayCmd::DirAck, 0, &[DIR_ACK_REJECTED])?])
                    }
                }
            }
            RelayCmd::DirGet => {
                if payload.len() != 33 {
                    return Err(CellError::BadLength);
                }
                let position = take32(&payload[..32])?;
                let index = payload[32];
                let blob = self.store.get(&position).and_then(|v| v.get(index as usize)).cloned();
                match blob {
                    None => Ok(vec![self.originate(key, RelayCmd::DirChunk, 0, &[index, 0, 0])?]),
                    Some(b) => {
                        let total = b.chunks(DIR_GET_CHUNK_LEN).count();
                        let mut outs = Vec::with_capacity(total);
                        for (seq, c) in b.chunks(DIR_GET_CHUNK_LEN).enumerate() {
                            let mut p = Vec::with_capacity(3 + c.len());
                            p.extend_from_slice(&[index, seq as u8, total as u8]);
                            p.extend_from_slice(c);
                            outs.push(self.originate(key, RelayCmd::DirChunk, 0, &p)?);
                        }
                        Ok(outs)
                    }
                }
            }
            RelayCmd::Extended
            | RelayCmd::IntroEstablished
            | RelayCmd::Introduce2
            | RelayCmd::IntroduceAck
            | RelayCmd::RendezvousEstablished
            | RelayCmd::Rendezvous2
            | RelayCmd::DirChunk
            | RelayCmd::DirAck
            | RelayCmd::PayAck
            | RelayCmd::EchoReply => Err(CellError::Protocol("command in the wrong direction")),
        }
    }

    /// Originates a relay cell towards the client of circuit `key` (this relay is its origin).
    fn originate(
        &mut self,
        key: CircKey,
        cmd: RelayCmd,
        stream_id: u16,
        payload: &[u8],
    ) -> Result<Out, CellError> {
        self.charge(key)?;
        let circ = self.circuits.get_mut(&key).ok_or(CellError::UnknownCircuit)?;
        let mut body = build_body(cmd, stream_id, payload)?;
        relay_backward(&mut circ.bwd, &mut body);
        Ok(Out::ToPrev {
            prev: key.0,
            cell: Cell { circ_id: key.1, cmd: CellCmd::Relay, body },
        })
    }

    /// Removes a circuit and everything that depends on it (tokens, cookies, splice). Returns the
    /// `Destroy` cells to send to the next hop and to the other end of the splice.
    fn remove_circuit(&mut self, key: CircKey) -> Vec<Out> {
        let circ = match self.circuits.remove(&key) {
            Some(c) => c,
            None => return Vec::new(),
        };
        let mut outs = Vec::new();
        if circ.gate {
            outs.push(Out::Gate { prev: key.0, circ_id: key.1, data: Vec::new() });
        }
        if let Some((node, out_id)) = circ.next {
            self.out_to_in.remove(&(node, out_id));
            outs.push(Out::ToNext { node, cell: empty_cell(out_id, CellCmd::Destroy) });
        }
        self.intro.retain(|_, v| *v != key);
        self.rend.retain(|_, v| *v != key);
        self.uploads.remove(&key);
        if let Some(other) = self.splice.remove(&key) {
            self.splice.remove(&other);
            outs.extend(self.remove_circuit(other));
            outs.push(Out::ToPrev { prev: other.0, cell: empty_cell(other.1, CellCmd::Destroy) });
        }
        outs
    }

    /// The link to a neighbour was lost, a neighbour we know as `prev` when it talks to us and as `next`
    /// if we extended circuits to it. Closes the circuits that went through it and tells the other side:
    /// without this they would stay silent forever.
    pub fn link_lost(&mut self, prev: NodeId, next: Option<NodeId>) -> Vec<Out> {
        let mut outs = Vec::new();
        let from: Vec<CircKey> = self.circuits.keys().filter(|k| k.0 == prev).copied().collect();
        for key in from {
            outs.extend(self.remove_circuit(key));
        }
        let to: Vec<CircKey> = self
            .circuits
            .iter()
            .filter(|(_, c)| next.is_some() && c.next.map(|n| n.0) == next)
            .map(|(k, _)| *k)
            .collect();
        for key in to {
            outs.extend(self.remove_circuit(key));
            outs.push(Out::ToPrev { prev: key.0, cell: empty_cell(key.1, CellCmd::Destroy) });
        }
        outs.retain(|o| match o {
            Out::ToPrev { prev: p, .. } => *p != prev,
            Out::ToNext { node, .. } => Some(*node) != next,
            _ => true,
        });
        outs
    }

    /// Processes a cell that arrives from the link `from`, which must be the circuit's next hop (towards
    /// the client). A neighbour that is not the next hop cannot inject cells even if it guesses the
    /// `circ_id`.
    pub fn handle_from_next(&mut self, from: NodeId, cell: Cell) -> Result<Vec<Out>, CellError> {
        let result = self.process_from_next(from, cell);
        self.cut_if_unpaid(result)
    }

    fn process_from_next(&mut self, from: NodeId, cell: Cell) -> Result<Vec<Out>, CellError> {
        let key = *self.out_to_in.get(&(from, cell.circ_id)).ok_or(CellError::UnknownCircuit)?;
        match cell.cmd {
            CellCmd::Created => {
                let circ = self.circuits.get_mut(&key).ok_or(CellError::UnknownCircuit)?;
                if circ.extended || circ.next.is_none() {
                    return Err(CellError::Protocol("unexpected CREATED"));
                }
                circ.extended = true;
                let mut body = build_body(RelayCmd::Extended, 0, &cell.body[..HS_REPLY_LEN])?;
                relay_backward(&mut circ.bwd, &mut body);
                Ok(vec![Out::ToPrev {
                    prev: key.0,
                    cell: Cell { circ_id: key.1, cmd: CellCmd::Relay, body },
                }])
            }
            CellCmd::Relay => {
                self.charge(key)?;
                let circ = self.circuits.get_mut(&key).ok_or(CellError::UnknownCircuit)?;
                let mut body = cell.body;
                relay_backward(&mut circ.bwd, &mut body);
                Ok(vec![Out::ToPrev {
                    prev: key.0,
                    cell: Cell { circ_id: key.1, cmd: CellCmd::Relay, body },
                }])
            }
            CellCmd::Destroy => {
                // the next hop already closed: do not send it another Destroy
                if let Some(c) = self.circuits.get_mut(&key) {
                    c.next = None;
                }
                self.out_to_in.remove(&(from, cell.circ_id));
                let mut outs = self.remove_circuit(key);
                outs.push(Out::ToPrev { prev: key.0, cell: empty_cell(key.1, CellCmd::Destroy) });
                Ok(outs)
            }
            CellCmd::Create => Err(CellError::Protocol("CREATE from the next hop")),
        }
    }

    /// Originates a data cell towards the client on circuit `(prev, in_id)` (answer of the last hop).
    pub fn reply_data(&mut self, prev: NodeId, in_id: u32, data: &[u8]) -> Result<Out, CellError> {
        self.originate((prev, in_id), RelayCmd::Data, 1, data)
    }

    /// Answers through the bootstrap gate of circuit `(prev, in_id)`. If it ran out of cells, closes it.
    pub fn reply_gate(&mut self, prev: NodeId, in_id: u32, data: &[u8]) -> Vec<Out> {
        let result = self.originate((prev, in_id), RelayCmd::Gate, 0, data).map(|o| vec![o]);
        self.cut_if_unpaid(result).unwrap_or_default()
    }
}

impl Drop for RelayNode {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl Default for RelayNode {
    fn default() -> Self {
        RelayNode::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full store drops its oldest position instead of refusing new ones.
    #[test]
    fn full_store_drops_the_oldest_position() {
        let mut relay = RelayNode::from_seed([1; 32], 0);
        let position = |i: usize| {
            let mut p = [0u8; 32];
            p[..8].copy_from_slice(&(i as u64).to_be_bytes());
            p
        };
        for i in 0..DIR_MAX_POSITIONS + 10 {
            assert!(relay.store_blob(position(i), vec![1; 4]));
        }
        assert_eq!(relay.store.len(), DIR_MAX_POSITIONS);
        assert_eq!(relay.stored_count(&position(0)), 0);
        assert_eq!(relay.stored_count(&position(9)), 0);
        assert_eq!(relay.stored_count(&position(10)), 1);
        assert_eq!(relay.stored_count(&position(DIR_MAX_POSITIONS + 9)), 1);
        // Storing again at a known position does not count as new.
        assert!(relay.store_blob(position(10), vec![2; 4]));
        assert_eq!(relay.store_order.len(), DIR_MAX_POSITIONS);
    }
}
