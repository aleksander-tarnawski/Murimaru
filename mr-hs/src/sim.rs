//! Single-process network simulator: several relays and several client circuits, with the directory
//! operations (publishing and fetching descriptors) done through real circuits.
//!
//! Cells are delivered in FIFO order and without loss. It is a test tool, not a network.

use std::collections::{HashMap, VecDeque};

use mr_cell::{
    dir_get_payload, dir_put_payloads, BlobAssembler, Cell, CellError, ClientCircuit, ClientEvent,
    DirReply, NodeId, Out, RelayCmd, RelayNode, DIR_MAX_PER_POSITION,
};
use mr_crypto::{random_bytes, RelayOnionPublic};

enum Delivery {
    FromPrev { node: NodeId, from: NodeId, cell: Cell },
    FromNext { node: NodeId, from: NodeId, cell: Cell },
    ToClient { link: NodeId, cell: Cell },
}

/// Events seen by the circuits' originators: (circuit identifier, event).
pub type Events = Vec<(u32, ClientEvent)>;

/// Simulated network.
pub struct Net {
    /// Relays by identifier.
    pub nodes: HashMap<NodeId, RelayNode>,
    /// Identifiers in creation order (the index is used to refer to a relay).
    pub ids: Vec<NodeId>,
    /// Public onion keys (what would go to the chain's directory).
    pub publics: HashMap<NodeId, RelayOnionPublic>,
    /// Client (or service) circuits by link identifier.
    pub clients: HashMap<u32, ClientCircuit>,
    first: HashMap<u32, (NodeId, NodeId)>,
    by_link: HashMap<NodeId, u32>,
    next_circ: u32,
    /// Data that ended at a relay as an exit: (relay, data).
    pub exited: Vec<(NodeId, Vec<u8>)>,
    /// Everything delivered to any relay, in cell bytes: (relay, cell).
    pub wire: Vec<(NodeId, Vec<u8>)>,
}

impl Net {
    /// Network with `n` new relays.
    pub fn new(n: usize) -> Net {
        let mut nodes = HashMap::new();
        let mut ids = Vec::new();
        let mut publics = HashMap::new();
        for _ in 0..n {
            let r = RelayNode::new();
            let id = r.id();
            ids.push(id);
            publics.insert(id, r.public());
            nodes.insert(id, r);
        }
        Net {
            nodes,
            ids,
            publics,
            clients: HashMap::new(),
            first: HashMap::new(),
            by_link: HashMap::new(),
            next_circ: 1000,
            exited: Vec::new(),
            wire: Vec::new(),
        }
    }

    /// Identifier of relay `i`.
    pub fn id(&self, i: usize) -> NodeId {
        self.ids[i]
    }

    /// Index of a relay from its identifier.
    pub fn index_of(&self, id: &NodeId) -> usize {
        self.ids.iter().position(|x| x == id).expect("unknown relay")
    }

    /// Public onion keys of relay `i`.
    pub fn public(&self, i: usize) -> RelayOnionPublic {
        self.publics[&self.ids[i]].clone()
    }

    /// Reserves a new circuit identifier.
    pub fn alloc_circ(&mut self) -> u32 {
        self.next_circ += 1;
        self.next_circ
    }

    /// Registers a client with circuit `circ_id` whose first relay is `first_relay`.
    pub fn add_client(&mut self, circ_id: u32, first_relay: usize) {
        let link = random_bytes::<32>();
        self.clients.insert(circ_id, ClientCircuit::new(circ_id));
        self.first.insert(circ_id, (self.ids[first_relay], link));
        self.by_link.insert(link, circ_id);
    }

    fn pump(&mut self, first: Vec<Delivery>) -> Result<Events, CellError> {
        let mut q: VecDeque<Delivery> = first.into_iter().collect();
        let mut events = Vec::new();
        while let Some(d) = q.pop_front() {
            let (node, outs) = match d {
                Delivery::ToClient { link, cell } => {
                    let cid = self.by_link[&link];
                    let ev = self.clients.get_mut(&cid).expect("client").recv(cell)?;
                    events.push((cid, ev));
                    continue;
                }
                Delivery::FromPrev { node, from, cell } => {
                    self.wire.push((node, cell.to_bytes().to_vec()));
                    let outs = self.nodes.get_mut(&node).expect("relay").handle_from_prev(from, cell)?;
                    (node, outs)
                }
                Delivery::FromNext { node, from, cell } => {
                    self.wire.push((node, cell.to_bytes().to_vec()));
                    let outs = self.nodes.get_mut(&node).expect("relay").handle_from_next(from, cell)?;
                    (node, outs)
                }
            };
            for o in outs {
                match o {
                    Out::ToPrev { prev, cell } => {
                        if self.by_link.contains_key(&prev) {
                            q.push_back(Delivery::ToClient { link: prev, cell });
                        } else {
                            q.push_back(Delivery::FromNext { node: prev, from: node, cell });
                        }
                    }
                    Out::ToNext { node: next, cell } => {
                        q.push_back(Delivery::FromPrev { node: next, from: node, cell });
                    }
                    Out::Pay { .. } => {} // the simulator does not charge
                    Out::Exit { data, .. } => self.exited.push((node, data)),
                    Out::Gate { .. } => {} // the simulator has no chain
                }
            }
        }
        Ok(events)
    }

    /// Circuit `circ_id` sends a cell to its first relay.
    pub fn send_cell(&mut self, circ_id: u32, cell: Cell) -> Result<Events, CellError> {
        let (node, link) = self.first[&circ_id];
        self.pump(vec![Delivery::FromPrev { node, from: link, cell }])
    }

    /// Builds the cell with `f` on circuit `circ_id` and sends it.
    pub fn client_send<F>(&mut self, circ_id: u32, f: F) -> Result<Events, CellError>
    where
        F: FnOnce(&mut ClientCircuit) -> Result<Cell, CellError>,
    {
        let cell = f(self.clients.get_mut(&circ_id).expect("circuit"))?;
        self.send_cell(circ_id, cell)
    }

    /// Builds a circuit through relays `path` (indices) and checks each extension.
    pub fn build(&mut self, circ_id: u32, path: &[usize]) {
        self.add_client(circ_id, path[0]);
        for (i, &r) in path.iter().enumerate() {
            let public = self.public(r);
            let cell = self.clients.get_mut(&circ_id).expect("circuit").begin(&public).expect("begin");
            let ev = self.send_cell(circ_id, cell).expect("extension");
            assert_eq!(ev, vec![(circ_id, ClientEvent::HopAdded(i + 1))]);
        }
    }

    /// Builds a circuit with a new identifier and returns it.
    pub fn open_circuit(&mut self, path: &[usize]) -> u32 {
        let id = self.alloc_circ();
        self.build(id, path);
        id
    }

    /// Closes a circuit (propagates `Destroy` through every hop).
    pub fn close_circuit(&mut self, circ_id: u32) -> Result<(), CellError> {
        let d = self.clients[&circ_id].destroy();
        self.send_cell(circ_id, d)?;
        Ok(())
    }

    /// Everything travelling on the wire, concatenated by cells: `true` if any contains `needle`.
    pub fn wire_contains(&self, needle: &[u8]) -> bool {
        self.wire.iter().any(|(_, b)| b.windows(needle.len()).any(|w| w == needle))
    }

    /// Publishes `blob` at relay `target` (index) through a circuit `via + target`.
    /// Returns the `DirAck` status (0 = stored, 1 = refused).
    pub fn dir_put(
        &mut self,
        via: &[usize],
        target: usize,
        position: &[u8; 32],
        blob: &[u8],
    ) -> Result<u8, CellError> {
        let mut path = via.to_vec();
        path.push(target);
        let cid = self.open_circuit(&path);
        let last = path.len() - 1;
        let mut ack = None;
        for p in dir_put_payloads(position, blob)? {
            let ev = self.client_send(cid, |c| c.send_cmd(last, RelayCmd::DirPut, 0, &p))?;
            for (_, e) in ev {
                if let ClientEvent::Command { cmd: RelayCmd::DirAck, payload, .. } = e {
                    ack = payload.first().copied();
                }
            }
        }
        self.close_circuit(cid)?;
        ack.ok_or(CellError::BadState)
    }

    /// Asks relay `target` (index) for every descriptor of `position`.
    pub fn dir_get_all(
        &mut self,
        via: &[usize],
        target: usize,
        position: &[u8; 32],
    ) -> Result<Vec<Vec<u8>>, CellError> {
        let mut path = via.to_vec();
        path.push(target);
        let cid = self.open_circuit(&path);
        let last = path.len() - 1;
        let mut blobs = Vec::new();
        for index in 0..DIR_MAX_PER_POSITION as u8 {
            let req = dir_get_payload(position, index);
            let ev = self.client_send(cid, |c| c.send_cmd(last, RelayCmd::DirGet, 0, &req))?;
            let mut asm = BlobAssembler::new();
            let mut reply = None;
            for (_, e) in ev {
                if let ClientEvent::Command { cmd: RelayCmd::DirChunk, payload, .. } = e {
                    if let Some(r) = asm.push(&payload)? {
                        reply = Some(r);
                    }
                }
            }
            match reply {
                Some(DirReply::Blob(b)) => blobs.push(b),
                Some(DirReply::NoMore) => break,
                None => return Err(CellError::BadState),
            }
        }
        self.close_circuit(cid)?;
        Ok(blobs)
    }
}
