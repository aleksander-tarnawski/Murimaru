//! Common harness: a network in a single process with several relays and several client circuits.

#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};

use mr_cell::{Cell, CellError, ClientCircuit, ClientEvent, NodeId, Out, RelayNode};
use mr_crypto::{random_bytes, RelayOnionPublic};

enum Delivery {
    FromPrev { node: NodeId, from: NodeId, cell: Cell },
    FromNext { node: NodeId, from: NodeId, cell: Cell },
    ToClient { link: NodeId, cell: Cell },
}

pub type Events = Vec<(u32, ClientEvent)>;

pub struct Net {
    pub nodes: HashMap<NodeId, RelayNode>,
    pub ids: Vec<NodeId>,
    pub publics: HashMap<NodeId, RelayOnionPublic>,
    pub clients: HashMap<u32, ClientCircuit>,
    first: HashMap<u32, (NodeId, NodeId)>, // circ_id -> (first relay, client's link)
    by_link: HashMap<NodeId, u32>,         // client's link -> circ_id
    pub exited: Vec<(NodeId, Vec<u8>)>,
    /// What reached the bootstrap gate: relay, previous link, circuit and bytes.
    pub gated: Vec<(NodeId, NodeId, u32, Vec<u8>)>,
    pub wire: Vec<(NodeId, Vec<u8>)>,
    /// Vouchers that reached some relay whole.
    pub paid: Vec<Vec<u8>>,
}

impl Net {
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
            exited: Vec::new(),
            gated: Vec::new(),
            wire: Vec::new(),
            paid: Vec::new(),
        }
    }

    pub fn id(&self, i: usize) -> NodeId {
        self.ids[i]
    }

    pub fn public(&self, i: usize) -> RelayOnionPublic {
        self.publics[&self.ids[i]].clone()
    }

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
                    let ev = self.clients.get_mut(&cid).unwrap().recv(cell)?;
                    events.push((cid, ev));
                    continue;
                }
                Delivery::FromPrev { node, from, cell } => {
                    self.wire.push((node, cell.to_bytes().to_vec()));
                    let outs = self.nodes.get_mut(&node).unwrap().handle_from_prev(from, cell)?;
                    (node, outs)
                }
                Delivery::FromNext { node, from, cell } => {
                    self.wire.push((node, cell.to_bytes().to_vec()));
                    let outs = self.nodes.get_mut(&node).unwrap().handle_from_next(from, cell)?;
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
                    Out::Pay { prev, circ_id, voucher } => {
                        // the harness takes every voucher as good: its first byte says how many cells it covers
                        self.paid.push(voucher.clone());
                        let n = self.nodes.get_mut(&node).unwrap();
                        for out in n.settle_payment(prev, circ_id, u64::from(voucher[0])) {
                            match out {
                                Out::ToPrev { prev, cell } if self.by_link.contains_key(&prev) => {
                                    q.push_back(Delivery::ToClient { link: prev, cell })
                                }
                                Out::ToPrev { prev, cell } => {
                                    q.push_back(Delivery::FromNext { node: prev, from: node, cell })
                                }
                                other => panic!("unexpected output: {other:?}"),
                            }
                        }
                    }
                    Out::Exit { data, .. } => self.exited.push((node, data)),
                    Out::Gate { prev, circ_id, data } => self.gated.push((node, prev, circ_id, data)),
                }
            }
        }
        Ok(events)
    }

    /// Link with which client `circ_id` reaches its first relay.
    pub fn first_link(&self, circ_id: u32) -> NodeId {
        self.first[&circ_id].1
    }

    /// Client `circ_id` sends a cell to its first relay.
    pub fn send_cell(&mut self, circ_id: u32, cell: Cell) -> Result<Events, CellError> {
        let (node, link) = self.first[&circ_id];
        self.pump(vec![Delivery::FromPrev { node, from: link, cell }])
    }

    /// Builds the cell with `f` on circuit `circ_id` and sends it.
    pub fn client_send<F>(&mut self, circ_id: u32, f: F) -> Result<Events, CellError>
    where
        F: FnOnce(&mut ClientCircuit) -> Result<Cell, CellError>,
    {
        let cell = f(self.clients.get_mut(&circ_id).unwrap())?;
        self.send_cell(circ_id, cell)
    }

    /// Builds a circuit through the relays `path` (indices) and checks each extension.
    pub fn build(&mut self, circ_id: u32, path: &[usize]) {
        self.add_client(circ_id, path[0]);
        for (i, &r) in path.iter().enumerate() {
            let public = self.public(r);
            let cell = self.clients.get_mut(&circ_id).unwrap().begin(&public).unwrap();
            let ev = self.send_cell(circ_id, cell).unwrap();
            assert_eq!(ev, vec![(circ_id, ClientEvent::HopAdded(i + 1))]);
        }
    }

    /// Delivers an output originated at a relay (for example, the last hop's answer).
    pub fn deliver_out(&mut self, from: NodeId, out: Out) -> Result<Events, CellError> {
        match out {
            Out::ToPrev { prev, cell } => {
                let d = if self.by_link.contains_key(&prev) {
                    Delivery::ToClient { link: prev, cell }
                } else {
                    Delivery::FromNext { node: prev, from, cell }
                };
                self.pump(vec![d])
            }
            other => panic!("unexpected output: {:?}", other),
        }
    }

    /// Everything that travels over the wire, concatenated: nobody must see clear text.
    pub fn wire_contains(&self, needle: &[u8]) -> bool {
        self.wire.iter().any(|(_, b)| b.windows(needle.len()).any(|w| w == needle))
    }
}
