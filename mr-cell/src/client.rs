//! Client side of a telescoping circuit (the service also uses it for its own circuits).

use mr_crypto::{
    client_finish, client_start, ClientHandshake, DirKeys, LayerCipher, RelayOnionPublic,
    HS_INIT_LEN, HS_REPLY_LEN,
};

use crate::cell::{Cell, CellCmd, CellError, BODY_LEN};
use crate::relay_cell::{build_body, parse, peel_backward, relay_forward, wrap_forward, RelayCmd, SLOTS};

struct Hop {
    fwd: LayerCipher,
    bwd: LayerCipher,
    /// End-to-end layer: when receiving it behaves like one more hop of the other side's circuit, which
    /// checks its tag forwards.
    end_to_end: bool,
}

/// Events the circuit's originator sees when receiving a cell.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientEvent {
    /// The circuit now has this number of hops.
    HopAdded(usize),
    /// Data received from hop `hop` (0 = first hop).
    Data {
        /// Hop of origin (0 = first).
        hop: usize,
        /// Stream.
        stream_id: u16,
        /// Payload.
        data: Vec<u8>,
    },
    /// Another relay command (introduction, rendezvous...) originated at hop `hop`.
    Command {
        /// Hop of origin (0 = first).
        hop: usize,
        /// Command.
        cmd: RelayCmd,
        /// Stream.
        stream_id: u16,
        /// Payload.
        payload: Vec<u8>,
    },
}

/// Circuit on the side of whoever originates it.
///
/// An end-to-end layer (client <-> service) is added with [`ClientCircuit::add_hop`] as one more hop:
/// the rendezvous point only knows its own layer.
pub struct ClientCircuit {
    circ_id: u32,
    hops: Vec<Hop>,
    pending: Option<ClientHandshake>,
}

impl ClientCircuit {
    /// Empty circuit with the given link identifier.
    pub fn new(circ_id: u32) -> Self {
        ClientCircuit { circ_id, hops: Vec::new(), pending: None }
    }

    /// Number of hops established (including, if there is one, the end-to-end layer).
    pub fn len(&self) -> usize {
        self.hops.len()
    }

    /// `true` if there is no hop yet.
    pub fn is_empty(&self) -> bool {
        self.hops.is_empty()
    }

    /// Adds a hop with keys already agreed (end-to-end layer after the rendezvous).
    /// `fwd` encrypts in the direction from the originator to the other end; `bwd` the other way.
    pub fn add_hop(&mut self, fwd: DirKeys, bwd: DirKeys) {
        self.push_hop(fwd, bwd, true);
    }

    fn push_hop(&mut self, fwd: DirKeys, bwd: DirKeys, end_to_end: bool) {
        self.hops.push(Hop { fwd: LayerCipher::new(fwd), bwd: LayerCipher::new(bwd), end_to_end });
    }

    /// Cell that closes the circuit.
    pub fn destroy(&self) -> Cell {
        Cell { circ_id: self.circ_id, cmd: CellCmd::Destroy, body: [0u8; BODY_LEN] }
    }

    /// Starts (first hop) or extends (following ones) the circuit towards `relay`.
    /// Returns the cell to send to the **first** relay.
    pub fn begin(&mut self, relay: &RelayOnionPublic) -> Result<Cell, CellError> {
        if self.pending.is_some() {
            return Err(CellError::BadState);
        }
        if self.hops.len() >= SLOTS - 1 {
            return Err(CellError::Protocol("too many hops for the tag slots"));
        }
        let (hs, init) = client_start(relay)?;
        let cell = if self.hops.is_empty() {
            Cell::new(self.circ_id, CellCmd::Create, &init)?
        } else {
            let mut payload = Vec::with_capacity(32 + HS_INIT_LEN);
            payload.extend_from_slice(&relay.relay_id);
            payload.extend_from_slice(&init);
            let body = build_body(RelayCmd::Extend, 0, &payload)?;
            let last = self.hops.len() - 1;
            self.encrypt_to(last, body)
        };
        self.pending = Some(hs);
        Ok(cell)
    }

    /// Sends a relay command to hop `hop`.
    pub fn send_cmd(
        &mut self,
        hop: usize,
        cmd: RelayCmd,
        stream_id: u16,
        payload: &[u8],
    ) -> Result<Cell, CellError> {
        if hop >= self.hops.len() {
            return Err(CellError::BadState);
        }
        let body = build_body(cmd, stream_id, payload)?;
        Ok(self.encrypt_to(hop, body))
    }

    /// Sends data to the last hop.
    pub fn send_data(&mut self, data: &[u8]) -> Result<Cell, CellError> {
        if self.hops.is_empty() {
            return Err(CellError::BadState);
        }
        let last = self.hops.len() - 1;
        self.send_cmd(last, RelayCmd::Data, 1, data)
    }

    fn encrypt_to(&mut self, target: usize, mut body: [u8; BODY_LEN]) -> Cell {
        let mut layers: Vec<&mut LayerCipher> = self.hops[..=target].iter_mut().map(|h| &mut h.fwd).collect();
        wrap_forward(&mut layers, &mut body);
        Cell { circ_id: self.circ_id, cmd: CellCmd::Relay, body }
    }

    /// Processes a cell received from the first relay.
    pub fn recv(&mut self, cell: Cell) -> Result<ClientEvent, CellError> {
        if cell.circ_id != self.circ_id {
            return Err(CellError::UnknownCircuit);
        }
        match cell.cmd {
            CellCmd::Created => {
                if !self.hops.is_empty() {
                    return Err(CellError::Protocol("unexpected CREATED"));
                }
                let hs = self.pending.take().ok_or(CellError::BadState)?;
                let keys = client_finish(hs, &cell.body[..HS_REPLY_LEN])?;
                self.push_hop(keys.fwd, keys.bwd, false);
                Ok(ClientEvent::HopAdded(self.hops.len()))
            }
            CellCmd::Relay => {
                let mut body = cell.body;
                let mut origin = None;
                for (i, hop) in self.hops.iter_mut().enumerate() {
                    let mine = if hop.end_to_end {
                        relay_forward(&mut hop.bwd, &mut body)?
                    } else {
                        peel_backward(&mut hop.bwd, &mut body)?
                    };
                    if mine {
                        origin = Some(i);
                        break;
                    }
                }
                let origin = origin.ok_or(CellError::NotRecognized)?;
                let (cmd, stream_id, payload) = parse(&body)?;
                match cmd {
                    RelayCmd::Extended => {
                        if origin != self.hops.len() - 1 {
                            return Err(CellError::Protocol("EXTENDED from an intermediate hop"));
                        }
                        let hs = self.pending.take().ok_or(CellError::BadState)?;
                        let keys = client_finish(hs, payload)?;
                        self.push_hop(keys.fwd, keys.bwd, false);
                        Ok(ClientEvent::HopAdded(self.hops.len()))
                    }
                    RelayCmd::Data => Ok(ClientEvent::Data {
                        hop: origin,
                        stream_id,
                        data: payload.to_vec(),
                    }),
                    RelayCmd::Extend => Err(CellError::Protocol("EXTEND addressed to the client")),
                    other => Ok(ClientEvent::Command {
                        hop: origin,
                        cmd: other,
                        stream_id,
                        payload: payload.to_vec(),
                    }),
                }
            }
            CellCmd::Destroy => Err(CellError::Destroyed),
            CellCmd::Create => Err(CellError::Protocol("CREATE addressed to the client")),
        }
    }
}
