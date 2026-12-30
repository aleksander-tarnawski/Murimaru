//! # mr-cell
//!
//! Fixed-size cells, telescoping circuits (Tor style) and Murimaru's introduction and rendezvous
//! protocol, as a pure core: no network, no threads and no clock. The network layer is in `mr-net` and
//! `mr-node`.
//!
//! * The client builds the circuit hop by hop with a hybrid handshake per hop.
//! * Each relay cell carries one wide-block encryption layer per hop and a chained MAC tag for each hop,
//!   which checks it before forwarding.
//! * A hidden service is reached with introduction (token) and rendezvous (cookie); the rendezvous point
//!   splices two circuits and the end-to-end layer acts as one more hop.
//!
//! Against *tagging* (a relay marks a cell and an accomplice recognizes it further on) there is
//! wide-block encryption and a per-hop MAC chain: see `relay_cell`. What remains, as in every network of
//! this kind, is that a relay can cut or delay a circuit and another notice it.

#![forbid(unsafe_code)]

mod cell;
mod client;
mod dir;
mod relay;
mod relay_cell;
mod rendezvous;

pub use cell::{Cell, CellCmd, CellError, BODY_LEN, CELL_HDR_LEN, CELL_LEN};
pub use client::{ClientCircuit, ClientEvent};
pub use dir::{
    dir_get_payload, dir_put_payloads, BlobAssembler, DirReply, DIR_ACK_OK, DIR_ACK_REJECTED,
    DIR_BLOB_LEN, DIR_GET_CHUNK_LEN, DIR_MAX_PER_POSITION, DIR_MAX_POSITIONS, DIR_PUT_CHUNK_LEN,
    DIR_PUT_HDR_LEN,
};
pub use relay::{NodeId, Out, RelayNode, FREE_GATE_CELLS};
pub use relay_cell::{pay_chunks, RelayCmd, MAX_PAY_CHUNKS, MAX_RELAY_PAYLOAD, RELAY_HDR_LEN, SLOTS};
pub use rendezvous::{
    build_introduce1, open_introduce2, rendezvous1_payload, IntroduceRequest, INTRODUCE1_LEN,
    INTRODUCE2_LEN, INTRO_BODY_LEN, RENDEZVOUS1_LEN,
};
