//! # mr-node
//!
//! Runtime that joins the pure core (`mr-cell`) with the real transport (`mr-net`):
//!
//! * [`Directory`]: static list of relays (identifier, `PeerId`, address and onion keys) and epoch
//!   seed. Loaded from files or kept in sync with the chain.
//! * [`spawn_relay`]: a running relay (a tokio task) that receives frames, passes them to the core and
//!   hands the outputs to the neighbours.
//! * [`NetClient`]: circuit originator (clients and services) with an async API.
//!
//! * [`probe`]: probes to measure relays.
//!
//! Link identifier: whoever talks to us is identified by a hash of their `PeerId`; the next hop, by its
//! `relay_id`. The core only uses them as opaque keys.

#![forbid(unsafe_code)]

pub mod cli;
mod client;
mod directory;
pub mod probe;
mod relay;

pub use client::{ClientError, NetClient, VoucherRequest};
pub use directory::{
    client_link_id, from_hex, read_directory_source, spawn_directory_watcher, to_hex, Directory,
    RelayEntry, SharedDirectory, DEFAULT_GENESIS,
};
pub use relay::{
    GateBytes, Gatekeeper,
    spawn_charging_relay, spawn_relay, spawn_relay_with, Payment, RelayHandle, Settler, CREDIT_CELLS,
    FREE_CELLS,
};
