//! # mr-net
//!
//! Transport between neighbours. Responsibilities **of this layer** and only these:
//!
//! * Authenticate the neighbour and encrypt the link (TLS 1.3 over TCP with hybrid X25519MLKEM768 key
//!   exchange, see [`tls`], multiplexed with Yamux; the link's identity is an Ed25519 key, which the
//!   `PeerId` comes from, plus the ML-DSA-44 signature registered on chain).
//! * Carry fixed-size **frames**: 1 direction byte (`Forward` / `Backward`) plus a 1344-byte cell. One
//!   unidirectional stream per neighbour and direction, protocol [`PROTOCOL`].
//! * Open connections when needed (with the address the directory gives) and retry.
//!
//! Everything else (the circuits' encryption layers, recipient integrity, cell recognition, introduction
//! and rendezvous) lives in `mr-cell` and is independent of this layer.
//!
//! The link is post-quantum in its confidentiality: recording it today does not help read the link's
//! metadata (circuit identifier, direction) with a quantum computer. Authentication is hybrid: Ed25519
//! in the TLS certificate plus an ML-DSA-44 signature over the session (DECISIONS B100). Known limit:
//! there is no padding or cover traffic yet, so timings and volumes show.

#![forbid(unsafe_code)]

mod frame;
// rustls marks the ring provider as "not post-quantum": this module adds X25519MLKEM768 to it. The rest
// of the deprecated items come as is from libp2p-tls.
#[allow(deprecated)]
pub mod tls;
mod transport;

pub use frame::{Dir, Frame, FRAME_LEN};
pub use libp2p::{Multiaddr, PeerId};

/// `PeerId` of an Ed25519 public key: with the key the chain keeps, it is known which relay must answer
/// on a connection. `None` if it is not a valid key.
pub fn peer_id_of(ed25519: &[u8; 32]) -> Option<PeerId> {
    let key = libp2p::identity::ed25519::PublicKey::try_from_bytes(ed25519).ok()?;
    Some(libp2p::identity::PublicKey::from(key).to_peer_id())
}
pub use transport::{Incoming, NetError, Sender, Transport, PROTOCOL};
