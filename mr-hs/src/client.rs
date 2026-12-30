//! Client side: from an address to an introduction.

use mr_addr::Address;
use mr_cell::{build_introduce1, CellError, NodeId};
use mr_crypto::{client_finish, random_bytes, ClientHandshake, HopKeys};
use mr_desc::{responsible_relays, ring_position, select_best, SignedDescriptor};

/// What to query to find a descriptor: computed only from the address and the chain's state (the
/// epoch's relays and its seed).
pub struct FetchPlan {
    /// Queried epoch.
    pub epoch: u64,
    /// Position of the descriptor on the ring.
    pub position: [u8; 32],
    /// Responsible relays, in query order.
    pub relays: Vec<NodeId>,
}

/// Computes where to look for the descriptor of `address` in `epoch`.
pub fn fetch_plan(
    address: &Address,
    epoch: u64,
    relays: &[NodeId],
    seed: &[u8; 32],
    replicas: usize,
) -> FetchPlan {
    let position = ring_position(address, epoch);
    FetchPlan { epoch, position, relays: responsible_relays(&position, relays, epoch, seed, replicas) }
}

/// Among the blobs returned by the relays, the valid descriptor with the highest revision.
pub fn pick_descriptor(
    blobs: &[Vec<u8>],
    address: &Address,
    epoch: u64,
) -> Option<SignedDescriptor> {
    select_best(blobs, address, epoch)
}

/// A prepared introduction: what to send and to whom, and the state to finish the handshake.
pub struct Introduction {
    /// Chosen introduction point.
    pub intro_relay: NodeId,
    /// Token of that introduction point.
    pub token: [u8; 32],
    /// `INTRODUCE1` payload.
    pub payload: Vec<u8>,
    /// Cookie to register at the rendezvous point before sending `INTRODUCE1`.
    pub cookie: [u8; 32],
    hs: ClientHandshake,
}

/// Prepares the introduction through point `intro_index` of the descriptor, with `rp` as rendezvous
/// point. The service's keys come from the verified descriptor itself.
pub fn prepare_introduction(
    desc: &SignedDescriptor,
    intro_index: usize,
    rp: &NodeId,
) -> Result<Introduction, CellError> {
    let ip = desc.body.intro_points.get(intro_index).ok_or(CellError::BadState)?;
    let cookie = random_bytes::<32>();
    let (payload, hs) = build_introduce1(&ip.token, &desc.body.onion, rp, &cookie)?;
    Ok(Introduction { intro_relay: ip.relay_id, token: ip.token, payload, cookie, hs })
}

impl Introduction {
    /// Finishes the handshake with the `RENDEZVOUS2` answer and returns the client's end-to-end keys.
    pub fn finish(self, reply: &[u8]) -> Result<HopKeys, CellError> {
        Ok(client_finish(self.hs, reply)?)
    }
}
