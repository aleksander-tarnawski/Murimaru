//! Carrying descriptors over circuits: splitting into cells.
//!
//! An encrypted descriptor is 5518 bytes and a relay cell carries 1252, so it is published in fragments
//! and asked for in fragments. The relay treats the blob as opaque: it only checks its length and applies
//! per-position caps. (The length must match `mr_desc::BLOB_LEN`; a test in `mr-hs` checks it.)
//!
//! ```text
//! DirPut   = position(32) ‖ seq(1) ‖ total(1) ‖ fragment      (up to 1218 bytes of fragment)
//! DirGet   = position(32) ‖ index(1)
//! DirChunk = index(1) ‖ seq(1) ‖ total(1) ‖ fragment         (total = 0: no more descriptors)
//! DirAck   = status(1)                                        (0 = stored, 1 = refused)
//! ```

use crate::cell::CellError;
use crate::relay_cell::MAX_RELAY_PAYLOAD;

/// Exact length of an encrypted descriptor.
pub const DIR_BLOB_LEN: usize = 5518;
/// Descriptors a relay keeps per position (provisional).
pub const DIR_MAX_PER_POSITION: usize = 4;
/// Different positions a relay keeps (provisional).
pub const DIR_MAX_POSITIONS: usize = 4096;
/// Header of `DirPut`: position, sequence and total.
pub const DIR_PUT_HDR_LEN: usize = 34;
/// Largest `DirPut` fragment.
pub const DIR_PUT_CHUNK_LEN: usize = MAX_RELAY_PAYLOAD - DIR_PUT_HDR_LEN;
/// Largest `DirChunk` fragment (3 header bytes).
pub const DIR_GET_CHUNK_LEN: usize = MAX_RELAY_PAYLOAD - 3;
/// `DirAck`: stored.
pub const DIR_ACK_OK: u8 = 0;
/// `DirAck`: refused (length, fragments out of order or relay full).
pub const DIR_ACK_REJECTED: u8 = 1;

/// `DirPut` payloads to publish `blob` at `position`.
pub fn dir_put_payloads(position: &[u8; 32], blob: &[u8]) -> Result<Vec<Vec<u8>>, CellError> {
    if blob.is_empty() {
        return Err(CellError::BadLength);
    }
    let chunks: Vec<&[u8]> = blob.chunks(DIR_PUT_CHUNK_LEN).collect();
    if chunks.len() > 255 {
        return Err(CellError::PayloadTooLarge);
    }
    let total = chunks.len() as u8;
    Ok(chunks
        .iter()
        .enumerate()
        .map(|(seq, c)| {
            let mut p = Vec::with_capacity(DIR_PUT_HDR_LEN + c.len());
            p.extend_from_slice(position);
            p.push(seq as u8);
            p.push(total);
            p.extend_from_slice(c);
            p
        })
        .collect())
}

/// Payload of `DirGet`.
pub fn dir_get_payload(position: &[u8; 32], index: u8) -> Vec<u8> {
    let mut p = Vec::with_capacity(33);
    p.extend_from_slice(position);
    p.push(index);
    p
}

/// Result of reassembling `DirGet` answers.
#[derive(Debug, PartialEq, Eq)]
pub enum DirReply {
    /// Complete descriptor.
    Blob(Vec<u8>),
    /// There is no descriptor with that index.
    NoMore,
}

/// Reassembles the `DirChunk`s of an answer.
#[derive(Default)]
pub struct BlobAssembler {
    next: u8,
    total: u8,
    buf: Vec<u8>,
}

impl BlobAssembler {
    /// Empty assembler.
    pub fn new() -> Self {
        BlobAssembler::default()
    }

    /// Processes the payload of a `DirChunk`. Returns `Some` when the answer is complete.
    pub fn push(&mut self, payload: &[u8]) -> Result<Option<DirReply>, CellError> {
        if payload.len() < 3 {
            return Err(CellError::BadLength);
        }
        let (seq, total) = (payload[1], payload[2]);
        if total == 0 {
            return Ok(Some(DirReply::NoMore));
        }
        if seq == 0 {
            self.buf.clear();
            self.next = 0;
            self.total = total;
        }
        if seq != self.next || total != self.total {
            return Err(CellError::Protocol("fragment out of order"));
        }
        self.buf.extend_from_slice(&payload[3..]);
        self.next += 1;
        if self.next == self.total {
            self.next = 0;
            Ok(Some(DirReply::Blob(std::mem::take(&mut self.buf))))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blob_takes_five_cells_each_way_and_roundtrips() {
        let pos = [3u8; 32];
        let blob: Vec<u8> = (0..DIR_BLOB_LEN).map(|i| (i % 251) as u8).collect();
        let puts = dir_put_payloads(&pos, &blob).unwrap();
        assert_eq!(puts.len(), 5);
        assert!(puts.iter().all(|p| p.len() <= MAX_RELAY_PAYLOAD));
        let rebuilt: Vec<u8> = puts.iter().flat_map(|p| p[DIR_PUT_HDR_LEN..].to_vec()).collect();
        assert_eq!(rebuilt, blob);

        let mut asm = BlobAssembler::new();
        let total = blob.chunks(DIR_GET_CHUNK_LEN).count();
        assert_eq!(total, 5);
        let mut result = None;
        for (seq, c) in blob.chunks(DIR_GET_CHUNK_LEN).enumerate() {
            let mut p = vec![0u8, seq as u8, total as u8];
            p.extend_from_slice(c);
            result = asm.push(&p).unwrap();
        }
        assert_eq!(result, Some(DirReply::Blob(blob)));
        assert_eq!(asm.push(&[0, 0, 0]).unwrap(), Some(DirReply::NoMore));
    }

    #[test]
    fn out_of_order_or_short_chunks_are_rejected() {
        let mut asm = BlobAssembler::new();
        assert_eq!(asm.push(&[0, 1, 3, 9]).err(), Some(CellError::Protocol("fragment out of order")));
        assert_eq!(asm.push(&[0, 0]).err(), Some(CellError::BadLength));
        assert!(dir_put_payloads(&[0; 32], &[]).is_err());
    }
}
