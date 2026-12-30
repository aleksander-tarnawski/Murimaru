//! Fixed-size link cell.
//!
//! ```text
//! | circ_id (4, BE) | cmd (1) | body (BODY_LEN) |
//! ```
//!
//! Cell size: **1344 bytes**. The whitepaper proposed ~1 KB, but the hybrid X25519 + ML-KEM-768 handshake
//! takes 1124 bytes and an introduction to a service (1236) must fit in a single cell, together with the
//! per-hop tag slots (64) and the relay header (13). Alternative set aside for now: 1 KB cells with the
//! handshake split over several cells.

use core::fmt;

use mr_crypto::CryptoError;

/// Total length of a cell.
pub const CELL_LEN: usize = 1344;
/// Link header: `circ_id` (4) + `cmd` (1).
pub const CELL_HDR_LEN: usize = 5;
/// Length of a cell's body.
pub const BODY_LEN: usize = CELL_LEN - CELL_HDR_LEN;

/// Link cell command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellCmd {
    /// Circuit start: body = the client's handshake message.
    Create = 1,
    /// Answer to `Create`: body = the relay's answer.
    Created = 2,
    /// Relay cell (encrypted in layers).
    Relay = 3,
    /// Circuit close.
    Destroy = 4,
}

impl CellCmd {
    fn from_u8(v: u8) -> Option<CellCmd> {
        match v {
            1 => Some(CellCmd::Create),
            2 => Some(CellCmd::Created),
            3 => Some(CellCmd::Relay),
            4 => Some(CellCmd::Destroy),
            _ => None,
        }
    }
}

/// Errors of cells and circuits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellError {
    /// Wrong cell or message length.
    BadLength,
    /// Unknown cell command.
    BadCommand,
    /// The payload does not fit in the cell.
    PayloadTooLarge,
    /// Circuit that does not exist.
    UnknownCircuit,
    /// Circuit that already exists.
    DuplicateCircuit,
    /// No layer recognized the cell.
    NotRecognized,
    /// A hop's tag is not valid: the cell was touched, repeated or arrived out of order. The circuit has
    /// to be closed.
    Tampered,
    /// Invalid operation in the current state.
    BadState,
    /// Protocol violation.
    Protocol(&'static str),
    /// The circuit was closed.
    Destroyed,
    /// The circuit used up its paid cells.
    Unpaid,
    /// Handshake error.
    Crypto(CryptoError),
}

impl From<CryptoError> for CellError {
    fn from(e: CryptoError) -> Self {
        CellError::Crypto(e)
    }
}

impl fmt::Display for CellError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CellError::Protocol(m) => write!(f, "protocol violation: {}", m),
            CellError::Crypto(e) => write!(f, "cryptographic error: {}", e),
            other => write!(f, "{:?}", other),
        }
    }
}

impl std::error::Error for CellError {}

/// A link cell.
#[derive(Clone, PartialEq, Eq)]
pub struct Cell {
    /// Circuit identifier on this link.
    pub circ_id: u32,
    /// Command.
    pub cmd: CellCmd,
    /// Fixed-length body.
    pub body: [u8; BODY_LEN],
}

impl fmt::Debug for Cell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cell {{ circ_id: {}, cmd: {:?} }}", self.circ_id, self.cmd)
    }
}

impl Cell {
    /// Cell with `payload` at the start of the body and the rest zeroed.
    pub fn new(circ_id: u32, cmd: CellCmd, payload: &[u8]) -> Result<Cell, CellError> {
        if payload.len() > BODY_LEN {
            return Err(CellError::PayloadTooLarge);
        }
        let mut body = [0u8; BODY_LEN];
        body[..payload.len()].copy_from_slice(payload);
        Ok(Cell { circ_id, cmd, body })
    }

    /// Serialization to `CELL_LEN` bytes.
    pub fn to_bytes(&self) -> [u8; CELL_LEN] {
        let mut out = [0u8; CELL_LEN];
        out[..4].copy_from_slice(&self.circ_id.to_be_bytes());
        out[4] = self.cmd as u8;
        out[CELL_HDR_LEN..].copy_from_slice(&self.body);
        out
    }

    /// Strict deserialization.
    pub fn from_bytes(bytes: &[u8]) -> Result<Cell, CellError> {
        if bytes.len() != CELL_LEN {
            return Err(CellError::BadLength);
        }
        let mut id = [0u8; 4];
        id.copy_from_slice(&bytes[..4]);
        let cmd = CellCmd::from_u8(bytes[4]).ok_or(CellError::BadCommand)?;
        let mut body = [0u8; BODY_LEN];
        body.copy_from_slice(&bytes[CELL_HDR_LEN..]);
        Ok(Cell { circ_id: u32::from_be_bytes(id), cmd, body })
    }
}
