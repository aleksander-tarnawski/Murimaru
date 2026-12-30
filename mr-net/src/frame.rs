//! Link frame: direction + cell.
//!
//! The direction says which side of the circuit the cell comes from relative to whoever receives it:
//! `Forward` = from the previous hop (towards the destination), `Backward` = from the next hop (towards the
//! originator). Cells already have a fixed size (1344 bytes); the frame adds one byte and also has a
//! fixed size.

use mr_cell::{Cell, CellError, CELL_LEN};

/// Length of a frame on the wire.
pub const FRAME_LEN: usize = 1 + CELL_LEN;

/// Direction of a cell on the link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// From the previous hop towards the destination.
    Forward = 0,
    /// From the next hop towards the originator.
    Backward = 1,
}

/// A cell with its direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Direction.
    pub dir: Dir,
    /// 1344-byte cell.
    pub cell: Cell,
}

impl Frame {
    /// New frame.
    pub fn new(dir: Dir, cell: Cell) -> Frame {
        Frame { dir, cell }
    }

    /// Serialization to `FRAME_LEN` bytes.
    pub fn to_bytes(&self) -> [u8; FRAME_LEN] {
        let mut out = [0u8; FRAME_LEN];
        out[0] = self.dir as u8;
        out[1..].copy_from_slice(&self.cell.to_bytes());
        out
    }

    /// Strict deserialization.
    pub fn from_bytes(bytes: &[u8]) -> Result<Frame, CellError> {
        if bytes.len() != FRAME_LEN {
            return Err(CellError::BadLength);
        }
        let dir = match bytes[0] {
            0 => Dir::Forward,
            1 => Dir::Backward,
            _ => return Err(CellError::BadCommand),
        };
        Ok(Frame { dir, cell: Cell::from_bytes(&bytes[1..])? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mr_cell::CellCmd;

    fn cell() -> Cell {
        Cell::new(0x0102_0304, CellCmd::Relay, &[7u8; 300]).unwrap()
    }

    #[test]
    fn roundtrip_in_both_directions() {
        for dir in [Dir::Forward, Dir::Backward] {
            let f = Frame::new(dir, cell());
            let bytes = f.to_bytes();
            assert_eq!(bytes.len(), FRAME_LEN);
            assert_eq!(FRAME_LEN, 1345);
            assert_eq!(Frame::from_bytes(&bytes).unwrap(), f);
        }
    }

    #[test]
    fn rejects_bad_direction_length_and_command() {
        let good = Frame::new(Dir::Forward, cell()).to_bytes();
        let mut bad_dir = good;
        bad_dir[0] = 2;
        assert_eq!(Frame::from_bytes(&bad_dir).err(), Some(CellError::BadCommand));
        assert_eq!(Frame::from_bytes(&good[..FRAME_LEN - 1]).err(), Some(CellError::BadLength));
        let mut bad_cmd = good;
        bad_cmd[5] = 99; // command byte of the cell
        assert_eq!(Frame::from_bytes(&bad_cmd).err(), Some(CellError::BadCommand));
    }
}
