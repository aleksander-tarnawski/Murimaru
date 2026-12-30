//! The voucher that travels over the circuit: `channel ‖ total ‖ signature` (2,436 bytes, in two cells).
//!
//! It is signed with ML-DSA-44 by the channel key, which the client derives from its account for each relay.

use mr_account::ml_dsa44::{self, Key, PUBLIC_LEN, SIGNATURE_LEN};
use mr_chain::credits::voucher_message;

/// Length of a voucher.
pub const VOUCHER_BYTES: usize = 16 + SIGNATURE_LEN;

/// Voucher signed for the running total of a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Voucher {
    /// Canal.
    pub channel: u64,
    /// Credits spent since the channel was opened.
    pub total: u64,
    /// ML-DSA-44 signature with the channel key.
    pub signature: [u8; SIGNATURE_LEN],
}

impl Voucher {
    /// Signs a voucher.
    pub fn sign(key: &Key, genesis: &[u8; 32], channel: u64, total: u64) -> Voucher {
        let signature = key.sign(&voucher_message(genesis, channel, total));
        Voucher { channel, total, signature }
    }

    /// Did `key` sign it for the chain with `genesis`?
    pub fn is_signed_by(&self, key: &[u8], genesis: &[u8; 32]) -> bool {
        let Ok(key) = <&[u8; PUBLIC_LEN]>::try_from(key) else { return false };
        ml_dsa44::verify(key, &voucher_message(genesis, self.channel, self.total), &self.signature)
    }

    /// To send it over the circuit.
    pub fn to_bytes(self) -> Vec<u8> {
        [&self.channel.to_be_bytes()[..], &self.total.to_be_bytes(), &self.signature].concat()
    }

    /// Strict parsing.
    pub fn from_bytes(b: &[u8]) -> Option<Voucher> {
        if b.len() != VOUCHER_BYTES {
            return None;
        }
        let (channel, rest) = b.split_first_chunk()?;
        let (total, signature) = rest.split_first_chunk()?;
        Some(Voucher {
            channel: u64::from_be_bytes(*channel),
            total: u64::from_be_bytes(*total),
            signature: signature.try_into().ok()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vouchers_roundtrip_and_bind_everything() {
        let key = Key::from_seed(&[3; 32]);
        let public = key.public().to_vec();
        let v = Voucher::sign(&key, &[1; 32], 7, 9);
        assert_eq!(v.to_bytes().len(), VOUCHER_BYTES);
        assert_eq!(Voucher::from_bytes(&v.to_bytes()), Some(v));
        assert_eq!(Voucher::from_bytes(&v.to_bytes()[..VOUCHER_BYTES - 1]), None);
        assert_eq!(Voucher::from_bytes(&[v.to_bytes(), vec![0]].concat()), None);
        assert!(v.is_signed_by(&public, &[1; 32]));
        assert!(!v.is_signed_by(&public, &[2; 32]));
        assert!(!Voucher { total: 10, ..v }.is_signed_by(&public, &[1; 32]));
        assert!(!Voucher { channel: 8, ..v }.is_signed_by(&public, &[1; 32]));
        assert!(!v.is_signed_by(Key::from_seed(&[4; 32]).public(), &[1; 32]));
        assert!(!v.is_signed_by(&[0; 32], &[1; 32]));
    }
}
