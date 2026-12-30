//! Bandwidth credits: charging and direct payment vouchers.
//!
//! A channel is a client's deposit in favour of a relay. As it uses it, the client signs vouchers with
//! the **running total**; the relay only needs the last one. The voucher fixes the chain and the channel,
//! and each channel has a number that is never repeated: it cannot be cashed in twice or elsewhere.

use crate::ledger::Bank;
use crate::params::Params;
use crate::{AccountId, Balance, ChainError};

const VOUCHER_DOMAIN: &[u8; 19] = b"murimaru-voucher-v1";
/// Length of the message the client signs.
pub const VOUCHER_LEN: usize = VOUCHER_DOMAIN.len() + 32 + 8 + 8;

/// Message of a voucher: `domain ‖ genesis ‖ channel ‖ total` (big-endian integers).
pub fn voucher_message(genesis: &[u8; 32], channel: u64, total: u64) -> [u8; VOUCHER_LEN] {
    let mut m = [0u8; VOUCHER_LEN];
    m[..19].copy_from_slice(VOUCHER_DOMAIN);
    m[19..51].copy_from_slice(genesis);
    m[51..59].copy_from_slice(&channel.to_be_bytes());
    m[59..].copy_from_slice(&total.to_be_bytes());
    m
}

/// Domain of what a purse's key signs.
pub const PURSE_DOMAIN: &[u8] = b"murimaru-purse-v1";

/// What is asked of a credit purse, in bytes. Signed with its ML-DSA-44 key.
pub mod purse {
    use alloc::vec::Vec;

    /// Open channels with these relays, each with its voucher key and `credits`.
    pub fn open(credits: u64, channels: &[([u8; 32], &[u8])]) -> Vec<u8> {
        let mut out = alloc::vec![1u8];
        out.extend_from_slice(&credits.to_be_bytes());
        out.push(channels.len() as u8);
        for (relay, key) in channels {
            out.extend_from_slice(relay);
            out.extend_from_slice(key);
        }
        out
    }

    /// Top up a channel.
    pub fn top_up(channel: u64, credits: u64) -> Vec<u8> {
        let mut out = alloc::vec![2u8];
        out.extend_from_slice(&channel.to_be_bytes());
        out.extend_from_slice(&credits.to_be_bytes());
        out
    }

    /// Ask for a channel to be closed.
    pub fn request_close(channel: u64) -> Vec<u8> {
        let mut out = alloc::vec![3u8];
        out.extend_from_slice(&channel.to_be_bytes());
        out
    }

    /// Close the purse: whatever it holds goes back to Himemaru.
    pub fn withdraw() -> Vec<u8> {
        alloc::vec![4u8]
    }

    /// Message the purse signs: `domain ‖ genesis ‖ purse ‖ number ‖ request` (big-endian).
    pub fn message(genesis: &[u8; 32], purse: u64, nonce: u32, action: &[u8]) -> Vec<u8> {
        let mut m = Vec::with_capacity(super::PURSE_DOMAIN.len() + 44 + action.len());
        m.extend_from_slice(super::PURSE_DOMAIN);
        m.extend_from_slice(genesis);
        m.extend_from_slice(&purse.to_be_bytes());
        m.extend_from_slice(&nonce.to_be_bytes());
        m.extend_from_slice(action);
        m
    }
}

/// Price of an amount of credits.
pub fn price(p: &Params, credits: u64) -> Result<Balance, ChainError> {
    p.credit_price.checked_mul(u128::from(credits)).ok_or(ChainError::BadAmount)
}

/// Charges credits already paid into the deposit: burns the set share and the rest goes to `owner`.
/// Returns `(fee, burned)`.
pub fn settle(
    p: &Params,
    bank: &mut impl Bank,
    owner: &AccountId,
    credits: u64,
) -> Result<(Balance, Balance), ChainError> {
    if credits == 0 {
        return Err(ChainError::BadAmount);
    }
    let fee = price(p, credits)?;
    let burned = p.bandwidth_burn.of(fee);
    bank.burn(burned)?;
    bank.put(owner, fee - burned)?;
    Ok((fee, burned))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voucher_binds_chain_channel_and_total() {
        let m = voucher_message(&[1; 32], 2, 3);
        assert_eq!(&m[..19], b"murimaru-voucher-v1");
        assert_ne!(m, voucher_message(&[2; 32], 2, 3));
        assert_ne!(m, voucher_message(&[1; 32], 3, 3));
        assert_ne!(m, voucher_message(&[1; 32], 2, 4));
    }
}
