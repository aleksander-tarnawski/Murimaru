//! # himemaru-host
//!
//! The MatRiCT+ engine is in C and does not compile to wasm, so the runtime asks the node to do the
//! checks: the node runs them natively with [`mr_matrict`]. Verification is integer-only and
//! deterministic, the same on every node.
//!
//! The node registers these functions next to those of `sp_io` (`HostFunctions`). A node without them
//! cannot run the runtime.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;
use alloc::vec::Vec;
use sp_runtime_interface::{pass_by::{AllocateAndReturnByCodec, PassFatPointerAndRead}, runtime_interface};

/// Himemaru checks the node does.
#[runtime_interface]
pub trait Himemaru {
    /// Verifies a payment. `input` is the group of 100 notes, the two keys and the two new coins, the two
    /// serial numbers and the proof, in that order and with the profile's lengths.
    fn verify_spend(input: PassFatPointerAndRead<&[u8]>) -> bool {
        use mr_matrict::*;
        let sizes = [LEDGER, KEY, KEY, COIN, COIN, 32, 32, PROOF];
        if input.len() != sizes.iter().sum::<usize>() {
            return false;
        }
        let mut parts = [&input[..0]; 8];
        let mut at = 0;
        for (p, n) in parts.iter_mut().zip(sizes) {
            *p = &input[at..at + n];
            at += n;
        }
        let (s0, s1): (&[u8; 32], &[u8; 32]) = (parts[5].try_into().unwrap(), parts[6].try_into().unwrap());
        verify(parts[0], [parts[1], parts[2]], [parts[3], parts[4]], [s0, s1], parts[7])
    }

    /// Whether `coin` commits to `amount` with the opening `opening`.
    fn check_coin(amount: u64, opening: PassFatPointerAndRead<&[u8]>, coin: PassFatPointerAndRead<&[u8]>) -> bool {
        mr_matrict::coin_of(amount, opening).is_ok_and(|c| c == coin)
    }

    /// Mints the coin of `amount` with this entropy (32 bytes). Returns coin and opening, one after the
    /// other, or nothing if the entropy is not 32 bytes. The same entropy gives the same coin on every
    /// node: the chain uses it for refunds, whose opening it publishes.
    fn mint(amount: u64, entropy: PassFatPointerAndRead<&[u8]>) -> AllocateAndReturnByCodec<Vec<u8>> {
        let Ok(entropy) = <&[u8; 32]>::try_from(entropy) else { return Vec::new() };
        mr_matrict::mint(amount, entropy).map(|(mut coin, opening)| {
            coin.extend_from_slice(&opening);
            coin
        }).unwrap_or_default()
    }

    /// Whether `key` is a well-formed note key.
    fn valid_key(key: PassFatPointerAndRead<&[u8]>) -> bool {
        mr_matrict::valid_key(key)
    }
}

/// What the node registers.
#[cfg(feature = "std")]
pub type HostFunctions = himemaru::HostFunctions;
