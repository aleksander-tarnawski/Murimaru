//! # mr-matrict
//!
//! Himemaru's MatRiCT+ engine: proofs of private payments over lattices. It is `xian-matrict`'s C engine
//! (see `native/NOTICE.md`) with a safe wrapper.
//!
//! The profile is fixed (n50): a payment spends **two notes** and creates **two**. The two spent notes form
//! one row of a group of 50 rows of reserve notes, and the proof does not say which row is the real one.
//! Each note is published as a key (3,584 bytes) and a coin (4,480 bytes); the coin commits to the
//! amount, and whoever has the opening (461 bytes) can check it.
//!
//! The engine keeps global state: every call goes through a lock. Verification is integer-only and
//! deterministic, fit for consensus; proving uses entropy and floating point, and only the wallet does it.

#![forbid(unsafe_op_in_unsafe_fn)]

use std::sync::Mutex;

/// Public key of a note.
pub const KEY: usize = 3584;
/// Coin: the committed amount.
pub const COIN: usize = 4480;
/// Opening of a coin.
pub const OPENING: usize = 461;
/// Proof of a payment.
pub const PROOF: usize = 66_864;
/// A note as it is in the reserve: key and coin.
pub const NOTE: usize = KEY + COIN;
/// Rows of a payment's group; each row is two notes.
pub const ROWS: usize = 50;
/// Notes the verifier reads.
pub const RING: usize = 2 * ROWS;
/// Whole group, as the engine receives it.
pub const LEDGER: usize = RING * NOTE;

const SPEND_IN: usize = LEDGER + 4 + 2 * (64 + OPENING + 8) + 2 * KEY + 16 + 32;
const SPEND_OUT: usize = 2 * COIN + 2 * OPENING + 64 + PROOF;
const VERIFY_IN: usize = LEDGER + 2 * KEY + 2 * COIN + 64 + PROOF;
/// Attempts at proving before giving up: the sampling discards and starts again.
const ATTEMPTS: u32 = 16;

extern "C" {
    fn xmt_call(op: u32, input: *const u8, ilen: u32, output: *mut u8, olen: u32) -> i32;
}

static ENGINE: Mutex<()> = Mutex::new(());

/// Why the engine refused something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Invalid data, or a proof that does not verify.
    Invalid,
    /// Lengths that are not the profile's.
    Length,
    /// The proof's sampling did not finish; it is retried with other entropy.
    Retry,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Invalid => "invalid data for MatRiCT+",
            Error::Length => "lengths that are not those of the n50 profile",
            Error::Retry => "the proof did not come out after several attempts",
        })
    }
}

impl std::error::Error for Error {}

fn call(op: u32, input: &[u8], out_len: usize) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; out_len];
    let ilen = u32::try_from(input.len()).map_err(|_| Error::Length)?;
    let olen = u32::try_from(out_len).map_err(|_| Error::Length)?;
    let out_ptr = if out_len == 0 { std::ptr::null_mut() } else { out.as_mut_ptr() };
    let status = {
        let _turn = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: both buffers are valid and do not overlap, with the lengths passed; the lock prevents
        // simultaneous calls, which the engine would refuse.
        unsafe { xmt_call(op, input.as_ptr(), ilen, out_ptr, olen) }
    };
    match status {
        0 => Ok(out),
        2 => Err(Error::Length),
        3 => Err(Error::Retry),
        // 4 (busy) cannot happen with the lock; treated as invalid.
        _ => Err(Error::Invalid),
    }
}

/// Public key of a note, from its secret (`seed`) and the serial number it will reveal when spent.
pub fn public_key(seed: &[u8; 32], serial: &[u8; 32]) -> Result<Vec<u8>, Error> {
    call(1, &[&seed[..], serial].concat(), KEY)
}

/// Commits to `amount`: returns the coin and its opening. `entropy` must be new every time.
pub fn mint(amount: u64, entropy: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut out = call(2, &[&amount.to_le_bytes()[..], entropy].concat(), COIN + OPENING)?;
    let opening = out.split_off(COIN);
    Ok((out, opening))
}

/// Coin that matches `amount` with this opening: used to check a revealed amount.
pub fn coin_of(amount: u64, opening: &[u8]) -> Result<Vec<u8>, Error> {
    if opening.len() != OPENING {
        return Err(Error::Length);
    }
    call(3, &[&amount.to_le_bytes()[..], opening].concat(), COIN)
}

/// Whether `key` is a well-formed public key.
pub fn valid_key(key: &[u8]) -> bool {
    key.len() == KEY && call(6, key, 0).is_ok()
}

/// An own note, with what is needed to spend it.
#[derive(Clone)]
pub struct Owned {
    /// Secret of the note.
    pub seed: [u8; 32],
    /// Serial number it will reveal when spent.
    pub serial: [u8; 32],
    /// Opening of its coin.
    pub opening: Vec<u8>,
    /// Amount.
    pub amount: u64,
}

/// Result of proving a payment.
pub struct Spent {
    /// Coins of the two new notes.
    pub coins: [Vec<u8>; 2],
    /// Their openings, for whoever receives them.
    pub openings: [Vec<u8>; 2],
    /// Serial numbers of the two spent notes.
    pub serials: [[u8; 32]; 2],
    /// The proof.
    pub proof: Vec<u8>,
}

/// Proves a payment: spends the two notes of row `row` of the group `ledger` and creates two new notes
/// with the keys `keys` and the amounts `amounts`, which must add up to the same as the spent ones.
pub fn spend(
    ledger: &[u8],
    row: u32,
    inputs: [&Owned; 2],
    keys: [&[u8]; 2],
    amounts: [u64; 2],
    entropy: &[u8; 32],
) -> Result<Spent, Error> {
    if ledger.len() != LEDGER || keys.iter().any(|k| k.len() != KEY) {
        return Err(Error::Length);
    }
    let mut input = Vec::with_capacity(SPEND_IN);
    input.extend_from_slice(ledger);
    input.extend_from_slice(&row.to_le_bytes());
    for i in inputs {
        if i.opening.len() != OPENING {
            return Err(Error::Length);
        }
        input.extend_from_slice(&i.seed);
        input.extend_from_slice(&i.serial);
        input.extend_from_slice(&i.opening);
        input.extend_from_slice(&i.amount.to_le_bytes());
    }
    for k in keys {
        input.extend_from_slice(k);
    }
    for a in amounts {
        input.extend_from_slice(&a.to_le_bytes());
    }
    let entropy_at = input.len();
    input.extend_from_slice(entropy);
    debug_assert_eq!(input.len(), SPEND_IN);
    for attempt in 0..ATTEMPTS {
        // Each retry needs new entropy: derived from the given one and the attempt number.
        if attempt > 0 {
            let mut next = [0u8; 32];
            for (i, b) in next.iter_mut().enumerate() {
                *b = entropy[i] ^ (attempt as u8).wrapping_mul(0x9d).wrapping_add(i as u8);
            }
            input[entropy_at..].copy_from_slice(&next);
        }
        match call(4, &input, SPEND_OUT) {
            Ok(out) => {
                let part = |a: usize, b: usize| out[a..b].to_vec();
                let mut serials = [[0u8; 32]; 2];
                let s = 2 * COIN + 2 * OPENING;
                serials[0].copy_from_slice(&out[s..s + 32]);
                serials[1].copy_from_slice(&out[s + 32..s + 64]);
                return Ok(Spent {
                    coins: [part(0, COIN), part(COIN, 2 * COIN)],
                    openings: [part(2 * COIN, 2 * COIN + OPENING), part(2 * COIN + OPENING, s)],
                    serials,
                    proof: out[s + 64..].to_vec(),
                });
            }
            Err(Error::Retry) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(Error::Retry)
}

/// Verifies a payment against the group `ledger` it read from the reserve.
pub fn verify(ledger: &[u8], keys: [&[u8]; 2], coins: [&[u8]; 2], serials: [&[u8; 32]; 2], proof: &[u8]) -> bool {
    if ledger.len() != LEDGER
        || keys.iter().any(|k| k.len() != KEY)
        || coins.iter().any(|c| c.len() != COIN)
        || proof.len() != PROOF
    {
        return false;
    }
    let mut input = Vec::with_capacity(VERIFY_IN);
    input.extend_from_slice(ledger);
    keys.iter().for_each(|k| input.extend_from_slice(k));
    coins.iter().for_each(|c| input.extend_from_slice(c));
    serials.iter().for_each(|s| input.extend_from_slice(&s[..]));
    input.extend_from_slice(proof);
    call(5, &input, 0).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn seed(i: u32) -> [u8; 32] {
        Sha256::digest(format!("public conformance example/{i}")).into()
    }

    /// Reproduces Xian's conformance test (`native/tests/abi.py`): the same payment, with fixed public
    /// entropy, has to give exactly the same bytes Xian fixed, which also accepts a corrected and
    /// independent version of the authors' verifier.
    #[test]
    fn the_conformance_payment_matches_the_one_pinned_by_xian() {
        let mut notes = Vec::new();
        for i in 0..100u32 {
            let (key, serial) = (seed(4 * i), seed(4 * i + 1));
            let pk = public_key(&key, &serial).unwrap();
            let amount = u64::from(i) + 1;
            let (coin, opening) = mint(amount, &seed(4 * i + 2)).unwrap();
            assert_eq!(coin_of(amount, &opening).unwrap(), coin);
            notes.push(([pk, coin].concat(), Owned { seed: key, serial, opening, amount }));
        }
        let ledger: Vec<u8> = notes.iter().flat_map(|n| n.0.clone()).collect();
        let row = 17;
        let keys: Vec<Vec<u8>> = (0..2).map(|i| public_key(&seed(600 + i), &seed(700 + i)).unwrap()).collect();
        let inputs = [&notes[2 * row].1, &notes[2 * row + 1].1];
        let spent = spend(&ledger, row as u32, inputs, [&keys[0], &keys[1]], [27, 44], &seed(999)).unwrap();
        assert_eq!(coin_of(27, &spent.openings[0]).unwrap(), spent.coins[0]);
        assert_eq!(spent.serials, [notes[2 * row].1.serial, notes[2 * row + 1].1.serial]);
        let wire = [
            &ledger[..],
            &keys[0],
            &keys[1],
            &spent.coins[0],
            &spent.coins[1],
            &spent.serials[0],
            &spent.serials[1],
            &spent.proof,
        ]
        .concat();
        assert_eq!(hex(&Sha256::digest(&wire)), "140fc456b645c2e7670b841c2a821de1ffb4770a843df64c2d279c5415e37781");

        let check = |ledger: &[u8], proof: &[u8], serials: [&[u8; 32]; 2]| {
            verify(ledger, [&keys[0], &keys[1]], [&spent.coins[0], &spent.coins[1]], serials, proof)
        };
        let serials = [&spent.serials[0], &spent.serials[1]];
        assert!(check(&ledger, &spent.proof, serials));
        // Another note in the group, a byte of the proof or a changed serial number: it does not verify.
        let mut other = ledger.clone();
        other[NOTE * 3 + 10] ^= 1;
        assert!(!check(&other, &spent.proof, serials));
        let mut proof = spent.proof.clone();
        *proof.last_mut().unwrap() ^= 1;
        assert!(!check(&ledger, &proof, serials));
        let wrong = [7u8; 32];
        assert!(!check(&ledger, &spent.proof, [&wrong, serials[1]]));
        // Amounts that do not add up to the same: there is no proof.
        assert!(spend(&ledger, row as u32, inputs, [&keys[0], &keys[1]], [27, 45], &seed(999)).is_err());
        // A junk key is not a key.
        assert!(valid_key(&keys[0]) && !valid_key(&[255u8; KEY]));
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
