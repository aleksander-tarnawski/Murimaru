//! # mr-himemaru
//!
//! The format of Himemaru, Murimaru's private layer: what the chain and the wallet have to understand
//! the same way.
//!
//! The reserve keeps **notes**: a MatRiCT+ key and a coin (the committed amount). There are four
//! records:
//!
//! - **deposit**: a Terumaru account moves balance into the reserve. Each new note comes with its amount
//!   and its opening in the open, so the chain checks that the reserve receives as much as is created.
//! - **payment**: spends two notes, hidden among 50 pairs of the reserve, and creates two new notes. The
//!   amount of each new note is encrypted for whoever receives it (ML-KEM-768 + ChaCha20-Poly1305).
//! - **withdrawal**: like a payment, but the first new note is opened in the open and the reserve pays
//!   that amount to a Terumaru account; the second is the change.
//! - **funding**: like a withdrawal, but instead of an account the amount goes to what a 32-byte
//!   fingerprint names ([`purse_binding`]): the credit purse that pays the relays. The reserve keeps the
//!   fee, so nobody signs with an account.
//!
//! Each spent note reveals its **serial number**, which the chain keeps so it is not spent twice. The
//! serial number is the hash of a single-use ML-DSA-65 key: when spending, that key signs the whole
//! record (with the chain and the place of the signature), so nobody can take the proof and change a
//! withdrawal's destination.
//!
//! Since lattice keys are not derived like curve keys, there are no fixed addresses: whoever gets paid
//! gives an **invoice** (`H…` on the main network, `tH…` on test networks) with the key of the note they
//! will receive and an ML-KEM key for the delivery. Each invoice is good for one payment.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;
use ml_dsa::{EncodedVerifyingKey, MlDsa65};
pub use mr_account::Network;
use sha3::{Digest, Sha3_256};

/// Public key of a MatRiCT+ note.
pub const KEY: usize = 3584;
/// Coin: the committed amount.
pub const COIN: usize = 4480;
/// Opening of a coin.
pub const OPENING: usize = 461;
/// Proof of a payment.
pub const PROOF: usize = 66_864;
/// A note in the reserve.
pub const NOTE: usize = KEY + COIN;
/// Notes each payment reads: 50 pairs.
pub const RING: usize = 100;
/// ML-DSA-65 public key.
pub const ATTEST_KEY: usize = 1952;
/// ML-DSA-65 signature.
pub const ATTEST_SIG: usize = 3309;
/// ML-KEM-768 key for the delivery.
pub const KEM_KEY: usize = 1184;
/// ML-KEM-768 encapsulation.
pub const KEM_CT: usize = 1088;
/// What is delivered to whoever gets paid: amount and opening.
pub const PLAIN: usize = 8 + OPENING;
/// Encrypted delivery: encapsulation, message and authentication tag.
pub const SEALED: usize = KEM_CT + PLAIN + 16;
/// Amount and opening in the open.
pub const OPEN: usize = 8 + OPENING;
/// Notes a deposit can create.
pub const MAX_DEPOSIT: usize = 16;

const VERSION: u8 = 1;
const DEPOSIT: u8 = 1;
const PAY: u8 = 2;
const WITHDRAW: u8 = 3;
const FUND: u8 = 4;

const SPEND_OUT: usize = KEY + COIN + SEALED;
const OPEN_OUT: usize = KEY + COIN + 32 + OPEN;
const DEPOSIT_OUT: usize = KEY + COIN + OPEN;
const ATTESTATION: usize = ATTEST_KEY + ATTEST_SIG;
const SPEND_HEAD: usize = 2 + 4 * RING + 64;

/// Length of a payment.
pub const PAY_LEN: usize = SPEND_HEAD + 2 * SPEND_OUT + PROOF + 2 * ATTESTATION;
/// Length of a withdrawal, and of a funding.
pub const WITHDRAW_LEN: usize = SPEND_HEAD + OPEN_OUT + SPEND_OUT + PROOF + 2 * ATTESTATION;
/// Longest record.
pub const MAX_RECORD: usize = 3 + MAX_DEPOSIT * DEPOSIT_OUT;

fn sha3(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Serial number of the note that the single-use key `attest_key` spends.
pub fn serial_of(attest_key: &[u8]) -> [u8; 32] {
    sha3(&[b"murimaru-himemaru-serial-v1", attest_key])
}

/// What the single-use key of note `slot` (0 or 1) signs: the chain and the record without the
/// signatures.
pub fn spend_digest(genesis: &[u8; 32], slot: u8, body: &[u8]) -> [u8; 32] {
    sha3(&[b"murimaru-himemaru-spend-v1", genesis, &[slot], body])
}

/// Fingerprint of what a funding pays: a new purse (`top = false`) or a top-up, with the purse's
/// ML-DSA-44 key, the key of the note in which whatever is left will come back, and the credits.
pub fn purse_binding(top: bool, key: &[u8], refund_key: &[u8], credits: u64) -> [u8; 32] {
    sha3(&[b"murimaru-himemaru-purse-v1", &[top as u8], &sha3(&[key]), &sha3(&[refund_key]), &credits.to_le_bytes()])
}

/// A badly built record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// Unknown version or type.
    Kind,
    /// Length that does not match the type.
    Length,
    /// A deposit with no notes or with too many.
    Count,
}

/// A note with its amount in the open.
#[derive(Clone, Copy, Debug)]
pub struct OpenNote<'a> {
    pub key: &'a [u8],
    pub coin: &'a [u8],
    pub amount: u64,
    pub opening: &'a [u8],
}

/// A note whose amount is encrypted for whoever receives it.
#[derive(Clone, Copy, Debug)]
pub struct SealedNote<'a> {
    pub key: &'a [u8],
    pub coin: &'a [u8],
    pub sealed: &'a [u8],
}

/// What payment and withdrawal share.
#[derive(Clone, Copy, Debug)]
pub struct Spend<'a> {
    /// The 100 notes of the reserve among which the two spent ones hide.
    pub ring: [u32; RING],
    /// Serial numbers of the two spent notes.
    pub serials: [&'a [u8; 32]; 2],
    /// Keys and coins of the two new notes, in the order the proof verifies.
    pub keys: [&'a [u8]; 2],
    pub coins: [&'a [u8]; 2],
    pub proof: &'a [u8],
    /// The two single-use keys and their signatures.
    pub attest_keys: [&'a [u8]; 2],
    pub attest_sigs: [&'a [u8]; 2],
    /// The record without the signatures: what they sign.
    pub body: &'a [u8],
}

impl Spend<'_> {
    /// Whether each single-use key matches its serial number and signed the record.
    pub fn attested(&self, genesis: &[u8; 32]) -> bool {
        (0..2).all(|i| {
            serial_of(self.attest_keys[i]) == *self.serials[i]
                && verify_attestation(self.attest_keys[i], &spend_digest(genesis, i as u8, self.body), self.attest_sigs[i])
        })
    }

    /// Whether a note appears twice among the 100.
    pub fn ring_repeats(&self) -> bool {
        let mut sorted = self.ring;
        sorted.sort_unstable();
        sorted.windows(2).any(|w| w[0] == w[1])
    }
}

/// A Himemaru record, read without copying.
#[derive(Clone, Debug)]
pub enum Record<'a> {
    Deposit(Vec<OpenNote<'a>>),
    Pay { spend: Spend<'a>, outputs: [SealedNote<'a>; 2] },
    Withdraw { spend: Spend<'a>, to: &'a [u8; 32], out: OpenNote<'a>, change: SealedNote<'a> },
    /// Like a withdrawal, but `to` is a fingerprint ([`purse_binding`]) and not an account.
    Fund { spend: Spend<'a>, to: &'a [u8; 32], out: OpenNote<'a>, change: SealedNote<'a> },
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.rest.split_at(n);
        self.rest = b;
        a
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take(8).try_into().unwrap())
    }
    fn open(&mut self) -> OpenNote<'a> {
        let key = self.take(KEY);
        let coin = self.take(COIN);
        let amount = self.u64();
        OpenNote { key, coin, amount, opening: self.take(OPENING) }
    }
    fn sealed(&mut self) -> SealedNote<'a> {
        SealedNote { key: self.take(KEY), coin: self.take(COIN), sealed: self.take(SEALED) }
    }
}

impl<'a> Record<'a> {
    /// Reads a record.
    pub fn parse(bytes: &'a [u8]) -> Result<Record<'a>, FormatError> {
        if bytes.len() < 3 || bytes[0] != VERSION {
            return Err(FormatError::Kind);
        }
        let mut r = Reader { rest: bytes };
        r.take(2);
        match bytes[1] {
            DEPOSIT => {
                let count = r.take(1)[0] as usize;
                if count == 0 || count > MAX_DEPOSIT {
                    return Err(FormatError::Count);
                }
                if r.rest.len() != count * DEPOSIT_OUT {
                    return Err(FormatError::Length);
                }
                Ok(Record::Deposit((0..count).map(|_| r.open()).collect()))
            }
            PAY | WITHDRAW | FUND => {
                let pay = bytes[1] == PAY;
                if bytes.len() != if pay { PAY_LEN } else { WITHDRAW_LEN } {
                    return Err(FormatError::Length);
                }
                let mut ring = [0u32; RING];
                for n in ring.iter_mut() {
                    *n = u32::from_le_bytes(r.take(4).try_into().unwrap());
                }
                let serials = [r.take(32).try_into().unwrap(), r.take(32).try_into().unwrap()];
                let (first, to) = if pay {
                    (None, None)
                } else {
                    let key = r.take(KEY);
                    let coin = r.take(COIN);
                    let to: &[u8; 32] = r.take(32).try_into().unwrap();
                    let amount = r.u64();
                    (Some(OpenNote { key, coin, amount, opening: r.take(OPENING) }), Some(to))
                };
                let out0 = if pay { Some(r.sealed()) } else { None };
                let out1 = r.sealed();
                let proof = r.take(PROOF);
                let body = &bytes[..bytes.len() - r.rest.len()];
                let mut att = [(&[][..], &[][..]); 2];
                for a in att.iter_mut() {
                    *a = (r.take(ATTEST_KEY), r.take(ATTEST_SIG));
                }
                let (k0, c0) = match (&first, &out0) {
                    (Some(o), _) => (o.key, o.coin),
                    (_, Some(s)) => (s.key, s.coin),
                    _ => unreachable!(),
                };
                let spend = Spend {
                    ring,
                    serials,
                    keys: [k0, out1.key],
                    coins: [c0, out1.coin],
                    proof,
                    attest_keys: [att[0].0, att[1].0],
                    attest_sigs: [att[0].1, att[1].1],
                    body,
                };
                let fund = bytes[1] == FUND;
                Ok(match (first, to, out0) {
                    (Some(out), Some(to), _) if fund => Record::Fund { spend, to, out, change: out1 },
                    (Some(out), Some(to), _) => Record::Withdraw { spend, to, out, change: out1 },
                    (_, _, Some(o0)) => Record::Pay { spend, outputs: [o0, out1] },
                    _ => unreachable!(),
                })
            }
            _ => Err(FormatError::Kind),
        }
    }
}

/// Whether `sig` is a valid ML-DSA-65 signature of `key` over `digest`.
pub fn verify_attestation(key: &[u8], digest: &[u8; 32], sig: &[u8]) -> bool {
    use ml_dsa::Verifier;
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(key) else { return false };
    let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded);
    let Ok(sig) = ml_dsa::Signature::<MlDsa65>::try_from(sig) else { return false };
    key.verify(digest, &sig).is_ok()
}

/// Builds records: used by the wallet, and by the chain's tests.
pub mod build {
    use super::*;

    /// New note of a deposit.
    pub struct DepositNote {
        pub key: Vec<u8>,
        pub coin: Vec<u8>,
        pub amount: u64,
        pub opening: Vec<u8>,
    }

    /// A deposit.
    pub fn deposit(notes: &[DepositNote]) -> Vec<u8> {
        let mut out = alloc::vec![VERSION, DEPOSIT, notes.len() as u8];
        for n in notes {
            out.extend_from_slice(&n.key);
            out.extend_from_slice(&n.coin);
            out.extend_from_slice(&n.amount.to_le_bytes());
            out.extend_from_slice(&n.opening);
        }
        out
    }

    /// First new note of a spend: encrypted for whoever gets paid (payment), or open for an account
    /// (withdrawal) or a purse (funding, `fund`).
    pub enum First<'a> {
        Sealed { key: &'a [u8], coin: &'a [u8], sealed: &'a [u8] },
        Open { key: &'a [u8], coin: &'a [u8], to: &'a [u8; 32], amount: u64, opening: &'a [u8], fund: bool },
    }

    /// The body of a payment or withdrawal, without the signatures.
    pub fn spend_body(
        ring: &[u32; RING],
        serials: [&[u8; 32]; 2],
        first: First<'_>,
        change: (&[u8], &[u8], &[u8]),
        proof: &[u8],
    ) -> Vec<u8> {
        let kind = match first {
            First::Sealed { .. } => PAY,
            First::Open { fund: false, .. } => WITHDRAW,
            First::Open { fund: true, .. } => FUND,
        };
        let mut out = alloc::vec![VERSION, kind];
        ring.iter().for_each(|n| out.extend_from_slice(&n.to_le_bytes()));
        serials.iter().for_each(|s| out.extend_from_slice(&s[..]));
        match first {
            First::Sealed { key, coin, sealed } => {
                out.extend_from_slice(key);
                out.extend_from_slice(coin);
                out.extend_from_slice(sealed);
            }
            First::Open { key, coin, to, amount, opening, .. } => {
                out.extend_from_slice(key);
                out.extend_from_slice(coin);
                out.extend_from_slice(to);
                out.extend_from_slice(&amount.to_le_bytes());
                out.extend_from_slice(opening);
            }
        }
        out.extend_from_slice(change.0);
        out.extend_from_slice(change.1);
        out.extend_from_slice(change.2);
        out.extend_from_slice(proof);
        out
    }

    /// Adds the two single-use signatures to the body.
    pub fn attach(mut body: Vec<u8>, attestations: [(&[u8], &[u8]); 2]) -> Vec<u8> {
        for (key, sig) in attestations {
            body.extend_from_slice(key);
            body.extend_from_slice(sig);
        }
        body
    }
}

// ---------------------------------------------------------------- invoices

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const INVOICE_BODY: usize = KEY + KEM_KEY;

/// An invoice: which note key to pay and whom to encrypt the delivery for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invoice {
    pub network: Network,
    /// Key of the note to be created.
    pub key: Vec<u8>,
    /// ML-KEM-768 key for the delivery.
    pub kem: Vec<u8>,
}

/// An invoice that could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvoiceError {
    /// Does not start with `H` or `tH`, or the length is not an invoice's.
    Shape,
    /// A character that is not in the alphabet.
    Char,
    /// The checksum does not match: the invoice was copied wrong.
    Checksum,
}

fn invoice_version(network: Network) -> u8 {
    match network {
        Network::Main => 1,
        Network::Test => 2,
    }
}

fn invoice_check(body: &[u8], version: u8) -> [u8; 2] {
    let h = sha3(&[b"murimaru-invoice-checksum", body, &[version]]);
    [h[0], h[1]]
}

impl core::fmt::Display for Invoice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let version = invoice_version(self.network);
        let mut raw = Vec::with_capacity(INVOICE_BODY + 3);
        raw.extend_from_slice(&self.key);
        raw.extend_from_slice(&self.kem);
        let check = invoice_check(&raw, version);
        raw.extend_from_slice(&check);
        raw.push(version);
        f.write_str(match self.network {
            Network::Main => "H",
            Network::Test => "tH",
        })?;
        let (mut acc, mut bits) = (0u32, 0u32);
        for b in raw {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                f.write_char(ALPHABET[((acc >> bits) & 31) as usize] as char)?;
            }
        }
        if bits > 0 {
            f.write_char(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char)?;
        }
        Ok(())
    }
}

use core::fmt::Write as _;

impl core::str::FromStr for Invoice {
    type Err = InvoiceError;

    fn from_str(s: &str) -> Result<Invoice, InvoiceError> {
        let s = s.trim();
        let (network, rest) = if let Some(r) = s.strip_prefix("tH") {
            (Network::Test, r)
        } else if let Some(r) = s.strip_prefix('H') {
            (Network::Main, r)
        } else {
            return Err(InvoiceError::Shape);
        };
        let total = INVOICE_BODY + 3;
        if rest.len() != (total * 8).div_ceil(5) {
            return Err(InvoiceError::Shape);
        }
        let mut raw = Vec::with_capacity(total);
        let (mut acc, mut bits) = (0u32, 0u32);
        for c in rest.bytes() {
            let v = ALPHABET.iter().position(|&a| a == c.to_ascii_lowercase()).ok_or(InvoiceError::Char)?;
            acc = (acc << 5) | v as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                raw.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        let version = raw[total - 1];
        if version != invoice_version(network) || raw[INVOICE_BODY..INVOICE_BODY + 2] != invoice_check(&raw[..INVOICE_BODY], version) {
            return Err(InvoiceError::Checksum);
        }
        Ok(Invoice { network, key: raw[..KEY].to_vec(), kem: raw[KEY..INVOICE_BODY].to_vec() })
    }
}

impl core::fmt::Display for InvoiceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            InvoiceError::Shape => "not a Himemaru invoice (it starts with H or tH)",
            InvoiceError::Char => "the invoice has characters that do not belong",
            InvoiceError::Checksum => "the invoice was copied wrong",
        })
    }
}

// ---------------------------------------------------------------- wallet

/// The wallet's keys, derived from the account's secret, and the encrypted delivery.
#[cfg(feature = "wallet")]
pub mod wallet {
    use super::*;
    use chacha20poly1305::aead::{Aead, KeyInit as _, Payload};
    use chacha20poly1305::ChaCha20Poly1305;
    use ml_dsa::{KeyInit, Keypair as _, Signer};
    use ml_kem::{Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, KeyExport, TryKeyInit};

    /// Secrets of an account's wallet.
    #[derive(Clone)]
    pub struct Wallet {
        root: [u8; 32],
    }

    /// What the wallet knows about one of its invoices.
    pub struct Slot {
        /// Secret of the note.
        pub seed: [u8; 32],
        /// Serial number.
        pub serial: [u8; 32],
        /// Single-use key that will sign the spend.
        pub attest: ml_dsa::SigningKey<MlDsa65>,
        /// Public key of that signature.
        pub attest_key: Vec<u8>,
        kem: DecapsulationKey768,
    }

    impl Wallet {
        /// The wallet of the account with this 32-byte secret.
        pub fn from_account_seed(seed: &[u8; 32]) -> Wallet {
            Wallet { root: sha3(&[b"murimaru-himemaru-wallet-v1", seed]) }
        }

        fn derive(&self, what: &[u8], n: u32) -> [u8; 32] {
            sha3(&[b"murimaru-himemaru-", what, b"-v1", &self.root, &n.to_le_bytes()])
        }

        /// The secrets of invoice number `n`.
        pub fn slot(&self, n: u32) -> Slot {
            let attest = ml_dsa::SigningKey::<MlDsa65>::new_from_slice(&self.derive(b"attest", n)).expect("32 bytes");
            let attest_key = attest.verifying_key().encode().to_vec();
            let mut kem_seed = [0u8; 64];
            kem_seed[..32].copy_from_slice(&self.derive(b"kem-d", n));
            kem_seed[32..].copy_from_slice(&self.derive(b"kem-z", n));
            Slot {
                seed: self.derive(b"note", n),
                serial: serial_of(&attest_key),
                attest,
                attest_key,
                kem: DecapsulationKey768::from_seed(kem_seed.into()),
            }
        }
    }

    impl Slot {
        /// ML-KEM key for the delivery.
        pub fn kem_key(&self) -> Vec<u8> {
            self.kem.encapsulation_key().to_bytes().to_vec()
        }

        /// Signs the spend of this note at place `slot`.
        pub fn attest(&self, genesis: &[u8; 32], slot: u8, body: &[u8]) -> Vec<u8> {
            let sig: ml_dsa::Signature<MlDsa65> = self.attest.sign(&spend_digest(genesis, slot, body));
            sig.encode().to_vec()
        }

        /// Opens a delivery addressed to this invoice: returns amount and opening.
        pub fn open(&self, note_key: &[u8], sealed: &[u8]) -> Option<(u64, Vec<u8>)> {
            if sealed.len() != SEALED {
                return None;
            }
            let shared = self.kem.decapsulate_slice(&sealed[..KEM_CT]).ok()?;
            let plain = cipher(&shared, note_key)
                .decrypt(&[0u8; 12].into(), Payload { msg: &sealed[KEM_CT..], aad: &sha3(&[note_key]) })
                .ok()?;
            Some((u64::from_le_bytes(plain[..8].try_into().ok()?), plain[8..].to_vec()))
        }
    }

    impl Wallet {
        /// Key of the note of invoice `n`.
        pub fn note_key(&self, n: u32) -> Vec<u8> {
            let s = self.slot(n);
            mr_matrict::public_key(&s.seed, &s.serial).expect("note key")
        }

        /// Invoice number `n`, to receive a payment.
        pub fn invoice(&self, n: u32, network: Network) -> Invoice {
            Invoice { network, key: self.note_key(n), kem: self.slot(n).kem_key() }
        }

        /// A deposit that creates notes for the own invoices `slots`, with those amounts.
        pub fn deposit(&self, notes: &[(u32, u64)]) -> Vec<u8> {
            let built: Vec<build::DepositNote> = notes
                .iter()
                .map(|&(n, amount)| {
                    let (coin, opening) = mr_matrict::mint(amount, &random32()).expect("coin");
                    build::DepositNote { key: self.note_key(n), coin, amount, opening }
                })
                .collect();
            build::deposit(&built)
        }

        /// A payment (to an invoice) or a withdrawal (to an account) that spends the two notes `inputs`,
        /// which are in row `row` of `ring`; `ledger` are those 100 notes as they are in the reserve.
        /// Whatever is left comes back as a note of the own invoice `change_slot`.
        #[allow(clippy::too_many_arguments)]
        pub fn spend(
            &self,
            genesis: &[u8; 32],
            ledger: &[u8],
            ring: &[u32; RING],
            row: u32,
            inputs: [&Coin; 2],
            to: Target<'_>,
            amount: u64,
            change_slot: u32,
        ) -> Result<Vec<u8>, SpendError> {
            let total = inputs[0].amount.checked_add(inputs[1].amount).ok_or(SpendError::Amount)?;
            let rest = total.checked_sub(amount).ok_or(SpendError::Amount)?;
            let slots = [self.slot(inputs[0].slot), self.slot(inputs[1].slot)];
            let owned = |c: &Coin, s: &Slot| mr_matrict::Owned { seed: s.seed, serial: s.serial, opening: c.opening.clone(), amount: c.amount };
            let owned = [owned(inputs[0], &slots[0]), owned(inputs[1], &slots[1])];
            let change = self.invoice(change_slot, Network::Test);
            // In a withdrawal the first new note does not enter the reserve: its key is disposable.
            let throwaway;
            let first_key: &[u8] = match &to {
                Target::Invoice(i) => &i.key,
                Target::Account(_) | Target::Purse(_) => {
                    throwaway = mr_matrict::public_key(&random32(), &random32()).map_err(|_| SpendError::Engine)?;
                    &throwaway
                }
            };
            let spent = mr_matrict::spend(ledger, row, [&owned[0], &owned[1]], [first_key, &change.key], [amount, rest], &random32())
                .map_err(|_| SpendError::Engine)?;
            let sealed_change = seal(&change, rest, &spent.openings[1]).ok_or(SpendError::Engine)?;
            let sealed_first;
            let first = match &to {
                Target::Invoice(i) => {
                    sealed_first = seal(i, amount, &spent.openings[0]).ok_or(SpendError::Invoice)?;
                    build::First::Sealed { key: &i.key, coin: &spent.coins[0], sealed: &sealed_first }
                }
                Target::Account(a) | Target::Purse(a) => build::First::Open {
                    key: first_key,
                    coin: &spent.coins[0],
                    to: a,
                    amount,
                    opening: &spent.openings[0],
                    fund: matches!(to, Target::Purse(_)),
                },
            };
            let body = build::spend_body(
                ring,
                [&spent.serials[0], &spent.serials[1]],
                first,
                (&change.key, &spent.coins[1], &sealed_change),
                &spent.proof,
            );
            let sigs = [slots[0].attest(genesis, 0, &body), slots[1].attest(genesis, 1, &body)];
            Ok(build::attach(body, [(&slots[0].attest_key, &sigs[0]), (&slots[1].attest_key, &sigs[1])]))
        }
    }

    /// An own note in the reserve.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Coin {
        /// Number of the note in the reserve.
        pub index: u32,
        /// Own invoice it belongs to.
        pub slot: u32,
        pub amount: u64,
        pub opening: Vec<u8>,
    }

    /// Who the first note of a spend goes to.
    pub enum Target<'a> {
        /// A payment to an invoice.
        Invoice(&'a Invoice),
        /// A withdrawal to a Terumaru account.
        Account([u8; 32]),
        /// A funding of a credit purse: the fingerprint of [`purse_binding`].
        Purse([u8; 32]),
    }

    /// Why a spend could not be built.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SpendError {
        /// The notes are not enough for the amount.
        Amount,
        /// The invoice has an invalid delivery key.
        Invoice,
        /// The engine could not prove the payment.
        Engine,
    }

    impl core::fmt::Display for SpendError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str(match self {
                SpendError::Amount => "the notes are not enough for that amount",
                SpendError::Invoice => "the invoice has an invalid delivery key",
                SpendError::Engine => "MatRiCT+ could not build the proof",
            })
        }
    }

    /// Picks the group of a spend: the two own notes `mine` in a random row and 98 different random
    /// notes out of the `total` the reserve has. Returns the group and the row.
    pub fn choose_ring(total: u32, mine: [u32; 2], seed: &[u8; 32]) -> Option<([u32; RING], u32)> {
        if (total as usize) < RING || mine[0] == mine[1] || mine.iter().any(|&m| m >= total) {
            return None;
        }
        let mut counter = 0u64;
        let mut next = |bound: u32| {
            counter += 1;
            let h = sha3(&[b"murimaru-himemaru-ring-v1", seed, &counter.to_le_bytes()]);
            (u64::from_le_bytes(h[..8].try_into().unwrap()) % u64::from(bound)) as u32
        };
        let mut picked: Vec<u32> = Vec::with_capacity(RING - 2);
        while picked.len() < RING - 2 {
            let n = next(total);
            if !mine.contains(&n) && !picked.contains(&n) {
                picked.push(n);
            }
        }
        let row = next((RING / 2) as u32);
        let mut ring = [0u32; RING];
        let mut it = picked.into_iter();
        for (i, slot) in ring.iter_mut().enumerate() {
            *slot = match i {
                i if i == 2 * row as usize => mine[0],
                i if i == 2 * row as usize + 1 => mine[1],
                _ => it.next().unwrap(),
            };
        }
        Some((ring, row))
    }

    fn cipher(shared: &[u8], note_key: &[u8]) -> ChaCha20Poly1305 {
        let k = sha3(&[b"murimaru-himemaru-delivery-v1", shared, &sha3(&[note_key])]);
        ChaCha20Poly1305::new(&k.into())
    }

    /// Encrypts amount and opening for the invoice. Each delivery uses a new encapsulation, so the
    /// encryption key is never repeated and the nonce can be fixed.
    pub fn seal(invoice: &Invoice, amount: u64, opening: &[u8]) -> Option<Vec<u8>> {
        let ek = EncapsulationKey768::new_from_slice(&invoice.kem).ok()?;
        let (ct, shared) = ek.encapsulate();
        let mut plain = Vec::with_capacity(PLAIN);
        plain.extend_from_slice(&amount.to_le_bytes());
        plain.extend_from_slice(opening);
        let sealed = cipher(&shared, &invoice.key)
            .encrypt(&[0u8; 12].into(), Payload { msg: &plain, aad: &sha3(&[&invoice.key]) })
            .ok()?;
        let mut out = ct.to_vec();
        out.extend_from_slice(&sealed);
        (out.len() == SEALED).then_some(out)
    }

    /// Random bytes from the system.
    pub fn random32() -> [u8; 32] {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("the system gives no random numbers");
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_with_wrong_shape_are_rejected() {
        assert_eq!(Record::parse(&[]).unwrap_err(), FormatError::Kind);
        assert_eq!(Record::parse(&[2, 1, 1]).unwrap_err(), FormatError::Kind);
        assert_eq!(Record::parse(&[1, 1, 0]).unwrap_err(), FormatError::Count);
        assert_eq!(Record::parse(&[1, 1, 17]).unwrap_err(), FormatError::Count);
        assert_eq!(Record::parse(&[1, 1, 1, 0]).unwrap_err(), FormatError::Length);
        assert_eq!(Record::parse(&[1, 2, 0]).unwrap_err(), FormatError::Length);
        assert_eq!(Record::parse(&[1, 9, 0]).unwrap_err(), FormatError::Kind);
    }

    #[test]
    fn a_deposit_reads_back() {
        let note = |a: u64| build::DepositNote { key: alloc::vec![a as u8; KEY], coin: alloc::vec![2; COIN], amount: a, opening: alloc::vec![3; OPENING] };
        let bytes = build::deposit(&[note(5), note(7)]);
        let Record::Deposit(notes) = Record::parse(&bytes).unwrap() else { panic!() };
        assert_eq!(notes.iter().map(|n| n.amount).collect::<Vec<_>>(), [5, 7]);
        assert_eq!(notes[1].key[0], 7);
        assert!(bytes.len() <= MAX_RECORD);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn a_full_payment_and_withdrawal_verify_and_deliver() {
        use mr_matrict as m;
        use wallet::{seal, Wallet};

        let genesis = [9u8; 32];
        let alice = Wallet::from_account_seed(&[1; 32]);
        let bob = Wallet::from_account_seed(&[2; 32]);
        // The reserve: 100 notes, the two in row 3 are Alice's.
        let mut ledger = Vec::new();
        let mut mine = Vec::new();
        for i in 0..100u32 {
            let (seed, serial) = if i == 6 || i == 7 {
                let s = alice.slot(i);
                (s.seed, s.serial)
            } else {
                ([i as u8; 32], [i as u8 ^ 0xff; 32])
            };
            let key = m::public_key(&seed, &serial).unwrap();
            let (coin, opening) = m::mint(10 + u64::from(i), &[i as u8; 32]).unwrap();
            if i == 6 || i == 7 {
                mine.push(m::Owned { seed, serial, opening, amount: 10 + u64::from(i) });
            }
            ledger.extend_from_slice(&key);
            ledger.extend_from_slice(&coin);
        }
        let ring: [u32; RING] = core::array::from_fn(|i| i as u32);

        // Bob gives an invoice; Alice pays him 20 and keeps 13 as change (16 + 17).
        let bs = bob.slot(0);
        let invoice = Invoice { network: Network::Test, key: m::public_key(&bs.seed, &bs.serial).unwrap(), kem: bs.kem_key() };
        let text = invoice.to_string();
        assert!(text.starts_with("tH"));
        let invoice: Invoice = text.parse().unwrap();
        let mut broken = text.clone().into_bytes();
        broken[100] = if broken[100] == b'a' { b'b' } else { b'a' };
        assert_eq!(String::from_utf8(broken).unwrap().parse::<Invoice>().unwrap_err(), InvoiceError::Checksum);

        let cs = alice.slot(100);
        let change = Invoice { network: Network::Test, key: m::public_key(&cs.seed, &cs.serial).unwrap(), kem: cs.kem_key() };
        let spent = m::spend(&ledger, 3, [&mine[0], &mine[1]], [&invoice.key, &change.key], [20, 13], &[7; 32]).unwrap();
        let sealed = [seal(&invoice, 20, &spent.openings[0]).unwrap(), seal(&change, 13, &spent.openings[1]).unwrap()];
        let body = build::spend_body(
            &ring,
            [&spent.serials[0], &spent.serials[1]],
            build::First::Sealed { key: &invoice.key, coin: &spent.coins[0], sealed: &sealed[0] },
            (&change.key, &spent.coins[1], &sealed[1]),
            &spent.proof,
        );
        let slots = [alice.slot(6), alice.slot(7)];
        let sigs = [slots[0].attest(&genesis, 0, &body), slots[1].attest(&genesis, 1, &body)];
        let record = build::attach(body, [(&slots[0].attest_key, &sigs[0]), (&slots[1].attest_key, &sigs[1])]);
        assert_eq!(record.len(), PAY_LEN);

        let Record::Pay { spend, outputs } = Record::parse(&record).unwrap() else { panic!() };
        assert!(!spend.ring_repeats());
        assert!(spend.attested(&genesis));
        assert!(!spend.attested(&[8; 32]), "on another chain the signatures are not valid");
        assert!(m::verify(&ledger, spend.keys, spend.coins, spend.serials, spend.proof));
        // Bob opens his; Alice cannot open it with another invoice.
        let (amount, opening) = bs.open(outputs[0].key, outputs[0].sealed).unwrap();
        assert_eq!(amount, 20);
        assert_eq!(m::coin_of(amount, &opening).unwrap(), outputs[0].coin);
        assert!(cs.open(outputs[0].key, outputs[0].sealed).is_none());
        assert_eq!(cs.open(outputs[1].key, outputs[1].sealed).unwrap().0, 13);

        // Changing a byte of the record breaks the signatures.
        let mut tampered = record.clone();
        tampered[500] ^= 1;
        let Record::Pay { spend, .. } = Record::parse(&tampered).unwrap() else { panic!() };
        assert!(!spend.attested(&genesis));

        // A withdrawal: the first note is opened for a Terumaru account.
        let throwaway = m::public_key(&[200; 32], &[201; 32]).unwrap();
        let spent = m::spend(&ledger, 3, [&mine[0], &mine[1]], [&throwaway, &change.key], [30, 3], &[8; 32]).unwrap();
        let to = [42u8; 32];
        let sealed = seal(&change, 3, &spent.openings[1]).unwrap();
        let body = build::spend_body(
            &ring,
            [&spent.serials[0], &spent.serials[1]],
            build::First::Open { key: &throwaway, coin: &spent.coins[0], to: &to, amount: 30, opening: &spent.openings[0], fund: false },
            (&change.key, &spent.coins[1], &sealed),
            &spent.proof,
        );
        let sigs = [slots[0].attest(&genesis, 0, &body), slots[1].attest(&genesis, 1, &body)];
        let record = build::attach(body, [(&slots[0].attest_key, &sigs[0]), (&slots[1].attest_key, &sigs[1])]);
        let Record::Withdraw { spend, to: dest, out, change: ch } = Record::parse(&record).unwrap() else { panic!() };
        assert_eq!((dest, out.amount), (&to, 30));
        assert_eq!(m::coin_of(out.amount, out.opening).unwrap(), out.coin);
        assert!(spend.attested(&genesis));
        assert!(m::verify(&ledger, spend.keys, spend.coins, spend.serials, spend.proof));
        assert_eq!(cs.open(ch.key, ch.sealed).unwrap().0, 3);

        // A funding: same as a withdrawal, but to a fingerprint; it is not confused with a withdrawal.
        let binding = purse_binding(false, &[1; 1312], &change.key, 1024);
        use crate::wallet::{Coin, Target};
        let coins: alloc::vec::Vec<Coin> = mine
            .iter()
            .enumerate()
            .map(|(i, o)| Coin { index: 6 + i as u32, slot: 6 + i as u32, amount: o.amount, opening: o.opening.clone() })
            .collect();
        let record = alice.spend(&genesis, &ledger, &ring, 3, [&coins[0], &coins[1]], Target::Purse(binding), 30, 9).unwrap();
        let Record::Fund { spend, to: dest, out, .. } = Record::parse(&record).unwrap() else { panic!() };
        assert_eq!((dest, out.amount), (&binding, 30));
        assert!(spend.attested(&genesis));
        assert!(m::verify(&ledger, spend.keys, spend.coins, spend.serials, spend.proof));
        assert_ne!(binding, purse_binding(true, &[1; 1312], &change.key, 1024));
        assert_ne!(binding, purse_binding(false, &[1; 1312], &change.key, 1025));
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn minting_is_deterministic() {
        // The chain mints the note of a refund: every node has to reach the same one.
        let a = mr_matrict::mint(77, &[5; 32]).unwrap();
        assert_eq!(a, mr_matrict::mint(77, &[5; 32]).unwrap());
        assert_eq!(mr_matrict::coin_of(77, &a.1).unwrap(), a.0);
    }
}
