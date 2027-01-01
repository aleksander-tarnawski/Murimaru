//! Himemaru wallet: the account's private notes.
//!
//! The keys come from the account's seed ([`mr_himemaru::wallet::Wallet`]). Each invoice is a number; the
//! wallet keeps how many it used, up to which note of the reserve it looked and which notes it holds, in
//! `<data>/himemaru`. To find its notes it goes through the reserve and compares each key with those of
//! its invoices: if one matches, it opens the delivery.

use std::path::Path;

use mr_chain::{Amount, Balance};
use mr_himemaru::wallet::{choose_ring, random32, Coin, Target, Wallet};
use mr_himemaru::{Invoice, KEY, MAX_DEPOSIT};
use mr_node::{from_hex, to_hex};
use sha3::{Digest, Sha3_256};

use crate::chain::{bytes, Call, Chain, Delivery};
use crate::store::Store;

fn key_hash(key: &[u8]) -> [u8; 32] {
    Sha3_256::digest(key).into()
}

/// What the wallet knows about the reserve.
pub struct PrivateWallet {
    store: Store,
    wallet: Wallet,
    next_slot: u32,
    seen: u32,
    invoices: Vec<(u32, [u8; 32])>,
    coins: Vec<Coin>,
}

impl PrivateWallet {
    /// Reads the state of `<dir>/himemaru` for this chain.
    pub fn load(chain: &Chain, dir: &Path) -> Result<PrivateWallet, String> {
        let store = Store::new(dir.join("himemaru"), &chain.genesis());
        let mut purse = PrivateWallet { store, wallet: chain.himemaru(), next_slot: 0, seen: 0, invoices: Vec::new(), coins: Vec::new() };
        let bad = || format!("{}: damaged file", dir.join("himemaru").display());
        for row in purse.store.load()? {
            let n = |i: usize| row.get(i).and_then(|v| v.parse::<u64>().ok()).ok_or_else(bad);
            let h = |i: usize| row.get(i).and_then(|v| from_hex(v)).ok_or_else(bad);
            match row.first().map(String::as_str) {
                Some("next") => purse.next_slot = n(1)? as u32,
                Some("seen") => purse.seen = n(1)? as u32,
                Some("invoice") => purse.invoices.push((n(1)? as u32, h(2)?.try_into().map_err(|_| bad())?)),
                Some("note") => purse.coins.push(Coin { index: n(1)? as u32, slot: n(2)? as u32, amount: n(3)?, opening: h(4)? }),
                _ => return Err(bad()),
            }
        }
        Ok(purse)
    }

    fn save(&self) -> Result<(), String> {
        let mut rows = vec![format!("next {}", self.next_slot), format!("seen {}", self.seen)];
        rows.extend(self.invoices.iter().map(|(s, h)| format!("invoice {s} {}", to_hex(h))));
        rows.extend(self.coins.iter().map(|c| format!("note {} {} {} {}", c.index, c.slot, c.amount, to_hex(&c.opening))));
        self.store.save(rows.into_iter())
    }

    /// Reserves a new invoice number.
    fn new_slot(&mut self) -> Result<u32, String> {
        let slot = self.next_slot;
        self.next_slot += 1;
        self.invoices.push((slot, key_hash(&self.wallet.note_key(slot))));
        self.save()?;
        Ok(slot)
    }

    /// A new invoice to receive a payment.
    pub fn invoice(&mut self, chain: &Chain) -> Result<(u32, Invoice), String> {
        let slot = self.new_slot()?;
        Ok((slot, self.wallet.invoice(slot, chain.network())))
    }

    /// Private balance.
    pub fn balance(&self) -> Balance {
        self.coins.iter().map(|c| Balance::from(c.amount)).sum()
    }

    /// Own notes.
    pub fn coins(&self) -> &[Coin] {
        &self.coins
    }

    /// Goes through the new notes of the reserve and forgets the own ones already spent.
    pub async fn refresh(&mut self, chain: &Chain) -> Result<(), String> {
        let total = chain.note_count().await?;
        while self.seen < total {
            let index = self.seen;
            let note = chain.note(index).await?.ok_or("the reserve lost a note")?;
            let hash = key_hash(&note[..KEY]);
            if let Some(&(slot, _)) = self.invoices.iter().find(|(_, h)| *h == hash) {
                let found = match chain.delivery(index).await? {
                    Some(Delivery::Open { amount, opening }) => Some((amount, opening)),
                    Some(Delivery::Sealed(sealed)) => self.wallet.slot(slot).open(&note[..KEY], &sealed),
                    None => None,
                };
                // The coin has to match: a badly built delivery does not count.
                if let Some((amount, opening)) = found {
                    if mr_matrict::coin_of(amount, &opening).is_ok_and(|c| c == note[KEY..]) {
                        self.coins.push(Coin { index, slot, amount, opening });
                    }
                }
            }
            self.seen += 1;
        }
        // Another copy of the wallet may have spent them.
        let mut alive = Vec::with_capacity(self.coins.len());
        for c in self.coins.drain(..) {
            if !chain.spent(self.wallet.slot(c.slot).serial).await? {
                alive.push(c);
            }
        }
        self.coins = alive;
        self.save()
    }

    /// Moves `amount` from the account into the reserve, split into `split` own notes.
    pub async fn shield(&mut self, chain: &Chain, amount: u64, split: usize) -> Result<(), String> {
        if !(2..=MAX_DEPOSIT).contains(&split) {
            return Err(t!("--split goes from 2 to {MAX_DEPOSIT}", "--split va de 2 a {MAX_DEPOSIT}"));
        }
        let each = amount / split as u64;
        let mut notes = Vec::with_capacity(split);
        for i in 0..split {
            let part = if i == 0 { amount - each * (split as u64 - 1) } else { each };
            notes.push((self.new_slot()?, part));
        }
        let record = self.wallet.deposit(&notes);
        chain.call(Call("Himemaru", "deposit", vec![bytes(record)])).await?;
        self.refresh(chain).await
    }

    /// Pays `amount` to an invoice, or withdraws it to an account. Returns the change.
    pub async fn spend(&mut self, chain: &Chain, to: Target<'_>, amount: u64) -> Result<u64, String> {
        let withdraw = matches!(to, Target::Account(_));
        let (record, rest) = self.prepare(chain, to, amount).await?;
        chain.call(Call("Himemaru", if withdraw { "withdraw" } else { "pay" }, vec![bytes(record)])).await?;
        self.refresh(chain).await?;
        Ok(rest)
    }

    /// An own invoice for a refund: the key of the note a balance will come back in.
    pub fn refund_key(&mut self) -> Result<Vec<u8>, String> {
        let slot = self.new_slot()?;
        Ok(self.wallet.note_key(slot))
    }

    /// Builds a spend of `amount` without sending it: the record and the change. A funding (to a purse) is
    /// sent by whoever uses it, without an account signature.
    pub async fn prepare(&mut self, chain: &Chain, to: Target<'_>, amount: u64) -> Result<(Vec<u8>, u64), String> {
        self.refresh(chain).await?;
        let pair = self.pick(amount)?;
        let total = chain.note_count().await?;
        let (ring, row) = choose_ring(total, [pair[0].index, pair[1].index], &random32()).ok_or_else(|| {
            t!("the reserve has {total} notes and a payment hides among 100: more deposits are needed", "la reserva tiene {total} notas y un pago se esconde entre 100: hacen falta más depósitos")
        })?;
        let mut ledger = Vec::with_capacity(ring.len() * mr_himemaru::NOTE);
        for i in ring {
            ledger.extend(chain.note(i).await?.ok_or("the reserve lost a note")?);
        }
        let change = self.new_slot()?;
        let record = self
            .wallet
            .spend(&chain.genesis(), &ledger, &ring, row, [&pair[0], &pair[1]], to, amount, change)
            .map_err(|e| e.to_string())?;
        Ok((record, pair[0].amount + pair[1].amount - amount))
    }

    /// The two notes that exceed `amount` by the least.
    fn pick(&self, amount: u64) -> Result<[Coin; 2], String> {
        if self.coins.len() < 2 {
            return Err(crate::lang::ts("a payment spends two notes and the wallet has fewer: deposit first (murimaru shield)", "un pago gasta dos notas y la billetera tiene menos: depositá primero (murimaru shield)").into());
        }
        let mut best: Option<(u64, usize, usize)> = None;
        for i in 0..self.coins.len() {
            for j in i + 1..self.coins.len() {
                let sum = self.coins[i].amount.saturating_add(self.coins[j].amount);
                if sum >= amount && best.is_none_or(|(b, _, _)| sum < b) {
                    best = Some((sum, i, j));
                }
            }
        }
        let (_, i, j) = best.ok_or_else(|| {
            t!(
                "no pair of notes reaches {}: join them by paying yourself to an own invoice, or deposit more",
                "ningún par de notas llega a {}: juntalas pagándote a una factura propia, o depositá más",
                crate::money::Money(amount.into())
            )
        })?;
        Ok([self.coins[i].clone(), self.coins[j].clone()])
    }
}

/// Amount in vals for a note.
pub fn val(amount: Amount) -> Result<u64, String> {
    u64::try_from(amount.0).map_err(|_| "amount too large".to_string())
}

/// Reads an invoice written out or saved in a file.
pub fn read_invoice(text: &str, chain: &Chain) -> Result<Invoice, String> {
    let owned;
    let text = if Path::new(text).is_file() {
        owned = std::fs::read_to_string(text).map_err(|e| format!("{text}: {e}"))?;
        owned.as_str()
    } else {
        text
    };
    // The file may hold more than the invoice (the note that `murimaru invoice` prints after it): the invoice
    // is the word that reads as one.
    let invoice: Invoice = match text.split_whitespace().find_map(|word| word.parse::<Invoice>().ok()) {
        Some(invoice) => invoice,
        None => text.trim().parse().map_err(|e: mr_himemaru::InvoiceError| e.to_string())?,
    };
    if invoice.network != chain.network() {
        return Err(crate::lang::ts("the invoice is for another network", "la factura es de otra red").into());
    }
    Ok(invoice)
}
