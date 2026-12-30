//! Who gets paid: checks the vouchers that reach a relay and exchanges them for MRMR on the chain.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mr_cell::NodeId;
use mr_node::{from_hex, to_hex, Payment, Settler, CREDIT_CELLS};
use subxt::dynamic::Value;
use tokio::sync::{mpsc, Mutex};

use crate::chain::{bytes, Call, Chain, Channel};
use crate::store::Store;
use crate::voucher::Voucher;

/// Attempts, one per second, to find a channel just opened: its block may not have arrived.
const LOOKUPS: u32 = 15;

/// Credits that comfortably cover the fee of cashing them in.
const WORTHWHILE: u64 = 16;

struct Tab {
    channel: Channel,
    /// Best voucher received.
    best: Option<Voucher>,
}

impl Tab {
    fn total(&self) -> u64 {
        self.best.map_or(0, |v| v.total).max(self.channel.spent)
    }
}

/// A relay's till.
pub struct Till {
    chain: Arc<Chain>,
    relay: NodeId,
    store: Store,
    tabs: Mutex<HashMap<u64, Tab>>,
}

/// Reason a voucher is not accepted.
fn check(v: &Voucher, tab: &Tab, relay: &NodeId, genesis: &[u8; 32]) -> Result<u64, &'static str> {
    if tab.channel.relay != *relay {
        return Err("the channel belongs to another relay");
    }
    if tab.channel.closing.is_some() {
        return Err("the channel is closing");
    }
    if v.total <= tab.total() {
        return Err("the voucher adds nothing");
    }
    if v.total > tab.channel.funded {
        return Err("the voucher exceeds the deposit");
    }
    if !v.is_signed_by(&tab.channel.key, genesis) {
        return Err("the signature is not valid");
    }
    Ok(v.total - tab.total())
}

impl Till {
    /// Till of the relay `relay`, with the uncashed vouchers there may be in `dir`.
    pub async fn open(chain: Arc<Chain>, relay: NodeId, dir: &Path) -> Result<Arc<Till>, String> {
        let store = Store::new(dir.join("vouchers"), &chain.genesis());
        let mut tabs = HashMap::new();
        for row in store.load()? {
            let v = row.first().and_then(|h| Voucher::from_bytes(&from_hex(h)?));
            let Some(v) = v else { continue };
            if let Some(channel) = chain.channel(v.channel).await? {
                tabs.insert(v.channel, Tab { channel, best: Some(v) });
            }
        }
        Ok(Arc::new(Till { chain, relay, store, tabs: Mutex::new(tabs) }))
    }

    /// Handles the incoming vouchers. Each one separately: waiting for a block does not hold up the rest.
    pub fn attend(self: &Arc<Self>, mut payments: mpsc::UnboundedReceiver<Payment>, settler: Settler) {
        let till = self.clone();
        tokio::spawn(async move {
            while let Some(p) = payments.recv().await {
                let (till, settler) = (till.clone(), settler.clone());
                tokio::spawn(async move {
                    let credits = till.accept(&p.voucher).await.unwrap_or_else(|e| {
                        eprintln!("{}", t!("voucher refused: {e}", "vale rechazado: {e}"));
                        0
                    });
                    settler.settle(&p, credits.saturating_mul(CREDIT_CELLS));
                });
            }
        });
    }

    /// Checks a voucher and returns the new credits it brings.
    async fn accept(&self, raw: &[u8]) -> Result<u64, String> {
        let v = Voucher::from_bytes(raw).ok_or("cannot be read")?;
        let genesis = self.chain.genesis();
        let fits = |v: &Voucher, t: &Tab| v.total <= t.channel.funded && v.is_signed_by(&t.channel.key, &genesis);
        for attempt in 0..LOOKUPS {
            let known = {
                let tabs = self.tabs.lock().await;
                tabs.get(&v.channel).is_some_and(|t| fits(&v, t))
            };
            // The chain is asked if the channel is new, if the voucher counts on a top-up not seen yet or if
            // it is signed with another key: a discarded block can change channel numbers.
            if !known {
                match self.chain.channel(v.channel).await? {
                    Some(c) => self.refresh(v.channel, c).await,
                    None if attempt + 1 < LOOKUPS => {}
                    None => return Err("the channel does not exist".to_string()),
                }
            }
            let mut tabs = self.tabs.lock().await;
            if let Some(tab) = tabs.get_mut(&v.channel) {
                let result = check(&v, tab, &self.relay, &genesis);
                if result.is_ok() || fits(&v, tab) || attempt + 1 == LOOKUPS {
                    let credits = result?;
                    tab.best = Some(v);
                    self.save(&tabs)?;
                    return Ok(credits);
                }
            }
            drop(tabs);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Err("the channel does not have enough deposit".to_string())
    }

    async fn refresh(&self, id: u64, channel: Channel) {
        let mut tabs = self.tabs.lock().await;
        match tabs.get_mut(&id) {
            Some(t) => {
                // Another channel ended up with that number: the old one's vouchers are no good here.
                if t.channel.key != channel.key {
                    t.best = None;
                }
                t.channel = channel;
            }
            None if channel.relay == self.relay => drop(tabs.insert(id, Tab { channel, best: None })),
            None => {} // another relay's: not kept, so the table does not grow
        }
    }

    fn save(&self, tabs: &HashMap<u64, Tab>) -> Result<(), String> {
        self.store.save(tabs.values().filter_map(|t| t.best).map(|v| to_hex(&v.to_bytes())))
    }

    /// Cashes in the vouchers adding up to at least `min` credits, or from a few on if the channel is closing.
    /// Returns the credits cashed in.
    pub async fn redeem(&self, min: u64) -> Result<u64, String> {
        let ids: Vec<u64> = {
            let tabs = self.tabs.lock().await;
            tabs.iter().filter(|(_, t)| t.total() > t.channel.spent).map(|(id, _)| *id).collect()
        };
        let mut collected = 0;
        for id in ids {
            let Some(channel) = self.chain.channel(id).await? else {
                self.tabs.lock().await.remove(&id);
                continue;
            };
            let (spent, closing) = (channel.spent, channel.closing.is_some());
            self.refresh(id, channel).await;
            let best = self.tabs.lock().await.get(&id).and_then(|t| t.best);
            let Some(v) = best else { continue };
            let new = v.total.saturating_sub(spent);
            // A closing channel is cashed in earlier, but not if the fee would eat it whole.
            if new < if closing { min.min(WORTHWHILE) } else { min } {
                continue;
            }
            let args = vec![Value::u128(id.into()), Value::u128(v.total.into()), bytes(v.signature)];
            match self.chain.call(Call("Bandwidth", "redeem", args)).await {
                Ok(_) => {
                    collected += new;
                    if let Some(t) = self.tabs.lock().await.get_mut(&id) {
                        t.channel.spent = v.total;
                    }
                }
                Err(e) => eprintln!("{}", t!("could not cash in a voucher: {e}", "no se pudo cobrar un vale: {e}")),
            }
        }
        Ok(collected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mr_account::ml_dsa44::Key;

    #[test]
    fn only_good_vouchers_add_credits() {
        let (relay, genesis) = ([5; 32], [1; 32]);
        let key = Key::from_seed(&[3; 32]);
        let channel = Channel {
            client: crate::chain::Payer::Account([9; 32]),
            relay,
            key: key.public().to_vec(),
            funded: 100,
            spent: 10,
            closing: None,
        };
        let mut tab = Tab { channel, best: None };
        let v = |total| Voucher::sign(&key, &genesis, 1, total);
        assert_eq!(check(&v(12), &tab, &relay, &genesis), Ok(2)); // subtracts what was already cashed in
        tab.best = Some(v(12));
        assert!(check(&v(12), &tab, &relay, &genesis).is_err()); // repeated
        assert_eq!(check(&v(100), &tab, &relay, &genesis), Ok(88));
        assert!(check(&v(101), &tab, &relay, &genesis).is_err());
        assert!(check(&v(20), &tab, &[6; 32], &genesis).is_err());
        assert!(check(&v(20), &tab, &relay, &[2; 32]).is_err());
        let forged = Voucher { total: 90, ..v(20) };
        assert!(check(&forged, &tab, &relay, &genesis).is_err());
        tab.channel.closing = Some(3);
        assert!(check(&v(20), &tab, &relay, &genesis).is_err());
    }
}
