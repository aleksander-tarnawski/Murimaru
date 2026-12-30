//! Measuring the other relays when it is time: every relay in the committee is an auditor, and at the
//! start so are the genesis accounts (`murimaru audit`).
//!
//! In each epoch it measures each relay's speed once and, every so often, whether it answers. Before the
//! deadline it commits to its readings, and opens them once no more are accepted. Readings are saved
//! before committing to them: restarting the program in between does not lose the epoch.
//!
//! Probes are paid like any traffic, because a relay would serve better whoever does not pay if it knew
//! it was an auditor. **Known limit:** with direct payments it may still recognize it by the account that
//! opened the channel; anonymous credits solve that.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mr_cell::NodeId;
use mr_chain::audit::{commitment, Reading};
use mr_chain::params::{BLOCK_SECS, UNIT};
use mr_crypto::random_bytes;
use mr_node::probe::{reach, speed, Payer};
use mr_node::{from_hex, to_hex, SharedDirectory, VoucherRequest};
use subxt::dynamic::Value;
use tokio::sync::oneshot;

use crate::chain::{bytes, Audit, Call, Chain};
use crate::store::Store;

/// How often to check whether there is something to do.
const POLL: Duration = Duration::from_secs(6);
/// Blocks left so the commitment gets in on time.
const MARGIN: u64 = 6;
/// Readings per page and pages: the chain's limits.
const PAGE: usize = 256;
const PAGES: usize = 8;
/// Times per epoch that each relay is checked for an answer.
const CHECKS: u64 = 24;

/// How far some readings got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Measured,
    Sealed,
    Opened,
}

/// Readings of an epoch.
struct Ballot {
    epoch: u64,
    auditor: u16,
    salt: [u8; 32],
    stage: Stage,
    readings: Vec<(NodeId, Reading)>,
}

impl Ballot {
    fn save(&self, store: &Store) -> Result<(), String> {
        let head = format!("{} {} {} {}", self.epoch, self.auditor, to_hex(&self.salt), self.stage as u8);
        let rows = self.readings.iter().map(|(id, r)| format!("{} {} {}", to_hex(id), r.kib_per_sec, r.uptime));
        store.save(std::iter::once(head).chain(rows))
    }

    fn load(store: &Store) -> Result<Option<Ballot>, String> {
        let rows = store.load()?;
        let parse = || {
            let (head, rest) = rows.split_first()?;
            let [epoch, auditor, salt, stage] = &head[..] else { return None };
            let reading = |row: &Vec<String>| {
                let [id, kib, uptime] = &row[..] else { return None };
                let r = Reading { kib_per_sec: kib.parse().ok()?, uptime: uptime.parse().ok()? };
                Some((from_hex(id)?.try_into().ok()?, r))
            };
            Some(Ballot {
                epoch: epoch.parse().ok()?,
                auditor: auditor.parse().ok()?,
                salt: from_hex(salt)?.try_into().ok()?,
                stage: match stage.as_str() {
                    "0" => Stage::Measured,
                    "1" => Stage::Sealed,
                    _ => Stage::Opened,
                },
                readings: rest.iter().map(reading).collect::<Option<_>>()?,
            })
        };
        Ok(parse())
    }

    /// Pages, always at least one.
    fn pages(&self) -> Vec<&[(NodeId, Reading)]> {
        if self.readings.is_empty() {
            return vec![&[]];
        }
        self.readings.chunks(PAGE).take(PAGES).collect()
    }
}

/// What was seen of a relay in the epoch.
#[derive(Default)]
struct Tally {
    kib_per_sec: Option<u32>,
    answered: u64,
    tries: u64,
}

/// Audits while the program lives. `me` is our own relay, or `None` for a bootstrap account.
pub async fn run(chain: Arc<Chain>, directory: SharedDirectory, payer: Payer, dir: &Path, me: Option<NodeId>) {
    let store = Store::new(dir.join("audit"), &chain.genesis());
    let mut skipped = None;
    loop {
        if let Err((epoch, e)) = turn(&chain, &directory, &payer, &store, me, skipped).await {
            eprintln!("{}", t!("audit: {e}", "auditoría: {e}"));
            skipped = epoch.or(skipped);
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Does whatever is due now. An error carrying an epoch gives it up as lost.
async fn turn(
    chain: &Chain,
    directory: &SharedDirectory,
    payer: &Payer,
    store: &Store,
    me: Option<NodeId>,
    skipped: Option<u64>,
) -> Result<(), (Option<u64>, String)> {
    let soft = |e: String| (None, e);
    let Some(audit) = chain.audit().await.map_err(soft)? else { return Ok(()) };
    let mine = |a: &(Option<NodeId>, Option<[u8; 32]>)| a.0 == me && a.1 == Some(chain.account());
    let Some(auditor) = audit.auditors.iter().position(mine) else { return Ok(()) };
    let (auditor, epoch) = (auditor as u16, audit.epoch);
    let block = chain.block().await.map_err(soft)?;

    let saved = Ballot::load(store).map_err(soft)?.filter(|b| (b.epoch, b.auditor) == (epoch, auditor));
    let mut b = match saved {
        Some(b) => b,
        None if block + MARGIN >= audit.opens || skipped == Some(epoch) => return Ok(()),
        None => {
            let lost = |e: String| (Some(epoch), t!("could not measure in epoch {epoch}: {e}", "no se pudo medir en la época {epoch}: {e}"));
            println!("{}", t!("Audit of epoch {epoch}: measuring the other relays.", "Auditoría de la época {epoch}: midiendo a los demás relevos."));
            let readings = measure(chain, directory, payer, me, &audit).await.map_err(lost)?;
            let b = Ballot { epoch, auditor, salt: random_bytes::<32>(), stage: Stage::Measured, readings };
            b.save(store).map_err(lost)?;
            b
        }
    };
    let block = chain.block().await.map_err(soft)?;
    match b.stage {
        // If something fails it is retried on the next round, while there is time.
        Stage::Measured if block + 1 < audit.opens => {
            seal(chain, &b).await.map_err(soft)?;
            b.stage = Stage::Sealed;
            println!("{}", t!("Audit of epoch {epoch}: {} relays measured, readings sealed.", "Auditoría de la época {epoch}: {} relevos medidos, lecturas selladas.", b.readings.len()));
        }
        Stage::Sealed if block >= audit.opens => {
            open(chain, &b).await.map_err(soft)?;
            b.stage = Stage::Opened;
            println!("{}", t!("Audit of epoch {epoch}: readings opened.", "Auditoría de la época {epoch}: lecturas abiertas."));
        }
        _ => return Ok(()),
    }
    b.save(store).map_err(soft)
}

async fn seal(chain: &Chain, b: &Ballot) -> Result<(), String> {
    let genesis = chain.genesis();
    let seals = b.pages().into_iter().enumerate().map(|(i, page)| {
        bytes(commitment(&genesis, b.epoch, b.auditor, i as u8, &b.salt, page.iter().copied()))
    });
    let seals = Value::unnamed_composite(seals.collect::<Vec<_>>());
    chain.call(Call("Bandwidth", "commit_audit", vec![number(b.auditor), number(b.epoch), seals])).await?;
    Ok(())
}

fn number(n: impl Into<u64>) -> Value {
    Value::u128(u128::from(n.into()))
}

async fn open(chain: &Chain, b: &Ballot) -> Result<(), String> {
    for (i, page) in b.pages().into_iter().enumerate() {
        let report = |(id, r): &(NodeId, Reading)| {
            Value::named_composite([
                ("relay", bytes(id)),
                ("kib_per_sec", number(r.kib_per_sec)),
                ("uptime", number(r.uptime)),
            ])
        };
        let list = Value::unnamed_composite(page.iter().map(report).collect::<Vec<_>>());
        let args = vec![number(b.auditor), number(b.epoch), number(i as u8), bytes(b.salt), list];
        match chain.call(Call("Bandwidth", "reveal_audit", args)).await {
            // Already opened in an earlier attempt that did not get to note it.
            Err(e) if e.contains("BadReveal") => {}
            other => drop(other?),
        }
    }
    Ok(())
}

/// Measures until the deadline is close.
async fn measure(
    chain: &Chain,
    directory: &SharedDirectory,
    payer: &Payer,
    me: Option<NodeId>,
    audit: &Audit,
) -> Result<Vec<(NodeId, Reading)>, String> {
    let pause = Duration::from_secs(((audit.end - audit.start) * BLOCK_SECS / CHECKS).max(10));
    let mut seen: HashMap<NodeId, Tally> = HashMap::new();
    'rounds: loop {
        let round = tokio::time::Instant::now();
        let mut relays = directory.read().expect("directory").ids();
        relays.retain(|id| Some(*id) != me);
        // In a different order every time and in every auditor, so they do not all land on the same one.
        relays.sort_by_cached_key(|_| random_bytes::<8>());
        prepare(chain, payer, &relays).await?;
        for id in relays {
            if chain.block().await? + MARGIN >= audit.opens {
                break 'rounds;
            }
            let t = seen.entry(id).or_default();
            let answered = if t.kib_per_sec.is_none() {
                t.kib_per_sec = speed(directory, id, me, Some(payer)).await;
                t.kib_per_sec.is_some()
            } else {
                match reach(directory, id, me).await {
                    Some(yes) => yes,
                    None => continue,
                }
            };
            t.tries += 1;
            t.answered += u64::from(answered);
        }
        while round.elapsed() < pause {
            tokio::time::sleep(POLL.min(pause)).await;
            if chain.block().await? + MARGIN >= audit.opens {
                break 'rounds;
            }
        }
    }
    let reading = |t: &Tally| Reading {
        kib_per_sec: t.kib_per_sec.unwrap_or(0),
        uptime: (t.answered * 1_000_000 / t.tries.max(1)) as u32,
    };
    let mut readings: Vec<_> = seen.iter().filter(|(_, t)| t.tries > 0).map(|(id, t)| (*id, reading(t))).collect();
    readings.sort_unstable_by_key(|(id, _)| *id);
    readings.truncate(PAGE * PAGES);
    Ok(readings)
}

/// Opens the missing channels at once. If the money is not enough nobody is measured: that would blame
/// the relays.
async fn prepare(chain: &Chain, payer: &Payer, relays: &[NodeId]) -> Result<(), String> {
    let mut waiting = Vec::new();
    for &relay in relays {
        let (reply, rx) = oneshot::channel();
        let _ = payer.send(VoucherRequest { relay, credits: 0, reply });
        waiting.push(rx);
    }
    let mut failed = false;
    for rx in waiting {
        failed |= rx.await.ok().flatten().is_none();
    }
    if failed && chain.balance().await? < UNIT / 2 {
        return Err(crate::lang::ts("the account cannot afford the probes; more than 0.5 MRMR is needed", "a la cuenta no le alcanza para pagar las sondas; hace falta más de 0,5 MRMR").to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ballot_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("mr-audit-{}", to_hex(&random_bytes::<8>())));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::new(dir.join("audit"), &[1; 32]);
        assert!(Ballot::load(&store).unwrap().is_none());
        let readings = (0..300u32)
            .map(|i| (*blake3::hash(&i.to_be_bytes()).as_bytes(), Reading { kib_per_sec: i, uptime: 7 * i }))
            .collect::<Vec<_>>();
        let b = Ballot { epoch: 4, auditor: 2, salt: [9; 32], stage: Stage::Sealed, readings };
        b.save(&store).unwrap();
        let back = Ballot::load(&store).unwrap().unwrap();
        assert_eq!((back.epoch, back.auditor, back.salt, back.stage), (4, 2, [9; 32], Stage::Sealed));
        assert_eq!(back.readings, b.readings);
        assert_eq!(back.pages().iter().map(|p| p.len()).collect::<Vec<_>>(), [256, 44]);
        assert_eq!(Ballot { readings: Vec::new(), ..b }.pages().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
