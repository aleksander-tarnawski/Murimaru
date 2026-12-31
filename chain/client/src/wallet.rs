//! Who pays: opens channels with the relays, tops them up and signs vouchers.
//!
//! By default the channels are paid by a **purse** funded from Himemaru: the chain does not see which
//! account pays which relays. The purse is funded with a private spend from the Himemaru wallet, with no
//! account signature, and is then run with its own key. With `--pay-from terumaru` the account pays,
//! in the open.
//!
//! Vouchers carry the running total, so what was spent is saved **before** handing over each one. If the
//! file is lost, new channels have to be opened; the deposit of the old ones comes back by closing them
//! (`murimaru channels --close yes`).
//!
//! A channel belongs to one process: two sharing a data folder would overwrite each other's totals.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use mr_account::ml_dsa44::Key;
use mr_cell::NodeId;
use mr_chain::{credits, Balance};
use mr_himemaru::wallet::Target;
use mr_node::cli::load_or_create_seed;
use mr_node::{from_hex, to_hex, VoucherRequest};
use subxt::dynamic::Value;
use tokio::sync::mpsc;

use crate::chain::{bytes, Call, Chain, Channel, Payer};
use crate::himemaru::PrivateWallet;
use crate::store::{self, Store};
use crate::voucher::Voucher;

/// Credits deposited when opening a channel and at every top-up (the chain's minimum): 0.1024 MRMR.
pub const DEPOSIT: u64 = 1024;
/// Below this many credits, top up.
const REFILL_BELOW: u64 = 128;
/// Credits a purse is funded with, and each of its top-ups: enough for 15 channels and their requests
/// (1.6384 MRMR plus the funding fee).
pub const PURSE_CREDITS: u64 = 16 * DEPOSIT;
/// Credits each request to a purse costs, and each channel it opens (`pallet-mr-bandwidth`).
const ACTION_CREDITS: u64 = 2;
const CHANNEL_CREDITS: u64 = 2;
/// Channels a purse opens in one request.
const MAX_OPEN: usize = 8;
/// Name of the wallet that pays the circuits to the node's site ([`crate::access`]).
pub const ACCESS: &str = "access";

/// Time after which a channel's number can no longer change: its block is finalized.
const SETTLED: Duration = Duration::from_secs(120);

/// Where what relays are paid comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Funding {
    /// From Himemaru, through a purse: nobody sees who pays. Used unless asked otherwise.
    Himemaru,
    /// From the Terumaru account, in the open.
    Terumaru,
}

impl Funding {
    /// Lee `--pay-from`.
    pub fn parse(v: Option<&str>) -> Result<Funding, String> {
        match v {
            None | Some("himemaru") => Ok(Funding::Himemaru),
            Some("terumaru") => Ok(Funding::Terumaru),
            Some(other) => Err(format!("--pay-from: himemaru o terumaru, no «{other}»")),
        }
    }
}

static FUNDING: OnceLock<Funding> = OnceLock::new();

/// Sets where payments come from, once at start-up.
pub fn set_funding(f: Funding) {
    let _ = FUNDING.set(f);
}

fn funding() -> Funding {
    FUNDING.get().copied().unwrap_or(Funding::Himemaru)
}

#[derive(Clone, Copy)]
struct Open {
    channel: u64,
    funded: u64,
    spent: u64,
}

/// What is known about our own purse. The key changes with each new purse (`generation`), so two purses
/// from the same folder are not linked.
struct PurseFile {
    store: Store,
    seed: [u8; 32],
    generation: u32,
    id: Option<u64>,
    name: String,
}

/// File of a wallet: `base` for the browsing one, `base-name` for the others.
fn file(base: &str, name: &str) -> String {
    if name.is_empty() { base.to_string() } else { format!("{base}-{name}") }
}

/// Key derivation context: the usual one for the browsing wallet, another for the rest.
fn context(base: &'static str, name: &str) -> String {
    if name.is_empty() { base.to_string() } else { format!("{base} ({name})") }
}

impl PurseFile {
    fn load(chain: &Chain, dir: &Path, seed: [u8; 32], name: &str) -> Result<PurseFile, String> {
        let store = Store::new(dir.join(file("purse", name)), &chain.genesis());
        let mut f = PurseFile { store, seed, generation: 0, id: None, name: name.to_string() };
        for row in f.store.load()? {
            match (row.first().map(String::as_str), row.get(1).and_then(|v| v.parse::<u64>().ok())) {
                (Some("generation"), Some(n)) => f.generation = n as u32,
                (Some("purse"), Some(n)) => f.id = Some(n),
                _ => {}
            }
        }
        Ok(f)
    }

    fn save(&self) -> Result<(), String> {
        let mut rows = vec![format!("generation {}", self.generation)];
        rows.extend(self.id.map(|id| format!("purse {id}")));
        self.store.save(rows.into_iter())
    }

    fn key(&self) -> Key {
        let material = [&self.seed[..], &self.generation.to_le_bytes()].concat();
        Key::from_seed(&blake3::derive_key(&context("murimaru 2026 purse key ML-DSA v1", &self.name), &material))
    }

    /// The saved purse, if it is still on the chain with this key.
    async fn current(&mut self, chain: &Chain) -> Result<Option<(u64, crate::chain::Purse)>, String> {
        let Some(id) = self.id else { return Ok(None) };
        match chain.purse(id).await? {
            Some(b) if b.key == self.key().public().to_vec() => Ok(Some((id, b))),
            _ => {
                self.id = None;
                self.save()?;
                Ok(None)
            }
        }
    }

    /// Signs and sends a request to the purse. Returns the events.
    async fn ask(&self, chain: &Chain, id: u64, action: (Vec<u8>, Value)) -> Result<Vec<(String, Vec<u8>)>, String> {
        let b = chain.purse(id).await?.ok_or(crate::lang::ts("the purse is no longer on the chain", "la bolsa ya no está en la cadena"))?;
        let message = credits::purse::message(&chain.genesis(), id, b.nonce, &action.0);
        let signature = self.key().sign(&message);
        let args = vec![Value::u128(id.into()), Value::u128(b.nonce.into()), action.1, bytes(signature)];
        chain.call_unsigned(Call("Bandwidth", "purse", args)).await
    }
}

fn open_action(credits: u64, channels: &[(NodeId, Vec<u8>)]) -> (Vec<u8>, Value) {
    let list: Vec<([u8; 32], &[u8])> = channels.iter().map(|(r, k)| (*r, &k[..])).collect();
    let value = Value::named_variant(
        "Open",
        [
            ("credits", Value::u128(credits.into())),
            ("channels", Value::unnamed_composite(channels.iter().map(|(r, k)| Value::unnamed_composite([bytes(r), bytes(k)])))),
        ],
    );
    (credits::purse::open(credits, &list), value)
}

fn top_up_action(channel: u64, credits: u64) -> (Vec<u8>, Value) {
    let value = Value::named_variant("TopUp", [("channel", Value::u128(channel.into())), ("credits", Value::u128(credits.into()))]);
    (credits::purse::top_up(channel, credits), value)
}

fn request_close_action(channel: u64) -> (Vec<u8>, Value) {
    (credits::purse::request_close(channel), Value::named_variant("RequestClose", [("channel", Value::u128(channel.into()))]))
}

fn withdraw_action() -> (Vec<u8>, Value) {
    (credits::purse::withdraw(), Value::named_variant("Withdraw", Vec::<(&str, Value)>::new()))
}

/// Open channels found in a list of events: number and relay.
fn opened(events: &[(String, Vec<u8>)]) -> Vec<(u64, NodeId)> {
    events
        .iter()
        .filter(|(name, _)| name == "ChannelOpened")
        .filter_map(|(_, f)| Some((u64::from_le_bytes(f.get(..8)?.try_into().ok()?), f.get(8..40)?.try_into().ok()?)))
        .collect()
}

/// Price of some credits.
fn price(credits: u64) -> Balance {
    mr_chain::Params::mainnet([0; 32], [0; 32]).credit_price * Balance::from(credits)
}

struct Wallet {
    chain: Arc<Chain>,
    seed: [u8; 32],
    name: String,
    dir: PathBuf,
    store: Store,
    purse: PurseFile,
    open: HashMap<NodeId, Open>,
    /// Channels just opened. If their block is replaced by another, the opening still gets into a later
    /// one, but it may end up with another number.
    young: HashMap<NodeId, Instant>,
}

fn read(store: &Store) -> Result<HashMap<NodeId, Open>, String> {
    let parse = |row: &Vec<String>| {
        let [relay, channel, funded, spent] = &row[..] else { return None };
        let open = Open { channel: channel.parse().ok()?, funded: funded.parse().ok()?, spent: spent.parse().ok()? };
        Some((from_hex(relay)?.try_into().ok()?, open))
    };
    Ok(store.load()?.iter().filter_map(parse).collect())
}

/// Starts the wallet. What it returns goes to [`mr_node::NetClient::set_payer`].
pub async fn start(chain: Arc<Chain>, dir: &Path) -> Result<mpsc::UnboundedSender<VoucherRequest>, String> {
    start_named(chain, dir, "").await
}

/// Like [`start`], for another wallet in the same folder (such as [`ACCESS`]): its channels and its purse
/// have their own keys, so the chain does not link them with those of the browsing wallet.
pub async fn start_named(
    chain: Arc<Chain>,
    dir: &Path,
    name: &str,
) -> Result<mpsc::UnboundedSender<VoucherRequest>, String> {
    let seed = load_or_create_seed(&dir.join("channels.seed"))?;
    let store = Store::new(dir.join(file("channels", name)), &chain.genesis());
    let purse = PurseFile::load(&chain, dir, seed, name)?;
    let mut w = Wallet {
        open: read(&store)?,
        chain,
        seed,
        name: name.to_string(),
        dir: dir.to_path_buf(),
        store,
        purse,
        young: HashMap::new(),
    };
    if funding() == Funding::Himemaru {
        w.purse.current(&w.chain).await?;
    }
    // Only those still open on the chain, and paid by whoever pays now.
    let payer = w.payer();
    for (relay, o) in w.open.clone() {
        let ours = w.key(&relay).public().to_vec();
        match w.chain.channel(o.channel).await? {
            Some(c) if c.relay == relay && c.key == ours && c.closing.is_none() && Some(&c.client) == payer.as_ref() => {
                let o = w.open.get_mut(&relay).expect("in the table");
                (o.funded, o.spent) = (c.funded, o.spent.max(c.spent));
            }
            _ => drop(w.open.remove(&relay)),
        }
    }
    if funding() == Funding::Himemaru && name.is_empty() {
        eprintln!("{}", crate::lang::ts("Relays are paid from Himemaru (with --pay-from terumaru, from the account).", "Los relevos se pagan desde Himemaru (con --pay-from terumaru, desde la cuenta)."));
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<VoucherRequest>();
    tokio::spawn(async move {
        while let Some(first) = rx.recv().await {
            // What is asked for together opens together: one block of waiting.
            let mut batch = vec![first];
            while let Ok(more) = rx.try_recv() {
                batch.push(more);
            }
            w.serve(batch).await;
        }
    });
    Ok(tx)
}

impl Wallet {
    /// Voucher key for a relay. Different for each one, and none is the account's.
    fn key(&self, relay: &NodeId) -> Key {
        let material = [&self.seed[..], relay].concat();
        Key::from_seed(&blake3::derive_key(&context("murimaru 2026 channel key ML-DSA v1", &self.name), &material))
    }

    /// Who pays for new channels, if known yet.
    fn payer(&self) -> Option<Payer> {
        match funding() {
            Funding::Terumaru => Some(Payer::Account(self.chain.account())),
            Funding::Himemaru => self.purse.id.map(Payer::Purse),
        }
    }

    fn save(&self) -> Result<(), String> {
        self.store.save(
            self.open.iter().map(|(r, o)| format!("{} {} {} {}", to_hex(r), o.channel, o.funded, o.spent)),
        )
    }

    async fn serve(&mut self, batch: Vec<VoucherRequest>) {
        let missing: HashSet<NodeId> =
            batch.iter().map(|r| r.relay).filter(|r| !self.open.contains_key(r)).collect();
        if !missing.is_empty() {
            self.open_channels(missing).await;
        }
        for relay in batch.iter().map(|r| r.relay).collect::<HashSet<_>>() {
            if let Err(e) = self.confirm(relay).await {
                eprintln!("{}", t!("could not check a payment channel: {e}", "no se pudo comprobar un canal de pago: {e}"));
            }
        }
        let mut low = HashSet::new();
        for request in batch {
            if self.left(&request.relay) < request.credits {
                self.refill(request.relay).await;
            }
            let voucher = self.issue(&request.relay, request.credits);
            if self.left(&request.relay) < REFILL_BELOW {
                low.insert(request.relay);
            }
            let _ = request.reply.send(voucher);
        }
        // With the vouchers already handed over, topping up keeps nobody waiting.
        for relay in low {
            self.refill(relay).await;
        }
    }

    fn left(&self, relay: &NodeId) -> u64 {
        self.open.get(relay).map_or(0, |o| o.funded.saturating_sub(o.spent))
    }

    fn issue(&mut self, relay: &NodeId, credits: u64) -> Option<Vec<u8>> {
        let key = self.key(relay);
        let o = self.open.get_mut(relay)?;
        let total = o.spent.checked_add(credits).filter(|t| *t <= o.funded)?;
        if credits == 0 {
            return Some(Vec::new()); // only the channel being ready was asked for
        }
        o.spent = total;
        let channel = o.channel;
        if let Err(e) = self.save() {
            eprintln!("{}", t!("not paying: could not save what was spent: {e}", "no se paga: no se pudo guardar lo gastado: {e}"));
            return None;
        }
        Some(Voucher::sign(&key, &self.chain.genesis(), channel, total).to_bytes())
    }

    async fn open_channels(&mut self, relays: HashSet<NodeId>) {
        match funding() {
            Funding::Terumaru => self.open_from_account(relays).await,
            Funding::Himemaru => {
                let relays: Vec<NodeId> = relays.into_iter().collect();
                for chunk in relays.chunks(MAX_OPEN) {
                    if let Err(e) = self.open_from_purse(chunk).await {
                        eprintln!("{}", t!("could not open a payment channel: {e}", "no se pudo abrir un canal de pago: {e}"));
                    }
                }
            }
        }
        if let Err(e) = self.save() {
            eprintln!("{}", t!("could not save the channels: {e}", "no se pudieron guardar los canales: {e}"));
        }
    }

    async fn open_from_account(&mut self, relays: HashSet<NodeId>) {
        let mut tasks = Vec::new();
        for relay in relays {
            let (chain, key) = (self.chain.clone(), self.key(&relay).public().to_vec());
            let args = vec![bytes(relay), bytes(key), Value::u128(DEPOSIT.into())];
            tasks.push((relay, tokio::spawn(async move { chain.call(Call("Bandwidth", "open_channel", args)).await })));
        }
        for (relay, task) in tasks {
            match task.await {
                Ok(Ok(Some(channel))) => {
                    self.open.insert(relay, Open { channel, funded: DEPOSIT, spent: 0 });
                    self.young.insert(relay, Instant::now());
                }
                Ok(Ok(None)) => eprintln!("{}", crate::lang::ts("the chain did not report the number of the opened channel", "la cadena no informó el número del canal abierto")),
                Ok(Err(e)) => eprintln!("{}", t!("could not open a payment channel: {e}", "no se pudo abrir un canal de pago: {e}")),
                Err(e) => eprintln!("{}", t!("could not open a payment channel: {e}", "no se pudo abrir un canal de pago: {e}")),
            }
        }
    }

    async fn open_from_purse(&mut self, relays: &[NodeId]) -> Result<(), String> {
        let n = relays.len() as u64;
        let id = self.ensure_credits(DEPOSIT * n + ACTION_CREDITS + CHANNEL_CREDITS * n).await?;
        let channels: Vec<(NodeId, Vec<u8>)> = relays.iter().map(|r| (*r, self.key(r).public().to_vec())).collect();
        let events = self.purse.ask(&self.chain, id, open_action(DEPOSIT, &channels)).await?;
        for (channel, relay) in opened(&events) {
            self.open.insert(relay, Open { channel, funded: DEPOSIT, spent: 0 });
            self.young.insert(relay, Instant::now());
        }
        Ok(())
    }

    /// Makes sure the purse has at least `need` free credits: opens it or tops it up from Himemaru.
    async fn ensure_credits(&mut self, need: u64) -> Result<u64, String> {
        match self.purse.current(&self.chain).await? {
            Some((id, b)) if b.credits >= need => Ok(id),
            Some((id, b)) => {
                self.fund(Some(id), PURSE_CREDITS.max(need - b.credits)).await?;
                Ok(id)
            }
            None => self.fund(None, PURSE_CREDITS.max(need)).await,
        }
    }

    /// Funds `credits` from Himemaru: to a new purse, or to the existing one.
    async fn fund(&mut self, existing: Option<u64>, credits: u64) -> Result<u64, String> {
        let chain = self.chain.clone();
        let fee = chain.fund_fee().await?;
        let amount = u64::try_from(price(credits) + fee).map_err(|_| "amount too large")?;
        let explain = |e: String| {
            t!(
                "could not pay from Himemaru: {e}. {} in private notes are needed (murimaru shield), or pay from the account with --pay-from terumaru",
                "no se pudo pagar desde Himemaru: {e}. Hacen falta {} privados (murimaru shield), o pagá desde la cuenta con --pay-from terumaru",
                crate::money::Money(amount.into())
            )
        };
        // The private wallet belongs to one program at a time.
        // If this same program already holds the lock (a Himemaru command that came through the network), it
        // is not asked for again: at worst the chain refuses one of two spends of the same notes.
        let _lock = match store::held("himemaru-in-use") {
            true => None,
            false => Some(
                store::lock(&self.dir, "himemaru-in-use")
                    .map_err(|_| explain(crate::lang::ts("another command is using the private wallet", "otra orden está usando la billetera privada").into()))?,
            ),
        };
        let mut private = PrivateWallet::load(&chain, &self.dir)?;
        let which = if self.name.is_empty() { crate::lang::ts("the payment purse", "la bolsa de pagos") } else { crate::lang::ts("the access purse", "la bolsa de acceso") };
        eprintln!("{}", t!("Funding {which} from Himemaru: {} (it may take a few seconds)...", "Cargando {which} desde Himemaru: {} (puede tardar unos segundos)...", crate::money::Money(amount.into())));
        let id = match existing {
            Some(id) => {
                let refund_key = chain.refund_key(id).await?.ok_or(crate::lang::ts("the purse is no longer on the chain", "la bolsa ya no está en la cadena"))?;
                let binding = mr_himemaru::purse_binding(true, self.purse.key().public(), &refund_key, credits);
                let (record, _) = private.prepare(&chain, Target::Purse(binding), amount).await.map_err(explain)?;
                let args = vec![Value::u128(id.into()), Value::u128(credits.into()), bytes(record)];
                chain.call_unsigned(Call("Bandwidth", "fund_purse", args)).await?;
                id
            }
            None => {
                // New purse, new key.
                self.purse.generation += 1;
                self.purse.id = None;
                self.purse.save()?;
                let key = self.purse.key().public().to_vec();
                let refund_key = private.refund_key()?;
                let binding = mr_himemaru::purse_binding(false, &key, &refund_key, credits);
                let (record, _) = private.prepare(&chain, Target::Purse(binding), amount).await.map_err(explain)?;
                let args = vec![bytes(&key), bytes(&refund_key), Value::u128(credits.into()), bytes(record)];
                let events = chain.call_unsigned(Call("Bandwidth", "open_purse", args)).await?;
                let mut found = None;
                for (_, f) in events.iter().filter(|(name, _)| name == "PurseOpened") {
                    let Some(id) = f.get(..8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes) else { continue };
                    if chain.purse(id).await?.is_some_and(|b| b.key == key) {
                        found = Some(id);
                    }
                }
                let id = found.ok_or("the chain did not report the purse's number")?;
                self.purse.id = Some(id);
                self.purse.save()?;
                id
            }
        };
        // The change goes back to the private wallet.
        private.refresh(&chain).await?;
        Ok(id)
    }

    /// Checks that a new channel still has the same number, and if not, finds the one it got.
    async fn confirm(&mut self, relay: NodeId) -> Result<(), String> {
        let (Some(since), Some(o)) = (self.young.get(&relay).copied(), self.open.get(&relay).copied()) else {
            return Ok(());
        };
        let Some(payer) = self.payer() else { return Ok(()) };
        let key = self.key(&relay).public().to_vec();
        let ours = |c: &Channel| c.relay == relay && c.key == key && c.closing.is_none();
        for _ in 0..10 {
            if self.chain.channel(o.channel).await?.as_ref().is_some_and(ours) {
                if since.elapsed() > SETTLED {
                    self.young.remove(&relay);
                }
                return Ok(());
            }
            if let Some((channel, _)) = self.chain.channels_of(&payer).await?.into_iter().rfind(|(_, c)| ours(c)) {
                // Vouchers with the old number are not valid for this channel: start from zero.
                self.open.insert(relay, Open { channel, spent: 0, ..o });
                return self.save();
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        self.young.remove(&relay);
        self.open.remove(&relay);
        Err("the opening did not stay on the chain".to_string())
    }

    async fn refill(&mut self, relay: NodeId) {
        let Some(o) = self.open.get(&relay).copied() else { return };
        let done = match funding() {
            Funding::Terumaru => {
                let args = vec![Value::u128(o.channel.into()), Value::u128(DEPOSIT.into())];
                self.chain.call(Call("Bandwidth", "top_up", args)).await.map(|_| ())
            }
            Funding::Himemaru => match self.ensure_credits(DEPOSIT + ACTION_CREDITS).await {
                Ok(id) => self.purse.ask(&self.chain, id, top_up_action(o.channel, DEPOSIT)).await.map(|_| ()),
                Err(e) => Err(e),
            },
        };
        match done {
            Ok(()) => {
                if let Some(o) = self.open.get_mut(&relay) {
                    o.funded += DEPOSIT;
                }
            }
            Err(e) => eprintln!("{}", t!("could not top up a payment channel: {e}", "no se pudo recargar un canal de pago: {e}")),
        }
    }
}

/// `murimaru channels`: lists the channels of the account and of the purse; with `close`, closes them.
/// What was not spent goes back to whoever paid: to the account, or to the purse. Once the purse's
/// channels are closed, it closes the purse and whatever it holds goes back to Himemaru.
pub async fn channels(chain: &Chain, dir: &Path, close: bool) -> Result<(), String> {
    let epoch = chain.epoch().await?;
    let seed = load_or_create_seed(&dir.join("channels.seed"))?;
    for (n, name) in ["", ACCESS].into_iter().enumerate() {
        let mut purse = PurseFile::load(chain, dir, seed, name)?;
        if name.is_empty() || purse.id.is_some() {
            close_lists(chain, &mut purse, n == 0, epoch, close).await?;
        }
    }
    Ok(())
}

async fn close_lists(chain: &Chain, purse: &mut PurseFile, with_account: bool, epoch: u64, close: bool) -> Result<(), String> {
    let current = purse.current(chain).await?;
    let mut lists = Vec::new();
    if with_account {
        lists.push((crate::lang::ts("the account", "la cuenta"), Payer::Account(chain.account())));
    }
    let whose = if purse.name.is_empty() { crate::lang::ts("the purse", "la bolsa") } else { crate::lang::ts("the access purse", "la bolsa de acceso") };
    if let Some((id, b)) = &current {
        let label = if purse.name.is_empty() { crate::lang::ts("Purse", "Bolsa") } else { crate::lang::ts("Access purse", "Bolsa de acceso") };
        println!("{}", t!("{label} {id}, funded from Himemaru: {} free credits, {} channels", "{label} {id}, cargada desde Himemaru: {} créditos libres, {} canales", b.credits, b.channels));
        lists.push((whose, Payer::Purse(*id)));
    }
    let mut busy = false;
    for (whose, payer) in lists {
        let mine = chain.channels_of(&payer).await?;
        if mine.is_empty() {
            println!("{}", t!("{} has no open channels.", "{} no tiene canales abiertos.", capitalize(whose)));
        }
        for (id, c) in mine {
            let state = c.closing.map_or(String::new(), |due| t!(", can be closed from epoch {due}", ", se puede cerrar desde la época {due}"));
            println!("{}", t!("Channel {id} of {whose} with {}: {} of {} credits cashed in{state}", "Canal {id} de {whose} con {}: {} de {} créditos cobrados{state}", &to_hex(&c.relay)[..12], c.spent, c.funded));
            let arg = vec![Value::u128(id.into())];
            match (c.closing, &payer) {
                _ if !close => {}
                (None, Payer::Account(_)) => {
                    chain.call(Call("Bandwidth", "request_close", arg)).await?;
                    println!("{}", crate::lang::ts("  close requested; run the command again in two epochs to get paid", "  cierre pedido; repetí la orden dentro de dos épocas para cobrar"));
                }
                (None, Payer::Purse(b)) => {
                    purse.ask(chain, *b, request_close_action(id)).await?;
                    println!("{}", crate::lang::ts("  close requested; run the command again in two epochs", "  cierre pedido; repetí la orden dentro de dos épocas"));
                }
                (Some(due), _) if epoch >= due => {
                    chain.call(Call("Bandwidth", "close", arg)).await?;
                    println!("{}", t!("  closed: what was not spent went back to {whose}", "  cerrado: lo no gastado volvió a {whose}"));
                    continue;
                }
                (Some(_), _) => println!("{}", t!("  not yet (epoch {epoch})", "  todavía no (época {epoch})")),
            }
            busy |= matches!(payer, Payer::Purse(_));
        }
    }
    if let (true, false, Some((id, _))) = (close, busy, current) {
        let b = chain.purse(id).await?.ok_or(crate::lang::ts("the purse is no longer on the chain", "la bolsa ya no está en la cadena"))?;
        if b.channels == 0 {
            purse.ask(chain, id, withdraw_action()).await?;
            purse.id = None;
            purse.save()?;
            let back = price(b.credits.saturating_sub(ACTION_CREDITS));
            let label = if purse.name.is_empty() { crate::lang::ts("Purse", "Bolsa") } else { crate::lang::ts("Access purse", "Bolsa de acceso") };
            println!("{}", t!("{label} {id} closed: {} went back to Himemaru (murimaru private)", "{label} {id} cerrada: {} volvieron a Himemaru (murimaru private)", crate::money::Money(back)));
        }
    }
    Ok(())
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}
