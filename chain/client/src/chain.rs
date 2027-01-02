//! What the network needs from the chain: relays, names, channels and transactions.

use std::time::Duration;

use mr_addr::Address;
use mr_chain::{Balance, Extension, Label};
use mr_cell::NodeId;
use mr_crypto::RelayOnionPublic;
use mr_net::Multiaddr;
use mr_node::{RelayEntry, SharedDirectory};
use scale_decode::DecodeAsType;
use subxt::config::DefaultExtrinsicParamsBuilder;
use subxt::dynamic::{self, Value};
use subxt::ext::scale_value::ValueDef;
use subxt::rpcs::methods::legacy::LegacyRpcMethods;
use subxt::rpcs::client::reconnecting_rpc_client::FixedInterval;
use subxt::rpcs::client::ReconnectingRpcClient;
use subxt::rpcs::RpcClient;
use mr_account::Network;
use subxt::tx::TransactionStatus;
use subxt::utils::AccountId32;
use subxt::OnlineClient;
use tokio::sync::{watch, Mutex};

use crate::account::Signer;

type Config = crate::account::MurimaruConfig;
pub(crate) type At = subxt::client::OnlineClientAtBlock<Config>;
pub(crate) type Rpc = LegacyRpcMethods<subxt::config::RpcConfigFor<Config>>;

/// How often to look at the chain again (one block).
const POLL: Duration = Duration::from_secs(6);
/// Longest wait for the node to answer at start-up.
const CONNECT: Duration = Duration::from_secs(10);
/// Longest wait for a transaction to get into a block.
const INCLUSION: Duration = Duration::from_secs(90);
/// Who produces: relay (`None` for a bootstrap authority) and weight.
pub type Producers = Vec<(Option<[u8; 32]>, u64)>;

/// Block key registered by a relay: ML-DSA-44, seals its blocks and signs its votes.
#[derive(Clone, Debug, PartialEq, DecodeAsType)]
pub struct BlockKeys {
    /// The public key (1,312 bytes).
    pub key: Vec<u8>,
}

/// Audit of the current epoch, in block numbers.
#[derive(Clone, Debug, DecodeAsType)]
pub struct Audit {
    /// Epoch.
    pub epoch: u64,
    /// First block.
    pub start: u64,
    /// First block in which readings open and commitments are no longer accepted.
    pub opens: u64,
    /// First block of the next epoch.
    pub end: u64,
    /// Auditors: relay, if it is one, and the account that signs.
    pub auditors: Vec<(Option<[u8; 32]>, Option<[u8; 32]>)>,
}

/// Latest measurement of a relay.
#[derive(Clone, Copy, Debug, DecodeAsType)]
pub struct Measure {
    /// Epoch measured.
    pub epoch: u64,
    /// Speed, in KiB/s.
    pub kib_per_sec: u32,
    /// Availability, in parts per million.
    pub uptime: u32,
    /// Diversity, in parts per million.
    pub diversity: u32,
}

#[derive(serde::Deserialize)]
struct NewKeys {
    keys: String,
    proof: Option<String>,
}

/// Relays per query.
const PAGE: u32 = 100;

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Who pays for a channel.
#[derive(Clone, Debug, PartialEq, Eq, DecodeAsType)]
pub enum Payer {
    /// A Terumaru account.
    Account([u8; 32]),
    /// A purse funded from Himemaru.
    Purse(u64),
}

/// Credit purse, as it is on the chain.
#[derive(Clone, Debug, DecodeAsType)]
pub struct Purse {
    /// ML-DSA-44 key that signs the requests.
    pub key: Vec<u8>,
    /// Free credits.
    pub credits: u64,
    /// Number of the next request.
    pub nonce: u32,
    /// Open channels.
    pub channels: u32,
}

/// Payment channel, as it is on the chain.
#[derive(Clone, Debug, DecodeAsType)]
pub struct Channel {
    /// Who pays.
    pub client: Payer,
    /// Relay that gets paid.
    pub relay: [u8; 32],
    /// ML-DSA-44 key that signs the vouchers.
    pub key: Vec<u8>,
    /// Credits deposited.
    pub funded: u64,
    /// Credits cashed in.
    pub spent: u64,
    /// Epoch from which it can be closed.
    pub closing: Option<u64>,
}

/// Holder of a relay or of a name.
#[derive(Clone, Debug, DecodeAsType)]
pub struct Owned {
    /// Holder.
    pub owner: [u8; 32],
}

/// Contact published by a relay.
#[derive(Clone, Debug, PartialEq, DecodeAsType)]
pub struct Contact {
    /// Address (binary multiaddr).
    pub addr: Vec<u8>,
    /// Epoch of the keys.
    pub key_epoch: u32,
    /// Onion keys.
    pub onion: Vec<u8>,
}

#[derive(DecodeAsType)]
struct RelayInfo {
    relay: [u8; 32],
    ed25519: [u8; 32],
    addr: Vec<u8>,
    key_epoch: u32,
    onion: Vec<u8>,
}

#[derive(DecodeAsType)]
struct Account {
    data: AccountData,
}
#[derive(DecodeAsType)]
struct AccountData {
    free: u128,
}

/// How the recipient learns about their note.
#[derive(Clone, Debug, DecodeAsType)]
pub enum Delivery {
    /// Amount and opening in the open.
    Open { amount: u64, opening: Vec<u8> },
    /// Encrypted for the recipient.
    Sealed(Vec<u8>),
}

/// A call: pallet, name and arguments.
pub struct Call(pub &'static str, pub &'static str, pub Vec<Value>);

/// Bytes as a call argument.
pub fn bytes(b: impl AsRef<[u8]>) -> Value {
    Value::from_bytes(b)
}

/// Extension of a name as an argument.
pub fn extension(e: Extension) -> Value {
    Value::unnamed_variant(if e == Extension::Muri { "Muri" } else { "Maru" }, [])
}

/// Connection to a node.
pub struct Chain {
    api: OnlineClient<Config>,
    rpc: Rpc,
    raw: RpcClient,
    signer: Signer,
    network: Network,
    /// A public test network in rounds (TesutonettoWAN…), as the chain records it.
    public_test: bool,
    submit: Mutex<()>,
    /// The local port that leads to the node through the network, when that is the way: it lives as long
    /// as the connection.
    bridge: Option<crate::tunnel::Bridge>,
}

impl Chain {
    /// Connects through `bridge` (a link left on a local port) and keeps it open while the connection lives.
    pub async fn connect_bridged(bridge: crate::tunnel::Bridge, signer: Signer) -> Result<Chain, String> {
        let mut chain = Chain::connect(&bridge.url, signer).await?;
        chain.bridge = Some(bridge);
        Ok(chain)
    }

    /// Connects to the node at `url` and signs with `signer`.
    pub async fn connect(url: &str, signer: Signer) -> Result<Chain, String> {
        let fail = |e: String| t!("could not connect to the node {url}: {e}", "no se pudo conectar con el nodo {url}: {e}");
        // If the node restarts, it reconnects on its own.
        let link = ReconnectingRpcClient::builder().retry_policy(FixedInterval::from_millis(3_000)).build(url);
        // The first connection would also retry forever: a mistake in the address has to show.
        let link = tokio::time::timeout(CONNECT, link)
            .await
            .map_err(|_| fail(crate::lang::ts("it does not answer; is it running?", "no contesta; ¿está en marcha?").to_string()))?
            .map_err(|e| fail(text(e)))?;
        let rpc = RpcClient::new(link);
        let api = OnlineClient::from_rpc_client(rpc.clone()).await.map_err(|e| fail(text(e)))?;
        let methods = Rpc::new(rpc.clone());
        // The chain says which network it is (DECISIONS B102): only the main network uses T… addresses;
        // test and development networks use tT…. A chain without that record goes by its chain type.
        let kind = methods.system_chain_type().await.map_err(|e| fail(text(e)))?;
        // The coin's name, for showing amounts ("tMRMR1" on TesutonettoWAN).
        if let Ok(properties) = methods.system_properties().await {
            if let Some(symbol) = properties.get("tokenSymbol").and_then(|v| v.as_str()) {
                crate::money::set_ticker(symbol);
            }
        }
        let network = if kind == "Live" { Network::Main } else { Network::Test };
        let mut chain = Chain { api, rpc: methods, raw: rpc, signer, network, public_test: false, submit: Mutex::new(()), bridge: None };
        if let Some(recorded) = chain.fetch_value::<Value>("Network", "Network").await.ok().flatten() {
            if let ValueDef::Variant(v) = &recorded.value {
                chain.network = if v.name == "Main" { Network::Main } else { Network::Test };
                chain.public_test = v.name == "Test";
            }
        }
        Ok(chain)
    }

    /// Genesis hash the node reports now. On a test network in rounds it changes when a round ends.
    pub async fn current_genesis(&self) -> Result<[u8; 32], String> {
        let zero = subxt::rpcs::methods::legacy::NumberOrHex::Number(0);
        let hash = self.rpc.chain_get_block_hash(Some(zero.into())).await.map_err(text)?;
        hash.map(|h| h.0).ok_or_else(|| "the node has no genesis".to_string())
    }

    /// Genesis hash: identifies the chain.
    pub fn genesis(&self) -> [u8; 32] {
        self.api.genesis_hash().0
    }

    /// Account that signs.
    pub fn account(&self) -> [u8; 32] {
        self.signer.account()
    }

    /// Whether this is a public test network in rounds.
    pub fn public_test(&self) -> bool {
        self.public_test
    }

    /// Network of the chain: decides the prefix of the addresses.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Address of the account that signs.
    pub fn address(&self) -> String {
        crate::account::show(self.account(), self.network)
    }

    /// State at the best block. With several producers that block is sometimes replaced by another of the
    /// same height, and for a moment the node gives a hash that does not work yet: ask again.
    async fn best(&self) -> Result<At, String> {
        let mut tries = 0;
        loop {
            let hash = self.rpc.chain_get_block_hash(None).await.map_err(text)?.ok_or("the node has no blocks")?;
            match self.api.at_block(hash).await {
                Ok(at) => return Ok(at),
                Err(e) if tries == 10 => return Err(text(e)),
                Err(_) => tries += 1,
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// State at the best block, for the explorer.

    /// State at the block with this hash.
    /// The account this connection signs with.
    pub(crate) fn signer(&self) -> &Signer {
        &self.signer
    }

    pub(crate) async fn at_hash(&self, hash: [u8; 32]) -> Result<At, String> {
        self.api.at_block(subxt::utils::H256(hash)).await.map_err(text)
    }

    /// State at the block with this number, if the node has it.
    pub(crate) async fn at_number(&self, number: u64) -> Result<Option<At>, String> {
        let n = subxt::rpcs::methods::legacy::NumberOrHex::Number(number);
        match self.rpc.chain_get_block_hash(Some(n.into())).await.map_err(text)? {
            Some(hash) => Ok(Some(self.api.at_block(hash).await.map_err(text)?)),
            None => Ok(None),
        }
    }

    /// The node's RPC methods, for the explorer.
    pub(crate) fn methods(&self) -> &Rpc {
        &self.rpc
    }

    /// A storage value at the best block, decoded as `V`.
    pub(crate) async fn read<V: DecodeAsType>(&self, pallet: &str, entry: &str, keys: Vec<Value>) -> Result<Option<V>, String> {
        let at = self.best().await?;
        let address = dynamic::storage::<Vec<Value>, V>(pallet, entry);
        match at.storage().try_fetch(address, keys).await.map_err(text)? {
            Some(v) => v.decode().map(Some).map_err(text),
            None => Ok(None),
        }
    }

    /// Every entry of a storage map with one key, at the best block, at most `limit`.
    pub(crate) async fn read_map<K: DecodeAsType, V: DecodeAsType>(
        &self,
        pallet: &str,
        entry: &str,
        limit: usize,
    ) -> Result<Vec<(K, V)>, String> {
        let at = self.best().await?;
        let address = dynamic::storage::<Vec<Value>, V>(pallet, entry);
        let mut all = at.storage().iter(address, Vec::<Value>::new()).await.map_err(text)?;
        let mut found = Vec::new();
        while let Some(item) = all.next().await {
            let item = item.map_err(text)?;
            let key = item.key().map_err(text)?;
            let part = key.part(0).ok_or("unexpected key")?;
            let k = part.decode_as::<K>().map_err(text)?.ok_or("unexpected key")?;
            found.push((k, item.value().decode().map_err(text)?));
            if found.len() >= limit {
                break;
            }
        }
        Ok(found)
    }

    /// Number of the best block.
    pub async fn block(&self) -> Result<u64, String> {
        Ok(self.best().await?.block_number())
    }

    /// Number of the latest finalized block.
    pub async fn finalized(&self) -> Result<u64, String> {
        let hash = self.rpc.chain_get_finalized_head().await.map_err(text)?;
        Ok(self.api.at_block(hash).await.map_err(text)?.block_number())
    }

    /// Current session, who produces in it and who in the next one.
    pub async fn producers(&self) -> Result<(u32, Producers, Producers), String> {
        let call = dynamic::runtime_api_call::<_, (u32, Producers, Producers)>("MurimaruApi", "producers", ());
        self.best().await?.runtime_apis().call(call).await.map_err(text)
    }

    /// Registered block keys of a relay.
    pub async fn block_keys(&self, id: NodeId) -> Result<Option<BlockKeys>, String> {
        self.fetch("Producers", "Keys", bytes(id)).await
    }

    /// Can the node we are connected to produce blocks?
    pub async fn node_can_author(&self) -> Result<bool, String> {
        let roles: Vec<String> =
            self.raw.request("system_nodeRoles", subxt::rpcs::rpc_params![]).await.map_err(text)?;
        Ok(roles.iter().any(|r| r == "Authority"))
    }

    /// Does the node have the secret part of these keys?
    pub async fn node_has(&self, keys: &BlockKeys) -> Result<bool, String> {
        let public = format!("0x{}", mr_node::to_hex(&keys.key));
        self.raw.request("author_hasSessionKeys", subxt::rpcs::rpc_params![public]).await.map_err(text)
    }

    /// Asks the node for new keys for the relay. The secret part never leaves the node.
    pub async fn new_block_keys(&self, id: NodeId) -> Result<(BlockKeys, Vec<u8>), String> {
        let owner = format!("0x{}{}", mr_node::to_hex(&id), mr_node::to_hex(&self.genesis()));
        let made: NewKeys = self
            .raw
            .request("author_rotateKeysWithOwner", subxt::rpcs::rpc_params![owner])
            .await
            .map_err(|e| format!("the node gave no block keys: {e}"))?;
        let bad = || "the node gave keys that make no sense".to_string();
        let key = unhex(&made.keys).filter(|k| k.len() == mr_block_key::PUBLIC_LEN).ok_or_else(bad)?;
        let proof = made.proof.as_deref().and_then(unhex).ok_or_else(bad)?;
        Ok((BlockKeys { key }, proof))
    }

    /// Current audit; `None` while the previous epoch closes.
    pub async fn audit(&self) -> Result<Option<Audit>, String> {
        let call = dynamic::runtime_api_call::<_, Option<Audit>>("MurimaruApi", "audit", ());
        self.best().await?.runtime_apis().call(call).await.map_err(text)
    }

    /// Latest measurement of each relay.
    pub async fn measures(&self) -> Result<Vec<(NodeId, Measure)>, String> {
        let at = self.best().await?;
        let address = dynamic::storage::<Vec<Value>, Measure>("Bandwidth", "Measures");
        let mut all = at.storage().iter(address, Vec::<Value>::new()).await.map_err(text)?;
        let mut found = Vec::new();
        while let Some(item) = all.next().await {
            let item = item.map_err(text)?;
            let key = item.key().map_err(text)?;
            let part = key.part(0).ok_or("unexpected key")?;
            let id = part.decode_as::<NodeId>().map_err(text)?.ok_or("unexpected key")?;
            found.push((id, item.value().decode().map_err(text)?));
        }
        Ok(found)
    }

    /// Current epoch.
    pub async fn epoch(&self) -> Result<u64, String> {
        let call = dynamic::runtime_api_call::<_, (u64, u64)>("MurimaruApi", "epoch", ());
        Ok(self.best().await?.runtime_apis().call(call).await.map_err(text)?.0)
    }

    /// Seed of an epoch (`pallet-mr-beacon`): decides which relays keep each descriptor.
    pub async fn epoch_seed(&self, epoch: u64) -> Result<Option<[u8; 32]>, String> {
        self.fetch("Beacon", "Seeds", Value::u128(epoch.into())).await
    }

    /// Active relays with a contact. Those that published data that makes no sense are left out.
    pub async fn relays(&self) -> Result<Vec<RelayEntry>, String> {
        let at = self.best().await?;
        let mut entries = Vec::new();
        let mut after: Option<[u8; 32]> = None;
        loop {
            let call = dynamic::runtime_api_call::<_, (Vec<RelayInfo>, Option<[u8; 32]>)>(
                "MurimaruApi",
                "relays",
                (after, PAGE),
            );
            let (page, next) = at.runtime_apis().call(call).await.map_err(text)?;
            entries.extend(page.into_iter().filter_map(entry));
            match next {
                Some(_) => after = next,
                None => return Ok(entries),
            }
        }
    }

    /// Address a current name points to.
    pub async fn resolve(&self, label: &Label, ext: Extension) -> Result<Option<Address>, String> {
        let args = (label.as_str().as_bytes().to_vec(), extension(ext));
        let call = dynamic::runtime_api_call::<_, Option<Vec<u8>>>("MurimaruApi", "resolve", args);
        let found = self.best().await?.runtime_apis().call(call).await.map_err(text)?;
        Ok(found.and_then(|b| b.try_into().ok()).and_then(|b| Address::from_bytes(b).ok()))
    }

    async fn fetch<V: DecodeAsType>(&self, pallet: &str, entry: &str, key: Value) -> Result<Option<V>, String> {
        let at = self.best().await?;
        let address = dynamic::storage::<Vec<Value>, V>(pallet, entry);
        match at.storage().try_fetch(address, vec![key]).await.map_err(text)? {
            Some(v) => v.decode().map(Some).map_err(text),
            None => Ok(None),
        }
    }

    async fn fetch_value<V: DecodeAsType>(&self, pallet: &str, entry: &str) -> Result<Option<V>, String> {
        let at = self.best().await?;
        let address = dynamic::storage::<Vec<Value>, V>(pallet, entry);
        match at.storage().try_fetch(address, Vec::<Value>::new()).await.map_err(text)? {
            Some(v) => v.decode().map(Some).map_err(text),
            None => Ok(None),
        }
    }

    /// Himemaru wallet of the account.
    pub fn himemaru(&self) -> mr_himemaru::wallet::Wallet {
        self.signer.himemaru()
    }

    /// Notes the Himemaru reserve holds.
    pub async fn note_count(&self) -> Result<u32, String> {
        Ok(self.fetch_value("Himemaru", "NextNote").await?.unwrap_or(0))
    }

    /// A note of the reserve: key and coin.
    pub async fn note(&self, index: u32) -> Result<Option<Vec<u8>>, String> {
        self.fetch("Himemaru", "Notes", Value::u128(index.into())).await
    }

    /// How a note is delivered.
    pub async fn delivery(&self, index: u32) -> Result<Option<Delivery>, String> {
        self.fetch("Himemaru", "Deliveries", Value::u128(index.into())).await
    }

    /// Has the note with this serial number been spent already?
    pub async fn spent(&self, serial: [u8; 32]) -> Result<bool, String> {
        let at: Option<u32> = self.fetch("Himemaru", "Spent", bytes(serial)).await?;
        Ok(at.is_some())
    }

    /// Balance backed by the notes of the reserve.
    pub async fn hidden(&self) -> Result<Balance, String> {
        Ok(self.fetch_value("Himemaru", "Hidden").await?.unwrap_or(0))
    }

    /// Channel by number.
    pub async fn channel(&self, id: u64) -> Result<Option<Channel>, String> {
        self.fetch("Bandwidth", "Channels", Value::u128(id.into())).await
    }

    /// Registration of a relay.
    pub async fn relay(&self, id: NodeId) -> Result<Option<Owned>, String> {
        self.fetch("Relays", "Relays", bytes(id)).await
    }

    /// Channels of the account, with their number.
    pub async fn my_channels(&self) -> Result<Vec<(u64, Channel)>, String> {
        self.channels_of(&Payer::Account(self.account())).await
    }

    /// Purse by number.
    pub async fn purse(&self, id: u64) -> Result<Option<Purse>, String> {
        self.fetch("Bandwidth", "Purses", Value::u128(id.into())).await
    }

    /// Key of the note in which whatever a purse holds will come back.
    pub async fn refund_key(&self, id: u64) -> Result<Option<Vec<u8>>, String> {
        self.fetch("Bandwidth", "RefundKeys", Value::u128(id.into())).await
    }

    /// Fee of a funding from Himemaru.
    pub async fn fund_fee(&self) -> Result<Balance, String> {
        let at = self.best().await?;
        at.constants().entry(dynamic::constant::<Balance>("Himemaru", "FundFee")).map_err(text)
    }

    /// Channels that `payer` pays for, with their number.
    pub async fn channels_of(&self, payer: &Payer) -> Result<Vec<(u64, Channel)>, String> {
        let at = self.best().await?;
        let address = dynamic::storage::<Vec<Value>, Channel>("Bandwidth", "Channels");
        let mut all = at.storage().iter(address, Vec::<Value>::new()).await.map_err(text)?;
        let mut mine = Vec::new();
        while let Some(item) = all.next().await {
            let item = item.map_err(text)?;
            let channel = item.value().decode().map_err(text)?;
            if channel.client == *payer {
                let key = item.key().map_err(text)?;
                let part = key.part(0).ok_or("unexpected key")?;
                mine.push((part.decode_as::<u64>().map_err(text)?.ok_or("unexpected key")?, channel));
            }
        }
        mine.sort_by_key(|(id, _)| *id);
        Ok(mine)
    }

    /// Does the account hold this name? Fails if another account does.
    pub async fn has_name(&self, label: &Label) -> Result<bool, String> {
        let record: Option<Owned> = self.fetch("Names", "Names", bytes(label.as_str())).await?;
        match record {
            Some(r) if r.owner == self.account() => Ok(true),
            Some(_) => Err(t!("{label} already belongs to another account", "{label} ya es de otra cuenta")),
            None => Ok(false),
        }
    }

    /// Published contact of a relay.
    pub async fn contact(&self, id: NodeId) -> Result<Option<Contact>, String> {
        self.fetch("Relays", "Contacts", bytes(id)).await
    }

    /// Free balance of the account.
    pub async fn balance(&self) -> Result<Balance, String> {
        self.balance_of(self.account()).await
    }

    /// Free balance of any account.
    pub async fn balance_of(&self, account: [u8; 32]) -> Result<Balance, String> {
        let account: Option<Account> = self.fetch("System", "Account", bytes(account)).await?;
        Ok(account.map_or(0, |a| a.data.free))
    }

    /// Sends a call and waits until it is in a block. Returns the channel number if it opened one.
    pub async fn call(&self, call: Call) -> Result<Option<u64>, String> {
        let mut tries = 0;
        loop {
            tries += 1;
            match self.call_once(&call).await {
                // Another transaction of the account arrived first with the same number, and the node
                // refused this one without running it: try again with the next.
                Err(e) if e.contains("priority of the transaction is too low") => {
                    if tries == 8 {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                other => return other,
            }
        }
    }

    async fn call_once(&self, call: &Call) -> Result<Option<u64>, String> {
        let Call(pallet, name, args) = call;
        let failed = |e: String| format!("{pallet}.{name}: {e}");
        let mut progress = {
            // One at a time: the node gives the transaction number, counting those waiting.
            let _turn = self.submit.lock().await;
            let nonce = self
                .rpc
                .system_account_next_index(&AccountId32(self.signer.account()))
                .await
                .map_err(|e| failed(text(e)))?;
            let params = DefaultExtrinsicParamsBuilder::<Config>::new().nonce(nonce).build();
            let at = self.best().await?;
            at.transactions()
                .sign_and_submit_then_watch(&dynamic::transaction(*pallet, *name, args.clone()), &self.signer, params)
                .await
                .map_err(|e| failed(text(e)))?
        };
        let done = async {
            while let Some(status) = progress.next().await {
                match status.map_err(text)? {
                    TransactionStatus::InBestBlock(b) | TransactionStatus::InFinalizedBlock(b) => {
                        let events = b.wait_for_success().await.map_err(text)?;
                        for ev in events.iter() {
                            let ev = ev.map_err(text)?;
                            if (ev.pallet_name(), ev.event_name()) == ("Bandwidth", "ChannelOpened") {
                                let raw = ev.field_bytes().get(..8).and_then(|b| b.try_into().ok());
                                return Ok(raw.map(u64::from_le_bytes));
                            }
                        }
                        return Ok(None);
                    }
                    TransactionStatus::Error { message }
                    | TransactionStatus::Invalid { message }
                    | TransactionStatus::Dropped { message } => return Err(message),
                    _ => {}
                }
            }
            Err(crate::lang::ts("the node stopped reporting on the transaction", "el nodo dejó de informar sobre la transacción").to_string())
        };
        tokio::time::timeout(INCLUSION, done)
            .await
            .unwrap_or_else(|_| Err(crate::lang::ts("the transaction did not get into a block in time", "la transacción no entró en ningún bloque a tiempo").to_string()))
            .map_err(failed)
    }
}

impl Chain {
    /// Sends a call without an account signature (the purses') and waits until it is in a block.
    /// Returns the events of the bandwidth pallet: name and fields in bytes.
    pub async fn call_unsigned(&self, call: Call) -> Result<Vec<(String, Vec<u8>)>, String> {
        let Call(pallet, name, args) = call;
        let failed = |e: String| format!("{pallet}.{name}: {e}");
        let at = self.best().await?;
        let tx = at.transactions().create_unsigned(&dynamic::transaction(pallet, name, args)).map_err(|e| failed(text(e)))?;
        let mut progress = tx.submit_and_watch().await.map_err(|e| failed(text(e)))?;
        let done = async {
            while let Some(status) = progress.next().await {
                match status.map_err(text)? {
                    TransactionStatus::InBestBlock(b) | TransactionStatus::InFinalizedBlock(b) => {
                        let events = b.wait_for_success().await.map_err(text)?;
                        let mut out = Vec::new();
                        for ev in events.iter() {
                            let ev = ev.map_err(text)?;
                            if ev.pallet_name() == "Bandwidth" {
                                out.push((ev.event_name().to_string(), ev.field_bytes().to_vec()));
                            }
                        }
                        return Ok(out);
                    }
                    TransactionStatus::Error { message }
                    | TransactionStatus::Invalid { message }
                    | TransactionStatus::Dropped { message } => return Err(message),
                    _ => {}
                }
            }
            Err(crate::lang::ts("the node stopped reporting on the transaction", "el nodo dejó de informar sobre la transacción").to_string())
        };
        tokio::time::timeout(INCLUSION, done)
            .await
            .unwrap_or_else(|_| Err(crate::lang::ts("the transaction did not get into a block in time", "la transacción no entró en ningún bloque a tiempo").to_string()))
            .map_err(failed)
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x")?;
    if !s.is_ascii() || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// Directory entry built from what is published on the chain.
fn entry(r: RelayInfo) -> Option<RelayEntry> {
    let (x25519, ek) = r.onion.split_at_checked(32)?;
    let onion = RelayOnionPublic::from_parts(r.relay, x25519.try_into().ok()?, ek.to_vec()).ok()?;
    Some(RelayEntry {
        relay_id: r.relay,
        peer: mr_net::peer_id_of(&r.ed25519)?,
        addr: Multiaddr::try_from(r.addr).ok()?,
        onion: onion.with_key_epoch(r.key_epoch),
    })
}

/// News from the chain that matters to a service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tide {
    /// Current epoch.
    pub epoch: u64,
    /// Grows when a relay comes or goes.
    pub members: u64,
}

/// Keeps `directory` equal to the relays on the chain. The first reading is done on return.
pub async fn follow(
    chain: std::sync::Arc<Chain>,
    directory: SharedDirectory,
) -> Result<watch::Receiver<Tide>, String> {
    let read = move |chain: std::sync::Arc<Chain>, directory: SharedDirectory, old: Tide| async move {
        let (epoch, relays) = (chain.epoch().await?, chain.relays().await?);
        // The seeds of this epoch and the next: sites publish for both.
        let seeds = [(epoch, chain.epoch_seed(epoch).await?), (epoch + 1, chain.epoch_seed(epoch + 1).await?)];
        let mut d = directory.write().expect("directory");
        let mut changed = d.replace(relays);
        for (e, seed) in seeds {
            if let Some(seed) = seed {
                changed |= d.set_seed(e, seed);
            }
        }
        drop(d);
        Ok::<Tide, String>(Tide { epoch, members: old.members + u64::from(changed) })
    };
    let mut now = read(chain.clone(), directory.clone(), Tide::default()).await?;
    let (tx, rx) = watch::channel(now);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(POLL).await;
            match read(chain.clone(), directory.clone(), now).await {
                Ok(t) => now = t,
                Err(e) => eprintln!("{}", t!("could not read the chain, going on with what I had: {e}", "no se pudo leer la cadena, sigo con lo que tenía: {e}")),
            }
            if tx.is_closed() {
                return;
            }
            tx.send_if_modified(|t| std::mem::replace(t, now) != now);
        }
    });
    Ok(rx)
}
