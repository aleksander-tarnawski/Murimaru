//! Finality on the node's side.
//!
//! With each new block:
//! - **finalizes** the latest checkpoint the chain considers final (`pallet-mr-finality`);
//! - if the node has a voter's key, **votes** for the checkpoint that is due, only once per height and
//!   always with growing targets: so it never signs two contradictory votes, even if it restarts (the
//!   last vote is saved);
//! - **reports** whoever sealed two blocks in the same turn or signed two contradictory votes;
//! - if the key is the committee's, contributes to the **epoch seed** (`pallet-mr-beacon`): it commits in
//!   the first half of the epoch and reveals in the second. The secret comes from a deterministic
//!   signature, so it need not be stored.

use std::collections::HashMap;
use std::sync::Arc;

use codec::{Decode, Encode};
use futures::StreamExt;
use log::{info, warn};
use mr_block_key::aura::AuraId;
use murimaru_runtime::{opaque::Block, BlockNumber, Hash, Header, RuntimeCall, UncheckedExtrinsic};
use pallet_mr_finality::{vote_message, FinalityApi, SignedVote, Vote};
use sc_client_api::{AuxStore, BlockBackend, BlockchainEvents, Finalizer, HeaderBackend};
use sc_transaction_pool_api::TransactionSource;
use sp_api::ProvideRuntimeApi;
use sp_consensus_aura::{AuraApi, AURA_ENGINE_ID};
use sp_core::crypto::key_types::AURA;
use sp_keystore::KeystorePtr;
use sp_runtime::DigestItem;

use crate::service::{FullClient, Pool};

const TARGET: &str = "finality";
/// Where the node keeps what it last voted.
const LAST_VOTE: &[u8] = b"murimaru-last-vote";
/// Turns remembered to notice two blocks in the same one.
const KEPT_SLOTS: u64 = 1_000;

type SignedVoteOf = SignedVote<BlockNumber, Hash>;

/// Finality task: runs while the node is running.
pub async fn run(client: Arc<FullClient>, pool: Arc<Pool>, keystore: KeystorePtr) {
	let mut imports = client.import_notification_stream();
	let mut state = State {
		last: client
			.get_aux(LAST_VOTE)
			.ok()
			.flatten()
			.and_then(|b| <(u32, u32)>::decode(&mut &b[..]).ok())
			.unwrap_or_default(),
		slots: HashMap::new(),
		votes: HashMap::new(),
		voters: HashMap::new(),
		sent: HashMap::new(),
	};
	while let Some(n) = imports.next().await {
		state.check_double_block(&client, &pool, &n.header).await;
		state.check_double_votes(&client, &pool, n.hash).await;
		if n.is_new_best {
			finalize(&client, n.hash);
			state.vote(&client, &pool, &keystore, n.hash).await;
			state.seed(&client, &pool, &keystore, n.hash).await;
		}
	}
}

/// Finalizes what the chain at `best` considers final.
fn finalize(client: &Arc<FullClient>, best: Hash) {
	let Ok(done) = client.runtime_api().finalized(best) else { return };
	let info = client.info();
	if done.number <= info.finalized_number || client.header(done.hash).ok().flatten().is_none() {
		return;
	}
	match client.finalize_block(done.hash, None, true) {
		Ok(()) => info!(target: TARGET, "Block {} is final", done.number),
		Err(e) => warn!(target: TARGET, "Could not finalize block {}: {e}", done.number),
	}
}

struct State {
	/// Target and source of our own last vote.
	last: (u32, u32),
	/// First block seen in each turn.
	slots: HashMap<u64, Header>,
	/// Votes seen in the blocks, by voter.
	votes: HashMap<(u32, u16), Vec<SignedVoteOf>>,
	/// Keys of each voter set.
	voters: HashMap<u32, Vec<AuraId>>,
	/// Commitments and reveals already sent (key, epoch, reveal), with the block they were sent in: they
	/// are sent again if they did not get in within a few blocks.
	sent: HashMap<([u8; 32], u64, bool), u32>,
}

impl State {
	fn voters(&mut self, client: &Arc<FullClient>, at: Hash, set: u32) -> Vec<AuraId> {
		if let Some(v) = self.voters.get(&set).filter(|v| !v.is_empty()) {
			return v.clone();
		}
		let v = client.runtime_api().voters(at, set).unwrap_or_default();
		self.voters.retain(|s, _| *s + 4 > set);
		self.voters.insert(set, v.clone());
		v
	}

	async fn vote(&mut self, client: &Arc<FullClient>, pool: &Arc<Pool>, keystore: &KeystorePtr, best: Hash) {
		let Ok(Some((set, source, target))) = client.runtime_api().next_vote(best) else { return };
		// Never two votes at the same height, nor one that surrounds another.
		if target.number <= self.last.0 || source.number < self.last.1 {
			return;
		}
		let voters = self.voters(client, best, set);
		let genesis: [u8; 32] = client.info().genesis_hash.into();
		let mut sent = false;
		for (index, key) in voters.iter().enumerate() {
			let raw = AsRef::<[u8]>::as_ref(key);
			if !keystore.has_keys(&[(raw.to_vec(), AURA)]) {
				continue;
			}
			let vote = Vote { set, index: index as u16, source, target };
			let Ok(Some(signature)) = keystore.sign_with(AURA, mr_block_key::CRYPTO_ID, raw, &vote_message(&genesis, &vote))
			else {
				continue;
			};
			let signed = SignedVote { vote, signature: signature.try_into().expect("ML-DSA-44 signature") };
			submit(pool, best, RuntimeCall::Finality(pallet_mr_finality::Call::vote { vote: signed })).await;
			sent = true;
		}
		if sent {
			self.last = (target.number, source.number);
			let _ = client.insert_aux(&[(LAST_VOTE, &self.last.encode()[..])], &[]);
			info!(target: TARGET, "Voted for block {} (from {})", target.number, source.number);
		}
	}

	async fn seed(&mut self, client: &Arc<FullClient>, pool: &Arc<Pool>, keystore: &KeystorePtr, best: Hash) {
		use pallet_mr_beacon::{commit_message, commitment, secret_message, secret_of, BeaconApi};
		let genesis: [u8; 32] = client.info().genesis_hash.into();
		let api = client.runtime_api();
		let Ok(set) = api.duty(best, [0; 32]).map(|d| d.set) else { return };
		for (index, key) in self.voters(client, best, set).iter().enumerate() {
			let raw = AsRef::<[u8]>::as_ref(key);
			if !keystore.has_keys(&[(raw.to_vec(), AURA)]) {
				continue;
			}
			let hash = pallet_mr_finality::key_hash(key);
			let Ok(duty) = api.duty(best, hash) else { continue };
			let now = client.info().best_number;
			let job = (hash, duty.epoch, duty.reveal);
			if self.sent.get(&job).is_some_and(|at| now < at + 10) {
				continue;
			}
			let sign = |msg: &[u8]| keystore.sign_with(AURA, mr_block_key::CRYPTO_ID, raw, msg).ok().flatten();
			let Some(signature) = sign(&secret_message(&genesis, duty.epoch)) else { continue };
			let secret = secret_of(&signature);
			let call = if !duty.reveal && !duty.committed {
				let commit = commitment(&secret);
				let Some(sig) = sign(&commit_message(&genesis, duty.epoch, set, index as u16, &commit)) else { continue };
				let signature = sig.try_into().expect("ML-DSA-44 signature");
				info!(target: TARGET, "Commitment for the seed of epoch {}", duty.epoch + 2);
				pallet_mr_beacon::Call::commit { epoch: duty.epoch, set, index: index as u16, commit, signature }
			} else if duty.reveal && duty.committed && !duty.revealed {
				info!(target: TARGET, "Revealing the secret for the seed of epoch {}", duty.epoch + 2);
				pallet_mr_beacon::Call::reveal { epoch: duty.epoch, key: hash, secret }
			} else {
				continue;
			};
			submit(pool, best, RuntimeCall::Beacon(call)).await;
			self.sent.retain(|(_, e, _), _| *e + 2 > duty.epoch);
			self.sent.insert(job, now);
		}
	}

	async fn check_double_block(&mut self, client: &Arc<FullClient>, pool: &Arc<Pool>, header: &Header) {
		let Some(slot) = header.digest.logs.iter().find_map(|d| match d {
			DigestItem::PreRuntime(AURA_ENGINE_ID, raw) => u64::decode(&mut &raw[..]).ok(),
			_ => None,
		}) else {
			return;
		};
		self.slots.retain(|s, _| s + KEPT_SLOTS > slot);
		let Some(first) = self.slots.get(&slot).cloned() else {
			self.slots.insert(slot, header.clone());
			return;
		};
		if first.hash() == header.hash() {
			return;
		}
		// It was the same producer's turn: the one of that turn in the previous block's set.
		let Ok(authorities) = client.runtime_api().authorities(header.parent_hash) else { return };
		let Some(offender) = authorities.get((slot % authorities.len().max(1) as u64) as usize).cloned() else { return };
		warn!(target: TARGET, "Two blocks in turn {slot}: reporting the producer");
		let call = pallet_mr_committee::Call::report_double_block {
			offender,
			first: Box::new(first),
			second: Box::new(header.clone()),
		};
		submit(pool, client.info().best_hash, RuntimeCall::Producers(call)).await;
	}

	async fn check_double_votes(&mut self, client: &Arc<FullClient>, pool: &Arc<Pool>, at: Hash) {
		let Ok(Some(body)) = client.block_body(at) else { return };
		for opaque in body {
			let Ok(xt) = UncheckedExtrinsic::decode(&mut &opaque.encode()[..]) else { continue };
			let RuntimeCall::Finality(pallet_mr_finality::Call::vote { vote }) = xt.function else { continue };
			let who = (vote.vote.set, vote.vote.index);
			let seen = self.votes.entry(who).or_default();
			let clash = seen.iter().find(|old| contradicts(&old.vote, &vote.vote)).cloned();
			if !seen.contains(&vote) {
				seen.push(vote.clone());
			}
			if seen.len() > 64 {
				seen.remove(0);
			}
			let Some(old) = clash else { continue };
			let Some(offender) = self.voters(client, at, who.0).get(who.1 as usize).cloned() else { continue };
			warn!(target: TARGET, "Two contradictory votes from voter {} of set {}: reporting", who.1, who.0);
			let call = pallet_mr_finality::Call::report_equivocation { offender, first: old, second: vote };
			submit(pool, client.info().best_hash, RuntimeCall::Finality(call)).await;
		}
		let newest = self.votes.keys().map(|(s, _)| *s).max().unwrap_or(0);
		self.votes.retain(|(s, _), _| s + 4 > newest);
	}
}

/// Two different targets at the same height, or one that surrounds the other.
fn contradicts(a: &Vote<BlockNumber, Hash>, b: &Vote<BlockNumber, Hash>) -> bool {
	let surrounds = |x: &Vote<BlockNumber, Hash>, y: &Vote<BlockNumber, Hash>| {
		x.source.number < y.source.number && y.target.number < x.target.number
	};
	(a.target.number == b.target.number && a.target.hash != b.target.hash) || surrounds(a, b) || surrounds(b, a)
}

/// Sends a transaction without an account signature (it carries its own proof).
async fn submit(pool: &Arc<Pool>, at: Hash, call: RuntimeCall) {
	let xt = UncheckedExtrinsic::new_bare(call);
	let Ok(opaque) = <Block as sp_runtime::traits::Block>::Extrinsic::decode(&mut &xt.encode()[..]) else { return };
	if let Err(e) = pool.submit_one(at, TransactionSource::Local, opaque).await {
		// A vote no longer needed (the checkpoint got justified) is refused: that is normal.
		log::debug!(target: TARGET, "Transaction refused: {e}");
	}
}
