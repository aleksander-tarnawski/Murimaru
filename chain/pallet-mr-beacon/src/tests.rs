use std::sync::Arc;

use crate as pallet_mr_beacon;
use crate::*;
use pallet_mr_committee::{Benched, Current, Keys, Queued, Session};
use codec::Encode;
use frame_support::traits::{ConstBool, ConstU128, ConstU32, ConstU64, Get, Hooks};
use frame_support::{assert_noop, assert_ok, derive_impl, parameter_types, BoundedVec, PalletId};
use mr_block_key::aura::{AuraId, AuraPair};
use mr_chain::params::UNIT;
use mr_chain::{Params, RelayId};
use mr_id::RelayIdentity;
use pallet_mr_bandwidth::Committee as Elected;
use sp_consensus_aura::AURA_ENGINE_ID;
use sp_core::Pair;
use sp_runtime::generic::{Digest, DigestItem};
use sp_runtime::traits::IdentityLookup;
use sp_runtime::{impl_opaque_keys, AccountId32, BuildStorage};

const ED: u128 = 100;
const SESSION: u32 = 10;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Timestamp: pallet_timestamp,
        Aura: pallet_aura,
        Balances: pallet_balances,
        MrRelays: pallet_mr_relays,
        MrBandwidth: pallet_mr_bandwidth,
        MrCommittee: pallet_mr_committee,
        Finality: pallet_mr_finality,
        Beacon: pallet_mr_beacon,
    }
);

impl_opaque_keys! {
    pub struct TestKeys {
        pub aura: Aura,
    }
}

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = frame_system::mocking::MockBlockU32<Test>;
    type AccountId = AccountId32;
    type Lookup = IdentityLookup<AccountId32>;
    type AccountData = pallet_balances::AccountData<u128>;
}
#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
    type Balance = u128;
    type ExistentialDeposit = ConstU128<ED>;
    type AccountStore = System;
}
impl pallet_timestamp::Config for Test {
    type Moment = u64;
    type OnTimestampSet = ();
    type MinimumPeriod = ConstU64<3000>;
    type WeightInfo = ();
}
impl pallet_aura::Config for Test {
    type AuthorityId = AuraId;
    type MaxAuthorities = ConstU32<300>;
    type DisabledValidators = ();
    type AllowMultipleBlocksPerSlot = ConstBool<false>;
    type SlotDuration = ConstU64<6000>;
}
impl pallet_mr_finality::Config for Test {
    type Interval = ConstU32<5>;
    type Offences = MrCommittee;
}

pub struct Protocol;
impl Get<Params> for Protocol {
    fn get() -> Params {
        let mut p = Params::mainnet([0xAA; 32], [0xBB; 32]);
        p.epoch_blocks = 50;
        p.min_committee = 4;
        p
    }
}
parameter_types! {
    pub const RelaysPot: PalletId = PalletId(*b"mr/relay");
    pub const BandwidthPot: PalletId = PalletId(*b"mr/bandw");
}
impl pallet_mr_relays::Config for Test {
    type Currency = Balances;
    type Params = Protocol;
    type PalletId = RelaysPot;
    type SlashOrigin = frame_system::EnsureRoot<AccountId32>;
    type OnRemoved = (MrBandwidth, MrCommittee);
}
impl pallet_mr_bandwidth::Config for Test {
    type BandwidthPalletId = BandwidthPot;
    type Author = pallet_mr_committee::AuthorRelay<Test>;
    type Private = ();
}
impl pallet_mr_committee::Config for Test {
    type SessionKeys = TestKeys;
    type SessionLength = ConstU32<SESSION>;
}
impl Config for Test {}

fn owner(n: u8) -> AccountId32 {
    AccountId32::new([n + 1; 32])
}
fn sign(who: AccountId32) -> RuntimeOrigin {
    RuntimeOrigin::signed(who)
}
/// The development key `//Name`: the same one the node generates with that path.
fn pair(seed: &str) -> AuraPair {
    AuraPair::from(mr_block_key::dev(seed.trim_start_matches('/')))
}

/// Starts with two fixed authorities and `relays` registered relays, without block keys.
fn run(relays: u8, f: impl FnOnce(Vec<RelayId>)) {
    let mut t = frame_system::GenesisConfig::<Test>::default().build_storage().unwrap();
    let mut balances = vec![(MrRelays::pot(), ED), (MrBandwidth::pot(), ED)];
    balances.extend((0..relays).map(|n| (owner(n), 1_000 * UNIT)));
    balances.push((AccountId32::new([0xBB; 32]), 1_000 * UNIT));
    pallet_balances::GenesisConfig::<Test> { balances, ..Default::default() }.assimilate_storage(&mut t).unwrap();
    let boot: Vec<AuraId> = ["//One", "//Two"].iter().map(|s| pair(s).public()).collect();
    pallet_aura::GenesisConfig::<Test> { authorities: boot.clone() }.assimilate_storage(&mut t).unwrap();
    pallet_mr_finality::GenesisConfig::<Test> { voters: boot.clone(), ..Default::default() }
        .assimilate_storage(&mut t)
        .unwrap();
    pallet_mr_committee::GenesisConfig::<Test> { authorities: boot, ..Default::default() }.assimilate_storage(&mut t).unwrap();

    let mut ext = sp_io::TestExternalities::new(t);
    ext.register_extension(sp_keystore::KeystoreExt(Arc::new(mr_block_key::keystore::MlDsaKeystore::new(
        sp_keystore::testing::MemoryKeystore::new(),
        None,
    ))));
    ext.execute_with(|| {
        block(0);
        let genesis: [u8; 32] = System::block_hash(0).into();
        let ids = (0..relays)
            .map(|n| {
                let r = RelayIdentity::from_seed(&[n + 1; 32]);
                let proof = r.prove(&genesis, &owner(n).into()).to_vec().try_into().unwrap();
                assert_ok!(MrRelays::register(
                    sign(owner(n)),
                    r.ed25519(),
                    Box::new(*r.ml_dsa()),
                    proof,
                    200 * UNIT
                ));
                r.relay_id()
            })
            .collect();
        f(ids);
    });
}

/// Closes the previous block and starts another, sealed in the turn of producer `author` of the current set.
fn block(author: u32) {
    let n = System::block_number();
    if n > 0 {
        MrCommittee::on_finalize(n);
        MrBandwidth::on_finalize(n);
    }
    let n = n + 1;
    let len = pallet_aura::Authorities::<Test>::decode_len().unwrap_or(1) as u64;
    let last = *pallet_aura::CurrentSlot::<Test>::get();
    let mut slot = last + 1;
    while slot % len != u64::from(author) % len {
        slot += 1;
    }
    System::reset_events();
    let parent = sp_core::H256::repeat_byte(n as u8);
    System::initialize(&n, &parent, &Digest { logs: vec![DigestItem::PreRuntime(AURA_ENGINE_ID, slot.encode())] });
    Aura::on_initialize(n);
    MrBandwidth::on_initialize(n);
    MrCommittee::on_initialize(n);
    Finality::on_initialize(n);
    Beacon::on_initialize(n);
}

/// Blocks until another session starts, spread among the `authors`.
fn session(authors: &[u32]) {
    let now = Session::<Test>::get();
    for i in 0.. {
        block(authors[i % authors.len()]);
        if Session::<Test>::get() != now {
            return;
        }
    }
}

fn set_keys(n: u8, relay: RelayId, seed: &str) -> sp_runtime::DispatchResult {
    let made = TestKeys::generate(&MrCommittee::owner_of(&relay), Some(seed.as_bytes().to_vec()));
    MrCommittee::set_keys(sign(owner(n)), relay, made.keys, made.proof.encode().try_into().unwrap())
}

fn elect(ids: &[RelayId]) {
    let list: Vec<_> = ids.iter().enumerate().map(|(i, id)| (*id, 100 - 10 * i as u64)).collect();
    Elected::<Test>::put(frame_support::BoundedVec::truncate_from(list));
}

fn seed(n: usize) -> String {
    format!("//Relay{n}")
}

/// Four relays in the committee and producing.
fn handed_over(relays: u8, f: impl FnOnce(Vec<RelayId>)) {
    run(relays, |ids| {
        for (n, id) in ids.iter().enumerate() {
            assert_ok!(set_keys(n as u8, *id, &seed(n)));
        }
        elect(&ids);
        session(&[0, 1]);
        session(&[0, 1]);
        assert!(Current::<Test>::get().iter().all(|m| m.relay.is_some()));
        f(ids);
    });
}

#[allow(dead_code)]
fn producers() -> Vec<Option<RelayId>> {
    let mut p: Vec<_> = Current::<Test>::get().iter().map(|m| m.relay).collect();
    p.sort();
    p
}

/// Turns of all members except `relay`.
#[allow(dead_code)]
fn others(relay: RelayId) -> Vec<u32> {
    Current::<Test>::get().iter().enumerate().filter(|(_, m)| m.relay != Some(relay)).map(|(i, _)| i as u32).collect()
}


fn genesis() -> [u8; 32] {
    Beacon::genesis()
}

fn secret(p: &AuraPair, epoch: u64) -> [u8; 32] {
    secret_of(AsRef::<[u8]>::as_ref(&p.sign(&secret_message(&genesis(), epoch))))
}

/// Commitment of key `p`, which is at place `index` of the current set.
fn commit(p: &AuraPair, epoch: u64) -> sp_runtime::DispatchResult {
    let set = pallet_mr_finality::CurrentSet::<Test>::get();
    let index = pallet_mr_finality::Voters::<Test>::get(set)
        .and_then(|v| v.iter().position(|k| *k == p.public()))
        .map_or(999, |i| i as u16);
    let c = commitment(&secret(p, epoch));
    let sig = p.sign(&commit_message(&genesis(), epoch, set, index, &c));
    Beacon::commit(RuntimeOrigin::none(), epoch, set, index, c, BoundedVec::truncate_from(AsRef::<[u8]>::as_ref(&sig).to_vec()))
}

fn reveal(p: &AuraPair, epoch: u64) -> sp_runtime::DispatchResult {
    Beacon::reveal(RuntimeOrigin::none(), epoch, pallet_mr_finality::key_hash(&p.public()), secret(p, epoch))
}

/// Blocks until the start of epoch `e`, the producers taking turns.
fn until_epoch(e: u64) {
    let mut turn = 0;
    while MrRelays::epoch() < e {
        let n = Current::<Test>::get().len().max(1) as u32;
        block(turn % n);
        turn += 1;
    }
}

/// Blocks until the second half of the current epoch.
fn until_reveal_half() {
    let mut turn = 0;
    let len = Protocol::get().epoch_blocks;
    while (System::block_number() as u64) % len < len / 2 {
        let n = Current::<Test>::get().len().max(1) as u32;
        block(turn % n);
        turn += 1;
    }
}

#[test]
fn the_committee_seeds_the_epoch_two_epochs_ahead() {
    run(0, |_| {
        block(0);
        let (s0, s1) = (Beacon::seed(0).unwrap(), Beacon::seed(1).unwrap());
        assert_ne!(s0, s1);
        let (one, two) = (pair("//One"), pair("//Two"));
        assert_ok!(commit(&one, 0));
        assert_ok!(commit(&two, 0));
        assert_noop!(commit(&two, 0), Error::<Test>::Duplicate);
        assert_noop!(reveal(&one, 0), Error::<Test>::WrongTime);
        assert_noop!(commit(&pair("//Outsider"), 0), Error::<Test>::BadSignature);
        assert_noop!(commit(&one, 1), Error::<Test>::WrongTime);
        until_reveal_half();
        assert_ok!(reveal(&one, 0));
        assert_ok!(reveal(&two, 0));
        assert_noop!(reveal(&two, 0), Error::<Test>::Duplicate);
        assert_noop!(
            Beacon::reveal(RuntimeOrigin::none(), 0, pallet_mr_finality::key_hash(&one.public()), [7; 32]),
            Error::<Test>::Duplicate
        );
        let duty = Beacon::duty(pallet_mr_finality::key_hash(&one.public()));
        assert_eq!((duty.epoch, duty.reveal, duty.committed, duty.revealed), (0, true, true, true));
        until_epoch(1);
        let mut secrets = vec![secret(&one, 0), secret(&two, 0)];
        secrets.sort();
        let expected = sp_io::hashing::blake2_256(&codec::Encode::encode(&(b"murimaru-epoch-seed-v1", s1, 2u64, secrets)));
        assert_eq!(Beacon::seed(2), Some(expected));
        System::assert_has_event(Event::Seed { epoch: 2, secrets: 2 }.into());
        assert_eq!(Revealed::<Test>::iter_prefix(0).count(), 0, "epoch 0's data is deleted");
        until_epoch(2);
        assert_ne!(Beacon::seed(3), Some(expected), "without reveals there is still a seed, and it is another");
    });
}

#[test]
fn committing_and_staying_silent_costs_rewards_not_the_bond() {
    handed_over(4, |ids| {
        let epoch = MrRelays::epoch();
        let bonds: Vec<_> = ids.iter().map(|id| MrRelays::relay(id).unwrap().bond).collect();
        let quiet = pair(&seed(1));
        let honest = pair(&seed(2));
        assert!(Keys::<Test>::get(ids[1]).is_some());
        // If the half is already past, wait for the next epoch.
        if Beacon::duty([0; 32]).reveal {
            until_epoch(epoch + 1);
        }
        let epoch = MrRelays::epoch();
        assert_ok!(commit(&quiet, epoch));
        assert_ok!(commit(&honest, epoch));
        until_reveal_half();
        assert_ok!(reveal(&honest, epoch));
        // It is noticed when setting the seed, when the next epoch starts.
        until_epoch(epoch + 1);
        System::assert_has_event(Event::Withheld { epoch, relay: ids[1] }.into());
        assert_eq!(pallet_mr_bandwidth::Forfeited::<Test>::iter_keys().map(|(_, r)| r).collect::<Vec<_>>(), vec![ids[1]]);
        assert!(Benched::<Test>::get(ids[1]).is_some(), "out of the next committee");
        assert!(Benched::<Test>::get(ids[2]).is_none());
        // The bond is not touched.
        let now: Vec<_> = ids.iter().map(|id| MrRelays::relay(id).unwrap().bond).collect();
        assert_eq!(now, bonds);
        let _ = (Queued::<Test>::get(), Session::<Test>::get());
    });
}
