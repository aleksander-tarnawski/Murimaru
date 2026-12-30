use std::sync::Arc;

use crate as pallet_mr_committee;
use crate::*;
use codec::Encode;
use frame_support::traits::{ConstBool, ConstU128, ConstU32, ConstU64, Get, Hooks};
use frame_support::{assert_noop, assert_ok, derive_impl, parameter_types, BoundedVec, PalletId};
use mr_block_key::aura::{AuraId, AuraPair};
use mr_chain::params::UNIT;
use mr_chain::{Params, RelayId};
use mr_id::RelayIdentity;
use pallet_mr_bandwidth::{Committee as Elected, NextToClose, Produced};
use pallet_mr_finality::{Checkpoint, SignedVote, Vote};
use sp_consensus_aura::AURA_ENGINE_ID;
use sp_core::Pair;
use sp_runtime::generic::{Digest, DigestItem};
use sp_runtime::traits::{Header as _, IdentityLookup};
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
    type Author = AuthorRelay<Test>;
    type Private = ();
}
impl Config for Test {
    type SessionKeys = TestKeys;
    type SessionLength = ConstU32<SESSION>;
}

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
    crate::GenesisConfig::<Test> { authorities: boot, ..Default::default() }.assimilate_storage(&mut t).unwrap();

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

fn producers() -> Vec<Option<RelayId>> {
    let mut p: Vec<_> = Current::<Test>::get().iter().map(|m| m.relay).collect();
    p.sort();
    p
}

/// Turns of all members except `relay`.
fn others(relay: RelayId) -> Vec<u32> {
    Current::<Test>::get().iter().enumerate().filter(|(_, m)| m.relay != Some(relay)).map(|(i, _)| i as u32).collect()
}

#[test]
fn elected_relays_take_over_after_two_sessions() {
    run(5, |ids| {
        elect(&ids[..4]);
        for n in 0..3 {
            assert_ok!(set_keys(n, ids[n as usize], &seed(n as usize)));
        }
        session(&[0, 1]);
        session(&[0, 1]);
        assert_eq!(producers(), [None, None], "three are not enough");
        assert_eq!(MrCommittee::author_account(), None);

        assert_ok!(set_keys(3, ids[3], &seed(3)));
        session(&[0, 1]);
        assert_eq!(producers(), [None, None], "announced, not yet current");
        assert_eq!(Queued::<Test>::get().len(), 4);
        session(&[0, 1]);
        let mut expected: Vec<_> = ids[..4].iter().copied().map(Some).collect();
        expected.sort();
        assert_eq!(producers(), expected);

        // Aura and finality use the same keys, in the same shuffled order
        let aura = pallet_aura::Authorities::<Test>::get();
        let mut keys: Vec<_> = aura.iter().cloned().collect();
        keys.sort();
        let mut expected: Vec<AuraId> = (0..4).map(|n| pair(&seed(n)).public()).collect();
        expected.sort();
        assert_eq!(keys, expected);
        let session = Session::<Test>::get();
        assert_eq!(pallet_mr_finality::Voters::<Test>::get(session).unwrap().to_vec(), aura.to_vec());
        assert_eq!(pallet_mr_finality::CurrentSet::<Test>::get(), session);
        let order: Vec<_> = Current::<Test>::get().iter().map(|m| m.keys.key.clone()).collect();
        assert_eq!(order, aura.to_vec());
        let turn_of = |relay: RelayId| Current::<Test>::get().iter().position(|m| m.relay == Some(relay)).unwrap() as u32;
        block(turn_of(ids[2]));

        // the author gets paid: it is noted under its name
        assert_eq!(MrCommittee::author_account(), Some(owner(2)));
        let epoch = MrRelays::epoch();
        let before = Produced::<Test>::get(epoch, ids[2]);
        block(turn_of(ids[2]));
        assert_eq!(Produced::<Test>::get(epoch, ids[2]), before + 1);
    });
}

#[test]
fn too_small_a_committee_keeps_the_previous_one() {
    handed_over(5, |ids| {
        let before = producers();
        elect(&ids[..3]);
        for _ in 0..3 {
            session(&[0, 1, 2, 3, 4]);
        }
        assert_eq!(producers(), before);
        elect(&[]);
        for _ in 0..3 {
            session(&[0, 1, 2, 3, 4]);
        }
        assert_eq!(producers(), before, "it is never left empty");
        elect(&ids[1..]);
        session(&[0, 1, 2, 3, 4]);
        session(&[0, 1, 2, 3, 4]);
        let mut expected = ids[1..].iter().copied().map(Some).collect::<Vec<_>>();
        expected.sort();
        assert_eq!(producers(), expected);
    });
}

#[test]
fn keys_need_the_owner_and_a_proof() {
    run(2, |ids| {
        let of = |relay: &RelayId, s: &str| {
            let made = TestKeys::generate(&MrCommittee::owner_of(relay), Some(s.as_bytes().to_vec()));
            (made.keys, frame_support::BoundedVec::truncate_from(made.proof.encode()))
        };
        let (keys, proof) = of(&ids[0], "//A");
        assert_noop!(MrCommittee::set_keys(sign(owner(1)), ids[0], keys.clone(), proof.clone()), Error::<Test>::NotOwner);
        assert_noop!(MrCommittee::set_keys(sign(owner(0)), [9; 32], keys.clone(), proof.clone()), Error::<Test>::UnknownRelay);
        // one relay's proof is no good for another
        assert_noop!(MrCommittee::set_keys(sign(owner(1)), ids[1], keys.clone(), proof.clone()), Error::<Test>::BadProof);
        assert_ok!(MrCommittee::set_keys(sign(owner(0)), ids[0], keys, proof));
        assert_noop!(set_keys(1, ids[1], "//A"), Error::<Test>::KeyInUse);
        assert_noop!(set_keys(1, ids[1], "//One"), Error::<Test>::KeyInUse);
        // a proof that is not of that key
        let (other, _) = of(&ids[1], "//Other");
        let (_, proof_b) = of(&ids[1], "//Other2");
        assert_noop!(MrCommittee::set_keys(sign(owner(1)), ids[1], other, proof_b), Error::<Test>::BadProof);
        // changing: the old ones are still its own, to be able to punish them
        assert_ok!(set_keys(0, ids[0], "//B"));
        assert_noop!(set_keys(1, ids[1], "//A"), Error::<Test>::KeyInUse);
        assert_noop!(set_keys(0, ids[0], "//A"), Error::<Test>::KeyInUse);
        assert_noop!(MrCommittee::remove_keys(sign(owner(1)), ids[1]), Error::<Test>::NoKeys);
        assert_ok!(MrCommittee::remove_keys(sign(owner(0)), ids[0]));
        for i in 0..MAX_RETIRED - 2 {
            assert_ok!(set_keys(0, ids[0], &format!("//C{i}")));
        }
        assert_ok!(set_keys(0, ids[0], "//last"));
        assert_noop!(set_keys(0, ids[0], "//toomany"), Error::<Test>::TooManyChanges);
        // after the window they are forgotten
        System::set_block_number(50 * 30);
        assert_ok!(set_keys(0, ids[0], "//toomany"));
        assert_eq!(Retired::<Test>::get(ids[0]).len(), 1);
        assert_eq!(KeyOwner::<Test>::iter().count(), 2);
        <MrCommittee as mr_support::OnRelayRemoved>::on_removed(&ids[0]);
        assert_eq!(KeyOwner::<Test>::iter().count(), 0);
        assert!(!Keys::<Test>::contains_key(ids[0]));
    });
}

#[test]
fn silent_members_are_benched_until_the_next_election() {
    handed_over(5, |ids| {
        NextToClose::<Test>::put(1000); // no epoch closes during the test
        let mut sessions = 0;
        while producers().contains(&Some(ids[4])) {
            session(&others(ids[4]));
            sessions += 1;
            assert!(sessions < 20, "it never set it aside");
        }
        // 15 blocks of those that fall one in five, plus the session already announced
        assert!(sessions >= 8, "it set it aside too soon: {sessions}");
        assert_eq!(producers().len(), 4);
        assert_eq!(MrRelays::relay(&ids[4]).unwrap().bond, 200 * UNIT, "no fine");
        session(&[0, 1, 2, 3]);
        assert_eq!(producers().len(), 4);
        NextToClose::<Test>::put(1001);
        session(&[0, 1, 2, 3]);
        session(&others(ids[4]));
        assert_eq!(producers().len(), 5);
    });
}

type Header = frame_system::pallet_prelude::HeaderFor<Test>;

fn sealed(pair: &AuraPair, slot: u64, salt: u8) -> Header {
    let logs = vec![DigestItem::PreRuntime(AURA_ENGINE_ID, slot.encode())];
    let mut h = Header::new(7, [salt; 32].into(), Default::default(), Default::default(), Digest { logs });
    let sig = pair.sign(h.hash().as_ref());
    h.digest_mut().push(DigestItem::Seal(AURA_ENGINE_ID, sig.encode()));
    h
}

fn report_block(pair: &AuraPair, slot: u64, a: u8, b: u8) -> sp_runtime::DispatchResult {
    MrCommittee::report_double_block(RuntimeOrigin::none(), pair.public(), Box::new(sealed(pair, slot, a)), Box::new(sealed(pair, slot, b)))
}

fn signed_vote(pair: &AuraPair, set: u32, index: u16, salt: u8) -> SignedVote<u32, sp_core::H256> {
    let vote = Vote {
        set,
        index,
        source: Checkpoint { number: 0, hash: Default::default() },
        target: Checkpoint { number: 5, hash: sp_core::H256::repeat_byte(salt) },
    };
    let sig = pair.sign(&pallet_mr_finality::vote_message(&Finality::genesis(), &vote));
    SignedVote { vote, signature: BoundedVec::truncate_from(AsRef::<[u8]>::as_ref(&sig).to_vec()) }
}

fn report_vote(pair: &AuraPair, set: u32) -> sp_runtime::DispatchResult {
    let index = pallet_mr_finality::Voters::<Test>::get(set)
        .and_then(|v| v.iter().position(|k| *k == pair.public()))
        .map(|i| i as u16)
        .unwrap_or(99);
    Finality::report_equivocation(RuntimeOrigin::none(), pair.public(), signed_vote(pair, set, index, 1), signed_vote(pair, set, index, 2))
}

#[test]
fn double_signing_costs_the_bond_once() {
    handed_over(5, |ids| {
        let bond = |i: usize| MrRelays::relay(&ids[i]).unwrap().bond;
        let slot = *pallet_aura::CurrentSlot::<Test>::get() - 1;
        let bad = pair("//Relay1");

        // a single repeated block, a future turn or someone else's key prove nothing
        assert!(report_block(&bad, slot, 1, 1).is_err());
        assert!(report_block(&bad, slot + 100, 1, 2).is_err());
        assert!(report_block(&pair("//Nobody"), slot, 1, 2).is_err());
        let forged = MrCommittee::report_double_block(
            RuntimeOrigin::none(),
            bad.public(),
            Box::new(sealed(&bad, slot, 1)),
            Box::new(sealed(&pair("//Relay2"), slot, 2)),
        );
        assert!(forged.is_err(), "the second seal is someone else's");
        assert_eq!(bond(1), 200 * UNIT);

        assert_ok!(report_block(&bad, slot, 1, 2));
        assert_eq!(bond(1), 160 * UNIT, "20 %");
        assert!(!MrRelays::is_active(&ids[1]));
        assert!(report_block(&bad, slot, 1, 3).is_err());
        assert_eq!(bond(1), 160 * UNIT);

        // a double vote, and with a key already changed
        assert_ok!(set_keys(2, ids[2], "//New"));
        let set = Session::<Test>::get();
        let voter = pair("//Relay2");
        assert!(report_vote(&voter, set + 1).is_err());
        assert_ok!(report_vote(&voter, set));
        assert_eq!(bond(2), 160 * UNIT);

        // three are left: the previous set carries on
        session(&[0]);
        session(&[0]);
        assert_eq!(producers().len(), 5);

        // the same proof is no good in another epoch either
        while MrRelays::epoch() < 3 {
            block(0);
        }
        assert!(report_block(&bad, slot, 1, 4).is_err());
        assert_eq!((bond(1), bond(2)), (160 * UNIT, 160 * UNIT));
    });
}

#[test]
fn offences_are_dated_the_same_way_forever() {
    handed_over(4, |_| {
        let slot = *pallet_aura::CurrentSlot::<Test>::get();
        let set = Session::<Test>::get();
        let dated = (MrCommittee::epoch_of_slot(slot), MrCommittee::epoch_of_set(set));
        assert!(dated.0.is_some() && dated.1.is_some());
        while MrRelays::epoch() < 5 {
            block(0);
        }
        session(&[0]);
        assert_eq!((MrCommittee::epoch_of_slot(slot), MrCommittee::epoch_of_set(set)), dated);
        assert_eq!(MrCommittee::epoch_of_set(Session::<Test>::get()), Some(5));
        assert_eq!(MrCommittee::epoch_of_set(Session::<Test>::get() + 1), None);
    });
}
