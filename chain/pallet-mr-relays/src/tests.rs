use crate as pallet_mr_relays;
use crate::{Config, Contacts, Error, Event, Fault, PeerKey, Punished, RelayByPeer, ONION_LEN};
use frame_support::dispatch::DispatchResult;
use frame_support::traits::{ConstU128, Get, Hooks};
use frame_support::{assert_noop, assert_ok, derive_impl, parameter_types, PalletId};
use mr_chain::params::UNIT;
use mr_chain::Params;
use mr_id::RelayIdentity;
use sp_runtime::{traits::IdentityLookup, AccountId32, BuildStorage, DispatchError};

const DAY: u64 = 14_400;
const ED: u128 = 100;
const A: AccountId32 = AccountId32::new([1; 32]);
const B: AccountId32 = AccountId32::new([2; 32]);

frame_support::construct_runtime!(
    pub enum Test { System: frame_system, Balances: pallet_balances, MrRelays: pallet_mr_relays }
);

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

pub struct Protocol;
impl Get<Params> for Protocol {
    fn get() -> Params {
        Params::mainnet([0xAA; 32], [0xBB; 32])
    }
}
parameter_types! {
    pub const RelaysPalletId: PalletId = PalletId(*b"mr/relay");
}
impl Config for Test {
    type Currency = Balances;
    type Params = Protocol;
    type PalletId = RelaysPalletId;
    type SlashOrigin = frame_system::EnsureRoot<AccountId32>;
    type OnRemoved = ();
}

/// Runs and checks at the end that the deposit only holds bonds.
fn run(f: impl FnOnce()) {
    let mut t = frame_system::GenesisConfig::<Test>::default().build_storage().unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(A, 10_000 * UNIT), (B, 10_000 * UNIT), (MrRelays::pot(), ED)],
        ..Default::default()
    }
    .assimilate_storage(&mut t)
    .unwrap();
    sp_io::TestExternalities::new(t).execute_with(|| {
        at_epoch(0);
        f();
        assert_eq!(MrRelays::pot_surplus(), ED);
    });
}

/// A block within the epoch (not the first).
fn at_epoch(epoch: u64) {
    System::set_block_number((epoch * DAY + 1).try_into().unwrap());
}

fn sign(who: &AccountId32) -> RuntimeOrigin {
    RuntimeOrigin::signed(who.clone())
}

fn relay(n: u8) -> RelayIdentity {
    RelayIdentity::from_seed(&[n; 32])
}

fn genesis() -> [u8; 32] {
    System::block_hash(0).into()
}

fn register(who: &AccountId32, r: &RelayIdentity, bond: u128) -> DispatchResult {
    let proof = r.prove(&genesis(), &who.clone().into());
    MrRelays::register(sign(who), r.ed25519(), Box::new(*r.ml_dsa()), proof.to_vec().try_into().unwrap(), bond)
}

#[test]
fn registration_needs_both_keys_and_locks_the_bond() {
    run(|| {
        let r = relay(1);
        assert_noop!(register(&A, &r, 149 * UNIT), Error::<Test>::BondTooLow);
        assert_ok!(register(&A, &r, 150 * UNIT));
        System::assert_last_event(
            Event::Registered { relay: r.relay_id(), owner: A, bond: 150 * UNIT }.into(),
        );
        assert_eq!(Balances::free_balance(&A), 9_850 * UNIT);
        assert_eq!(PeerKey::<Test>::get(r.relay_id()), Some(r.ed25519()));
        assert!(MrRelays::is_active(&r.relay_id()));
        assert_noop!(register(&A, &r, 150 * UNIT), Error::<Test>::PeerKeyInUse);
    });
}

/// B sees A's transaction and tries to take its relay, or to use its `PeerId` with another key.
#[test]
fn someone_elses_relay_cannot_be_registered() {
    run(|| {
        let (r, mine) = (relay(1), relay(2));
        let proof = r.prove(&genesis(), &A.into());
        assert_noop!(
            MrRelays::register(sign(&B), r.ed25519(), Box::new(*r.ml_dsa()), proof.to_vec().try_into().unwrap(), 150 * UNIT),
            Error::<Test>::BadProof
        );
        let proof = mine.prove(&genesis(), &B.into());
        assert_noop!(
            MrRelays::register(sign(&B), r.ed25519(), Box::new(*mine.ml_dsa()), proof.to_vec().try_into().unwrap(), 150 * UNIT),
            Error::<Test>::BadProof
        );
        // a proof made for another chain is no good either
        let proof = mine.prove(&[0; 32], &B.into());
        assert_noop!(
            MrRelays::register(sign(&B), mine.ed25519(), Box::new(*mine.ml_dsa()), proof.to_vec().try_into().unwrap(), 150 * UNIT),
            Error::<Test>::BadProof
        );
    });
}

#[test]
fn withdrawal_is_deferred_and_pays_the_owner() {
    run(|| {
        let r = relay(1);
        let id = r.relay_id();
        assert_ok!(register(&A, &r, 1_000 * UNIT));
        assert_noop!(MrRelays::unbond(sign(&B), id, UNIT), Error::<Test>::NotOwner);
        assert_noop!(MrRelays::unbond(sign(&A), id, 900 * UNIT), Error::<Test>::BondTooLow);
        assert_ok!(MrRelays::unbond(sign(&A), id, 1_000 * UNIT));
        assert!(!MrRelays::is_active(&id));
        at_epoch(20);
        assert_noop!(MrRelays::release(sign(&B), id), Error::<Test>::NothingToRelease);
        at_epoch(21);
        assert_ok!(MrRelays::release(sign(&B), id)); // someone else calls it, the holder gets paid
        assert_eq!(Balances::free_balance(&A), 10_000 * UNIT);
        assert_eq!(Balances::free_balance(&B), 10_000 * UNIT);
        System::assert_last_event(Event::Removed { relay: id }.into());
        assert_eq!(RelayByPeer::<Test>::get(r.ed25519()), None);
        assert_ok!(register(&A, &r, 150 * UNIT)); // and it can come back
    });
}

#[test]
fn slash_reaches_pending_withdrawals_and_burns() {
    run(|| {
        let r = relay(1);
        let id = r.relay_id();
        assert_ok!(register(&A, &r, 1_000 * UNIT));
        let issued = Balances::total_issuance();
        at_epoch(3);
        assert_ok!(MrRelays::unbond(sign(&A), id, 400 * UNIT));
        at_epoch(10);
        assert_noop!(MrRelays::slash(sign(&B), id, Fault::Equivocation, 3), DispatchError::BadOrigin);
        assert_ok!(MrRelays::slash(RuntimeOrigin::root(), id, Fault::Equivocation, 3));
        assert_eq!(issued - Balances::total_issuance(), 200 * UNIT);
        assert_noop!(
            MrRelays::slash(RuntimeOrigin::root(), id, Fault::Equivocation, 3),
            Error::<Test>::DuplicateOffence
        );
        assert!(!MrRelays::is_active(&id));
        at_epoch(40);
        assert!(!MrRelays::is_active(&id));
        at_epoch(41);
        assert!(MrRelays::is_active(&id)); // 480 of bond and suspension served
        assert_ok!(MrRelays::release(sign(&A), id));
        assert_eq!(Balances::free_balance(&A), 9_320 * UNIT);
    });
}

#[test]
fn old_offences_are_pruned_only_once_out_of_the_window() {
    run(|| {
        let id = relay(1).relay_id();
        assert_ok!(register(&A, &relay(1), 1_000 * UNIT));
        assert_ok!(MrRelays::slash(RuntimeOrigin::root(), id, Fault::Offline, 0));
        let start = |epoch: u64| {
            let n: u32 = (epoch * DAY).try_into().unwrap();
            System::set_block_number(n);
            MrRelays::on_initialize(n);
        };
        start(20);
        assert!(Punished::<Test>::contains_key(0, (id, Fault::Offline)));
        assert_noop!(
            MrRelays::slash(RuntimeOrigin::root(), id, Fault::Offline, 0),
            Error::<Test>::DuplicateOffence
        );
        start(21);
        assert!(!Punished::<Test>::contains_key(0, (id, Fault::Offline)));
        assert_noop!(
            MrRelays::slash(RuntimeOrigin::root(), id, Fault::Offline, 0),
            Error::<Test>::OffenceOutOfWindow
        );
    });
}

#[test]
fn pending_withdrawals_are_bounded_and_top_up_restores_activity() {
    run(|| {
        let id = relay(1).relay_id();
        assert_ok!(register(&A, &relay(1), 1_000 * UNIT));
        for e in 0..16 {
            at_epoch(e);
            assert_ok!(MrRelays::unbond(sign(&A), id, UNIT));
        }
        at_epoch(16);
        assert_noop!(MrRelays::unbond(sign(&A), id, UNIT), Error::<Test>::TooManyUnbonding);
        assert_ok!(MrRelays::unbond(sign(&A), relay_two(), 150 * UNIT));
        assert!(!MrRelays::is_active(&relay(2).relay_id()));
        assert_ok!(MrRelays::bond_more(sign(&A), relay(2).relay_id(), 150 * UNIT));
        assert!(MrRelays::is_active(&relay(2).relay_id()));
    });
}

fn relay_two() -> [u8; 32] {
    assert_ok!(register(&A, &relay(2), 150 * UNIT));
    relay(2).relay_id()
}

/// Only the holder publishes the contact, the keys do not go back and everything is deleted with the relay.
#[test]
fn only_the_owner_announces_and_the_contact_leaves_with_the_relay() {
    run(|| {
        let id = relay(1).relay_id();
        let announce = |who: &AccountId32, addr: &[u8], epoch: u32, len: u32| {
            MrRelays::announce(
                sign(who),
                id,
                addr.to_vec().try_into().unwrap(),
                epoch,
                vec![7; len as usize].try_into().unwrap(),
            )
        };
        assert_noop!(announce(&A, b"a", 0, ONION_LEN), Error::<Test>::UnknownRelay);
        assert_ok!(register(&A, &relay(1), 150 * UNIT));
        assert_noop!(announce(&B, b"a", 0, ONION_LEN), Error::<Test>::NotOwner);
        assert_noop!(announce(&A, b"", 0, ONION_LEN), Error::<Test>::BadContact);
        assert_noop!(announce(&A, b"a", 0, ONION_LEN - 1), Error::<Test>::BadContact);
        assert_ok!(announce(&A, b"a", 5, ONION_LEN));
        assert_noop!(announce(&A, b"b", 4, ONION_LEN), Error::<Test>::StaleKeys);
        assert_ok!(announce(&A, b"b", 5, ONION_LEN)); // address change without rotating
        assert_eq!(Contacts::<Test>::get(id).unwrap().addr[..], b"b"[..]);

        assert_ok!(MrRelays::unbond(sign(&A), id, 150 * UNIT));
        at_epoch(21);
        assert_ok!(MrRelays::release(sign(&A), id));
        assert_eq!(Contacts::<Test>::get(id), None);
    });
}
