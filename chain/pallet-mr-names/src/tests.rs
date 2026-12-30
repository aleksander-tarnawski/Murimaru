use crate as pallet_mr_names;
use crate::{Config, Error, Event, Ext, Names, RawLabel, MAX_COMMITS};
use frame_support::traits::{ConstU128, Get};
use frame_support::{assert_noop, assert_ok, derive_impl, parameter_types, PalletId};
use mr_addr::{Address, Scheme};
use mr_chain::names::commitment;
use mr_chain::params::UNIT;
use mr_chain::{Extension, Label, Params};
use sp_runtime::{traits::IdentityLookup, AccountId32, BuildStorage};

const DAY: u64 = 14_400;
const YEAR: u64 = 365 * DAY;
const ED: u128 = 100;
const A: AccountId32 = AccountId32::new([1; 32]);
const B: AccountId32 = AccountId32::new([2; 32]);
const TREASURY: AccountId32 = AccountId32::new([0xAA; 32]);
const SALT: [u8; 32] = [5; 32];

frame_support::construct_runtime!(
    pub enum Test { System: frame_system, Balances: pallet_balances, MrNames: pallet_mr_names }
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
        Params::mainnet(TREASURY.into(), [0xBB; 32])
    }
}
parameter_types! {
    pub const NamesPalletId: PalletId = PalletId(*b"mr/names");
}
impl Config for Test {
    type Currency = Balances;
    type Params = Protocol;
    type PalletId = NamesPalletId;
}

/// Runs and checks at the end that the deposit only holds the live bids.
fn run(f: impl FnOnce()) {
    let mut t = frame_system::GenesisConfig::<Test>::default().build_storage().unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(A, 10_000 * UNIT), (B, 10_000 * UNIT), (TREASURY, ED), (MrNames::pot(), ED)],
        ..Default::default()
    }
    .assimilate_storage(&mut t)
    .unwrap();
    let mut ext = sp_io::TestExternalities::new(t);
    ext.execute_with(|| {
        at(1);
        f();
        assert_eq!(MrNames::pot_surplus(), ED);
    });
}

fn at(block: u64) {
    System::set_block_number(block.try_into().unwrap());
}

fn sign(who: &AccountId32) -> RuntimeOrigin {
    RuntimeOrigin::signed(who.clone())
}

fn raw(s: &str) -> RawLabel {
    s.as_bytes().to_vec().try_into().unwrap()
}

fn hash_for(who: &AccountId32, name: &str, both: bool) -> [u8; 32] {
    commitment(&who.clone().into(), &Label::parse(name).unwrap(), Extension::Muri, both, &SALT)
}

/// Publishes the commitment at `block` and moves forward until registering is possible.
fn prepare(who: &AccountId32, name: &str, both: bool, block: u64) {
    at(block);
    assert_ok!(MrNames::commit(sign(who), hash_for(who, name, both)));
    at(block + 10);
}

/// Commitment at `block` and registration 10 blocks later.
fn register(who: &AccountId32, name: &str, both: bool, block: u64) -> frame_support::dispatch::DispatchResult {
    prepare(who, name, both, block);
    MrNames::register(sign(who), raw(name), Ext::Muri, both, 1, SALT)
}

fn service(n: u8) -> Address {
    Address::from_public_key(Scheme::MlDsa44, &[n; 1312]).unwrap()
}

#[test]
fn full_life_of_a_name() {
    run(|| {
        let issued = Balances::total_issuance();
        assert_ok!(register(&A, "Home", true, 1)); // 75 MRMR: half burned, half to the treasury
        assert_eq!(Balances::free_balance(&A), 9_925 * UNIT);
        assert_eq!(Balances::free_balance(&TREASURY), ED + 37 * UNIT + UNIT / 2);
        assert_eq!(issued - Balances::total_issuance(), 37 * UNIT + UNIT / 2);
        System::assert_last_event(
            Event::Registered { label: raw("home"), owner: A, primary: Ext::Muri, both: true }.into(),
        );

        assert_ok!(MrNames::set_target(sign(&A), raw("home"), Ext::Maru, Some(*service(1).as_bytes())));
        assert_eq!(MrNames::resolve("home", Ext::Maru), Some(service(1)));
        assert_eq!(MrNames::resolve("home", Ext::Muri), None);

        assert_ok!(MrNames::transfer(sign(&A), raw("home"), B));
        assert_noop!(MrNames::renew(sign(&A), raw("home"), 1), Error::<Test>::NotOwner);
        at(11 + YEAR);
        assert_eq!(MrNames::resolve("home", Ext::Maru), None);
        assert_ok!(MrNames::renew(sign(&B), raw("home"), 1));
        assert_eq!(MrNames::resolve("home", Ext::Maru), Some(service(1)));
    });
}

#[test]
fn twin_is_blocked_for_others_and_claimable_by_owner() {
    run(|| {
        assert_ok!(register(&A, "example", false, 1));
        prepare(&B, "example", false, 20);
        assert_noop!(
            MrNames::register(sign(&B), raw("example"), Ext::Muri, false, 1, SALT),
            Error::<Test>::NameTaken
        );
        assert_noop!(MrNames::claim_twin(sign(&B), raw("example")), Error::<Test>::NotOwner);
        let target = Some(*service(1).as_bytes());
        assert_noop!(
            MrNames::set_target(sign(&A), raw("example"), Ext::Maru, target),
            Error::<Test>::BadExtension
        );
        assert_ok!(MrNames::claim_twin(sign(&A), raw("example")));
        assert_ok!(MrNames::set_target(sign(&A), raw("example"), Ext::Maru, target));
    });
}

#[test]
fn copied_commitment_is_useless_and_pending_ones_are_bounded() {
    run(|| {
        assert_ok!(MrNames::commit(sign(&B), hash_for(&A, "example", false)));
        at(11);
        assert_noop!(
            MrNames::register(sign(&B), raw("example"), Ext::Muri, false, 1, SALT),
            Error::<Test>::BadCommitment
        );
        for i in 1..MAX_COMMITS {
            assert_ok!(MrNames::commit(sign(&B), [i as u8; 32]));
        }
        assert_noop!(MrNames::commit(sign(&B), [99; 32]), Error::<Test>::TooManyCommitments);
        assert_ok!(MrNames::commit(sign(&B), [1; 32])); // repeated: takes no other slot
        at(12 + DAY); // the expired ones make room
        assert_ok!(MrNames::commit(sign(&B), [99; 32]));
    });
}

#[test]
fn auction_escrows_refunds_and_settles() {
    run(|| {
        assert_noop!(MrNames::bid(sign(&A), raw("abc"), Ext::Muri, 99 * UNIT), Error::<Test>::BidTooLow);
        assert_ok!(MrNames::bid(sign(&A), raw("abc"), Ext::Muri, 100 * UNIT));
        assert_eq!(Balances::free_balance(&A), 9_900 * UNIT);
        assert_eq!(MrNames::pot_surplus(), ED);
        assert_ok!(MrNames::bid(sign(&B), raw("abc"), Ext::Maru, 200 * UNIT));
        assert_eq!(Balances::free_balance(&A), 10_000 * UNIT);
        assert_noop!(MrNames::settle_auction(sign(&A), raw("abc")), Error::<Test>::AuctionNotEnded);
        at(1 + 7 * DAY);
        assert_ok!(MrNames::settle_auction(sign(&A), raw("abc")));
        let n = Names::<Test>::get(raw("abc")).unwrap();
        assert_eq!((n.owner, n.primary), (B.into(), Ext::Maru));
        assert_eq!(Balances::free_balance(&TREASURY), ED + 100 * UNIT);
    });
}

/// With no sweep per epoch, an expired name stays stored but is free again after the grace period.
#[test]
fn expired_name_is_free_again_without_a_sweep() {
    run(|| {
        assert_ok!(register(&A, "example", true, 1));
        let end = 11 + YEAR;
        prepare(&B, "example", false, end);
        assert_noop!(
            MrNames::register(sign(&B), raw("example"), Ext::Muri, false, 1, SALT),
            Error::<Test>::NameTaken
        );
        assert_ok!(register(&B, "example", false, end + 30 * DAY));
        let n = Names::<Test>::get(raw("example")).unwrap();
        assert_eq!((n.owner, n.twin_claimed), (B.into(), false));
    });
}

#[test]
fn bad_input_and_empty_pockets_change_nothing() {
    run(|| {
        let poor = AccountId32::new([9; 32]);
        assert_ok!(Balances::force_set_balance(RuntimeOrigin::root(), poor.clone(), UNIT));
        assert_ok!(MrNames::commit(sign(&poor), hash_for(&poor, "example", false)));
        at(11);
        assert_noop!(
            MrNames::register(sign(&poor), raw("example"), Ext::Muri, false, 1, SALT),
            Error::<Test>::InsufficientBalance
        );
        assert_noop!(MrNames::renew(sign(&A), raw("onion"), 1), Error::<Test>::ReservedName);
        assert_noop!(MrNames::renew(sign(&A), raw("a_b"), 1), Error::<Test>::BadLabel);
        assert_noop!(MrNames::renew(sign(&A), raw("nobody"), 1), Error::<Test>::UnknownName);
        assert_ok!(register(&A, "example", false, 20));
        let mut wrong = *service(1).as_bytes();
        wrong[0] ^= 1; // broken checksum
        assert_noop!(
            MrNames::set_target(sign(&A), raw("example"), Ext::Muri, Some(wrong)),
            Error::<Test>::BadAddress
        );
    });
}
