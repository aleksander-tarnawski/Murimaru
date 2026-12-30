use crate as pallet_mr_himemaru;
use crate::{Config, Error, Event, Hidden, NextNote, Notes, Paused, RawRecord, Spent};
use frame_support::traits::{fungible::Inspect, ConstU128};
use frame_support::{assert_noop, assert_ok, derive_impl, parameter_types, PalletId};
use frame_system::EnsureRoot;
use mr_himemaru::wallet::{choose_ring, Coin, Target, Wallet};
use mr_himemaru::{Network, Record, RING};
use sp_runtime::{traits::IdentityLookup, AccountId32, BuildStorage};

const ED: u128 = 100;
const A: AccountId32 = AccountId32::new([1; 32]);
const B: AccountId32 = AccountId32::new([2; 32]);
const C: AccountId32 = AccountId32::new([3; 32]);
/// Whoever produces the block: gets the fees of the fundings.
const P: AccountId32 = AccountId32::new([5; 32]);

frame_support::construct_runtime!(
    pub enum Test { System: frame_system, Balances: pallet_balances, Himemaru: pallet_mr_himemaru }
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

parameter_types! {
    pub const HimemaruPalletId: PalletId = PalletId(*b"mr/himem");
    pub Producer: Option<AccountId32> = Some(P);
}
impl Config for Test {
    type Currency = Balances;
    type PalletId = HimemaruPalletId;
    type PauseOrigin = EnsureRoot<AccountId32>;
    type FundFee = ConstU128<7>;
    type FeeTo = Producer;
}

fn run(f: impl FnOnce()) {
    let mut t = frame_system::GenesisConfig::<Test>::default().build_storage().unwrap();
    pallet_balances::GenesisConfig::<Test> {
        balances: vec![(A, 1_000_000_000), (B, 1_000_000_000), (P, 1_000), (Himemaru::pot(), ED)],
        ..Default::default()
    }
    .assimilate_storage(&mut t)
    .unwrap();
    let mut ext = sp_io::TestExternalities::new(t);
    ext.execute_with(|| {
        System::set_block_number(1);
        f();
        // The reserve backs exactly what the notes say.
        assert_eq!(Balances::balance(&Himemaru::pot()), ED + Hidden::<Test>::get());
    });
}

fn rec(b: Vec<u8>) -> RawRecord {
    RawRecord::try_from(b).unwrap()
}

/// Deposits `count` notes of B (invoices 1000…) of amount 1, so there is a group to hide in, and then
/// two notes of A: 300 and 0.
fn fill(alice: &Wallet) -> [Coin; 2] {
    let bob = Wallet::from_account_seed(&[2; 32]);
    let mut n = 1000;
    for _ in 0..7 {
        let notes: Vec<(u32, u64)> = (0..16).map(|i| (n + i, 1)).collect();
        n += 16;
        assert_ok!(Himemaru::deposit(RuntimeOrigin::signed(B), rec(bob.deposit(&notes))));
    }
    let record = alice.deposit(&[(0, 300), (1, 0)]);
    let Ok(Record::Deposit(notes)) = Record::parse(&record) else { panic!() };
    let first = NextNote::<Test>::get();
    let coins = [0, 1].map(|i| Coin { index: first + i, slot: i, amount: notes[i as usize].amount, opening: notes[i as usize].opening.to_vec() });
    assert_ok!(Himemaru::deposit(RuntimeOrigin::signed(A), rec(record)));
    coins
}

fn spend(alice: &Wallet, coins: &[Coin; 2], to: Target<'_>, amount: u64, change: u32) -> Vec<u8> {
    let (ring, row) = choose_ring(NextNote::<Test>::get(), [coins[0].index, coins[1].index], &[4; 32]).unwrap();
    let ledger = Himemaru::ring(&ring).unwrap();
    alice.spend(&Himemaru::genesis(), &ledger, &ring, row, [&coins[0], &coins[1]], to, amount, change).unwrap()
}

#[test]
fn deposits_move_balance_into_the_reserve() {
    run(|| {
        let alice = Wallet::from_account_seed(&[1; 32]);
        let before = Balances::balance(&A);
        fill(&alice);
        assert_eq!(Balances::balance(&A), before - 300);
        assert_eq!(Hidden::<Test>::get(), 7 * 16 + 300);
        assert_eq!(NextNote::<Test>::get(), 114);
        System::assert_has_event(Event::Deposited { who: A, amount: 300, first: 112, count: 2 }.into());
        // A key is not used twice, and a coin has to match its amount.
        assert_noop!(Himemaru::deposit(RuntimeOrigin::signed(A), rec(alice.deposit(&[(0, 5)]))), Error::<Test>::KeyUsed);
        let mut lying = alice.deposit(&[(2, 5)]);
        let at = 3 + mr_himemaru::KEY + mr_himemaru::COIN;
        lying[at] = 50; // says 50 instead of 5
        assert_noop!(Himemaru::deposit(RuntimeOrigin::signed(A), rec(lying)), Error::<Test>::BadCoin);
        assert_noop!(
            Himemaru::deposit(RuntimeOrigin::signed(C), rec(alice.deposit(&[(3, 5)]))),
            Error::<Test>::InsufficientBalance
        );
    });
}

#[test]
fn a_private_payment_reaches_its_invoice_and_cannot_be_repeated() {
    run(|| {
        let (alice, bob) = (Wallet::from_account_seed(&[1; 32]), Wallet::from_account_seed(&[9; 32]));
        let coins = fill(&alice);
        let invoice = bob.invoice(0, Network::Test);
        let record = spend(&alice, &coins, Target::Invoice(&invoice), 180, 2);
        let hidden = Hidden::<Test>::get();
        assert_ok!(Himemaru::pay(RuntimeOrigin::signed(C), rec(record.clone())));
        assert_eq!(Hidden::<Test>::get(), hidden, "a payment moves no balance");
        assert_eq!(Spent::<Test>::iter().count(), 2);
        // Bob finds his note by the key and opens it.
        let n = NextNote::<Test>::get() - 2;
        let note = Notes::<Test>::get(n).unwrap();
        assert_eq!(&note[..mr_himemaru::KEY], &invoice.key[..]);
        let crate::Delivery::Sealed(sealed) = crate::Deliveries::<Test>::get(n).unwrap() else { panic!() };
        assert_eq!(bob.slot(0).open(&invoice.key, &sealed).unwrap().0, 180);
        // The same payment again: the notes are already spent.
        assert_noop!(Himemaru::pay(RuntimeOrigin::signed(C), rec(record)), Error::<Test>::KeyUsed);
        let again = spend(&alice, &coins, Target::Invoice(&bob.invoice(1, Network::Test)), 180, 3);
        assert_noop!(Himemaru::pay(RuntimeOrigin::signed(C), rec(again)), Error::<Test>::AlreadySpent);
    });
}

#[test]
fn a_withdrawal_pays_the_account_and_keeps_the_change_private() {
    run(|| {
        let alice = Wallet::from_account_seed(&[1; 32]);
        let coins = fill(&alice);
        let to: [u8; 32] = [3; 32];
        assert!(alice.spend(&[0; 32], &[], &[0; RING], 0, [&coins[0], &coins[1]], Target::Account(to), 301, 2).is_err());
        let record = spend(&alice, &coins, Target::Account(to), 250, 2);
        let hidden = Hidden::<Test>::get();
        assert_ok!(Himemaru::withdraw(RuntimeOrigin::signed(A), rec(record)));
        assert_eq!(Balances::balance(&C), 250);
        assert_eq!(Hidden::<Test>::get(), hidden - 250);
        System::assert_has_event(Event::Withdrawn { to: C, amount: 250, change: NextNote::<Test>::get() - 1 }.into());
        // The change (50) is Alice's and only she opens it.
        let n = NextNote::<Test>::get() - 1;
        let crate::Delivery::Sealed(sealed) = crate::Deliveries::<Test>::get(n).unwrap() else { panic!() };
        assert_eq!(alice.slot(2).open(&alice.note_key(2), &sealed).unwrap().0, 50);
    });
}

#[test]
fn tampering_and_pausing_are_rejected() {
    run(|| {
        let alice = Wallet::from_account_seed(&[1; 32]);
        let coins = fill(&alice);
        let invoice = Wallet::from_account_seed(&[9; 32]).invoice(0, Network::Test);
        let record = spend(&alice, &coins, Target::Invoice(&invoice), 18, 2);
        // Changing the destination or the proof: the signatures are no longer valid.
        let mut bad = record.clone();
        bad[2 + 4 * RING + 64 + 10] ^= 1;
        assert!(Himemaru::pay(RuntimeOrigin::signed(C), rec(bad)).is_err());
        // A payment presented as a withdrawal.
        assert_noop!(Himemaru::withdraw(RuntimeOrigin::signed(C), rec(record.clone())), Error::<Test>::BadRecord);
        // Paused, nothing goes in; the pause belongs to root.
        assert_noop!(Himemaru::pause(RuntimeOrigin::signed(A)), sp_runtime::DispatchError::BadOrigin);
        assert_ok!(Himemaru::pause(RuntimeOrigin::root()));
        assert!(Paused::<Test>::get());
        assert_noop!(Himemaru::pay(RuntimeOrigin::signed(C), rec(record.clone())), Error::<Test>::Paused);
        assert_ok!(Himemaru::resume(RuntimeOrigin::root()));
        assert_ok!(Himemaru::pay(RuntimeOrigin::signed(C), rec(record)));
    });
}

#[test]
fn a_fund_pays_a_purse_with_no_account_and_a_refund_comes_back_as_a_note() {
    use mr_support::PrivateFunds;
    run(|| {
        let alice = Wallet::from_account_seed(&[1; 32]);
        let coins = fill(&alice);
        let refund_key = alice.note_key(5);
        let binding = mr_himemaru::purse_binding(false, &[7; 1312], &refund_key, 10);
        let record = spend(&alice, &coins, Target::Purse(binding), 207, 2);
        let hidden = Hidden::<Test>::get();
        // It is only valid for its fingerprint, and a withdrawal does not pass as a funding or the reverse.
        assert_noop!(Himemaru::fund(&record, &[0; 32], &C), Error::<Test>::WrongBinding);
        assert_noop!(Himemaru::withdraw(RuntimeOrigin::signed(A), rec(record.clone())), Error::<Test>::BadRecord);
        let withdrawal = spend(&alice, &coins, Target::Account([3; 32]), 207, 3);
        assert_noop!(Himemaru::fund(&withdrawal, &[3; 32], &C), Error::<Test>::BadRecord);
        // The reserve passes 200 to the purse and 7 of fee to whoever produces.
        assert_eq!(Himemaru::check_fund(&record, &binding).map(|r| r.0), Ok(200));
        assert_eq!(Himemaru::fund(&record, &binding, &C), Ok(200));
        assert_eq!(Balances::balance(&C), 200);
        assert_eq!(Balances::balance(&P), 1_007);
        assert_eq!(Hidden::<Test>::get(), hidden - 207);
        System::assert_has_event(Event::Funded { amount: 200, fee: 7, change: NextNote::<Test>::get() - 1 }.into());
        assert!(Himemaru::fund(&record, &binding, &C).is_err(), "a funding is not repeated");
        let n = NextNote::<Test>::get() - 1;
        let crate::Delivery::Sealed(sealed) = crate::Deliveries::<Test>::get(n).unwrap() else { panic!() };
        let (amount, opening) = alice.slot(2).open(&alice.note_key(2), &sealed).unwrap();
        assert_eq!(amount, 93);

        // The refund key stays set aside: nobody uses it in a deposit.
        assert_ok!(Himemaru::reserve_key(&refund_key));
        assert_noop!(Himemaru::reserve_key(&refund_key), Error::<Test>::KeyUsed);
        assert_noop!(Himemaru::deposit(RuntimeOrigin::signed(A), rec(alice.deposit(&[(5, 1)]))), Error::<Test>::KeyUsed);
        // 80 come back: a new note with that key, the amount in the open and a coin that matches.
        let hidden = Hidden::<Test>::get();
        assert_ok!(Himemaru::refund(&C, &refund_key, 80));
        assert_eq!(Balances::balance(&C), 120);
        assert_eq!(Hidden::<Test>::get(), hidden + 80);
        let n = NextNote::<Test>::get() - 1;
        let note = Notes::<Test>::get(n).unwrap();
        assert_eq!(&note[..mr_himemaru::KEY], &refund_key[..]);
        let crate::Delivery::Open { amount, opening: refund_opening } = crate::Deliveries::<Test>::get(n).unwrap() else { panic!() };
        assert_eq!(amount, 80);
        assert_eq!(mr_matrict::coin_of(80, &refund_opening).unwrap(), note[mr_himemaru::KEY..]);
        System::assert_has_event(Event::Refunded { note: n, amount: 80 }.into());
        let _ = opening;
    });
}
