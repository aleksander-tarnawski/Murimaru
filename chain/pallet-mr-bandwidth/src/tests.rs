use crate as pallet_mr_bandwidth;
use crate::*;
use frame_support::dispatch::DispatchResult;
use frame_support::traits::{ConstU128, Get, Hooks};
use frame_support::{assert_noop, assert_ok, derive_impl, parameter_types, PalletId};
use mr_chain::credits::{self, voucher_message};
use mr_chain::params::UNIT;
use mr_chain::audit::{self, Reading};
use mr_chain::{emission, EpochInput, Observation, Params, Ppm, State};
use mr_id::RelayIdentity;
use mr_account::ml_dsa44::Key;
use sp_runtime::{traits::IdentityLookup, AccountId32, BuildStorage};

/// Short epochs so all blocks can be gone through.
const EPOCH: u64 = 100;
const ED: u128 = 100;
const CLIENT: AccountId32 = AccountId32::new([0xCC; 32]);
const AUDITOR: AccountId32 = AccountId32::new([0xDD; 32]);
const TREASURY: [u8; 32] = [0xAA; 32];
const LAUNCH: [u8; 32] = [0xBB; 32];

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Balances: pallet_balances,
        MrRelays: pallet_mr_relays,
        MrBandwidth: pallet_mr_bandwidth,
    }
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
        let mut p = Params::mainnet(TREASURY, LAUNCH);
        p.epoch_blocks = EPOCH;
        p.bootstrap_epochs = 6; // to go through bootstrap, transition and steady state
        p.committee_size = 20;
        p.min_committee = MinCommittee::get();
        p
    }
}
parameter_types! {
    pub const RelaysPalletId: PalletId = PalletId(*b"mr/relay");
    pub const BandwidthPalletId: PalletId = PalletId(*b"mr/bandw");
    pub static BlockAuthor: Option<[u8; 32]> = None;
    /// By default, the bootstrap auditors always measure.
    pub static MinCommittee: usize = 1000;
}
impl pallet_mr_relays::Config for Test {
    type Currency = Balances;
    type Params = Protocol;
    type PalletId = RelaysPalletId;
    type SlashOrigin = frame_system::EnsureRoot<AccountId32>;
    type OnRemoved = MrBandwidth;
}
impl Config for Test {
    type BandwidthPalletId = BandwidthPalletId;
    type Author = BlockAuthor;
    type Private = MockReserve;
}

/// Account of the fake private reserve.
const RESERVE: AccountId32 = AccountId32::new([0xEE; 32]);
/// Fee of a funding in the fake reserve.
const FUND_FEE: u128 = 7;

parameter_types! {
    pub static UsedSerials: Vec<[u8; 32]> = Vec::new();
    pub static UsedKeys: Vec<Vec<u8>> = Vec::new();
    pub static Refunds: Vec<(Vec<u8>, u128)> = Vec::new();
}

/// Fake private reserve. A record is `fingerprint ‖ amount (u128) ‖ two serial numbers`; the real thing
/// (MatRiCT+ proofs) is tested in the Himemaru pallet.
pub struct MockReserve;

fn fund_record(binding: [u8; 32], amount: u128, serial: u8) -> FundRecord {
    let mut r = binding.to_vec();
    r.extend_from_slice(&amount.to_le_bytes());
    r.extend_from_slice(&[serial; 32]);
    r.extend_from_slice(&[serial.wrapping_add(128); 32]);
    FundRecord::truncate_from(r)
}

impl mr_support::PrivateFunds<AccountId32> for MockReserve {
    fn fee() -> u128 {
        FUND_FEE
    }
    fn check_fund(record: &[u8], binding: &[u8; 32]) -> Result<(u128, [[u8; 32]; 2]), sp_runtime::DispatchError> {
        let err = sp_runtime::DispatchError::Other;
        if record.len() != 112 || record[..32] != binding[..] {
            return Err(err("fingerprint"));
        }
        let amount = u128::from_le_bytes(record[32..48].try_into().unwrap());
        let serials = [record[48..80].try_into().unwrap(), record[80..112].try_into().unwrap()];
        if serials.iter().any(|s| UsedSerials::get().contains(s)) {
            return Err(err("spent"));
        }
        Ok((amount.checked_sub(FUND_FEE).ok_or(err("fee"))?, serials))
    }
    fn fund(record: &[u8], binding: &[u8; 32], to: &AccountId32) -> Result<u128, sp_runtime::DispatchError> {
        use frame_support::traits::{fungible::Mutate, tokens::Preservation};
        let (net, serials) = Self::check_fund(record, binding)?;
        Balances::transfer(&RESERVE, to, net, Preservation::Preserve)?;
        UsedSerials::mutate(|u| u.extend(serials));
        Ok(net)
    }
    fn fund_weight() -> frame_support::weights::Weight {
        frame_support::weights::Weight::from_parts(1, 1)
    }
    fn key_free(key: &[u8]) -> bool {
        key.len() == mr_himemaru::KEY && !UsedKeys::get().iter().any(|k| k == key)
    }
    fn reserve_key(key: &[u8]) -> DispatchResult {
        if !Self::key_free(key) {
            return Err(sp_runtime::DispatchError::Other("key used"));
        }
        UsedKeys::mutate(|u| u.push(key.to_vec()));
        Ok(())
    }
    fn refund(from: &AccountId32, key: &[u8], amount: u128) -> DispatchResult {
        use frame_support::traits::{fungible::Mutate, tokens::Preservation};
        Balances::transfer(from, &RESERVE, amount, Preservation::Preserve)?;
        Refunds::mutate(|r| r.push((key.to_vec(), amount)));
        Ok(())
    }
}

/// Holder account of relay `n`.
fn owner(n: u8) -> AccountId32 {
    AccountId32::new([n + 1; 32])
}

fn identity(n: u8) -> RelayIdentity {
    RelayIdentity::from_seed(&[n + 1; 32])
}

/// Starts with `relays` relays of growing bond. At the end it checks the deposit.
fn run(relays: u8, f: impl FnOnce(Vec<[u8; 32]>)) {
    let mut t = frame_system::GenesisConfig::<Test>::default().build_storage().unwrap();
    let mut balances =
        vec![(CLIENT, 1_000_000 * UNIT), (RESERVE, 1_000 * UNIT), (MrRelays::pot(), ED), (MrBandwidth::pot(), ED)];
    balances.extend((0..relays).map(|n| (owner(n), 1_000 * UNIT)));
    pallet_balances::GenesisConfig::<Test> { balances, ..Default::default() }
        .assimilate_storage(&mut t)
        .unwrap();
    crate::GenesisConfig::<Test> { auditors: vec![AUDITOR], ..Default::default() }.assimilate_storage(&mut t).unwrap();
    sp_io::TestExternalities::new(t).execute_with(|| {
        BlockAuthor::set(None);
        MinCommittee::set(1000);
        UsedSerials::set(Vec::new());
        UsedKeys::set(Vec::new());
        Refunds::set(Vec::new());
        System::set_block_number(1);
        let genesis: [u8; 32] = System::block_hash(0).into();
        let ids = (0..relays)
            .map(|n| {
                let r = identity(n);
                let proof = r.prove(&genesis, &owner(n).into()).to_vec().try_into().unwrap();
                let bond = bond(n);
                assert_ok!(MrRelays::register(sign(&owner(n)), r.ed25519(), Box::new(*r.ml_dsa()), proof, bond));
                r.relay_id()
            })
            .collect();
        f(ids);
        assert_eq!(MrBandwidth::pot_surplus(), ED);
        assert_eq!(MrRelays::pot_surplus(), ED);
    });
}

fn bond(n: u8) -> u128 {
    (150 + 7 * u128::from(n)) * UNIT
}

fn sign(who: &AccountId32) -> RuntimeOrigin {
    RuntimeOrigin::signed(who.clone())
}

fn key() -> Key {
    Key::from_seed(&[3; 32])
}

fn open(relay: [u8; 32], credits: u64) -> u64 {
    assert_ok!(MrBandwidth::open_channel(sign(&CLIENT), relay, Box::new(*key().public()), credits));
    NextChannel::<Test>::get() - 1
}

type Sig = frame_support::BoundedVec<u8, frame_support::traits::ConstU32<2420>>;

fn bounded(sig: [u8; 2420]) -> Sig {
    Sig::truncate_from(sig.to_vec())
}

fn voucher(key: &Key, channel: u64, total: u64) -> Sig {
    bounded(key.sign(&voucher_message(&System::block_hash(0).into(), channel, total)))
}

fn redeem(channel: u64, total: u64) -> DispatchResult {
    MrBandwidth::redeem(sign(&CLIENT), channel, total, voucher(&key(), channel, total))
}

const FULL: u32 = 1_000_000;
/// Block of the epoch in which readings start to open.
const OPENING: u64 = EPOCH * 4 / 5;

fn report(relay: [u8; 32], kib_per_sec: u32, uptime: u32) -> Report {
    Report { relay, kib_per_sec, uptime }
}

fn seal(auditor: u16, epoch: u64, page: u8, reports: &[Report]) -> [u8; 32] {
    let readings = reports.iter().map(|r| (r.relay, Reading { kib_per_sec: r.kib_per_sec, uptime: r.uptime }));
    audit::commitment(&System::block_hash(0).into(), epoch, auditor, page, &[7; 32], readings)
}

fn commit(who: &AccountId32, auditor: u16, reports: &[Report]) -> DispatchResult {
    let epoch = MrRelays::epoch();
    let pages: Vec<_> = reports.chunks(50).enumerate().map(|(i, r)| seal(auditor, epoch, i as u8, r)).collect();
    MrBandwidth::commit_audit(sign(who), auditor, epoch, pages.try_into().unwrap())
}

fn reveal(who: &AccountId32, auditor: u16, reports: &[Report]) -> DispatchResult {
    for (i, r) in reports.chunks(50).enumerate() {
        let list = r.to_vec().try_into().unwrap();
        MrBandwidth::reveal_audit(sign(who), auditor, MrRelays::epoch(), i as u8, [7; 32], list)?;
    }
    Ok(())
}

/// The bootstrap auditor measures `reports` in the current epoch, which stays in the opening part.
fn audited(reports: &[Report]) {
    assert_ok!(commit(&AUDITOR, 0, reports));
    go_to(MrRelays::epoch() * EPOCH + OPENING);
    assert_ok!(reveal(&AUDITOR, 0, reports));
}

/// Runs blocks up to the given number.
fn go_to(block: u64) {
    while u64::from(System::block_number()) < block {
        MrBandwidth::on_finalize(System::block_number());
        System::set_block_number(System::block_number() + 1);
        MrRelays::on_initialize(System::block_number());
        MrBandwidth::on_initialize(System::block_number());
    }
}

#[test]
fn vouchers_pay_the_relay_and_burn_ten_percent() {
    run(1, |ids| {
        let (issued, start) = (Balances::total_issuance(), Balances::free_balance(owner(0)));
        let ch = open(ids[0], 10_000); // 1 MRMR
        assert_eq!(Balances::free_balance(&CLIENT), 999_999 * UNIT);
        assert_ok!(redeem(ch, 4_000));
        assert_ok!(redeem(ch, 6_000)); // running total: only the difference is paid
        assert_eq!(Balances::free_balance(owner(0)) - start, UNIT * 54 / 100);
        assert_eq!(issued - Balances::total_issuance(), UNIT * 6 / 100);
        assert_eq!(Usages::<Test>::get(0, ids[0]).credits, 6_000);
        for old in [1, 4_000, 6_000] {
            assert_noop!(redeem(ch, old), Error::<Test>::NothingToRedeem);
        }
        assert_noop!(redeem(ch, 10_001), Error::<Test>::NotEnoughCredits);
        assert_ok!(MrBandwidth::top_up(sign(&CLIENT), ch, 2_000));
        assert_ok!(redeem(ch, 12_000));
    });
}

#[test]
fn a_voucher_only_works_with_its_key_channel_and_chain() {
    run(1, |ids| {
        let (a, b) = (open(ids[0], 5_000), open(ids[0], 5_000));
        let who = sign(&owner(0));
        let other = Key::from_seed(&[4; 32]);
        let foreign = bounded(key().sign(&voucher_message(&[0; 32], a, 1_000)));
        for bad in [voucher(&other, a, 1_000), voucher(&key(), b, 1_000), voucher(&key(), a, 999), foreign] {
            assert_noop!(MrBandwidth::redeem(who.clone(), a, 1_000, bad), Error::<Test>::BadVoucher);
        }
    });
}

#[test]
fn client_recovers_unspent_credits_after_the_delay() {
    run(1, |ids| {
        let ch = open(ids[0], 10_000);
        assert_noop!(MrBandwidth::close(sign(&CLIENT), ch), Error::<Test>::CloseNotDue);
        assert_noop!(MrBandwidth::request_close(sign(&owner(0)), ch), Error::<Test>::NotClient);
        assert_ok!(MrBandwidth::request_close(sign(&CLIENT), ch));
        assert_noop!(MrBandwidth::top_up(sign(&CLIENT), ch, 2_000), Error::<Test>::AlreadyClosing);
        go_to(2 * EPOCH - 1);
        assert_noop!(MrBandwidth::close(sign(&CLIENT), ch), Error::<Test>::CloseNotDue);
        assert_ok!(redeem(ch, 4_000)); // the relay can still cash in
        go_to(2 * EPOCH);
        assert_ok!(MrBandwidth::close(sign(&CLIENT), ch));
        assert_eq!(Balances::free_balance(&CLIENT), 1_000_000 * UNIT - UNIT * 4 / 10);
        assert_noop!(redeem(ch, 5_000), Error::<Test>::UnknownChannel);
        // the relay can close at once, and the channel number is not repeated
        let next = open(ids[0], 5_000);
        assert_ne!(next, ch);
        assert_ok!(MrBandwidth::close(sign(&owner(0)), next));
    });
}

#[test]
fn deposits_are_checked() {
    run(1, |ids| {
        let k = || Box::new(*key().public());
        assert_noop!(MrBandwidth::open_channel(sign(&CLIENT), [0; 32], k(), 5_000), Error::<Test>::UnknownRelay);
        assert_noop!(MrBandwidth::open_channel(sign(&CLIENT), ids[0], k(), 1_023), Error::<Test>::TooFewCredits);
        assert_noop!(
            MrBandwidth::open_channel(sign(&CLIENT), ids[0], k(), u64::MAX),
            Error::<Test>::InsufficientBalance
        );
    });
}

fn purse_key() -> Key {
    Key::from_seed(&[8; 32])
}

fn refund_key(n: u8) -> RefundKey {
    RefundKey::truncate_from(vec![n; mr_himemaru::KEY])
}

/// Opens the purse of `purse_key()` with `credits` and returns it.
fn open_purse(credits: u64) -> u64 {
    let price = credits::price(&Protocol::get(), credits).unwrap();
    let binding = mr_himemaru::purse_binding(false, purse_key().public(), &refund_key(1), credits);
    let record = fund_record(binding, price + FUND_FEE, 1);
    assert_ok!(MrBandwidth::open_purse(RuntimeOrigin::none(), Box::new(*purse_key().public()), refund_key(1), credits, record));
    NextPurse::<Test>::get() - 1
}

/// A request signed by the purse.
fn ask(purse: u64, action: PurseAction) -> DispatchResult {
    let nonce = Purses::<Test>::get(purse).map_or(0, |b| b.nonce);
    ask_with(&purse_key(), purse, nonce, action)
}

fn ask_with(key: &Key, purse: u64, nonce: u32, action: PurseAction) -> DispatchResult {
    let message = credits::purse::message(&System::block_hash(0).into(), purse, nonce, &action.bytes());
    MrBandwidth::purse(RuntimeOrigin::none(), purse, nonce, action, bounded(key.sign(&message)))
}

fn opens(credits: u64, relays: &[[u8; 32]]) -> PurseAction {
    let channels: Vec<_> = relays.iter().enumerate().map(|(i, r)| (*r, *Key::from_seed(&[20 + i as u8; 32]).public())).collect();
    PurseAction::Open { credits, channels: channels.try_into().unwrap() }
}

#[test]
fn a_purse_pays_relays_from_himemaru_and_returns_what_is_left() {
    run(2, |ids| {
        let p = Protocol::get();
        let (client, reserve) = (Balances::free_balance(&CLIENT), Balances::free_balance(&RESERVE));
        let purse = open_purse(10_000);
        System::assert_has_event(Event::PurseOpened { purse, credits: 10_000 }.into());
        // The reserve paid the price of the credits; it keeps the fee. No account signed.
        assert_eq!(reserve - Balances::free_balance(&RESERVE), credits::price(&p, 10_000).unwrap());
        assert_eq!(Balances::free_balance(&CLIENT), client);

        // Two channels of 2048: it costs 2 + 2·2 credits, which are burned.
        let issued = Balances::total_issuance();
        assert_ok!(ask(purse, opens(2_048, &ids)));
        assert_eq!(issued - Balances::total_issuance(), credits::price(&p, 6).unwrap());
        let b = Purses::<Test>::get(purse).unwrap();
        assert_eq!((b.credits, b.nonce, b.channels), (10_000 - 4_096 - 6, 1, 2));
        let (a, c) = (NextChannel::<Test>::get() - 2, NextChannel::<Test>::get() - 1);
        assert_eq!(Channels::<Test>::get(a).unwrap().client, Payer::Purse(purse));

        // The relay cashes in with the vouchers of the channel's key, as always.
        let start = Balances::free_balance(owner(0));
        let k = Key::from_seed(&[20; 32]);
        assert_ok!(MrBandwidth::redeem(sign(&owner(0)), a, 1_000, voucher(&k, a, 1_000)));
        assert!(Balances::free_balance(owner(0)) > start);

        // A top-up and a close asked for by the purse; what was not spent goes back to the purse.
        assert_ok!(ask(purse, PurseAction::TopUp { channel: a, credits: 1_024 }));
        assert_ok!(ask(purse, PurseAction::RequestClose { channel: a }));
        assert_ok!(ask(purse, PurseAction::RequestClose { channel: c }));
        assert_noop!(ask(purse, PurseAction::Withdraw), Error::<Test>::PurseBusy);
        go_to(2 * EPOCH);
        assert_ok!(MrBandwidth::close(sign(&CLIENT), a));
        assert_ok!(MrBandwidth::close(sign(&owner(1)), c));
        let b = Purses::<Test>::get(purse).unwrap();
        let left = 10_000 - 1_000 - 4 * ACTION_CREDITS - 2 * CHANNEL_CREDITS;
        assert_eq!((b.credits, b.channels), (left, 0));

        // When the purse closes, what is left goes back to Himemaru in the key set aside.
        assert_ok!(ask(purse, PurseAction::Withdraw));
        let back = credits::price(&p, left - ACTION_CREDITS).unwrap();
        assert_eq!(Refunds::get(), vec![(refund_key(1).to_vec(), back)]);
        System::assert_has_event(Event::PurseClosed { purse, refund: back }.into());
        assert!(Purses::<Test>::get(purse).is_none());
        assert_noop!(ask(purse, PurseAction::Withdraw), Error::<Test>::UnknownPurse);
    });
}

#[test]
fn purse_requests_are_checked() {
    run(1, |ids| {
        let purse = open_purse(4_096);
        // Signature of another key, old or early number.
        let other = Key::from_seed(&[9; 32]);
        assert_noop!(ask_with(&other, purse, 0, opens(1_024, &ids)), Error::<Test>::BadSignature);
        assert_noop!(ask_with(&purse_key(), purse, 1, opens(1_024, &ids)), Error::<Test>::BadNonce);
        assert_ok!(ask(purse, opens(1_024, &ids)));
        assert_noop!(ask_with(&purse_key(), purse, 0, opens(1_024, &ids)), Error::<Test>::BadNonce);
        // Without enough credits, with a relay that does not exist, or few credits per channel.
        assert_noop!(ask(purse, opens(4_096, &ids)), Error::<Test>::PurseShort);
        assert_noop!(ask(purse, opens(1_024, &[[0; 32]])), Error::<Test>::UnknownRelay);
        assert_noop!(ask(purse, opens(1_000, &ids)), Error::<Test>::TooFewCredits);
        // Someone else's channel is not touched.
        let foreign = open(ids[0], 5_000);
        assert_noop!(ask(purse, PurseAction::TopUp { channel: foreign, credits: 1_024 }), Error::<Test>::NotClient);
        assert_noop!(ask(purse, PurseAction::RequestClose { channel: foreign }), Error::<Test>::NotClient);
        // Not even the account can ask to close a channel of the purse.
        let mine = NextChannel::<Test>::get() - 2;
        assert_noop!(MrBandwidth::request_close(sign(&CLIENT), mine), Error::<Test>::NotClient);
        // The pool refuses the same before it reaches a block.
        use frame_support::unsigned::ValidateUnsigned;
        let message = credits::purse::message(&System::block_hash(0).into(), purse, 1, &PurseAction::RequestClose { channel: mine }.bytes());
        let call = |key: &Key| crate::Call::<Test>::purse {
            purse,
            nonce: 1,
            action: PurseAction::RequestClose { channel: mine },
            signature: bounded(key.sign(&message)),
        };
        let source = sp_runtime::transaction_validity::TransactionSource::External;
        assert!(MrBandwidth::validate_unsigned(source, &call(&purse_key())).is_ok());
        assert!(MrBandwidth::validate_unsigned(source, &call(&other)).is_err());
    });
}

#[test]
fn opening_a_purse_is_checked() {
    run(1, |_| {
        let price = credits::price(&Protocol::get(), 2_048).unwrap();
        let key = Box::new(*purse_key().public());
        let binding = mr_himemaru::purse_binding(false, purse_key().public(), &refund_key(1), 2_048);
        // The funding has to pay exactly the credits, and go to that purse.
        let short = fund_record(binding, price + FUND_FEE - 1, 1);
        assert_noop!(MrBandwidth::open_purse(RuntimeOrigin::none(), key.clone(), refund_key(1), 2_048, short), Error::<Test>::WrongFunding);
        let elsewhere = fund_record([0; 32], price + FUND_FEE, 1);
        assert!(MrBandwidth::open_purse(RuntimeOrigin::none(), key.clone(), refund_key(1), 2_048, elsewhere).is_err());
        // Only without an account.
        let record = fund_record(binding, price + FUND_FEE, 1);
        assert!(MrBandwidth::open_purse(sign(&CLIENT), key.clone(), refund_key(1), 2_048, record.clone()).is_err());
        assert_ok!(MrBandwidth::open_purse(RuntimeOrigin::none(), key.clone(), refund_key(1), 2_048, record.clone()));
        // The same funding again, or the same refund key on another purse.
        assert!(MrBandwidth::open_purse(RuntimeOrigin::none(), key.clone(), refund_key(1), 2_048, record).is_err());
        let again = fund_record(binding, price + FUND_FEE, 2);
        assert_noop!(MrBandwidth::open_purse(RuntimeOrigin::none(), key, refund_key(1), 2_048, again), Error::<Test>::BadRefundKey);
        // A top-up carries its own fingerprint.
        let purse = NextPurse::<Test>::get() - 1;
        let top = mr_himemaru::purse_binding(true, purse_key().public(), &refund_key(1), 1_024);
        let price = credits::price(&Protocol::get(), 1_024).unwrap();
        assert!(MrBandwidth::fund_purse(RuntimeOrigin::none(), purse, 1_024, fund_record(binding, price + FUND_FEE, 3)).is_err());
        assert_ok!(MrBandwidth::fund_purse(RuntimeOrigin::none(), purse, 1_024, fund_record(top, price + FUND_FEE, 3)));
        assert_eq!(Purses::<Test>::get(purse).unwrap().credits, 3_072);
    });
}

/// The main test: 60 relays (several pages per phase) for 12 epochs, with traffic, measurements,
/// producers and a suspension. The pallet and the simulator must give **exactly** the same.
#[test]
fn closing_an_epoch_matches_the_simulator() {
    const N: u8 = 60;
    run(N, |ids| {
        let p = Protocol::get();
        let mut sim = State::genesis(Params {
            // in the simulator the initial money comes from the launch account
            launch: mr_chain::params::Vesting { at_genesis: Ppm::ONE, ..p.launch.clone() },
            ..p.clone()
        })
        .unwrap();
        sim.transfer(&LAUNCH, &CLIENT.into(), 1_000_000 * UNIT).unwrap();
        for n in 0..N {
            sim.transfer(&LAUNCH, &owner(n).into(), 1_000 * UNIT).unwrap();
            sim.register_relay(owner(n).into(), ids[n as usize], bond(n)).unwrap();
        }
        let channels: Vec<u64> = ids.iter().map(|id| open(*id, 40_000_000)).collect();
        let mut spent = vec![0u64; N as usize];
        let mut x = 0x5EED_u64;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };

        for epoch in 0..12u64 {
            let mut input = EpochInput::default();
            let mut list = Vec::new();
            for (i, id) in ids.iter().enumerate() {
                if rnd(10) > 0 {
                    let kib = rnd(1 << 30) as u32;
                    let probed_bytes = audit::per_epoch(&p, kib);
                    // with no published address there are no groups: diversity is full
                    let (uptime, diversity) = (900_000 + rnd(100_001) as u32, FULL);
                    list.push(report(*id, kib, uptime));
                    input.observations.push(Observation {
                        relay: *id,
                        probed_bytes,
                        uptime: Ppm::new(uptime),
                        diversity: Ppm::new(diversity),
                    });
                }
                let credits = rnd(3_000_000);
                if credits > 0 {
                    spent[i] += credits;
                    assert_ok!(redeem(channels[i], spent[i]));
                    sim.buy_credits(&CLIENT.into(), credits).unwrap();
                    sim.redeem_credits(id, credits).unwrap();
                }
            }
            assert_ok!(commit(&AUDITOR, 0, &list));
            if epoch == 4 {
                assert_ok!(MrRelays::slash(
                    RuntimeOrigin::root(), ids[7], pallet_mr_relays::Fault::Equivocation, 3
                ));
                sim.slash(&ids[7], mr_chain::Offence::Equivocation, 3).unwrap();
            }
            // the producer of each block left in the epoch, chosen among all
            let mut blocks = std::collections::BTreeMap::new();
            while u64::from(System::block_number()) < (epoch + 1) * EPOCH {
                let author = ids[rnd(u64::from(N)) as usize];
                BlockAuthor::set(Some(author));
                *blocks.entry(author).or_insert(0u64) += 1;
                go_to(u64::from(System::block_number()) + 1);
                if u64::from(System::block_number()) == epoch * EPOCH + OPENING {
                    assert_ok!(reveal(&AUDITOR, 0, &list));
                }
            }
            input.blocks = blocks.into_iter().collect();
            sim.end_epoch(&input, 0).unwrap();

            // lets the close run (blocks without an author, so as not to add to the new epoch)
            BlockAuthor::set(None);
            go_to((epoch + 1) * EPOCH + 12);
            assert_eq!(Closing::<Test>::get(), None, "the close did not finish");
            assert_eq!(NextToClose::<Test>::get(), epoch + 1);
            assert_eq!(Unissued::<Test>::get(), sim.unissued(), "epoch {epoch}");
            assert_eq!(Committee::<Test>::get().to_vec(), sim.committee(), "epoch {epoch}");
            for n in 0..N {
                let id = &ids[n as usize];
                let (s, a) = (Scores::<Test>::get(id), sim.activity(id).score);
                assert_eq!((s.probed, s.paid), (a.probed, a.paid));
                assert_eq!(
                    Balances::free_balance(owner(n)),
                    sim.ledger().balance(&owner(n).into()),
                    "epoch {epoch}, relay {n}"
                );
            }
            assert_eq!(Balances::free_balance(AccountId32::new(TREASURY)), sim.ledger().balance(&TREASURY));
        }
        assert_eq!(Committee::<Test>::get().len(), 20);
        assert!(Votes::<Test>::iter().next().is_none() && Commits::<Test>::iter().next().is_none());
        assert!(Done::<Test>::iter().next().is_none() && Produced::<Test>::iter().next().is_none());
        assert!(Snapshots::<Test>::iter().next().is_none());
    });
}

/// Penalizing or changing the bond during the close does not throw off the split or mint too much.
#[test]
fn changes_during_the_close_never_overpay() {
    run(60, |ids| {
        audited(&ids.iter().map(|id| report(*id, 2_000, FULL)).collect::<Vec<_>>());
        let before = Balances::total_issuance();
        let (cheater, funds) = (ids[30], Balances::free_balance(owner(30)));
        for (step, n) in (0..12u8).enumerate() {
            go_to(EPOCH + 1 + step as u64);
            if step == 3 {
                // suspended with the snapshot already taken and before paying: not paid
                assert!(Snapshots::<Test>::contains_key(cheater));
                let fault = pallet_mr_relays::Fault::Equivocation;
                assert_ok!(MrRelays::slash(RuntimeOrigin::root(), cheater, fault, 0));
            }
            assert_ok!(MrRelays::bond_more(sign(&owner(n)), ids[n as usize], 300 * UNIT));
            let victim = ids[59 - n as usize];
            assert_ok!(MrRelays::slash(RuntimeOrigin::root(), victim, pallet_mr_relays::Fault::Offline, 0));
        }
        assert_eq!(NextToClose::<Test>::get(), 1);
        assert_eq!(Balances::free_balance(owner(30)), funds);
        assert!(Balances::free_balance(owner(31)) > 1_000 * UNIT - bond(31));
        let scheduled = emission::scheduled(&Protocol::get(), 0);
        let vested = emission::vested(&Protocol::get().launch, 1) - emission::vested(&Protocol::get().launch, 0);
        assert!(Balances::total_issuance() <= before + scheduled + vested);
        assert!(Unissued::<Test>::get() < scheduled);
    });
}

/// If the close falls behind, the epochs are closed later in order and none is lost.
#[test]
fn late_epochs_are_closed_in_order() {
    run(3, |ids| {
        audited(&ids.iter().map(|id| report(*id, 2_000, FULL)).collect::<Vec<_>>());
        System::set_block_number(3 * EPOCH as u32);
        assert_noop!(commit(&AUDITOR, 0, &[]), Error::<Test>::WrongTime); // there are epochs not closed
        go_to(3 * EPOCH + 20);
        assert_eq!(NextToClose::<Test>::get(), 3);
        assert_eq!(Committee::<Test>::get().len(), 3);
    });
}

#[test]
fn genesis_mints_only_what_is_vested() {
    run(0, |_| {
        assert_eq!(Balances::free_balance(AccountId32::new(LAUNCH)), 214_000 * UNIT);
        assert_eq!(Balances::free_balance(AccountId32::new(TREASURY)), 0);
    });
}

/// Five relays elected by the bootstrap measurement, which already measure themselves in epoch 1.
fn with_auditors(f: impl FnOnce(Vec<[u8; 32]>, Vec<usize>)) {
    run(6, |ids| {
        MinCommittee::set(5);
        // the last one does not answer: it does not get into the committee
        audited(&ids[..5].iter().map(|id| report(*id, 2_000, FULL)).collect::<Vec<_>>());
        go_to(EPOCH + 1);
        assert_noop!(commit(&AUDITOR, 0, &[]), Error::<Test>::WrongTime); // during the close
        go_to(EPOCH + 10);
        // auditor number -> relay
        let order: Vec<usize> = MrBandwidth::auditor_accounts()
            .iter()
            .map(|(id, _)| ids.iter().position(|x| Some(*x) == *id).unwrap())
            .collect();
        assert_eq!(order.len(), 5);
        assert!(!order.contains(&5));
        f(ids, order);
    });
}

#[test]
fn readings_are_sealed_until_everyone_has_committed() {
    run(2, |ids| {
        let list = [report(ids[0], 5_000, FULL), report([9; 32], 1, 1)];
        assert_noop!(commit(&CLIENT, 0, &list), Error::<Test>::NotAuditor);
        assert_noop!(commit(&AUDITOR, 1, &list), Error::<Test>::NotAuditor);
        assert_noop!(commit(&AUDITOR, 0, &[]), Error::<Test>::NoPages);
        assert_ok!(commit(&AUDITOR, 0, &[report(ids[0], 1, 1)]));
        assert_ok!(commit(&AUDITOR, 0, &list)); // it can be corrected
        assert_noop!(reveal(&AUDITOR, 0, &list), Error::<Test>::WrongTime);
        go_to(OPENING - 1);
        assert_noop!(reveal(&AUDITOR, 0, &list), Error::<Test>::WrongTime);
        go_to(OPENING);
        assert_noop!(commit(&AUDITOR, 0, &list), Error::<Test>::WrongTime);
        assert_noop!(reveal(&AUDITOR, 0, &[report(ids[0], 5_001, FULL)]), Error::<Test>::BadReveal);
        assert_ok!(reveal(&AUDITOR, 0, &list));
        assert_noop!(reveal(&AUDITOR, 0, &list), Error::<Test>::BadReveal);
        assert_eq!(Votes::<Test>::iter().count(), 1, "the relay that does not exist takes no place");
        go_to(EPOCH + 10);
        let m = Measures::<Test>::get(ids[0]).unwrap();
        assert_eq!((m.epoch, m.kib_per_sec, m.uptime, m.diversity), (0, 5_000, FULL, FULL));
        assert_eq!(Measures::<Test>::get(ids[1]).unwrap().uptime, 0, "not named: it was not reached");
        assert_eq!(Committee::<Test>::get().len(), 1);
        // the committee does not reach the minimum: the bootstrap ones carry on
        assert_eq!(MrBandwidth::auditor_accounts(), [(None, Some(AUDITOR))]);
    });
}

#[test]
fn the_committee_measures_and_liars_or_copycats_get_nothing() {
    with_auditors(|ids, order| {
        assert_noop!(commit(&AUDITOR, 0, &[report(ids[0], 1, 1)]), Error::<Test>::NotAuditor);
        // auditor 0 lies: praises itself to the skies, sinks the others, and repeats to vote twice
        let honest: Vec<_> = ids.iter().enumerate().map(|(i, id)| report(*id, 3_000 + i as u32, FULL)).collect();
        let liar = order[0];
        let mut lies: Vec<_> = ids.iter().map(|id| report(*id, 0, 0)).collect();
        lies[liar] = report(ids[liar], u32::MAX, FULL);
        lies.extend(lies.clone());
        let lists = [&lies, &honest, &honest, &honest];
        for (a, list) in lists.iter().enumerate() {
            assert_ok!(commit(&owner(order[a] as u8), a as u16, list));
        }
        // auditor 4 copies auditor 1's commitment instead of measuring
        let copied = Commits::<Test>::get(1, 1).unwrap().pages[0].unwrap();
        let copycat = owner(order[4] as u8);
        assert_ok!(MrBandwidth::commit_audit(sign(&copycat), 4, 1, vec![copied].try_into().unwrap()));
        for i in &order {
            for _ in 0..4 {
                BlockAuthor::set(Some(ids[*i]));
                go_to(u64::from(System::block_number()) + 1);
            }
        }
        BlockAuthor::set(None);
        go_to(EPOCH + OPENING);
        for (a, list) in lists.iter().enumerate() {
            assert_ok!(reveal(&owner(order[a] as u8), a as u16, list));
        }
        assert_noop!(reveal(&copycat, 4, &honest), Error::<Test>::BadReveal);
        assert_eq!(Done::<Test>::get(1).to_vec(), [0, 1, 2, 3]);

        go_to(2 * EPOCH + 10);
        for (i, id) in ids.iter().enumerate() {
            let m = Measures::<Test>::get(id).unwrap();
            assert_eq!((m.epoch, m.kib_per_sec, m.uptime), (1, 3_000 + i as u32, FULL), "relay {i}");
        }
        // all produced four blocks; the one that did not measure is not paid for them
        let gained = |i: usize| {
            let r = Snapshots::<Test>::get(ids[i]);
            assert!(r.is_none());
            Balances::free_balance(owner(i as u8))
        };
        let per_block = {
            let p = Protocol::get();
            let pools = mr_chain::rewards::split(&p, 1, emission::scheduled(&p, 1));
            mr_chain::rewards::for_blocks(&p, &pools, 4)
        };
        // similar bonds: the difference between the copier and another is, almost exactly, that of the blocks
        let (copy, peer) = (order[4], order[3]);
        let extra = (gained(peer) + bond(peer as u8)) as i128 - (gained(copy) + bond(copy as u8)) as i128;
        assert!((extra - per_block as i128).unsigned_abs() < per_block, "{extra} frente a {per_block}");
        assert!(extra > 0);
    });
}

#[test]
fn without_a_majority_scores_stay_as_they_were() {
    with_auditors(|ids, order| {
        let before: Vec<_> = ids.iter().map(|id| (Scores::<Test>::get(id), Measures::<Test>::get(id))).collect();
        let committee = Committee::<Test>::get();
        let zero: Vec<_> = ids.iter().map(|id| report(*id, 0, 0)).collect();
        for a in 0..2 {
            assert_ok!(commit(&owner(order[a] as u8), a as u16, &zero));
        }
        // the third commits but does not open
        assert_ok!(commit(&owner(order[2] as u8), 2, &zero));
        go_to(EPOCH + OPENING);
        for a in 0..2 {
            assert_ok!(reveal(&owner(order[a] as u8), a as u16, &zero));
        }
        go_to(2 * EPOCH + 10);
        let after: Vec<_> = ids.iter().map(|id| (Scores::<Test>::get(id), Measures::<Test>::get(id))).collect();
        assert_eq!(before, after);
        assert_eq!(Committee::<Test>::get(), committee);
        assert_eq!(Auditors::<Test>::get().len(), 5);
        assert!(Votes::<Test>::iter().next().is_none());
    });
}

/// Four relays on the same network are worth as much together as one. Publishing an address on that
/// network without being there does nothing to them.
#[test]
fn relays_in_the_same_network_share_one_weight() {
    run(7, |ids| {
        let ip = |n: usize, a: [u8; 4]| {
            let addr = [&[4][..], &a, &[6, 0x23, 0x8d]].concat().try_into().unwrap();
            let onion = vec![0; pallet_mr_relays::ONION_LEN as usize].try_into().unwrap();
            assert_ok!(MrRelays::announce(sign(&owner(n as u8)), ids[n], addr, 1, onion));
        };
        for n in 0..4 {
            ip(n, [200, 1, 2, n as u8]);
        }
        ip(4, [200, 1, 3, 1]);
        ip(5, [200, 1, 2, 99]); // does not answer
        ip(6, [127, 0, 0, 1]);
        let mut list: Vec<_> = ids.iter().map(|id| report(*id, 2_000, FULL)).collect();
        list[5] = report(ids[5], 0, 0);
        audited(&list);
        go_to(EPOCH + 10);
        let diversity: Vec<_> = ids.iter().map(|id| Measures::<Test>::get(id).unwrap().diversity).collect();
        assert_eq!(diversity, [FULL / 4, FULL / 4, FULL / 4, FULL / 4, FULL, FULL, FULL]);
        assert!(Groups::<Test>::iter().next().is_none());
        let weight = |n: usize| Committee::<Test>::get().iter().find(|c| c.0 == ids[n]).unwrap().1;
        assert!(weight(0) < weight(4) / 2);
    });
}
