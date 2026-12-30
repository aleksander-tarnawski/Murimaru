mod common;
use common::*;
use mr_addr::{Address, Scheme};
use mr_chain::names::{commitment, NameStore};
use mr_chain::params::UNIT;
use mr_chain::{ChainError, Extension::*, Label, State};

const YEAR: u64 = 365 * DAY;
const A: u32 = 1;
const B: u32 = 2;

fn label(s: &str) -> Label {
    Label::parse(s).unwrap()
}

fn setup() -> State {
    let mut s = chain();
    fund(&mut s, id(A), 10_000);
    fund(&mut s, id(B), 10_000);
    s
}

fn service(n: u8) -> Address {
    Address::from_public_key(Scheme::MlDsa44, &[n; 1312]).unwrap()
}

/// Commitment and registration 10 blocks after `now`.
fn register(s: &mut State, who: u32, name: &str, both: bool, now: u64) -> Result<(), ChainError> {
    s.commit_name(id(who), commitment(&id(who), &label(name), Muri, both, &[5; 32]), now);
    s.register_name(id(who), label(name), Muri, both, 1, &[5; 32], now + 10)
}

#[test]
fn a_label_is_unique_across_both_extensions() {
    let mut s = setup();
    register(&mut s, A, "example", false, 0).unwrap();
    s.commit_name(id(B), commitment(&id(B), &label("example"), Maru, false, &[5; 32]), 0);
    let r = s.register_name(id(B), label("example"), Maru, false, 1, &[5; 32], 10);
    assert_eq!(r, Err(ChainError::NameTaken));
    assert_eq!(s.claim_twin(&id(B), &label("example"), 20), Err(ChainError::NotOwner));
}

#[test]
fn unclaimed_twin_does_not_resolve_until_claimed() {
    let mut s = setup();
    let l = label("example");
    register(&mut s, A, "example", false, 0).unwrap();
    s.set_target(&id(A), &l, Muri, Some(service(1)), 20).unwrap();
    assert_eq!(s.set_target(&id(A), &l, Maru, Some(service(2)), 20), Err(ChainError::BadExtension));
    assert_eq!(s.names().resolve(&l, Muri, 20), Some(service(1)));
    assert_eq!(s.names().resolve(&l, Maru, 20), None);
    s.claim_twin(&id(A), &l, 30).unwrap();
    assert_eq!(s.claim_twin(&id(A), &l, 30), Err(ChainError::BadExtension));
    s.set_target(&id(A), &l, Maru, Some(service(2)), 30).unwrap();
    assert_eq!(s.names().resolve(&l, Maru, 30), Some(service(2)));
    s.check_invariants().unwrap();
}

#[test]
fn price_is_split_between_burn_and_treasury() {
    let mut s = setup();
    register(&mut s, A, "home", true, 0).unwrap(); // 4 letters: 50 MRMR + 50 % for the twin
    assert_eq!(s.ledger().balance(&id(A)), 10_000 * UNIT - 75 * UNIT);
    assert_eq!(s.ledger().burned(), 37 * UNIT + UNIT / 2);
    assert_eq!(s.ledger().balance(&TREASURY), 37 * UNIT + UNIT / 2);
}

#[test]
fn twin_claimed_late_pays_only_the_remaining_time() {
    let mut s = setup();
    register(&mut s, A, "home", false, 0).unwrap();
    let before = s.ledger().balance(&id(A));
    s.claim_twin(&id(A), &label("home"), 10 + YEAR / 2).unwrap();
    assert_eq!(before - s.ledger().balance(&id(A)), 12 * UNIT + UNIT / 2); // half of 25
}

#[test]
fn commit_reveal_blocks_front_running() {
    let mut s = setup();
    let l = label("example");
    let c = commitment(&id(A), &l, Muri, false, &[5; 32]);
    s.commit_name(id(A), c, 100);
    // B copies the commitment, but it is tied to A's account
    s.commit_name(id(B), c, 100);
    let try_as = |s: &mut State, who, now| s.register_name(id(who), l.clone(), Muri, false, 1, &[5; 32], now);
    assert_eq!(try_as(&mut s, B, 110), Err(ChainError::BadCommitment));
    // with the name just seen, a new commitment is not valid yet
    s.commit_name(id(B), commitment(&id(B), &l, Muri, false, &[5; 32]), 109);
    assert_eq!(try_as(&mut s, B, 110), Err(ChainError::BadCommitment));
    assert_eq!(try_as(&mut s, A, 109), Err(ChainError::BadCommitment));
    assert_eq!(try_as(&mut s, A, 101 + DAY), Err(ChainError::BadCommitment));
    try_as(&mut s, A, 110).unwrap();
}

#[test]
fn expiry_grace_and_release() {
    let mut s = setup();
    let l = label("example");
    register(&mut s, A, "example", true, 0).unwrap();
    s.set_target(&id(A), &l, Muri, Some(service(1)), 10).unwrap();
    let end = 10 + YEAR;
    assert!(s.names().resolve(&l, Muri, end - 1).is_some());
    assert_eq!(s.names().resolve(&l, Muri, end), None);
    // in grace: only renewing, and only the holder
    assert_eq!(s.transfer_name(&id(A), &l, id(B), end), Err(ChainError::NameExpired));
    assert_eq!(s.renew_name(&id(B), &l, 1, end), Err(ChainError::NotOwner));
    assert_eq!(register(&mut s, B, "example", false, end), Err(ChainError::NameTaken));
    let mut renewed = s.clone();
    renewed.renew_name(&id(A), &l, 1, end + 29 * DAY).unwrap();
    assert_eq!(renewed.names().get(&l).unwrap().expires, end + YEAR);
    // after the grace period it is free, twin included
    let free = end + 30 * DAY;
    assert_eq!(s.renew_name(&id(A), &l, 1, free), Err(ChainError::UnknownName));
    register(&mut s, B, "example", false, free).unwrap();
    let r = s.names().get(&l).unwrap();
    assert_eq!((r.owner, r.twin_claimed, r.muri), (id(B), false, None));
}

#[test]
fn transfer_moves_both_extensions() {
    let mut s = setup();
    let l = label("example");
    register(&mut s, A, "example", true, 0).unwrap();
    s.transfer_name(&id(A), &l, id(B), 20).unwrap();
    assert_eq!(s.set_target(&id(A), &l, Maru, None, 20), Err(ChainError::NotOwner));
    s.set_target(&id(B), &l, Maru, Some(service(3)), 20).unwrap();
}

#[test]
fn prepaid_time_is_bounded() {
    let mut s = setup();
    let l = label("example");
    register(&mut s, A, "example", false, 0).unwrap();
    s.renew_name(&id(A), &l, 8, 10).unwrap();
    assert_eq!(s.renew_name(&id(A), &l, 2, 10), Err(ChainError::BadPeriod));
    s.renew_name(&id(A), &l, 1, 10).unwrap();
}

#[test]
fn short_names_go_to_an_ascending_auction() {
    let mut s = setup();
    let l = label("abc");
    assert_eq!(register(&mut s, A, "abc", false, 0), Err(ChainError::AuctionOnly));
    assert_eq!(s.bid_name(id(A), label("longer"), Muri, UNIT, 0), Err(ChainError::NotAuctionable));
    assert_eq!(s.bid_name(id(A), l.clone(), Muri, 99 * UNIT, 0), Err(ChainError::BidTooLow));
    s.bid_name(id(A), l.clone(), Muri, 100 * UNIT, 0).unwrap();
    assert_eq!(s.bid_name(id(B), l.clone(), Maru, 100 * UNIT + 1, 5), Err(ChainError::BidTooLow));
    // late bid: the close is extended and the outbid bid is returned
    let end = 7 * DAY;
    s.bid_name(id(B), l.clone(), Maru, 200 * UNIT, end - 1).unwrap();
    assert_eq!(s.ledger().balance(&id(A)), 10_000 * UNIT);
    assert_eq!(s.names().auction(&l).unwrap().ends, end + 99);
    s.check_invariants().unwrap();
    assert_eq!(s.settle_auction(&l, end + 98), Err(ChainError::AuctionNotEnded));
    assert_eq!(s.bid_name(id(A), l.clone(), Muri, 500 * UNIT, end + 99), Err(ChainError::AuctionEnded));
    s.settle_auction(&l, end + 99).unwrap();
    s.check_invariants().unwrap();
    let r = s.names().get(&l).unwrap();
    assert_eq!((r.owner, r.primary, r.expires), (id(B), Maru, end + 99 + YEAR));
    assert_eq!(s.bid_name(id(A), l, Muri, 500 * UNIT, end + 200), Err(ChainError::NameTaken));
}

#[test]
fn epoch_close_sweeps_auctions_and_expired_names() {
    let mut s = setup();
    s.bid_name(id(A), label("abc"), Muri, 100 * UNIT, 0).unwrap();
    register(&mut s, A, "example", false, 0).unwrap();
    s.end_epoch(&Default::default(), 7 * DAY).unwrap();
    assert_eq!(s.names().get(&label("abc")).unwrap().owner, id(A));
    s.end_epoch(&Default::default(), 2 * YEAR).unwrap();
    assert!(s.names().get(&label("example")).is_none());
    s.check_invariants().unwrap();
}
