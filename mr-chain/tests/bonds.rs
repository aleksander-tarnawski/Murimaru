mod common;
use common::*;
use mr_chain::params::UNIT;
use mr_chain::{ChainError, Offence};

const GIB: u64 = 1 << 30;

#[test]
fn bond_minimum_and_ownership() {
    let mut s = chain();
    fund(&mut s, id(1), 1_000);
    assert_eq!(s.register_relay(id(1), id(10), 149 * UNIT), Err(ChainError::BondTooLow));
    assert_eq!(s.register_relay(id(1), id(10), 1_001 * UNIT), Err(ChainError::InsufficientBalance));
    s.register_relay(id(1), id(10), 500 * UNIT).unwrap();
    assert_eq!(s.register_relay(id(1), id(10), 150 * UNIT), Err(ChainError::RelayExists));
    assert_eq!(s.unbond(&id(2), &id(10), UNIT), Err(ChainError::NotOwner));
    assert_eq!(s.unbond(&id(1), &id(10), 400 * UNIT), Err(ChainError::BondTooLow));
    assert_eq!(s.unbond(&id(1), &id(10), 501 * UNIT), Err(ChainError::BadAmount));
    s.check_invariants().unwrap();
}

#[test]
fn unbonding_is_deferred_and_pays_back_exactly() {
    let mut s = chain();
    fund(&mut s, id(1), 1_000);
    s.register_relay(id(1), id(10), 1_000 * UNIT).unwrap();
    s.unbond(&id(1), &id(10), 1_000 * UNIT).unwrap();
    // with no measured capacity there are no rewards to muddy the balance
    for _ in 0..20 {
        close(&mut s, 0);
        assert_eq!(s.ledger().balance(&id(1)), 0);
    }
    close(&mut s, 0);
    assert_eq!(s.ledger().balance(&id(1)), 1_000 * UNIT);
    assert!(s.relays().get(&id(10)).is_none(), "with no funds held it is forgotten");
}

#[test]
fn leaving_does_not_escape_a_slash() {
    let mut s = chain();
    fund(&mut s, id(1), 1_000);
    s.register_relay(id(1), id(10), 1_000 * UNIT).unwrap();
    for _ in 0..3 {
        close(&mut s, 0);
    }
    s.unbond(&id(1), &id(10), 1_000 * UNIT).unwrap(); // epoch 3
    for _ in 0..10 {
        close(&mut s, 0);
    }
    let cut = s.slash(&id(10), Offence::Equivocation, 3).unwrap();
    assert_eq!(cut, 200 * UNIT);
    s.check_invariants().unwrap();
    assert_eq!(s.slash(&id(10), Offence::Equivocation, 3), Err(ChainError::DuplicateOffence));
    // a misbehaviour after the withdrawal does not reach what was already withdrawn
    assert_eq!(s.slash(&id(10), Offence::Equivocation, 4), Ok(0));
    for _ in 0..11 {
        close(&mut s, 0);
    }
    assert_eq!(s.ledger().balance(&id(1)), 800 * UNIT);
}

#[test]
fn offence_window_matches_unbonding() {
    let mut s = chain();
    fund(&mut s, id(1), 1_000);
    s.register_relay(id(1), id(10), 1_000 * UNIT).unwrap();
    assert_eq!(s.slash(&id(10), Offence::Offline, 1), Err(ChainError::OffenceOutOfWindow));
    for _ in 0..21 {
        close(&mut s, 0);
    }
    assert_eq!(s.slash(&id(10), Offence::Offline, 0), Err(ChainError::OffenceOutOfWindow));
    assert_eq!(s.slash(&id(10), Offence::Offline, 1), Ok(10 * UNIT));
}

#[test]
fn slashed_relay_leaves_committee_and_stops_earning_until_released() {
    let mut s = chain();
    for n in 1..=3 {
        fund(&mut s, id(n), 1_000);
        s.register_relay(id(n), id(n + 10), 1_000 * UNIT).unwrap();
    }
    close(&mut s, GIB);
    assert_eq!(s.committee().len(), 3);
    s.slash(&id(11), Offence::Equivocation, 0).unwrap();
    assert_eq!(s.committee().len(), 2);
    let before = s.ledger().balance(&id(1));
    for _ in 0..31 {
        close(&mut s, GIB); // epochs 1 to 31: suspended
    }
    assert_eq!(s.ledger().balance(&id(1)), before);
    close(&mut s, GIB);
    assert!(s.ledger().balance(&id(1)) > before);
    assert_eq!(s.committee().len(), 3);
}

#[test]
fn pending_withdrawals_are_bounded() {
    let mut s = chain();
    fund(&mut s, id(1), 1_000);
    s.register_relay(id(1), id(10), 1_000 * UNIT).unwrap();
    for _ in 0..16 {
        s.unbond(&id(1), &id(10), UNIT).unwrap();
        s.unbond(&id(1), &id(10), UNIT).unwrap(); // same epoch: added to the same withdrawal
        close(&mut s, 0);
    }
    assert_eq!(s.unbond(&id(1), &id(10), UNIT), Err(ChainError::TooManyUnbonding));
}
