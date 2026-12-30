mod common;
use common::*;
use mr_chain::params::UNIT;
use mr_chain::{ChainError, EpochInput, Params, Ppm, State};

const TIB: u64 = 1 << 40;
/// Credits equal to 1 TiB over one hop.
const TIB_CREDITS: u64 = 1 << 20;

/// Network in steady state (no bootstrap), with `n` honest relays and a client with funds.
fn mature(n: u32, edit: impl FnOnce(&mut Params)) -> State {
    let mut p = Params::mainnet(TREASURY, LAUNCH);
    p.bootstrap_epochs = 0;
    p.launch.at_genesis = Ppm::ONE;
    edit(&mut p);
    let mut s = State::genesis(p).unwrap();
    for i in 0..n {
        fund(&mut s, id(i), 150);
        s.register_relay(id(i), id(i + 1000), 150 * UNIT).unwrap();
    }
    fund(&mut s, CLIENT, 600_000);
    s
}
const CLIENT: [u8; 32] = [0xCC; 32];

#[test]
fn bootstrap_pays_probed_capacity_without_receipts() {
    let mut s = chain();
    for i in 0..4 {
        fund(&mut s, id(i), 150);
        s.register_relay(id(i), id(i + 1000), 150 * UNIT).unwrap();
    }
    let r = close(&mut s, TIB);
    assert_eq!((r.to_demand, r.fees), (0, 0));
    // 80 % of the epoch's emission for relays; with no producers reported, that 20 % goes on to the next epoch
    assert!(r.to_bootstrap <= Ppm::percent(80).of(r.scheduled));
    assert!(r.to_bootstrap + 4 >= Ppm::percent(80).of(r.scheduled));
}

/// During bootstrap, self-traffic does not raise what is earned through probes.
#[test]
fn self_traffic_cannot_buy_bootstrap_emission() {
    let run = |self_traffic: bool| {
        let mut s = chain();
        for i in 0..4 {
            fund(&mut s, id(i), 1_150);
            s.register_relay(id(i), id(i + 1000), 150 * UNIT).unwrap();
        }
        let mut bootstrap = 0;
        for _ in 0..10 {
            if self_traffic {
                s.buy_credits(&id(0), TIB_CREDITS / 2).unwrap();
                s.redeem_credits(&id(1000), TIB_CREDITS / 2).unwrap();
            }
            bootstrap += close(&mut s, TIB).to_bootstrap;
        }
        (s.ledger().balance(&id(0)), bootstrap)
    };
    let (honest, with_none) = run(false);
    let (cheater, with_self) = run(true);
    // What is not split goes only to the next epoch's demand: the probes earn the same.
    assert_eq!(with_none, with_self);
    assert!(cheater < honest);
}

/// Central property: paying yourself loses money for any volume, burn level and number of identities,
/// even with a lot of honest traffic burning next to it and counting what is earned by producing blocks.
/// It is compared with the same operator without self-traffic.
#[test]
fn self_traffic_always_loses() {
    let run = |sybils: u32, credits: u64, burn: u32| {
        let mut s = mature(120, |p| {
            p.bandwidth_burn = Ppm::percent(burn);
        });
        let boss = [0xEE; 32];
        fund(&mut s, boss, 200_000);
        for k in 0..sybils {
            s.register_relay(boss, id(k + 5000), 150 * UNIT).unwrap();
        }
        for _ in 0..5 {
            s.buy_credits(&CLIENT, 12 * TIB_CREDITS).unwrap();
            for i in 0..120 {
                s.redeem_credits(&id(i + 1000), TIB_CREDITS / 10).unwrap();
            }
            if credits > 0 {
                s.buy_credits(&boss, credits * u64::from(sybils)).unwrap();
                for k in 0..sybils {
                    s.redeem_credits(&id(k + 5000), credits).unwrap();
                }
            }
            let observations = s.relays().iter().map(|(r, _)| seen(*r, 10 * TIB)).collect();
            let blocks = s.committee().iter().map(|(r, _)| (*r, DAY / 100)).collect();
            let now = (s.epoch() + 1) * DAY;
            s.end_epoch(&EpochInput { observations, blocks }, now).unwrap();
            s.check_invariants().unwrap();
        }
        s.ledger().balance(&boss)
    };
    for sybils in [1, 5, 40] {
        for burn in [1, 10, 50, 100] {
            let idle = run(sybils, 0, burn);
            // from one credit up to 50 times what an honest relay carries
            for credits in [1, 1_000, TIB_CREDITS / 9, 5 * TIB_CREDITS] {
                let cheat = run(sybils, credits, burn);
                assert!(cheat < idle, "{sybils} identities, {credits} credits, burn {burn} %");
            }
        }
    }
}

#[test]
fn demand_emission_never_exceeds_what_was_burned() {
    let mut s = mature(20, |_| {});
    for e in 0..60u64 {
        let per_relay = TIB_CREDITS * (e % 7) / 3;
        if per_relay > 0 {
            s.buy_credits(&CLIENT, per_relay * 20).unwrap();
            for i in 0..20 {
                s.redeem_credits(&id(i + 1000), per_relay).unwrap();
            }
        }
        let r = close(&mut s, 5 * TIB);
        assert!(r.to_demand <= Ppm::percent(90).of(r.fees_burned));
        assert!(r.to_demand <= r.scheduled);
    }
    assert!(s.unissued() > 0);
}

#[test]
fn producers_are_paid_per_block_and_the_rest_stays_in_reserve() {
    let mut s = mature(2, |_| {});
    let input = EpochInput {
        observations: vec![],
        blocks: vec![(id(1000), DAY / 2), (id(1001), DAY / 4)],
    };
    let r = s.end_epoch(&input, DAY).unwrap();
    s.check_invariants().unwrap();
    let pool = Ppm::percent(20).of(r.scheduled);
    assert_eq!(s.ledger().balance(&id(0)), pool / 2);
    assert_eq!(s.ledger().balance(&id(1)), pool / 4);
    assert_eq!(s.unissued(), r.scheduled - pool / 2 - pool / 4);
}

#[test]
fn bad_epoch_input_changes_nothing() {
    let mut s = mature(2, |_| {});
    let before = s.clone();
    for input in [
        EpochInput { observations: vec![seen(id(1000), 1), seen(id(1000), 2)], blocks: vec![] },
        EpochInput { observations: vec![], blocks: vec![(id(1000), 1), (id(1000), 1)] },
        EpochInput { observations: vec![], blocks: vec![(id(1000), DAY + 1)] },
        EpochInput { observations: vec![], blocks: vec![(id(1000), u64::MAX), (id(1001), 1)] },
    ] {
        assert_eq!(s.end_epoch(&input, DAY), Err(ChainError::BadEpochInput));
        assert_eq!(s, before);
    }
}

#[test]
fn credits_cannot_be_redeemed_beyond_those_sold() {
    let mut s = mature(1, |_| {});
    s.buy_credits(&CLIENT, 100).unwrap();
    assert_eq!(s.redeem_credits(&id(1000), 101), Err(ChainError::NotEnoughCredits));
    assert_eq!(s.redeem_credits(&id(9), 1), Err(ChainError::UnknownRelay));
    assert_eq!(s.buy_credits(&CLIENT, u64::MAX), Err(ChainError::BadAmount));
    s.redeem_credits(&id(1000), 100).unwrap();
    assert_eq!(s.redeem_credits(&id(1000), 1), Err(ChainError::NotEnoughCredits));
    s.check_invariants().unwrap();
}

/// 40 eras with all the emission split: the exact cap is reached and not exceeded.
#[test]
fn supply_never_passes_the_cap_over_the_whole_schedule() {
    let mut p = Params::mainnet(TREASURY, LAUNCH);
    p.era_epochs = 10;
    p.bootstrap_epochs = u64::MAX;
    let mut s = State::genesis(p).unwrap();
    fund(&mut s, id(0), 150);
    s.register_relay(id(0), id(1000), 150 * UNIT).unwrap();
    for _ in 0..1500 {
        let blocks = vec![(id(1000), DAY)];
        let now = (s.epoch() + 1) * DAY;
        s.end_epoch(&EpochInput { observations: vec![seen(id(1000), TIB)], blocks }, now).unwrap();
        s.check_invariants().unwrap();
    }
    let max = 21_400_000 * UNIT;
    assert_eq!(s.ledger().minted() + s.unissued(), max);
    // one ppm less per epoch in the bootstrap fraction: what is not split is residual
    assert!(s.ledger().minted() > max - 125 * UNIT, "{}", s.ledger().minted());
}

#[test]
fn incoherent_params_are_rejected() {
    let bad = |edit: fn(&mut Params)| {
        let mut p = Params::mainnet(TREASURY, LAUNCH);
        edit(&mut p);
        assert!(matches!(State::genesis(p), Err(ChainError::BadParams(_))));
    };
    bad(|p| p.max_supply += 1);
    bad(|p| p.reward_per_burn = Ppm::ONE);
    bad(|p| p.bandwidth_burn = Ppm::ZERO);
    bad(|p| p.names.yearly_price.clear());
    bad(|p| p.epoch_blocks = 0);
}

/// Thousands of random calls, many invalid: the accounting always adds up and an error never leaves the
/// state half done.
#[test]
fn random_calls_keep_the_books_balanced() {
    use mr_chain::names::{commitment, Extension, Label};
    use mr_chain::Offence;
    let mut s = chain();
    for i in 0..8 {
        fund(&mut s, id(i), 10_000);
    }
    let mut x = 0x1712_0000_0000_0001u64;
    let mut rnd = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    let (mut ok, mut err) = ([0u32; 14], 0u32);
    let mut now = 0u64;
    for _ in 0..30_000 {
        now += rnd(400);
        let who = id(rnd(8) as u32);
        let relay = id(1000 + rnd(12) as u32);
        let amount = u128::from(rnd(600)) * UNIT + u128::from(rnd(3));
        let label = Label::parse(["ab", "xyz", "home", "example", "mountain"][rnd(5) as usize]).unwrap();
        let ext = if rnd(2) == 0 { Extension::Muri } else { Extension::Maru };
        let both = rnd(2) == 0;
        let before = s.clone();
        let call = rnd(14) as usize;
        let result = match call {
            0 => s.register_relay(who, relay, amount),
            1 => s.bond_more(&who, &relay, amount),
            2 => s.unbond(&who, &relay, amount),
            3 => s.buy_credits(&who, rnd(1 << 20)),
            4 => s.redeem_credits(&relay, rnd(1 << 19)),
            5 => {
                let kind = [Offence::Equivocation, Offence::FalseReceipts, Offence::Offline][rnd(3) as usize];
                s.slash(&relay, kind, rnd(s.epoch() + 2)).map(|_| ())
            }
            6 => {
                s.commit_name(who, commitment(&who, &label, ext, both, &[0; 32]), now);
                Ok(())
            }
            7 => s.register_name(who, label, ext, both, 1 + rnd(3) as u32, &[0; 32], now),
            8 => s.claim_twin(&who, &label, now),
            9 => s.renew_name(&who, &label, rnd(12) as u32, now),
            10 => s.transfer_name(&who, &label, id(rnd(8) as u32), now),
            11 => s.bid_name(who, label, ext, amount, now),
            12 => s.transfer(&who, &id(rnd(8) as u32), amount),
            _ => {
                let observations = s.relays().iter().map(|(r, _)| seen(*r, TIB)).collect();
                let blocks = s.committee().iter().map(|(r, _)| (*r, 700)).collect();
                s.end_epoch(&EpochInput { observations, blocks }, now).map(|_| ())
            }
        };
        match result {
            Ok(()) => ok[call] += 1,
            Err(_) => {
                err += 1;
                assert_eq!(s, before, "call {call} failed but changed the state");
            }
        }
        s.check_invariants().unwrap();
    }
    assert!(err > 1_000 && ok.iter().all(|n| *n > 0), "coverage: {ok:?}, {err} errors");
}
