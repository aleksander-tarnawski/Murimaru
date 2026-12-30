use crate as pallet_mr_finality;
use crate::*;
use frame_support::{assert_noop, assert_ok, derive_impl, parameter_types, BoundedVec};
use mr_block_key::aura::{AuraId, AuraPair};
use sp_core::{Pair, H256};
use sp_runtime::BuildStorage;
use std::cell::RefCell;

frame_support::construct_runtime!(
    pub enum Test { System: frame_system, Finality: pallet_mr_finality }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = frame_system::mocking::MockBlockU32<Test>;
}

thread_local! {
    static PUNISHED: RefCell<Vec<([u8; 32], u32)>> = const { RefCell::new(Vec::new()) };
}

pub struct Offences;
impl OnEquivocation for Offences {
    fn punishable(_: &[u8; 32], _: u32) -> bool {
        true
    }
    fn punish(key: &[u8; 32], set: u32) -> sp_runtime::DispatchResult {
        PUNISHED.with(|p| p.borrow_mut().push((*key, set)));
        Ok(())
    }
}

parameter_types! {
    pub const Interval: u32 = 5;
}
impl Config for Test {
    type Interval = Interval;
    type Offences = Offences;
}

fn pairs() -> Vec<AuraPair> {
    ["Alice", "Bob", "Charlie", "Dave"].iter().map(|n| AuraPair::from_string(&format!("//{n}"), None).unwrap()).collect()
}

fn hash(n: u32, fork: u8) -> H256 {
    H256::repeat_byte(n as u8 ^ fork)
}

/// Moves forward to `to`, with known hashes for each block.
fn go(to: u32) {
    while System::block_number() < to {
        let n = System::block_number() + 1;
        frame_system::BlockHash::<Test>::insert(n - 1, hash(n - 1, 0));
        System::set_block_number(n);
        <Finality as frame_support::traits::Hooks<u32>>::on_initialize(n);
    }
}

fn signed(p: &AuraPair, index: u16, source: Checkpoint<u32, H256>, target: Checkpoint<u32, H256>, set: u32) -> SignedVote<u32, H256> {
    let vote = Vote { set, index, source, target };
    let sig = p.sign(&vote_message(&Finality::genesis(), &vote));
    SignedVote { vote, signature: BoundedVec::truncate_from(AsRef::<[u8]>::as_ref(&sig).to_vec()) }
}

fn run(f: impl FnOnce(Vec<AuraPair>)) {
    let p = pairs();
    let voters: Vec<AuraId> = p.iter().map(|k| k.public()).collect();
    let t = RuntimeGenesisConfig {
        system: Default::default(),
        finality: pallet_mr_finality::GenesisConfig { voters, ..Default::default() },
    }
    .build_storage()
    .unwrap();
    sp_io::TestExternalities::new(t).execute_with(|| f(p));
}

#[test]
fn two_thirds_justify_and_the_next_checkpoint_finalizes() {
    run(|p| {
        go(6);
        assert_eq!(Finality::next_vote(), None, "checkpoint 5 needs two blocks on top");
        go(7);
        let (set, source, target) = Finality::next_vote().unwrap();
        assert_eq!((set, source.number, target.number, target.hash), (0, 0, 5, hash(5, 0)));
        assert_eq!(source.hash, hash(0, 0));
        for i in 0..2 {
            assert_ok!(Finality::vote(RuntimeOrigin::none(), signed(&p[i], i as u16, source, target, 0)));
        }
        assert_eq!(Justified::<Test>::get().number, 0, "two of four are not enough");
        assert_noop!(
            Finality::vote(RuntimeOrigin::none(), signed(&p[1], 1, source, target, 0)),
            Error::<Test>::AlreadyCounted
        );
        assert_ok!(Finality::vote(RuntimeOrigin::none(), signed(&p[2], 2, source, target, 0)));
        assert_eq!(Justified::<Test>::get(), target);
        assert_eq!(Finalized::<Test>::get().number, 0);
        // The fourth vote no longer gets in: the checkpoint is justified.
        assert!(Finality::vote(RuntimeOrigin::none(), signed(&p[3], 3, source, target, 0)).is_err());

        go(12);
        let (_, source, target) = Finality::next_vote().unwrap();
        assert_eq!((source.number, target.number), (5, 10));
        for i in 0..3 {
            assert_ok!(Finality::vote(RuntimeOrigin::none(), signed(&p[i], i as u16, source, target, 0)));
        }
        assert_eq!(Finalized::<Test>::get(), source, "5 becomes final when 10 is justified");
    });
}

#[test]
fn votes_from_another_chain_or_key_are_rejected() {
    run(|p| {
        go(8);
        let (_, source, target) = Finality::next_vote().unwrap();
        let other = Checkpoint { number: 5, hash: hash(5, 1) };
        let bad = |v| Finality::vote(RuntimeOrigin::none(), v);
        assert_noop!(bad(signed(&p[0], 0, source, other, 0)), Error::<Test>::BadVote);
        assert_noop!(bad(signed(&p[0], 0, other, target, 0)), Error::<Test>::BadVote);
        assert_noop!(bad(signed(&p[0], 1, source, target, 0)), Error::<Test>::BadVote);
        assert_noop!(bad(signed(&p[0], 0, source, target, 1)), Error::<Test>::BadVote);
        assert_noop!(bad(signed(&p[0], 9, source, target, 0)), Error::<Test>::BadVote);
        let not_checkpoint = Checkpoint { number: 6, hash: hash(6, 0) };
        assert_noop!(bad(signed(&p[0], 0, source, not_checkpoint, 0)), Error::<Test>::BadVote);
    });
}

#[test]
fn contradictory_votes_are_punished_once() {
    run(|p| {
        go(8);
        let (_, source, target) = Finality::next_vote().unwrap();
        let other = Checkpoint { number: 5, hash: hash(5, 1) };
        let a = signed(&p[1], 1, source, target, 0);
        let b = signed(&p[1], 1, source, other, 0);
        let bob = p[1].public();
        // With someone else's key, or two votes that do not contradict, there is no punishment.
        assert!(Finality::report_equivocation(RuntimeOrigin::none(), p[0].public(), a.clone(), b.clone()).is_err());
        assert!(Finality::report_equivocation(RuntimeOrigin::none(), bob.clone(), a.clone(), a.clone()).is_err());
        assert_ok!(Finality::report_equivocation(RuntimeOrigin::none(), bob.clone(), a.clone(), b.clone()));
        assert_eq!(PUNISHED.with(|x| x.borrow().clone()), vec![(key_hash(&bob), 0)]);
        assert_noop!(Finality::report_equivocation(RuntimeOrigin::none(), bob.clone(), a, b), Error::<Test>::Stale);
        // A vote that surrounds another is punished too.
        let s1 = Checkpoint { number: 0, hash: hash(0, 0) };
        let wide = signed(&p[2], 2, s1, Checkpoint { number: 20, hash: hash(20, 0) }, 0);
        let inner = signed(&p[2], 2, Checkpoint { number: 5, hash: hash(5, 0) }, Checkpoint { number: 10, hash: hash(10, 0) }, 0);
        assert_ok!(Finality::report_equivocation(RuntimeOrigin::none(), p[2].public(), wide, inner));
    });
}
