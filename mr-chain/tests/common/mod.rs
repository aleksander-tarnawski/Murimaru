#![allow(dead_code)]
use mr_chain::params::UNIT;
use mr_chain::{EpochInput, Observation, Params, Ppm, State};

pub const TREASURY: [u8; 32] = [0xAA; 32];
pub const LAUNCH: [u8; 32] = [0xBB; 32];
pub const DAY: u64 = 14_400;

pub fn id(n: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[..4].copy_from_slice(&n.to_be_bytes());
    a
}

pub fn chain() -> State {
    State::genesis(Params::mainnet(TREASURY, LAUNCH)).unwrap()
}

/// Gives `mrmr` MRMR to `who` from the launch account.
pub fn fund(s: &mut State, who: [u8; 32], mrmr: u128) {
    s.transfer(&LAUNCH, &who, mrmr * UNIT).unwrap();
}

pub fn seen(relay: [u8; 32], probed_bytes: u64) -> Observation {
    Observation { relay, probed_bytes, uptime: Ppm::ONE, diversity: Ppm::ONE }
}

/// Closes an epoch with the same measured capacity for all relays.
pub fn close(s: &mut State, probed: u64) -> mr_chain::state::EpochReport {
    let observations = s.relays().iter().map(|(id, _)| seen(*id, probed)).collect();
    let now = (s.epoch() + 1) * DAY;
    let r = s.end_epoch(&EpochInput { observations, blocks: vec![] }, now).unwrap();
    s.check_invariants().unwrap();
    r
}
