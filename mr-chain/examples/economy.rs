//! Economic simulator: runs the real chain logic for years.
//!
//!     cargo run --release -p mr-chain --example economy
//!
//! 150 equal, active relays. Demand (daily fees paid by clients) grows linearly to its maximum in 4
//! years. Fees are funded separately to measure only the emission and burn policy: the result says what
//! the protocol does, not whether there will be demand.

use mr_chain::params::{Vesting, UNIT};
use mr_chain::{EpochInput, Observation, Params, Ppm, State};

const RELAYS: u32 = 150;
const CLIENT: [u8; 32] = [0xCC; 32];

fn id(n: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[..4].copy_from_slice(&n.to_be_bytes());
    a
}

fn m(x: u128) -> f64 {
    x as f64 / UNIT as f64
}

struct Outcome {
    minted: f64,
    burned: f64,
    relay_income_per_fee: f64,
}

/// `extra` is a fictitious allocation that gives funds to clients and relays; it is subtracted when measuring.
fn run(epochs: u64, peak_fees: f64, edit: impl Fn(&mut Params)) -> Outcome {
    let mut p = Params::mainnet([0xAA; 32], [0xBB; 32]);
    let extra = 4_000_000_000 * UNIT;
    p.max_supply += extra;
    p.launch = Vesting { beneficiary: CLIENT, total: p.launch.total + extra, at_genesis: Ppm::ONE, cliff: 0, duration: 1 };
    edit(&mut p);
    let price = p.credit_price;
    let window = 365; // last year
    let mut s = State::genesis(p).unwrap();
    for i in 0..RELAYS {
        s.transfer(&CLIENT, &id(i), 150 * UNIT).unwrap();
        s.register_relay(id(i), id(i + 1000), 150 * UNIT).unwrap();
    }
    let (mut minted, mut burned, mut fees, mut income) = (0u128, 0u128, 0u128, 0u128);
    for e in 0..epochs {
        let today = peak_fees * (e as f64 / 1461.0).min(1.0);
        let each = (today * UNIT as f64 / price as f64 / f64::from(RELAYS)) as u64;
        if each > 0 {
            s.buy_credits(&CLIENT, each * u64::from(RELAYS)).unwrap();
            for i in 0..RELAYS {
                s.redeem_credits(&id(i + 1000), each).unwrap();
            }
        }
        let observations = (0..RELAYS)
            .map(|i| Observation { relay: id(i + 1000), probed_bytes: 1 << 50, uptime: Ppm::ONE, diversity: Ppm::ONE })
            .collect();
        let blocks = s.committee().iter().map(|(r, _)| (*r, 14_400 / s.committee().len() as u64)).collect();
        let r = s.end_epoch(&EpochInput { observations, blocks }, (e + 1) * 14_400).unwrap();
        minted += r.to_producers + r.to_bootstrap + r.to_demand;
        burned += r.fees_burned;
        if e + window >= epochs {
            fees += r.fees;
            income += r.fees - r.fees_burned + r.to_bootstrap + r.to_demand;
        }
    }
    s.check_invariants().unwrap();
    Outcome {
        minted: m(minted),
        burned: m(burned),
        relay_income_per_fee: m(income) / m(fees),
    }
}

fn main() {
    let ten_years = 3652;
    println!("1) 10 years by maximum demand (fees/day), bootstrap of 730 epochs");
    println!("{:>12} {:>12} {:>12} {:>14}", "fees/day", "minted", "burned", "income/fee");
    for fees in [100.0, 1_000.0, 3_000.0, 10_000.0, 30_000.0] {
        let o = run(ten_years, fees, |_| {});
        println!("{fees:>12} {:>12.0} {:>12.0} {:>14.3}", o.minted, o.burned, o.relay_income_per_fee);
    }
    println!("\n2) Length of the bootstrap, 1,000 fees/day (minted in 10 years)");
    for epochs in [365, 730, 1461, 2922] {
        let o = run(ten_years, 1_000.0, |p| p.bootstrap_epochs = epochs);
        println!("{epochs:>12} {:>12.0}", o.minted);
    }
}
