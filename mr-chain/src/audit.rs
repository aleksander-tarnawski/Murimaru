//! Bandwidth audit: what each auditor declares and how their readings are joined.
//!
//! The auditors are the committee's relays. Each epoch they measure all the others with real traffic and
//! vote **in sealed envelopes**: first a commitment and, once no more are accepted, the readings. So
//! nobody copies another's instead of measuring. For each relay the **median** counts: moving it beyond
//! what some honest auditor saw takes more than half of the votes.

use alloc::vec::Vec;

use crate::math::Ppm;
use crate::params::{Params, BLOCK_SECS};
use crate::{Block, Epoch, RelayId};

/// What an auditor saw of a relay during an epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    /// Speed at which it carried traffic adding both directions, in KiB/s.
    pub kib_per_sec: u32,
    /// Fraction of the attempts in which it answered, in parts per million.
    pub uptime: u32,
}

/// Block of the epoch at which commitments stop being accepted and start being opened: at 80 %.
pub fn commit_blocks(p: &Params) -> Block {
    p.epoch_blocks * 4 / 5
}

/// Bytes a relay would carry in an epoch at that speed.
pub fn per_epoch(p: &Params, kib_per_sec: u32) -> u64 {
    u64::from(kib_per_sec) * 1024 * p.epoch_blocks * BLOCK_SECS
}

/// Commitment of a page of readings. It includes the auditor: copying someone else's is useless.
pub fn commitment(
    genesis: &[u8; 32],
    epoch: Epoch,
    auditor: u16,
    page: u8,
    salt: &[u8; 32],
    readings: impl Iterator<Item = (RelayId, Reading)>,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"murimaru-audit-v1");
    h.update(genesis);
    h.update(&epoch.to_be_bytes());
    h.update(&auditor.to_be_bytes());
    h.update(&[page]);
    h.update(salt);
    for (relay, r) in readings {
        h.update(&relay);
        h.update(&r.kib_per_sec.to_be_bytes());
        h.update(&r.uptime.to_be_bytes());
    }
    *h.finalize().as_bytes()
}

/// Are the auditors that finished enough? More than half are needed.
pub fn quorum(done: usize, auditors: usize) -> bool {
    2 * done > auditors
}

/// Median of each quantity among `voters` auditors. Whoever did not name the relay could not reach it:
/// that counts as zero. With an even number the lower of the two middle ones is taken.
pub fn median(readings: &[Reading], voters: usize) -> Reading {
    let of = |f: fn(&Reading) -> u32| {
        let mut v: Vec<u32> = readings.iter().map(f).collect();
        v.resize(voters.max(v.len()), 0);
        v.sort_unstable();
        v.get(v.len().saturating_sub(1) / 2).copied().unwrap_or(0)
    };
    Reading { kib_per_sec: of(|r| r.kib_per_sec), uptime: of(|r| r.uptime).min(Ppm::ONE.get()) }
}

/// Network group of an address (binary multiaddr).
pub type Group = [u8; 7];

/// Relays in the same group probably share a machine or an operator: the /24 in IPv4 and the /32 in
/// IPv6. Whatever does not start with an IP all goes to one group, because a domain name can hide the
/// address. `None` = not grouped: only the machine's own address, which on a real network nobody reaches
/// and so does not score.
pub fn group_of(addr: &[u8]) -> Option<Group> {
    const IP4: u8 = 4;
    const IP6: u8 = 41;
    let v4 = |a: &[u8]| (a[0] != 127).then(|| [IP4, a[0], a[1], a[2], 0, 0, 0]);
    match addr {
        [IP4, a @ ..] if a.len() >= 4 => v4(a),
        [IP6, a @ ..] if a.len() >= 16 => {
            if a[..10] == [0; 10] && a[10..12] == [0xff; 2] {
                return v4(&a[12..16]);
            }
            let loopback = a[..15] == [0; 15] && a[15] == 1;
            (!loopback).then(|| [IP6, a[0], a[1], a[2], a[3], 0, 0])
        }
        _ => Some([0; 7]),
    }
}

/// Diversity factor of a relay whose group has `members` reachable: together they count as one, so
/// filling a network with identities adds no bandwidth.
pub fn diversity(members: u32) -> Ppm {
    Ppm::new(Ppm::ONE.get() / members.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(kib_per_sec: u32, uptime: u32) -> Reading {
        Reading { kib_per_sec, uptime }
    }

    #[test]
    fn a_minority_cannot_move_the_median_past_an_honest_reading() {
        let honest = [r(900, 1_000_000), r(1_000, 990_000), r(1_100, 1_000_000)];
        for liar in [r(0, 0), r(u32::MAX, u32::MAX)] {
            let mut votes = honest.to_vec();
            votes.extend([liar; 2]);
            let m = median(&votes, 5);
            assert!((900..=1_100).contains(&m.kib_per_sec), "{m:?}");
            assert!((990_000..=1_000_000).contains(&m.uptime), "{m:?}");
        }
    }

    #[test]
    fn missing_votes_count_as_unreachable() {
        assert_eq!(median(&[r(500, 1_000_000); 2], 5), r(0, 0));
        assert_eq!(median(&[r(500, 1_000_000); 3], 5), r(500, 1_000_000));
        assert_eq!(median(&[r(500, 9), r(700, 7)], 2), r(500, 7)); // even: the lower
        assert_eq!(median(&[], 0), r(0, 0));
        assert!(quorum(1, 1) && quorum(3, 5) && !quorum(2, 4) && !quorum(0, 0));
    }

    #[test]
    fn the_commitment_binds_everything() {
        let base = |e, a, p, s: u8, k| {
            commitment(&[1; 32], e, a, p, &[s; 32], [([7; 32], r(k, 5))].into_iter())
        };
        let c = base(1, 2, 3, 4, 5);
        for other in [base(2, 2, 3, 4, 5), base(1, 3, 3, 4, 5), base(1, 2, 4, 4, 5), base(1, 2, 3, 5, 5), base(1, 2, 3, 4, 6)]
        {
            assert_ne!(c, other);
        }
        assert_ne!(c, commitment(&[2; 32], 1, 2, 3, &[4; 32], [([7; 32], r(5, 5))].into_iter()));
    }

    #[test]
    fn addresses_are_grouped_by_network() {
        let ip4 = |a: [u8; 4]| [&[4][..], &a, &[6, 0x23, 0x8d]].concat();
        let ip6 = |s: &str| [&[41][..], &s.parse::<std::net::Ipv6Addr>().unwrap().octets(), &[6, 0, 1]].concat();
        assert_eq!(group_of(&ip4([200, 1, 2, 3])), group_of(&ip4([200, 1, 2, 250])));
        assert_ne!(group_of(&ip4([200, 1, 2, 3])), group_of(&ip4([200, 1, 3, 3])));
        assert_eq!(group_of(&ip6("::ffff:200.1.2.9")), group_of(&ip4([200, 1, 2, 3])));
        assert_eq!(group_of(&ip6("2001:db8:1::1")), group_of(&ip6("2001:db8:2::1")));
        assert_ne!(group_of(&ip6("2001:db8::1")), group_of(&ip6("2001:db9::1")));
        assert_eq!((group_of(&ip4([127, 0, 0, 1])), group_of(&ip6("::1"))), (None, None));
        let dns = group_of(&[54, 3, b'a', b'.', b'b']);
        assert!(dns.is_some() && dns == group_of(&[]) && dns == group_of(&[4, 1]));
        assert_eq!((diversity(0), diversity(1), diversity(4)), (Ppm::ONE, Ppm::ONE, Ppm::percent(25)));
    }
}
