//! Deterministic integer arithmetic. Consensus cannot have floating point.

/// Fraction in parts per million, always in `0..=1_000_000`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ppm(u32);

impl Ppm {
    /// 0 %.
    pub const ZERO: Ppm = Ppm(0);
    /// 100 %.
    pub const ONE: Ppm = Ppm(1_000_000);

    /// Fraction from parts per million; saturates at 100 %.
    pub const fn new(ppm: u32) -> Ppm {
        if ppm > 1_000_000 { Ppm::ONE } else { Ppm(ppm) }
    }

    /// Fraction from an integer percentage; saturates at 100 %.
    pub const fn percent(p: u32) -> Ppm {
        if p > 100 { Ppm::ONE } else { Ppm(p * 10_000) }
    }

    /// `num / den` rounded down and saturated at 100 % (100 % if `den` is 0).
    pub fn ratio(num: u128, den: u128) -> Ppm {
        if num >= den {
            return Ppm::ONE;
        }
        match num.checked_mul(1_000_000) {
            Some(n) => Ppm((n / den) as u32),
            None => Ppm((num / (den / 1_000_000)).min(1_000_000) as u32),
        }
    }

    /// Value in parts per million.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// `1 − self`.
    pub const fn complement(self) -> Ppm {
        Ppm(1_000_000 - self.0)
    }

    /// `⌊x · self⌋`, with no overflow for any `x`.
    pub const fn of(self, x: u128) -> u128 {
        let p = self.0 as u128;
        x / 1_000_000 * p + x % 1_000_000 * p / 1_000_000
    }

    /// Same as [`Ppm::of`] for `u64`.
    pub const fn of64(self, x: u64) -> u64 {
        self.of(x as u128) as u64
    }
}

/// `⌊total · part / whole⌋`: the share of `total` that corresponds to `part`. Zero if `whole` is 0.
/// `total` always fits in 64 bits (`Params::validate` guarantees it), so it does not overflow.
pub fn share(total: u128, part: u64, whole: u128) -> u128 {
    if whole == 0 {
        return 0;
    }
    total.saturating_mul(u128::from(part)) / whole
}

type U320 = [u64; 5];

fn mul5(factors: [u64; 5]) -> U320 {
    let mut acc: U320 = [1, 0, 0, 0, 0];
    for f in factors {
        let mut carry = 0u128;
        for limb in acc.iter_mut() {
            let t = u128::from(*limb) * u128::from(f) + carry;
            *limb = t as u64;
            carry = t >> 64;
        }
    }
    acc
}

/// Election and split weight: `W = S^0.4 × B^0.6`, exact and rounded down.
///
/// Since 0.4 = 2/5 and 0.6 = 3/5, `W = ⌊(S²·B³)^(1/5)⌋`: the product fits in 320 bits and the fifth root
/// is found by bisection over the 64 bits of the result. No floating point and no approximations.
pub fn weight(stake: u64, bandwidth: u64) -> u64 {
    let target = mul5([stake, stake, bandwidth, bandwidth, bandwidth]);
    let mut w = 0u64;
    for bit in (0..64).rev() {
        let candidate = w | (1 << bit);
        if mul5([candidate; 5]).iter().rev().le(target.iter().rev()) {
            w = candidate;
        }
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weight_extremes_are_exact() {
        assert_eq!(weight(0, 5), 0);
        assert_eq!(weight(5, 0), 0);
        assert_eq!(weight(1, 1), 1);
        assert_eq!(weight(u64::MAX, u64::MAX), u64::MAX);
        // 32^0,4 = 4 y 32^0,6 = 8
        assert_eq!(weight(32, 1), 4);
        assert_eq!(weight(1, 32), 8);
        assert_eq!(weight(31, 1), 3);
    }

    /// Vectors from `reference/chain_ref.py`.
    #[test]
    fn weight_matches_reference() {
        for (s, b, w) in include!("../tests/vectors_weight.in") {
            assert_eq!(weight(s, b), w, "S={s} B={b}");
        }
    }

    #[test]
    fn ppm_never_overflows_and_saturates() {
        assert_eq!(Ppm::ONE.of(u128::MAX), u128::MAX);
        assert_eq!(Ppm::percent(50).of(3), 1);
        assert_eq!(Ppm::ratio(5, 0), Ppm::ONE);
        assert_eq!(Ppm::ratio(1, 4).get(), 250_000);
        assert_eq!(Ppm::ratio(u128::MAX / 4, u128::MAX).get(), 250_000);
        assert_eq!(Ppm::new(2_000_000), Ppm::ONE);
    }
}
