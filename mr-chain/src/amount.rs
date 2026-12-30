//! Amounts of money for people.
//!
//! The chain always counts in **vals** (*valenaru*), the smallest unit: 1 MRMR = 100,000,000 val. Here they
//! are only read and written. The dot is the decimal separator and thousands separators are not accepted,
//! so that `1.000` cannot be read two ways.

use core::fmt;
use core::str::FromStr;

use crate::params::UNIT;
use crate::Balance;

const DECIMALS: usize = 8;
/// Below 0.001 MRMR it is written in vals.
const SMALL: Balance = UNIT / 1_000;

/// Amount in vals. Shown in the handiest unit: `1.5 MRMR`, `250 val`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Amount(pub Balance);

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (whole, rest) = (self.0 / UNIT, self.0 % UNIT);
        if self.0 > 0 && self.0 < SMALL {
            return write!(f, "{} val", self.0);
        }
        if rest == 0 {
            return write!(f, "{whole} MRMR");
        }
        let (mut digits, mut width) = (rest, DECIMALS);
        while digits % 10 == 0 {
            digits /= 10;
            width -= 1;
        }
        write!(f, "{whole}.{digits:0width$} MRMR")
    }
}

/// Text that is not a valid amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadAmount;

impl fmt::Display for BadAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a valid amount: use, for example, \"1.5 MRMR\" or \"250 val\"")
    }
}

impl core::error::Error for BadAmount {}

impl FromStr for Amount {
    type Err = BadAmount;

    /// The unit is required: mixing up vals and MRMR multiplies by a hundred million.
    fn from_str(s: &str) -> Result<Amount, BadAmount> {
        let s = s.trim();
        let split = s.find(|c: char| c.is_ascii_alphabetic()).ok_or(BadAmount)?;
        let (number, unit) = (s[..split].trim_end(), &s[split..]);
        let digits = |t: &str| -> Result<Balance, BadAmount> {
            if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BadAmount);
            }
            t.parse().map_err(|_| BadAmount)
        };
        match unit {
            "val" => digits(number).map(Amount),
            "MRMR" | "tMRMR" => {
                let (whole, fraction) = number.split_once('.').unwrap_or((number, "0"));
                if fraction.len() > DECIMALS {
                    return Err(BadAmount);
                }
                let scale = (10 as Balance).pow((DECIMALS - fraction.len()) as u32);
                let vals = digits(whole)?.checked_mul(UNIT).ok_or(BadAmount)?;
                vals.checked_add(digits(fraction)? * scale).map(Amount).ok_or(BadAmount)
            }
            _ => Err(BadAmount),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn one_val_is_a_hundred_millionth() {
        assert_eq!("0.00000001 MRMR".parse(), Ok(Amount(1)));
        assert_eq!("1 val".parse(), Ok(Amount(1)));
        assert_eq!("1 MRMR".parse(), Ok(Amount(100_000_000)));
    }

    #[test]
    fn shows_the_most_readable_unit() {
        for (vals, text) in [
            (0, "0 MRMR"),
            (1, "1 val"),
            (99_999, "99999 val"),
            (100_000, "0.001 MRMR"),
            (150_000_000, "1.5 MRMR"),
            (100_000_001, "1.00000001 MRMR"),
            (21_400_000 * UNIT, "21400000 MRMR"),
        ] {
            assert_eq!(Amount(vals).to_string(), text);
            assert_eq!(text.parse(), Ok(Amount(vals)), "{text}");
        }
    }

    #[test]
    fn rejects_ambiguous_or_impossible_amounts() {
        for bad in [
            "", "1", "1.5", "val", "MRMR", "1.5 val", "-1 val", "1 VAL", "1 mrmr", "1,5 MRMR", "1.000.000 MRMR",
            ".5 MRMR", "1. MRMR", "0.000000001 MRMR", "1 sat", "340282366920938463463374607431768211456 val",
            "340282366920938463463374607431768211455 MRMR",
        ] {
            assert_eq!(bad.parse::<Amount>(), Err(BadAmount), "{bad}");
        }
    }
}
