//! Amounts as people read and type them, with the coin's name of the chain in use: `MRMR` on the main
//! network, `tMRMR1` on TesutonettoWAN, and so on. The chain itself only knows vals; `mr_chain::Amount`
//! writes MRMR, and this module puts the right name in its place.

use std::fmt;
use std::sync::OnceLock;

use mr_chain::Amount;

static TICKER: OnceLock<String> = OnceLock::new();

/// The coin's name, from the chain's properties (`tokenSymbol`). Set once, when connecting.
pub fn set_ticker(ticker: &str) {
    let _ = TICKER.set(ticker.to_string());
}

/// The coin's name in use, `MRMR` if the chain did not say.
pub fn ticker() -> &'static str {
    TICKER.get().map_or("MRMR", String::as_str)
}

/// An amount in vals, shown with the coin's name of the chain in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Money(pub u128);

impl fmt::Display for Money {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = Amount(self.0).to_string();
        match ticker() {
            "MRMR" => f.write_str(&text),
            other => f.write_str(&text.replace("MRMR", other)),
        }
    }
}

/// Reads an amount such as "1.5 MRMR", "20 tMRMR1" or "250 val". A test coin's name counts as MRMR: it is
/// the same scale.
pub fn parse(text: &str) -> Result<Money, String> {
    let mut t = text.trim().to_string();
    for name in ["tMRMR1", "tMRMR2", "tMRMR"] {
        if let Some(number) = t.strip_suffix(name) {
            t = format!("{} MRMR", number.trim_end());
            break;
        }
    }
    t.parse::<Amount>().map(|a| Money(a.0)).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_coin_names_read_as_mrmr() {
        assert_eq!(parse("20 tMRMR1"), Ok(Money(20 * mr_chain::params::UNIT)));
        assert_eq!(parse("1.5 tMRMR2"), Ok(Money(150_000_000)));
        assert_eq!(parse("1.5 MRMR"), Ok(Money(150_000_000)));
        assert_eq!(parse("250 val"), Ok(Money(250)));
        assert!(parse("20").is_err());
        assert!(parse("20 BTC").is_err());
    }
}
