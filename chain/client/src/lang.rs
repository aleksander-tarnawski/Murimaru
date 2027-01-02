//! Language of the messages `murimaru` prints: English by default, Spanish with `--lang es` or with the
//! environment variable `MURIMARU_LANG=es`. The control panel has its own choice, in the page.

use std::sync::atomic::{AtomicBool, Ordering};

static SPANISH: AtomicBool = AtomicBool::new(false);

/// Picks the language from the command line (`--lang es`) or from `MURIMARU_LANG`.
pub fn choose(args: &[String]) {
    let from_args = args.windows(2).find(|w| w[0] == "--lang").map(|w| w[1].clone());
    let chosen = from_args.or_else(|| std::env::var("MURIMARU_LANG").ok()).unwrap_or_default();
    let spanish = crate::panel::Lang::parse(&chosen) == Some(crate::panel::Lang::Es);
    SPANISH.store(spanish, Ordering::Relaxed);
}

/// Sets the language directly (the window follows the desktop's language when none was chosen).
#[cfg(feature = "gtk")]
pub fn set_spanish(spanish: bool) {
    SPANISH.store(spanish, Ordering::Relaxed);
}

/// Whether messages go in Spanish.
pub fn spanish() -> bool {
    SPANISH.load(Ordering::Relaxed)
}

/// One of two fixed messages, by language.
pub fn ts(en: &'static str, es: &'static str) -> &'static str {
    if spanish() {
        es
    } else {
        en
    }
}

/// A message in English or Spanish: `t!("Sent {amount}", "Enviados {amount}")`. Both texts take the same
/// arguments.
macro_rules! t {
    ($en:literal, $es:literal $(, $arg:expr)* $(,)?) => {
        if $crate::lang::spanish() { format!($es $(, $arg)*) } else { format!($en $(, $arg)*) }
    };
}
