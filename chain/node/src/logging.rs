//! Node messages without emojis.
//!
//! The emojis are written inside Substrate's libraries and there is no option to remove them. Here the
//! same logger `sc-cli` uses is built, with the same format, but passing each line through [`plain`]
//! before showing it. In exchange the filters cannot be changed with the node running (RPC call
//! `system_addLogFilter`): they are chosen at start-up, with `-l`.

use sc_cli::{CliConfiguration, DefaultConfigurationValues, Result, Runner, Signals, SubstrateCli};
use sc_tracing::logging::{EventFormat, FastLocalTime, PrefixLayer};
use std::io::{self, IsTerminal, Write};
use tracing_subscriber::{fmt::MakeWriter, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

/// Recommended open files for a public node (`sc-cli`'s value).
const RECOMMENDED_OPEN_FILES: u64 = 10_000;

/// Very noisy modules; the same ones `sc-cli` silences.
const DEFAULT_FILTER: &str = "info,ws=off,yamux=off,regalloc=off,cranelift_codegen=off,cranelift_wasm=warn,\
	hyper=warn,trust_dns_proto=off,hickory_proto=off,libp2p_mdns::behaviour::iface=off,\
	rustls::common_state=off,rustls::conn=off";

/// Same as `SubstrateCli::create_runner`, with our own logger.
pub fn create_runner<C: SubstrateCli, T: CliConfiguration<D>, D: DefaultConfigurationValues>(
	cli: &C,
	command: &T,
) -> Result<Runner<C>> {
	let runtime = sc_cli::build_runtime()?;
	let signals = runtime.block_on(async { Signals::capture() })?;
	let config = command.create_configuration(cli, runtime.handle().clone())?;
	sp_panic_handler::set(&C::support_url(), &C::impl_version());
	init(&command.log_filters()?, command.detailed_log_output()?, !command.disable_log_color()?)?;
	if let Ok(fdlimit::Outcome::LimitRaised { to, .. }) = fdlimit::raise_fd_limit() {
		if to < RECOMMENDED_OPEN_FILES {
			log::warn!("Open file limit is {to}; {RECOMMENDED_OPEN_FILES} is recommended for a public node.");
		}
	}
	Runner::new(config, runtime, signals)
}

fn init(filters: &str, detailed: bool, colors: bool) -> Result<()> {
	let bad = |e: &dyn std::fmt::Display| sc_cli::Error::Input(format!("logger: {e}"));
	let mut all = DEFAULT_FILTER.to_string();
	for extra in [std::env::var("RUST_LOG").unwrap_or_default(), filters.to_string()] {
		if !extra.is_empty() {
			all = format!("{all},{extra}");
		}
	}
	let filter = EnvFilter::try_new(all).map_err(|e| bad(&e))?;
	let detailed = detailed ||
		filter.max_level_hint().map_or(true, |level| level > tracing_subscriber::filter::LevelFilter::INFO);
	let colors = colors && io::stderr().is_terminal();
	console::set_colors_enabled(colors);
	console::set_colors_enabled_stderr(colors);

	let format = EventFormat {
		timer: FastLocalTime { with_fractional: detailed },
		display_target: detailed,
		display_level: detailed,
		display_thread_name: detailed,
		dup_to_stdout: false,
	};
	tracing_subscriber::fmt()
		.with_env_filter(filter)
		.with_writer(PlainStderr)
		.event_format(format)
		.finish()
		.with(PrefixLayer)
		.try_init()
		.map_err(|e| bad(&e))
}

/// Error output that cleans each message.
struct PlainStderr;

impl<'a> MakeWriter<'a> for PlainStderr {
	type Writer = PlainStderr;
	fn make_writer(&'a self) -> PlainStderr {
		PlainStderr
	}
}

impl Write for PlainStderr {
	/// Each call brings a complete message.
	fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
		io::stderr().write_all(plain(&String::from_utf8_lossy(bytes)).as_bytes())?;
		Ok(bytes.len())
	}
	fn flush(&mut self) -> io::Result<()> {
		io::stderr().flush()
	}
}

/// Removes emojis and the space that follows them. The traffic arrows of the status line are replaced by
/// words, because without them nobody would know what each number is.
fn plain(text: &str) -> String {
	let text = text.replace('⬇', "down").replace('⬆', "up");
	let mut out = String::with_capacity(text.len());
	let mut after_emoji = false;
	for c in text.chars() {
		let emoji = matches!(c,
			'\u{2300}'..='\u{27BF}' | '\u{2B00}'..='\u{2BFF}' | '\u{303D}' | '\u{1F000}'..='\u{1FAFF}' | '\u{FE0F}' | '\u{200D}');
		if !(emoji || after_emoji && c == ' ') {
			out.push(c);
		}
		after_emoji = emoji || after_emoji && c == ' ';
	}
	out
}

#[cfg(test)]
mod tests {
	use super::plain;

	#[test]
	fn removes_emojis_and_keeps_the_text() {
		assert_eq!(plain("12:00:00 ✌️  version 0.1.0\n"), "12:00:00 version 0.1.0\n");
		assert_eq!(plain("🏆 Imported #2 (0xbbef…4d3b → 0xebcc…6535)"), "Imported #2 (0xbbef…4d3b → 0xebcc…6535)");
		assert_eq!(plain("💤 Idle (0 peers), ⬇ 1.2kiB/s ⬆ 0"), "Idle (0 peers), down 1.2kiB/s up 0");
		assert_eq!(plain("〽️ Prometheus exporter started"), "Prometheus exporter started");
		assert_eq!(plain("señal, ñandú y \u{1b}[1mcolor\u{1b}[0m"), "señal, ñandú y \u{1b}[1mcolor\u{1b}[0m");
	}
}
