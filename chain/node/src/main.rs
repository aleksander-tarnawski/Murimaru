//! Murimaru node, based on Substrate's official template (in the public domain).
#![warn(missing_docs)]

mod chain_spec;
mod cli;
mod command;
mod finality;
mod logging;
mod pq_peers;
mod block_key;
mod test_network;
mod rpc;
mod service;

fn main() -> sc_cli::Result<()> {
	command::run()
}
