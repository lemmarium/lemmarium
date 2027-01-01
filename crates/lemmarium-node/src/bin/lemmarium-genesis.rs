#![forbid(unsafe_code)]

//! Standalone Lemmarium Network Genesis & Ceremony Coordinator Tool (`lemmarium-genesis`).
//!
//! Intentionally decoupled from the regular validator daemon (`lemmarium-node`):
//! - `lemmarium-genesis devnet`   : 1-command Mainnet-aligned Devnet genesis + R2-ready `public/` + `SHA256SUMS.txt`
//! - `lemmarium-genesis ceremony` : formal zero-private-key Testnet/Mainnet multi-party ceremony
//! - `lemmarium-genesis verify`   : pre-upload SHA-256, CBOR/JSON parity, goals & anti-key-leak verifier

use clap::{Parser, Subcommand};
use lemmarium_node::cli_support::genesis_tool::{
    CeremonyArgs, DevnetArgs, VerifyArgs, run_ceremony_cli, run_devnet_cli, run_verify_cli,
};

#[derive(Subcommand, Debug)]
enum GenesisCommand {
    /// Generate a Mainnet-aligned Devnet genesis bundle into `<out>/public/` (with `SHA256SUMS.txt`) and separated `0600` `<out>/keys/`
    Devnet(DevnetArgs),
    /// Compile a formal SPEC-01 Testnet/Mainnet/Devnet ceremony from `network-spec.toml` and external `*.pub.json` descriptors
    Ceremony(CeremonyArgs),
    /// Verify a public genesis directory (`SHA256SUMS.txt`, CBOR/JSON parity, goals Merkle root, bootstrap.toml, zero leaked private keys)
    Verify(VerifyArgs),
}

#[derive(Parser, Debug)]
#[command(
    name = "lemmarium-genesis",
    version,
    about = "Lemmarium network coordinator tool for Genesis ceremonies, R2-ready Devnet bundles, and bundle verification"
)]
struct GenesisCli {
    #[command(subcommand)]
    command: GenesisCommand,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = GenesisCli::parse();
    match cli.command {
        GenesisCommand::Devnet(args) => {
            let _ = run_devnet_cli(&args)?;
        }
        GenesisCommand::Ceremony(args) => {
            let _ = run_ceremony_cli(&args)?;
        }
        GenesisCommand::Verify(args) => {
            let _ = run_verify_cli(&args)?;
        }
    }
    Ok(())
}
