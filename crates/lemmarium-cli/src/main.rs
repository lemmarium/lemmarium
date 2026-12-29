#![forbid(unsafe_code)]

//! `lemmarium-cli`: Official Lemmarium wallet, light-client JMT stub verifier,
//! zero-trust catalog syncer (`GoalBundle` / `StubBundle`), and local admin client (`SPEC-05`).

mod catalog;
mod commands;
mod rpc_client;
mod verify_helpers;
mod wallet;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "lemmarium-cli",
    version,
    about = "Lemmarium SPEC-05 wallet, light-client JMT verifier, and zero-trust catalog syncer"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Offline wallet keypair management (ML-DSA-44 default / Ed25519 compat)
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// Probe `GET /health`
    Health {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Query `lmr_getStatus`
    Status {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Query `lmr_getAccount`
    Account {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        wallet_hex: String,
    },
    /// Submit `0xF0 DEVNET_AIRDROP` (Devnet only)
    Airdrop {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        wait: bool,
        /// Optional pinned network (`devnet` only for airdrop)
        #[arg(long)]
        network: Option<String>,
        /// Optional pinned 64-hex `genesis_hash`
        #[arg(long)]
        genesis_hash: Option<String>,
    },
    /// Sign offline & submit `0x10 QED_TRANSFER`
    Transfer {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        max_fee: Option<u64>,
        /// Safety ceiling on signed transfer fee in whole QED (default: 5 QED)
        #[arg(long)]
        max_fee_qed: Option<u64>,
        #[arg(long)]
        memo: Option<u64>,
        #[arg(long)]
        wait: bool,
        /// Optional pinned network (`mainnet|testnet|devnet`)
        #[arg(long)]
        network: Option<String>,
        /// Optional pinned 64-hex `genesis_hash`
        #[arg(long)]
        genesis_hash: Option<String>,
    },
    /// Canonicalize Lean source, sign offline, and preflight or submit `0x01 PROOF_SUBMIT`
    SubmitProof {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        module: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        foundation: Option<String>,
        #[arg(long, default_value_t = 1)]
        cu: u16,
        #[arg(long, default_value_t = 0)]
        tip: u64,
        /// Safety ceiling on estimated compile fee + tip in whole QED (default: 5 QED)
        #[arg(long)]
        max_fee_qed: Option<u64>,
        /// Repeatable upstream module dependency lock: `--dep <MOD_NAME>=<TX_CID_HEX>`
        #[arg(long = "dep")]
        deps: Vec<String>,
        /// Optional open `goal_id` to close via `Lemmarium.GoalCheck` (requires `--target-decl`)
        #[arg(long)]
        goal_id: Option<String>,
        /// Target declaration name proving or refuting `--goal-id`
        #[arg(long)]
        target_decl: Option<String>,
        #[arg(long)]
        preflight_only: bool,
        #[arg(long)]
        wait: bool,
        /// Optional pinned network (`mainnet|testnet|devnet`)
        #[arg(long)]
        network: Option<String>,
        /// Optional pinned 64-hex `genesis_hash`
        #[arg(long)]
        genesis_hash: Option<String>,
        /// Optional local synced catalog directory for cross-checking `BlockHeader[block_ref]` fee rates
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// Optional independent peer RPC URL for cross-checking `BlockHeader[block_ref]` hash & fee rates
        #[arg(long)]
        peer_rpc: Option<String>,
        /// Explicit Devnet-only override allowing unanchored `BlockHeader[block_ref]` fee verification without `--catalog` or `--peer-rpc` (FORBIDDEN on mainnet/testnet)
        #[arg(long)]
        allow_unanchored_devnet: bool,
    },
    /// Query `lmr_getTx`
    Tx {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        tx_cid: String,
    },
    /// Query `lmr_getGoal`
    Goal {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        goal_id: String,
    },
    /// Query `lmr_getSource` (unconditionally verifying `SHA256` & `chunk_root` content binding)
    Source {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        tx_cid: String,
        blob_index: u16,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional expected 64-hex `SHA256(raw)` content CID to verify against
        #[arg(long)]
        expected_cid: Option<String>,
    },
    /// Query `lmr_getStub` with optional full `SPEC-05 §5` 256-bit JMT light-client verification
    Stub {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        tx_cid: Option<String>,
        #[arg(long)]
        module: Option<String>,
        #[arg(long)]
        decl: Option<String>,
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        peer_rpc: Option<String>,
        #[arg(long)]
        no_stub: bool,
        #[arg(long)]
        no_proof: bool,
        /// Optional pinned network (`mainnet|testnet|devnet`)
        #[arg(long)]
        network: Option<String>,
        /// Optional pinned 64-hex `genesis_hash`
        #[arg(long)]
        genesis_hash: Option<String>,
        /// Optional local synced catalog directory for trusted header / roster anchoring
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// Explicit Devnet-only override allowing unanchored `--verify` without `--catalog` or `--peer-rpc` (FORBIDDEN on mainnet/testnet)
        #[arg(long)]
        allow_unanchored_devnet: bool,
    },
    /// Run `SPEC-05 §4.3` Zero-Trust Local Catalog Sync (`--genesis` / `--trusted-checkpoint` cold boot -> `results` catch-up -> optional WS watch)
    SyncCatalog {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        watch: bool,
        /// Optional pinned network (`mainnet|testnet|devnet`)
        #[arg(long)]
        network: Option<String>,
        /// Optional pinned 64-hex `genesis_hash`
        #[arg(long)]
        genesis_hash: Option<String>,
        /// Optional canonical CBOR `GenesisConfig` path for height-0 cold boot & Tree 0 Roster anchoring
        #[arg(long)]
        genesis: Option<PathBuf>,
        /// Optional `genesis-goals.cbor.zst` path for height-0 cold boot Tree 2 initialization
        #[arg(long)]
        genesis_goals: Option<PathBuf>,
        /// Optional trusted checkpoint anchor `<height>:<64-hex-manifest-sha256>` for `StateSnapshot` cold boot
        #[arg(long)]
        trusted_checkpoint: Option<String>,
    },
    /// Talk to physically isolated `127.0.0.1` Admin RPC using `webui.token`
    Admin {
        #[arg(long, default_value = "http://127.0.0.1:8546")]
        admin_rpc: String,
        #[arg(long)]
        token_file: PathBuf,
        #[command(subcommand)]
        action: AdminAction,
    },
}

#[derive(Subcommand)]
pub(crate) enum WalletAction {
    Keygen {
        #[arg(long, default_value = "mldsa44")]
        alg: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        seed_hex: Option<String>,
    },
    Show {
        #[arg(long)]
        key: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum AdminAction {
    Info,
    Peers,
    ExportBundle { kind: String },
    SealSectors,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match commands::execute(cli.command).await {
        Ok(val) => {
            println!("{}", serde_json::to_string_pretty(&val).unwrap());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
