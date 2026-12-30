#![forbid(unsafe_code)]

//! `lemmarium-cli`: Official Lemmarium wallet, light-client JMT stub verifier,
//! zero-trust catalog syncer (`GoalBundle` / `StubBundle`), and local admin client (`SPEC-05`).

mod catalog;
mod commands;
mod local_check;
mod rpc_client;
mod shake;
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
    /// Sign offline & submit `0x11 NODE_BOND` (atomic validator onboarding via `--reg-spec` / `--node-key`, or in-seat bond top-up via `--node-id`)
    NodeBond {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        /// Pre-signed JSON output from `admin sign-register` (recommended hot-cold L04 onboarding)
        #[arg(long)]
        reg_spec: Option<PathBuf>,
        /// Local `node.key.json` for direct single-host onboarding (requires `--reward-wallet`)
        #[arg(long)]
        node_key: Option<PathBuf>,
        /// Target 64-hex `node_id` for in-seat bond top-up (`register_opt = null`)
        #[arg(long)]
        node_id: Option<String>,
        /// 64-hex `reward_wallet` for `--node-key` onboarding
        #[arg(long)]
        reward_wallet: Option<String>,
        /// Advertise `is_archive = true` during `--node-key` onboarding
        #[arg(long)]
        archive: bool,
        /// Supported foundations for `--node-key` onboarding (repeatable; defaults to active chain foundation)
        #[arg(long = "foundation")]
        foundations: Vec<String>,
        /// Kernel stack string for `--node-key` onboarding
        #[arg(long, default_value = "lean-cpp-4.36.0")]
        kernel_stack: String,
        /// Bond amount in lemma (defaults to required `earned_bond_floor_lemma` for onboarding; required for top-up)
        #[arg(long)]
        amount: Option<u64>,
        #[arg(long)]
        max_fee: Option<u64>,
        /// Safety ceiling on signed transfer fee in whole QED (default: 5 QED)
        #[arg(long)]
        max_fee_qed: Option<u64>,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        genesis_hash: Option<String>,
    },
    /// Canonicalize Lean GoalStatement, sign offline, and submit `0x20 GOAL_CREATE`
    GoalCreate {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        goal_id: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        file: PathBuf,
        /// Initial bounty escrow in lemma (minimum 1 QED = 1_000_000_000)
        #[arg(long)]
        escrow: u64,
        #[arg(long)]
        foundation: Option<String>,
        #[arg(long, default_value_t = 2)]
        cu: u16,
        #[arg(long, default_value_t = 0)]
        tip: u64,
        #[arg(long)]
        max_fee_qed: Option<u64>,
        #[arg(long = "dep")]
        deps: Vec<String>,
        #[arg(long)]
        preflight_only: bool,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        genesis_hash: Option<String>,
        #[arg(long)]
        catalog: Option<PathBuf>,
        #[arg(long)]
        peer_rpc: Option<String>,
        #[arg(long)]
        allow_unanchored_devnet: bool,
    },
    /// Sign offline & submit `0x21 GOAL_SPONSOR` (top up an open goal's bounty escrow)
    GoalSponsor {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        goal_id: String,
        /// Additional bounty in lemma (minimum 1 QED = 1_000_000_000)
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        max_fee: Option<u64>,
        #[arg(long)]
        max_fee_qed: Option<u64>,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        genesis_hash: Option<String>,
    },
    /// Canonicalize final proof file, generate/use salt, and submit anti-MEV `0x23 GOAL_COMMIT`
    GoalCommit {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        goal_id: String,
        #[arg(long)]
        file: PathBuf,
        /// Exclusive reveal priority window in blocks (V1 range: 10..=360)
        #[arg(long, default_value_t = 10)]
        window_blocks: u64,
        /// Optional 64-hex salt (CSPRNG generated if omitted)
        #[arg(long)]
        salt: Option<String>,
        /// Optional max deposit ceiling in lemma (defaults to exact required deposit)
        #[arg(long)]
        max_deposit: Option<u64>,
        #[arg(long)]
        max_fee: Option<u64>,
        #[arg(long)]
        max_fee_qed: Option<u64>,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        network: Option<String>,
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
        /// Optional 64-hex `commit_salt` revealing a prior `0x23 GOAL_COMMIT`
        #[arg(long)]
        commit_salt: Option<String>,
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
    /// Canonicalize Lean patch source, sign offline, and submit `0x03 PROOF_PATCH` (heals a tainted/revoked `0x01` root)
    SubmitPatch {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        /// Target `0x01` root `tx_cid` (64-hex) being healed
        #[arg(long)]
        target_tx_cid: String,
        /// Replacement Lean 4.36.0 proof file (exports identical `exported_decls_hash` as target root)
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        foundation: Option<String>,
        #[arg(long, default_value_t = 2)]
        cu: u16,
        #[arg(long, default_value_t = 0)]
        tip: u64,
        /// Safety ceiling on estimated compile fee + tip in whole QED (default: 5 QED)
        #[arg(long)]
        max_fee_qed: Option<u64>,
        /// Repeatable upstream module dependency lock: `--dep <MOD_NAME>=<TX_CID_HEX>`
        #[arg(long = "dep")]
        deps: Vec<String>,
        #[arg(long)]
        preflight_only: bool,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        genesis_hash: Option<String>,
        #[arg(long)]
        catalog: Option<PathBuf>,
        #[arg(long)]
        peer_rpc: Option<String>,
        #[arg(long)]
        allow_unanchored_devnet: bool,
    },
    /// Canonicalize bridge + 2..=32 subgoals, sign offline, and submit `0x22 GOAL_DECOMPOSE`
    GoalDecompose {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        /// Open parent `goal_id` to decompose
        #[arg(long)]
        parent_goal_id: String,
        /// Lean 4.36.0 bridge proof file proving parent `GoalStatement` from subgoal `GoalStatement`s
        #[arg(long)]
        bridge_file: PathBuf,
        /// Bridge author share in basis points (`bridge_weight_bps + sum(subgoal weights) == 10_000`)
        #[arg(long)]
        bridge_weight_bps: u16,
        /// Repeatable subgoal spec (`2..=32`): `<SUBGOAL_ID>=<WEIGHT_BPS>=<STATEMENT_FILE.lean>`
        #[arg(long = "subgoal")]
        subgoals: Vec<String>,
        #[arg(long)]
        foundation: Option<String>,
        #[arg(long, default_value_t = 5)]
        cu: u16,
        #[arg(long, default_value_t = 0)]
        tip: u64,
        /// Safety ceiling on estimated compile fee + tip in whole QED (default: 5 QED)
        #[arg(long)]
        max_fee_qed: Option<u64>,
        /// Safety ceiling on `sincerity_deposit_lemma` in whole QED (default: 20 QED)
        #[arg(long)]
        max_sincerity_qed: Option<u64>,
        /// Repeatable upstream module dependency lock: `--dep <MOD_NAME>=<TX_CID_HEX>`
        #[arg(long = "dep")]
        deps: Vec<String>,
        #[arg(long)]
        preflight_only: bool,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        genesis_hash: Option<String>,
        #[arg(long)]
        catalog: Option<PathBuf>,
        #[arg(long)]
        peer_rpc: Option<String>,
        #[arg(long)]
        allow_unanchored_devnet: bool,
    },
    /// File a bonded `0x02 PROOF_CHALLENGE` dispute (kinds 1..=5: unsound-reverify, axiom-violation, counterexample, soundness-witness, wrongful-reject)
    ProofChallenge {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        /// Challenge kind (`1`|`unsound-reverify`, `2`|`axiom-violation`, `3`|`counterexample`, `4`|`soundness-witness`, `5`|`wrongful-reject`)
        #[arg(long)]
        kind: String,
        /// Target `tx_cid` (64-hex) in `0x11` (kinds 1..=4) or `0x15` (kind 5)
        #[arg(long)]
        target_tx_cid: String,
        /// Optional foundation override (defaults to target stub foundation for kinds 1/2, or active chain foundation for kinds 3..=5)
        #[arg(long)]
        foundation: Option<String>,
        /// Repeatable evidence blob files (0 for kinds 1/2, 1 for kinds 3/4, 1..=33 for kind 5; role=5)
        #[arg(long = "evidence")]
        evidence_files: Vec<PathBuf>,
        /// Optional explicit target CU (used if RPC cannot report `cu_declared` for a kind-5 rejected tx)
        #[arg(long)]
        target_cu: Option<u16>,
        /// Optional explicit `max_bond_lemma` ceiling (defaults to exact `calc_required_challenge_bond`)
        #[arg(long)]
        max_bond: Option<u64>,
        /// Safety ceiling on required challenge bond in whole QED (default: 50 QED)
        #[arg(long)]
        max_bond_qed: Option<u64>,
        #[arg(long)]
        max_fee: Option<u64>,
        #[arg(long)]
        max_fee_qed: Option<u64>,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        genesis_hash: Option<String>,
    },
    /// Run fast local preflight (canonicalization, static escapes, namespace, Zstd size) and optional `--local` real Lean 4.36.0 verification & CU estimation
    Check(Box<local_check::CheckArgs>),
    /// Adapt external Lean 4 / Mathlib files to Lemmarium (`module`, `public import`, `public theorem`, `U_<hex16>`) and optionally prune imports via `--local`
    Shake(Box<shake::ShakeArgs>),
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
    /// Produce a hot-cold `0x11 NODE_BOND` `NodeRegisterSpec` signed by the running local node
    SignRegister {
        #[arg(long)]
        funder: String,
        #[arg(long)]
        reward_wallet: String,
        #[arg(long)]
        archive: Option<bool>,
        #[arg(long)]
        kernel_stack: Option<String>,
        #[arg(long = "foundation")]
        foundations: Vec<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Broadcast a node-signed `0x31 NODE_LEAVE` graceful exit request
    Leave,
    /// Broadcast a node-signed `0x32 NODE_HEARTBEAT` (optionally toggling archive intent or clearing deferred leave)
    Heartbeat {
        #[arg(long)]
        archive: Option<bool>,
    },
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
