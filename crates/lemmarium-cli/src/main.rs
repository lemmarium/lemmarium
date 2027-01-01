#![forbid(unsafe_code)]

//! `lemmarium-cli`: Official Lemmarium wallet, light-client JMT stub verifier,
//! zero-trust catalog syncer (`GoalBundle` / `StubBundle`), and local admin client (`SPEC-05`).

mod catalog;
mod commands;
mod config;
mod display;
mod local_check;
mod rpc_client;
mod shake;
mod verify_helpers;
mod wallet;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// Default Public JSON-RPC 2.0 / WebSocket URL for the current release (`devnet`).
#[cfg(test)]
pub(crate) const DEFAULT_RPC_URL: &str = config::DEVNET_RPC_URL;
/// Default Loopback-Only Local Admin JSON-RPC URL (`31417/tcp`, zero conflict with Ethereum `8546`).
pub(crate) const DEFAULT_ADMIN_RPC_URL: &str = "http://127.0.0.1:31417";

pub(crate) fn default_rpc_url() -> String {
    config::resolve_default_rpc_url()
}

fn default_admin_rpc_url() -> String {
    std::env::var("LEMMARIUM_ADMIN_RPC")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_ADMIN_RPC_URL.to_string())
}

#[derive(Parser)]
#[command(
    name = "lemmarium-cli",
    version,
    about = "Lemmarium SPEC-05 wallet, light-client JMT verifier, and zero-trust catalog syncer"
)]
struct Cli {
    /// Emit structured JSON instead of concise human-readable text (also enabled via LEMMARIUM_OUTPUT=json)
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Inspect or configure `~/.lemmarium/config.json` safety caps & personal defaults (`show`, `init`, `set`, `reset`)
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Show or switch active network & default RPC (`devnet` default: https://devnet-api.lemmarium.org, `mainnet`: https://mainnet-api.lemmarium.org, `testnet`: https://testnet-api.lemmarium.org, `local`: http://127.0.0.1:31416)
    #[command(visible_alias = "net")]
    Network {
        /// Network name or action (`devnet` | `mainnet` | `testnet` | `local` | `show` | `use` | `reset`)
        target: Option<String>,
        /// Network name when using `network use <NAME>` / `network switch <NAME>`
        name: Option<String>,
        /// Optional custom RPC URL override saved in `~/.lemmarium/config.json` (omit to use built-in preset URL)
        #[arg(long)]
        rpc: Option<String>,
    },
    /// Offline wallet keypair management (ML-DSA-44 default / Ed25519 compat)
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// Probe `GET /health`
    Health {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
    },
    /// Query `lmr_getStatus`
    Status {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
    },
    /// Print wallet QED balance (`1 QED` concise output by default; `--json` for structured fields)
    Balance {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        /// Optional 64-hex wallet address (defaults to `--key` / `~/.lemmarium/wallet.json`)
        wallet_hex: Option<String>,
        /// Wallet keystore used when `wallet_hex` is omitted (defaults to `~/.lemmarium/wallet.json`)
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
    },
    /// Query `lmr_getAccount` (balance, nonce, pubkey cache status; omits wallet address to query `~/.lemmarium/wallet.json`)
    Account {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        /// Optional 64-hex wallet address (defaults to `--key` / `~/.lemmarium/wallet.json`)
        wallet_hex: Option<String>,
        /// Wallet keystore used when `wallet_hex` is omitted (defaults to `~/.lemmarium/wallet.json`)
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
        /// Include raw cached public-key bytes (`auth_pubkey_opt`) instead of compact summary
        #[arg(long)]
        full: bool,
    },
    /// Submit `0xF0 DEVNET_AIRDROP` (Devnet only; alias: `faucet`)
    #[command(visible_alias = "faucet")]
    Airdrop {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        /// Signing wallet keystore (defaults to `~/.lemmarium/wallet.json`)
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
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
    /// Sign offline & submit `0x10 QED_TRANSFER` (alias: `send`)
    #[command(visible_alias = "send")]
    Transfer {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        /// Signing wallet keystore (defaults to `config.json` `defaults.wallet` or `~/.lemmarium/wallet.json`)
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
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
    /// One-shot validator onboarding: signs local node registration via loopback Admin RPC and submits `0x11 NODE_BOND`
    Bond {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        #[arg(long, default_value_t = default_admin_rpc_url())]
        admin_rpc: String,
        /// Path to local node `webui.token` (auto-detected from `/var/lib/lemmarium/data/webui.token` if omitted)
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Funder wallet keystore (defaults to `~/.lemmarium/wallet.json`)
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
        /// Optional 64-hex reward wallet (defaults to the funder wallet)
        #[arg(long)]
        reward_wallet: Option<String>,
        /// Register this node in Archive DA mode (`is_archive = true`)
        #[arg(long)]
        archive: bool,
        /// Optional explicit bond amount in lemma (defaults to chain `required_bond_lemma`)
        #[arg(long)]
        amount: Option<u64>,
        /// Return immediately after RPC acceptance without waiting for block confirmation
        #[arg(long)]
        no_wait: bool,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        genesis_hash: Option<String>,
    },
    /// Sign offline & submit `0x11 NODE_BOND` (atomic validator onboarding via `--reg-spec` / `--node-key`, or in-seat bond top-up via `--node-id`)
    NodeBond {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        /// Funder wallet keystore (defaults to `~/.lemmarium/wallet.json`)
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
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
        wait: bool,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        genesis_hash: Option<String>,
    },
    /// Canonicalize Lean GoalStatement, sign offline, and submit `0x20 GOAL_CREATE`
    GoalCreate {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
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
        /// Declared compute units (defaults to `config.json` `defaults.cu.goal_create` = `2`)
        #[arg(long)]
        cu: Option<u16>,
        #[arg(long, default_value_t = 0)]
        tip: u64,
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
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
        #[arg(long)]
        goal_id: String,
        /// Additional bounty in lemma (minimum 1 QED = 1_000_000_000)
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        genesis_hash: Option<String>,
    },
    /// Canonicalize final proof file, generate/use salt, and submit anti-MEV `0x23 GOAL_COMMIT`
    /// (window length & deposit/fee guardrails configured in `~/.lemmarium/config.json`)
    GoalCommit {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
        #[arg(long)]
        goal_id: String,
        #[arg(long)]
        file: PathBuf,
        /// Optional 64-hex salt (CSPRNG generated if omitted)
        #[arg(long)]
        salt: Option<String>,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        genesis_hash: Option<String>,
    },
    /// Canonicalize Lean source, sign offline, and preflight or submit `0x01 PROOF_SUBMIT`
    SubmitProof {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
        #[arg(long)]
        module: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        foundation: Option<String>,
        /// Declared compute units (defaults to `config.json` `defaults.cu.submit_proof` = `1`)
        #[arg(long)]
        cu: Option<u16>,
        #[arg(long, default_value_t = 0)]
        tip: u64,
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
        /// Optional explicit sequence number within the wallet's 64-slot sliding window (`base_seq+1..=base_seq+64`)
        #[arg(long)]
        seq: Option<u64>,
        /// Optional explicit `block_ref` height override (must be within the freshness window of tip)
        #[arg(long)]
        block_ref: Option<u64>,
    },
    /// Canonicalize Lean patch source, sign offline, and submit `0x03 PROOF_PATCH` (heals a tainted/revoked `0x01` root)
    SubmitPatch {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
        /// Target `0x01` root `tx_cid` (64-hex) being healed
        #[arg(long)]
        target_tx_cid: String,
        /// Replacement Lean 4.36.0 proof file (exports identical `exported_decls_hash` as target root)
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        foundation: Option<String>,
        /// Declared compute units (defaults to `config.json` `defaults.cu.submit_patch` = `2`)
        #[arg(long)]
        cu: Option<u16>,
        #[arg(long, default_value_t = 0)]
        tip: u64,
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
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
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
        /// Declared compute units (defaults to `config.json` `defaults.cu.goal_decompose` = `5`)
        #[arg(long)]
        cu: Option<u16>,
        #[arg(long, default_value_t = 0)]
        tip: u64,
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
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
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
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        tx_cid: String,
    },
    /// Query `lmr_getGoal`
    Goal {
        #[arg(long, default_value_t = default_rpc_url())]
        rpc: String,
        goal_id: String,
    },
    /// Query `lmr_getSource` (unconditionally verifying `SHA256` & `chunk_root` content binding)
    Source {
        #[arg(long, default_value_t = default_rpc_url())]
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
        #[arg(long, default_value_t = default_rpc_url())]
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
        #[arg(long, default_value_t = default_rpc_url())]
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
        #[arg(long, default_value_t = default_admin_rpc_url())]
        admin_rpc: String,
        /// Path to `webui.token` (auto-detected from `/var/lib/lemmarium/data/webui.token` if omitted)
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[command(subcommand)]
        action: AdminAction,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum ConfigAction {
    /// Display the effective `~/.lemmarium/config.json` settings
    Show,
    /// Initialize `~/.lemmarium/config.json` with documented default guardrails
    Init {
        /// Overwrite existing config file
        #[arg(long)]
        force: bool,
    },
    /// Update a `defaults.*` setting (e.g. `config set max_fee_qed 10`, `config set commit_window_blocks 15`)
    Set {
        /// Setting key (`max_fee_qed`, `max_sincerity_qed`, `max_bond_qed`, `commit_window_blocks`, `max_fee_lemma`, `max_commit_deposit_lemma`, `max_challenge_bond_lemma`, `wallet`, `catalog`, `peer_rpc`, `foundation`, `cu.submit_proof`, `cu.goal_create`, `cu.submit_patch`, `cu.goal_decompose`)
        key: String,
        /// New value (use `null` or `none` to clear optional keys)
        value: String,
    },
    /// Reset `defaults` back to built-in safety guardrails (preserves active network profile)
    Reset,
}

#[derive(Subcommand)]
pub(crate) enum WalletAction {
    /// Generate a new `0600` wallet keystore (alias: `new`; defaults to `~/.lemmarium/wallet.json`)
    #[command(visible_alias = "new")]
    Keygen {
        #[arg(long, default_value = "mldsa44")]
        alg: String,
        /// Output keystore path (defaults to `~/.lemmarium/wallet.json`)
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        #[arg(long)]
        seed_hex: Option<String>,
    },
    /// Inspect an existing wallet keystore (alias: `info`; defaults to `~/.lemmarium/wallet.json`)
    #[command(visible_alias = "info")]
    Show {
        /// Wallet keystore path (defaults to `~/.lemmarium/wallet.json`)
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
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

fn main() -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // Run CLI parsing & async command dispatch on an 8 MiB thread stack so unoptimized
    // debug builds on Windows (where the default main-thread stack is 1 MiB) never overflow.
    std::thread::Builder::new()
        .name("lemmarium-cli".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let cli = Cli::parse();
            let json_mode = cli.json
                || std::env::var("LEMMARIUM_OUTPUT")
                    .ok()
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("json"));
            let display_kind = display::DisplayKind::from_command(&cli.command);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()
                .expect("tokio runtime");
            match rt.block_on(commands::execute(cli.command)) {
                Ok(val) => {
                    println!("{}", display::render_output(&display_kind, &val, json_mode));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        })
        .expect("spawn cli thread")
        .join()
        .unwrap_or(ExitCode::FAILURE)
}
