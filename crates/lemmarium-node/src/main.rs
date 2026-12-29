#![forbid(unsafe_code)]

//! `lemmarium-node`: Official Lemmarium consensus, committee, Archive DA,
//! Public JSON-RPC 2.0 / WebSocket, and Isolated Local Admin daemon (`SPEC-01..SPEC-05`).
//!
//! Supports:
//! 1. **Standalone single-node Devnet** (`--devnet-single-node`): instant local node with
//!    persistent `<data_dir>/keys/node.key.json`, default seed goal `"devnet/welcome"`,
//!    optional `--archive`, `--rpc-listen`, `--admin-listen`, `--serve-catalog`, `--serve-snapshots`.
//! 2. **Multi-node network join** (`--genesis <path> [--genesis-goals <path>] [--bootstrap <path>]`):
//!    joins Devnet / Testnet / Mainnet using canonical CBOR genesis and explicit bootstrap peers.
//! 3. **Deterministic multi-process WAN cluster mode** (`--cluster <path> --index <N>`):
//!    drives real Linux `ip netns + veth + tc netem` 8 -> 64+ OS process stress benchmarks.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use iroh::address_lookup::memory::MemoryLookup;
use iroh::{EndpointAddr, EndpointId, SecretKey, TransportAddr};
use lemmarium_crypto::{
    AuthKeypair, BlsSecretKey, Hash32, NodeId, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, WalletId,
    sha256,
};
use lemmarium_node::admin::{AdminServerHandle, start_admin_rpc_server};
use lemmarium_node::archive::decode_wire_zstd;
use lemmarium_node::bundles::{
    BundleConfig, BundleKind, DEFAULT_BUNDLE_INTERVAL_BLOCKS, DEFAULT_RETAINED_CHECKPOINTS,
};
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_node::p2p::rpc_bridge::NodeEvent;
use lemmarium_node::rpc::{RpcServerHandle, start_public_rpc_server};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor};
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::snapshot::MAX_SNAPSHOT_CHUNK_BYTES;
use lemmarium_protocol::types::{BlockBody, Network, TxHeader, TxPayloadHead};
use lemmarium_verifier::{
    HarnessBackend, HarnessIpcConfig, HarnessIpcVerifier, MockVerifier, ProofVerifier,
};
use serde::{Deserialize, Serialize};

const MAX_GENESIS_GOALS_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum NetworkArg {
    Devnet,
    Testnet,
    Mainnet,
}

impl From<NetworkArg> for Network {
    fn from(v: NetworkArg) -> Self {
        match v {
            NetworkArg::Devnet => Network::Devnet,
            NetworkArg::Testnet => Network::Testnet,
            NetworkArg::Mainnet => Network::Mainnet,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum StorageModeArg {
    Hot,
    Archive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum SyncModeArg {
    Full,
    Checkpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum KeyAlgArg {
    Mldsa44,
    Ed25519,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum VerifierBackendArg {
    Mock,
    Sandbox,
    ShadowNanoda,
    Shadow,
}

#[derive(Parser, Debug)]
#[command(
    name = "lemmarium-node",
    version,
    about = "Lemmarium consensus, Archive DA, Public JSON-RPC 2.0 / WS, and Local Admin node daemon"
)]
struct Cli {
    // -----------------------------------------------------------------------
    // Core Identity, Network & Storage (`SPEC-01 / SPEC-03 / SPEC-04`)
    // -----------------------------------------------------------------------
    /// Persistent data directory (SQLite state, WAL, archive sectors, bundles, keys, webui.token)
    #[arg(long, default_value = "./lemmarium-data")]
    data_dir: PathBuf,

    /// Target Lemmarium network (`devnet`, `testnet`, `mainnet`)
    #[arg(long, value_enum, default_value_t = NetworkArg::Devnet)]
    network: NetworkArg,

    /// Path to canonical CBOR `GenesisConfig` file (required for multi-node join without `--cluster`)
    #[arg(long)]
    genesis: Option<PathBuf>,

    /// Optional path to `genesis-goals.cbor.zst` seed goals archive
    #[arg(long)]
    genesis_goals: Option<PathBuf>,

    /// Optional path to JSON bootstrap peer list (`[{ node_id, endpoint_id, addr }, ...]`)
    #[arg(long)]
    bootstrap: Option<PathBuf>,

    /// Local UDP bind address for QUIC BBRv3 P2P transport (use `:0` for ephemeral port)
    #[arg(long, default_value = "127.0.0.1:9000")]
    bind: SocketAddr,

    /// Historical source retention mode (`hot` bounded LRU cache vs `archive` permanent DA + Pack Sectors)
    #[arg(long, value_enum, default_value_t = StorageModeArg::Hot)]
    storage_mode: StorageModeArg,

    /// Shorthand alias for `--storage-mode archive`
    #[arg(long)]
    archive: bool,

    /// Override hot-node bounded LRU source cache size in MiB (default 1536 MiB = 1.5 GiB)
    #[arg(long)]
    hot_cache_mib: Option<u64>,

    /// 32-byte `WalletId` hex address receiving block/committee/archive rewards (NEVER accepts private keys!)
    #[arg(long)]
    reward_wallet: Option<String>,

    /// Signature algorithm used when generating a new persistent `<data_dir>/keys/node.key.json`
    #[arg(long, value_enum, default_value_t = KeyAlgArg::Mldsa44)]
    key_alg: KeyAlgArg,

    // -----------------------------------------------------------------------
    // Sync & Rolling Checkpoint Bundles (`SPEC-03 §3` & `SPEC-05 §2.1, §4.2`)
    // -----------------------------------------------------------------------
    /// Initial synchronization strategy (`full` genesis replay vs `checkpoint` snapshot anchor)
    #[arg(long, value_enum, default_value_t = SyncModeArg::Full)]
    sync_mode: SyncModeArg,

    /// Trusted checkpoint anchor `<height>:<manifest_sha256_hex>` (required with `--sync-mode checkpoint`)
    #[arg(long)]
    trusted_checkpoint: Option<String>,

    /// Enable rolling `state` (plus `goals` & `stubs`) checkpoint bundle serving (`GET /bundles/...`)
    #[arg(long)]
    serve_snapshots: bool,

    /// Enable rolling `goals` & `stubs` zero-trust catalog bundle serving (`GET /bundles/...`)
    #[arg(long)]
    serve_catalog: bool,

    /// Automatic rolling bundle export cadence in blocks (`0` disables periodic auto-export)
    #[arg(long, default_value_t = DEFAULT_BUNDLE_INTERVAL_BLOCKS)]
    bundle_interval: u64,

    /// Maximum bytes per static bundle chunk (`1 ..= 1048576`, default 1 MiB)
    #[arg(long, default_value_t = MAX_SNAPSHOT_CHUNK_BYTES)]
    bundle_chunk_bytes: u32,

    /// Export initial checkpoint bundles for enabled kinds as soon as block height >= 1
    #[arg(long)]
    export_bundles_on_start: bool,

    // -----------------------------------------------------------------------
    // Public RPC & Physically Isolated Local Admin (`SPEC-05 §2.1 & §6`)
    // -----------------------------------------------------------------------
    /// Bind address for Public 4-route JSON-RPC 2.0 + WebSocket server (zero `admin_*` routes!)
    #[arg(long)]
    rpc_listen: Option<SocketAddr>,

    /// Bind address for physically isolated Local Admin JSON-RPC 2.0 server (MUST be 127.0.0.1 / ::1;
    /// writes startup 256-bit Bearer token ONLY to `<data_dir>/webui.token` and never logs it)
    #[arg(long)]
    admin_listen: Option<SocketAddr>,

    // -----------------------------------------------------------------------
    // Devnet & Runtime Tuning
    // -----------------------------------------------------------------------
    /// Boot an immediate standalone 1-node Devnet (`allow_single_node_bootstrap = true`, persisted keys)
    #[arg(long)]
    devnet_single_node: bool,

    /// Proof verification backend (`mock`, `sandbox` [real Lean 4.36.0], `shadow-nanoda`, `shadow`)
    #[arg(long, value_enum, default_value_t = VerifierBackendArg::Mock)]
    verifier: VerifierBackendArg,

    /// Path to `lemmarium-harness` repository (contains `verifier/cli.py`, used when `--verifier != mock`)
    #[arg(long)]
    harness_dir: Option<PathBuf>,

    /// Python interpreter used to launch `lemmarium-harness` IPC (`python3` by default)
    #[arg(long, default_value = "python3")]
    python_bin: String,

    /// Enable Linux `bwrap --unshare-all --die-with-parent` sandbox isolation inside Lean verifier
    #[arg(long)]
    use_bwrap: bool,

    /// Enable Linux `systemd-run` cgroup v2 (`MemoryMax=8G`, `TasksMax=48`) isolation inside Lean verifier
    #[arg(long)]
    use_cgroup: bool,

    /// Override `export_profile` in `--devnet-single-node` (`0` = PROP_ONLY, `1` = SLIM_ROUTE_C)
    #[arg(long)]
    export_profile: Option<u8>,

    /// Target block production interval in milliseconds (default 2000 ms in single-node devnet, 60000 ms otherwise)
    #[arg(long)]
    block_interval_ms: Option<u64>,

    /// Base BFT round timeout in milliseconds (exponential backoff `base * 1.5^r`, capped at 60s)
    #[arg(long, default_value_t = 5_000)]
    round_timeout_ms: u64,

    /// Stop automatic block production after reaching this height (`0` = unlimited)
    #[arg(long, default_value_t = 0)]
    max_height: u64,

    /// Optional auto-shutdown deadline in seconds (`0` = run until Ctrl-C; defaults to 120s in `--cluster` mode)
    #[arg(long)]
    max_run_secs: Option<u64>,

    /// Override Tokio async worker thread count (useful for 64+ process multi-node benchmarks)
    #[arg(long)]
    worker_threads: Option<usize>,

    /// Periodically atomically write JSON `NodeMetricsSnapshot` to this path
    #[arg(long)]
    status_out: Option<PathBuf>,

    // -----------------------------------------------------------------------
    // Multi-Process WAN Stress Cluster Mode (`scripts/wsl_netns_*wan_stress.sh`)
    // -----------------------------------------------------------------------
    /// Run in deterministic multi-process cluster mode from a `cluster.json` file
    #[arg(long)]
    cluster: Option<PathBuf>,

    /// Node index inside `--cluster` JSON (required with `--cluster` unless `--gen-heavy-body` is set)
    #[arg(long)]
    index: Option<usize>,

    /// Pre-generated canonical CBOR heavy `BlockBody` file (cluster mode)
    #[arg(long)]
    heavy_body_file: Option<PathBuf>,

    /// Pre-generate shared heavy ML-DSA-44 `BlockBody` CBOR once from `--cluster` and exit
    #[arg(long)]
    gen_heavy_body: Option<PathBuf>,
}

impl Cli {
    fn is_archive(&self) -> bool {
        self.archive || self.storage_mode == StorageModeArg::Archive
    }

    fn effective_bundle_config(&self) -> BundleConfig {
        BundleConfig {
            serve_snapshots: self.serve_snapshots,
            serve_catalog: self.serve_catalog,
            bundle_interval: self.bundle_interval,
            chunk_size_bytes: self.bundle_chunk_bytes.clamp(1, MAX_SNAPSHOT_CHUNK_BYTES),
            max_retained_checkpoints: DEFAULT_RETAINED_CHECKPOINTS,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct NodeKeyFile {
    version: u8,
    alg: String,
    alg_id: u8,
    auth_seed_hex: String,
    bls_seed_hex: String,
    iroh_seed_hex: String,
    node_id: String,
    endpoint_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct BootstrapPeerEntry {
    node_id: String,
    endpoint_id: String,
    addr: SocketAddr,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ClusterNodeSpec {
    idx: usize,
    addr: SocketAddr,
    is_archive: bool,
    #[serde(default)]
    byzantine: String,
    /// Optional sparse `/lemmarium/wire/1` peer indices (`K = 8..12` for large-scale topologies).
    /// When empty, dials all other nodes in the cluster (full mesh, backward compatible with 8-node runs).
    #[serde(default)]
    peers: Vec<usize>,
    /// Optional decentralized `iroh-gossip` bootstrap peer indices (2-3 peers for large-scale runs).
    /// When empty, passes all other cluster endpoints.
    #[serde(default)]
    gossip_bootstrap: Vec<usize>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ClusterConfig {
    witness_count: usize,
    target_height: u64,
    round_timeout_ms: u64,
    block_interval_ms: u64,
    /// Optional height at which proposer packs a large `0xF0` ML-DSA-44 payload (`heavy_block_tx_count` txs).
    #[serde(default)]
    heavy_block_height: u64,
    #[serde(default)]
    heavy_block_tx_count: usize,
    nodes: Vec<ClusterNodeSpec>,
}

fn parse_hash32_arg(raw: &str, flag: &str) -> Result<Hash32, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "{flag} must be a 64-character lowercase hex string, got {} chars",
            trimmed.len()
        ));
    }
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid hex for {flag}: {e}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_trusted_checkpoint(raw: &str) -> Result<(u64, Hash32), String> {
    let (h_str, hash_str) = raw.split_once(':').ok_or_else(|| {
        "--trusted-checkpoint must use '<height>:<64-hex-manifest-sha256>' format".to_string()
    })?;
    let height: u64 = h_str
        .parse()
        .map_err(|e| format!("invalid checkpoint height '{h_str}': {e}"))?;
    if height == 0 {
        return Err("--trusted-checkpoint height must be >= 1".into());
    }
    let digest = parse_hash32_arg(hash_str, "--trusted-checkpoint digest")?;
    Ok((height, digest))
}

struct ValidatedCliArgs {
    reward_wallet: Option<WalletId>,
    trusted_checkpoint: Option<(u64, Hash32)>,
    verifier: Arc<dyn ProofVerifier>,
}

fn resolve_harness_dir(cli_opt: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_opt {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("LEMMARIUM_HARNESS_DIR")
        && !env_p.trim().is_empty()
    {
        return PathBuf::from(env_p);
    }
    PathBuf::from("../lemmarium-harness")
}

fn build_verifier_from_cli(cli: &Cli) -> Result<Arc<dyn ProofVerifier>, String> {
    let backend = match cli.verifier {
        VerifierBackendArg::Mock => return Ok(Arc::new(MockVerifier::new())),
        VerifierBackendArg::Sandbox => HarnessBackend::Sandbox,
        VerifierBackendArg::ShadowNanoda => HarnessBackend::ShadowNanoda,
        VerifierBackendArg::Shadow => HarnessBackend::Shadow,
    };
    let harness_dir = resolve_harness_dir(cli.harness_dir.as_deref());
    let mut cfg = HarnessIpcConfig::new(backend, harness_dir);
    cfg.python_bin = cli.python_bin.clone();
    cfg.use_bwrap = cli.use_bwrap;
    cfg.use_cgroup = cli.use_cgroup;
    let ipc = HarnessIpcVerifier::new(cfg)?;
    Ok(Arc::new(ipc))
}

fn validate_early_cli(cli: &Cli) -> Result<ValidatedCliArgs, String> {
    if let Some(admin_addr) = cli.admin_listen
        && !admin_addr.ip().is_loopback()
    {
        return Err(format!(
            "SECURITY VIOLATION: --admin-listen MUST bind a loopback address (127.0.0.1 / ::1), got {admin_addr}"
        ));
    }
    if cli.bundle_chunk_bytes == 0 || cli.bundle_chunk_bytes > MAX_SNAPSHOT_CHUNK_BYTES {
        return Err(format!(
            "--bundle-chunk-bytes must be within 1..={MAX_SNAPSHOT_CHUNK_BYTES}, got {}",
            cli.bundle_chunk_bytes
        ));
    }
    if cli.devnet_single_node && cli.network != NetworkArg::Devnet {
        return Err("--devnet-single-node is ONLY allowed with --network devnet".into());
    }
    if let Some(ep) = cli.export_profile
        && ep > 1
    {
        return Err(format!(
            "--export-profile must be 0 (PROP_ONLY) or 1 (SLIM_ROUTE_C), got {ep}"
        ));
    }
    let reward_wallet = match &cli.reward_wallet {
        Some(hex_str) => Some(parse_hash32_arg(hex_str, "--reward-wallet")?),
        None => None,
    };
    let trusted_cp = match &cli.trusted_checkpoint {
        Some(raw) => Some(parse_trusted_checkpoint(raw)?),
        None => None,
    };
    if cli.sync_mode == SyncModeArg::Checkpoint && trusted_cp.is_none() {
        return Err(
            "--sync-mode checkpoint requires --trusted-checkpoint <height>:<manifest_sha256_hex>"
                .into(),
        );
    }
    let verifier = build_verifier_from_cli(cli)?;
    Ok(ValidatedCliArgs {
        reward_wallet,
        trusted_checkpoint: trusted_cp,
        verifier,
    })
}

fn save_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    fs::write(path, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    #[cfg(windows)]
    {
        if let Ok(user) = std::env::var("USERNAME") {
            let grant = format!("{user}:(R,W)");
            let _ = std::process::Command::new("icacls")
                .arg(path)
                .args(["/inheritance:r", "/grant:r", &grant])
                .output();
        }
    }
    Ok(())
}

fn load_or_create_node_keys(
    data_dir: &Path,
    alg: KeyAlgArg,
) -> Result<(AuthKeypair, BlsSecretKey, SecretKey), String> {
    let key_path = data_dir.join("keys").join("node.key.json");
    if key_path.exists() {
        let raw = fs::read_to_string(&key_path)
            .map_err(|e| format!("failed to read {}: {e}", key_path.display()))?;
        let kf: NodeKeyFile = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid {}: {e}", key_path.display()))?;
        let auth_seed = parse_hash32_arg(&kf.auth_seed_hex, "auth_seed_hex")?;
        let bls_seed = parse_hash32_arg(&kf.bls_seed_hex, "bls_seed_hex")?;
        let iroh_seed = parse_hash32_arg(&kf.iroh_seed_hex, "iroh_seed_hex")?;
        let auth = AuthKeypair::from_seed(kf.alg_id, &auth_seed).map_err(|e| e.to_string())?;
        let bls = BlsSecretKey::keygen_ietf(&bls_seed, b"lemmarium-node-bls")
            .map_err(|e| e.to_string())?;
        let iroh_sk = SecretKey::from_bytes(&iroh_seed);
        let derived_nid = hex::encode(auth.public_key().derive_node_id());
        if derived_nid != kf.node_id {
            return Err(format!(
                "corrupted {}: node_id mismatch",
                key_path.display()
            ));
        }
        return Ok((auth, bls, iroh_sk));
    }

    let (alg_id, alg_name) = match alg {
        KeyAlgArg::Mldsa44 => (SIG_ALG_ML_DSA_44, "mldsa44"),
        KeyAlgArg::Ed25519 => (SIG_ALG_ED25519, "ed25519"),
    };
    let mut auth_seed = [0u8; 32];
    let mut bls_seed = [0u8; 32];
    let mut iroh_seed = [0u8; 32];
    getrandom::fill(&mut auth_seed).map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    getrandom::fill(&mut bls_seed).map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    getrandom::fill(&mut iroh_seed).map_err(|e| format!("OS CSPRNG failed: {e}"))?;

    let auth = AuthKeypair::from_seed(alg_id, &auth_seed).map_err(|e| e.to_string())?;
    let bls =
        BlsSecretKey::keygen_ietf(&bls_seed, b"lemmarium-node-bls").map_err(|e| e.to_string())?;
    let iroh_sk = SecretKey::from_bytes(&iroh_seed);

    let kf = NodeKeyFile {
        version: 1,
        alg: alg_name.to_string(),
        alg_id,
        auth_seed_hex: hex::encode(auth_seed),
        bls_seed_hex: hex::encode(bls_seed),
        iroh_seed_hex: hex::encode(iroh_seed),
        node_id: hex::encode(auth.public_key().derive_node_id()),
        endpoint_id: iroh_sk.public().to_string(),
    };
    let json = serde_json::to_vec_pretty(&kf).map_err(|e| e.to_string())?;
    save_restricted_file(&key_path, &json)?;
    Ok((auth, bls, iroh_sk))
}

fn derive_cluster_node_keys(idx: usize) -> (AuthKeypair, BlsSecretKey, SecretKey) {
    let mut seed = [0u8; 32];
    seed[0] = (idx as u8).wrapping_add(1);
    seed[1] = (idx >> 8) as u8;
    seed[2] = 0x4D;
    seed[3] = 0x33;
    let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed).expect("ed25519");
    let bls = BlsSecretKey::keygen_ietf(&seed, b"lemmarium-m3-proc").expect("bls");
    let iroh_seed = sha256(&[b"iroh-m3-".as_slice(), &seed].concat());
    let iroh_sk = SecretKey::from_bytes(&iroh_seed);
    (auth, bls, iroh_sk)
}

fn parse_byzantine(s: &str) -> ByzantineMode {
    match s {
        "equivocate" => ByzantineMode::EquivocateVotes,
        "poison" => ByzantineMode::PoisonShards,
        "silent" => ByzantineMode::Silent,
        _ => ByzantineMode::Honest,
    }
}

/// Build a heavy valid Devnet block body (`N` `0xF0` Devnet airdrops using `ML-DSA-44` first-spend
/// senders -> `~3.85 KiB` per tx! `400` txs ≈ `~1.54 MiB`, `800` txs ≈ `~3.08 MiB`!).
fn build_heavy_mldsa_airdrop_body(
    network: Network,
    chain_ctx: [u8; 32],
    block_ref: u64,
    count: usize,
) -> BlockBody {
    let mut txs = Vec::with_capacity(count);
    for i in 0..count {
        let seed = sha256(&[b"heavy-m3-wallet-".as_slice(), &(i as u64).to_be_bytes()].concat());
        let kp = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &seed).expect("mldsa");
        let pk = kp.public_key();
        let sender = pk.derive_wallet_id();
        let recip = sha256(&[b"heavy-recip-".as_slice(), &(i as u64).to_be_bytes()].concat());
        let mut hdr = TxHeader {
            version: 1,
            network,
            chain_context_hash: chain_ctx,
            sender,
            sender_pubkey_opt: Some(pk),
            seq_num: 1,
            block_ref,
            payload_head: TxPayloadHead::DevnetAirdrop { recipient: recip },
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let cid = hdr.tx_cid();
        hdr.sig = kp.sign_deterministic(&cid).unwrap();
        txs.push(hdr);
    }
    BlockBody {
        ledger_txs: txs,
        ..Default::default()
    }
}

type PeerInfo = (usize, NodeId, EndpointId);

fn build_cluster_genesis_and_peers(
    cluster: &ClusterConfig,
) -> (GenesisConfig, Vec<PeerInfo>, MemoryLookup) {
    let mut seeds = Vec::with_capacity(cluster.nodes.len());
    let mut peer_infos = Vec::with_capacity(cluster.nodes.len());
    let lookup = MemoryLookup::new();

    for spec in &cluster.nodes {
        let (auth, bls, iroh_sk) = derive_cluster_node_keys(spec.idx);
        let nid = auth.public_key().derive_node_id();
        let ep_id = iroh_sk.public();
        seeds.push(GenesisSeed {
            auth_pubkey: auth.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: sha256(&[(spec.idx as u8), (spec.idx >> 8) as u8]),
            is_archive: spec.is_archive,
        });
        let ep_addr = EndpointAddr::from_parts(ep_id, [TransportAddr::Ip(spec.addr)]);
        lookup.add_endpoint_info(ep_addr);
        peer_infos.push((spec.idx, nid, ep_id));
    }
    seeds.sort_by_key(GenesisSeed::node_id);

    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: sha256(b"lemmarium-m3-netns-genesis"),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x33; 32],
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&[]),
    };
    (genesis, peer_infos, lookup)
}

fn load_genesis_goals_file(path: &Path) -> Result<Vec<GenesisGoalEntry>, String> {
    let compressed =
        fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let raw = decode_wire_zstd(&compressed, MAX_GENESIS_GOALS_DECOMPRESSED_BYTES)
        .map_err(|e| format!("failed to decompress {}: {e}", path.display()))?;
    let cv = decode_strict_cbor(&raw).map_err(|e| format!("invalid genesis goals CBOR: {e:?}"))?;
    let CborValue::Array(items) = cv else {
        return Err("genesis-goals CBOR root must be an array".into());
    };
    items
        .iter()
        .map(|item| GenesisGoalEntry::from_cbor(item).map_err(|e| format!("{e:?}")))
        .collect()
}

fn load_bootstrap_peers(path: &Path) -> Result<(Vec<(NodeId, EndpointId)>, MemoryLookup), String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read bootstrap {}: {e}", path.display()))?;
    let entries: Vec<BootstrapPeerEntry> = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid bootstrap JSON {}: {e}", path.display()))?;
    let lookup = MemoryLookup::new();
    let mut peers = Vec::with_capacity(entries.len());
    for entry in entries {
        let nid = parse_hash32_arg(&entry.node_id, "bootstrap.node_id")?;
        let ep_id: EndpointId = entry
            .endpoint_id
            .parse()
            .map_err(|e| format!("invalid bootstrap endpoint_id '{}': {e}", entry.endpoint_id))?;
        lookup.add_endpoint_info(EndpointAddr::from_parts(
            ep_id,
            [TransportAddr::Ip(entry.addr)],
        ));
        peers.push((nid, ep_id));
    }
    Ok((peers, lookup))
}

struct AttachedServices {
    rpc: Option<RpcServerHandle>,
    admin: Option<AdminServerHandle>,
    export_task: Option<tokio::task::JoinHandle<()>>,
}

impl AttachedServices {
    async fn shutdown(self) {
        if let Some(t) = self.export_task {
            t.abort();
        }
        if let Some(admin) = self.admin {
            admin.shutdown().await;
        }
        if let Some(rpc) = self.rpc {
            rpc.shutdown().await;
        }
    }
}

async fn attach_services(
    node: &LiveP2pNode,
    cli: &Cli,
    data_dir: &Path,
) -> Result<AttachedServices, String> {
    if let Some(mib) = cli.hot_cache_mib {
        let bytes = (mib as usize).saturating_mul(1024 * 1024);
        node.set_hot_cache_max_bytes(bytes);
    }

    let bundle_cfg = cli.effective_bundle_config();
    if bundle_cfg.serve_snapshots
        || bundle_cfg.serve_catalog
        || bundle_cfg.bundle_interval != DEFAULT_BUNDLE_INTERVAL_BLOCKS
        || bundle_cfg.chunk_size_bytes != MAX_SNAPSHOT_CHUNK_BYTES
    {
        node.configure_bundles(bundle_cfg.clone());
    }

    let export_task = if cli.export_bundles_on_start
        && (bundle_cfg.serve_snapshots || bundle_cfg.serve_catalog)
    {
        let handle = node.handle();
        let serve_snap = bundle_cfg.serve_snapshots;
        let serve_cat = bundle_cfg.serve_catalog || bundle_cfg.serve_snapshots;
        let export_all = move |h: &lemmarium_node::p2p::rpc_bridge::LiveNodeHandle| {
            if serve_snap {
                let _ = h.export_bundle_now(BundleKind::State);
            }
            if serve_cat {
                let _ = h.export_bundle_now(BundleKind::Goals);
                let _ = h.export_bundle_now(BundleKind::Stubs);
            }
        };
        if handle.latest_height() >= 1 {
            export_all(&handle);
            None
        } else {
            let mut rx = handle.subscribe_events();
            Some(tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(NodeEvent::FinalizedHeader { height, .. }) if height >= 1 => {
                            export_all(&handle);
                            break;
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if handle.latest_height() >= 1 {
                                export_all(&handle);
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }))
        }
    } else {
        None
    };

    let rpc = if let Some(addr) = cli.rpc_listen {
        let srv = start_public_rpc_server(addr, node.handle()).await?;
        eprintln!("[lemmarium-node] Public RPC listening on {}", srv.base_url());
        Some(srv)
    } else {
        None
    };

    let admin = if let Some(addr) = cli.admin_listen {
        let token_path = data_dir.join("webui.token");
        let srv = start_admin_rpc_server(addr, token_path.clone(), node.handle()).await?;
        // SECURITY INVARIANT (`SPEC-05 §6`): NEVER print the bearer token itself!
        eprintln!(
            "[lemmarium-node] Isolated Local Admin RPC listening on {} (bearer token written to {})",
            srv.base_url(),
            token_path.display()
        );
        Some(srv)
    } else {
        None
    };

    Ok(AttachedServices {
        rpc,
        admin,
        export_task,
    })
}

async fn run_event_loop(
    node: &LiveP2pNode,
    status_out: Option<&Path>,
    deadline: Option<Instant>,
) {
    let mut ctrl_c = std::pin::pin!(tokio::signal::ctrl_c());
    loop {
        if let Some(out_path) = status_out {
            let snap = node.metrics_snapshot().await;
            let tmp_path = out_path.with_extension("json.tmp");
            if let Ok(json) = serde_json::to_vec_pretty(&snap)
                && fs::write(&tmp_path, &json).is_ok()
            {
                let _ = fs::rename(&tmp_path, out_path);
            }
        }

        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            break;
        }

        tokio::select! {
            _ = &mut ctrl_c => {
                eprintln!("[lemmarium-node] Received Ctrl-C, shutting down cleanly...");
                break;
            }
            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let validated = validate_early_cli(&cli)?;

    // Fast pre-generation mode for `--cluster` 64+ process WAN stress suites
    if let Some(out_path) = &cli.gen_heavy_body {
        let cluster_path = cli
            .cluster
            .as_ref()
            .ok_or("--gen-heavy-body requires --cluster <PATH>")?;
        let cluster: ClusterConfig = serde_json::from_slice(&fs::read(cluster_path)?)?;
        let (genesis, _, _) = build_cluster_genesis_and_peers(&cluster);
        let gh = genesis.genesis_hash();
        let body = build_heavy_mldsa_airdrop_body(
            Network::Devnet,
            gh,
            cluster.heavy_block_height.saturating_sub(1),
            cluster.heavy_block_tx_count,
        );
        let raw = body.encode_canonical();
        fs::write(out_path, &raw)?;
        println!(
            "Generated heavy ML-DSA-44 BlockBody: h={} txs={} bytes={} -> {}",
            cluster.heavy_block_height,
            body.ledger_txs.len(),
            raw.len(),
            out_path.display()
        );
        return Ok(());
    }

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    if let Some(wt) = cli.worker_threads {
        rt_builder.worker_threads(wt.max(1));
        rt_builder.max_blocking_threads((wt * 4).clamp(4, 16));
    }
    let rt = rt_builder.build()?;

    if let Some(cluster_path) = cli.cluster.clone() {
        rt.block_on(run_cluster_node(cli, cluster_path, validated.verifier))
    } else {
        rt.block_on(run_standalone_node(
            cli,
            validated.reward_wallet,
            validated.trusted_checkpoint,
            validated.verifier,
        ))
    }
}

async fn run_standalone_node(
    cli: Cli,
    reward_wallet_opt: Option<WalletId>,
    trusted_cp_opt: Option<(u64, Hash32)>,
    verifier: Arc<dyn ProofVerifier>,
) -> Result<(), Box<dyn std::error::Error>> {
    let network: Network = cli.network.into();
    let is_archive = cli.is_archive();
    fs::create_dir_all(&cli.data_dir)?;

    let (auth_keypair, bls_secret, iroh_secret) =
        load_or_create_node_keys(&cli.data_dir, cli.key_alg)?;
    let my_nid = auth_keypair.public_key().derive_node_id();
    let reward_wallet = reward_wallet_opt
        .unwrap_or_else(|| sha256(&[b"lemmarium-reward-wallet-".as_slice(), &my_nid].concat()));

    let (genesis, genesis_goals, params, bootstrap_peers, lookup) = if cli.devnet_single_node {
        let mut params = ProtocolParams::devnet_v1();
        params.allow_single_node_bootstrap = true;
        params.min_genesis_nodes = 1;
        params.steady_witness_count = 1;
        params.committee_size_m = 1;
        params.committee_quorum_k = 1;
        params.da_required_copies = 1;
        params.seal_sector_chunks = 2;
        params.seal_sloth_rounds = 2;
        params.seal_grace_blocks = 2;
        if let Some(ep) = cli.export_profile {
            params.export_profile = ep;
        }

        let goals = vec![GenesisGoalEntry {
            goal_id: "devnet/welcome".into(),
            title: "Devnet Welcome Seed Goal".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 10 * LEMMA_PER_QED,
            statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := True\n"
                .to_vec(),
        }];
        let goal_entries: Vec<(Vec<u8>, Vec<u8>)> = goals
            .iter()
            .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
            .collect();
        let goal_refs: Vec<(&[u8], &[u8])> = goal_entries
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();

        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: sha256(&[b"lemmarium-devnet-single-".as_slice(), &my_nid].concat()),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"mathlib-v4.36.0-manifest"),
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: auth_keypair.public_key(),
                seed_pubkey: bls_secret.public_key(),
                reward_wallet,
                is_archive,
            }],
            genesis_goals_merkle_root: merkle_root(&goal_refs),
        };
        (genesis, goals, params, Vec::new(), MemoryLookup::new())
    } else if let Some(genesis_path) = &cli.genesis {
        let raw = fs::read(genesis_path)
            .map_err(|e| format!("failed to read genesis {}: {e}", genesis_path.display()))?;
        let genesis = GenesisConfig::decode_canonical(&raw)
            .map_err(|e| format!("invalid canonical CBOR genesis: {e:?}"))?;
        if genesis.network != network {
            return Err(format!(
                "genesis network {:?} does not match --network {:?}",
                genesis.network, network
            )
            .into());
        }
        let goals = match &cli.genesis_goals {
            Some(p) => load_genesis_goals_file(p)?,
            None => Vec::new(),
        };
        let params = match network {
            Network::Devnet => ProtocolParams::devnet_v1(),
            Network::Testnet | Network::Mainnet => ProtocolParams::mainnet_v1(),
        };
        let (peers, lookup) = match &cli.bootstrap {
            Some(p) => load_bootstrap_peers(p)?,
            None => (Vec::new(), MemoryLookup::new()),
        };
        (genesis, goals, params, peers, lookup)
    } else {
        return Err(
            "missing network genesis: pass --devnet-single-node for an instant local 1-node Devnet, \
             --genesis <PATH> to join a multi-node network, or --cluster <PATH> for cluster stress testing"
                .into(),
        );
    };

    if let Some((cp_h, cp_sha)) = trusted_cp_opt {
        eprintln!(
            "[lemmarium-node] Trusted checkpoint configured: height={} manifest_sha256={}",
            cp_h,
            hex::encode(cp_sha)
        );
    }

    let block_interval_ms = cli
        .block_interval_ms
        .unwrap_or(if cli.devnet_single_node { 2_000 } else { 60_000 });
    let max_auto_height = if cli.max_height == 0 {
        u64::MAX
    } else {
        cli.max_height
    };
    let bootstrap_eps: Vec<EndpointId> = bootstrap_peers.iter().map(|&(_, ep)| ep).collect();

    let node = Arc::new(
        LiveP2pNode::start_with_verifier(
            LiveNodeConfig {
                genesis: genesis.clone(),
                genesis_goals,
                params,
                lips: LipRegistry::new(),
                auth_keypair,
                bls_secret,
                iroh_secret,
                is_archive,
                data_dir: Some(cli.data_dir.clone()),
                round_timeout: Duration::from_millis(cli.round_timeout_ms),
                block_interval: Duration::from_millis(block_interval_ms),
                auto_produce_blocks: true,
                max_auto_height,
                byzantine: ByzantineMode::Honest,
                transport: P2pTransportMode::Udp {
                    bind_addr: cli.bind,
                    static_lookup: lookup,
                },
            },
            bootstrap_eps,
            verifier,
        )
        .await?,
    );

    for &(nid, ep_id) in &bootstrap_peers {
        if nid != my_nid {
            node.register_known_endpoint(nid, ep_id).await;
        }
    }

    let services = attach_services(&node, &cli, &cli.data_dir).await?;

    eprintln!(
        "[lemmarium-node] Started | network={:?} verifier={:?} node_id={} endpoint_id={} archive={} serve_catalog={} serve_snapshots={} genesis_hash={}",
        network,
        cli.verifier,
        hex::encode(node.node_id()),
        node.endpoint_id(),
        is_archive,
        cli.serve_catalog || cli.serve_snapshots,
        cli.serve_snapshots,
        hex::encode(genesis.genesis_hash())
    );

    let dial_task = if !bootstrap_peers.is_empty() {
        let dial_node = node.clone();
        Some(tokio::spawn(async move {
            loop {
                for &(nid, ep_id) in &bootstrap_peers {
                    if nid != my_nid {
                        let _ = dial_node.connect_peer(nid, ep_id).await;
                    }
                }
                tokio::time::sleep(Duration::from_millis(2_000)).await;
            }
        }))
    } else {
        None
    };

    let deadline = cli
        .max_run_secs
        .filter(|&s| s > 0)
        .map(|s| Instant::now() + Duration::from_secs(s));

    run_event_loop(&node, cli.status_out.as_deref(), deadline).await;

    if let Some(t) = dial_task {
        t.abort();
    }
    services.shutdown().await;
    if let Ok(owned) = Arc::try_unwrap(node) {
        owned.shutdown().await;
    }
    Ok(())
}

async fn run_cluster_node(
    cli: Cli,
    cluster_path: PathBuf,
    verifier: Arc<dyn ProofVerifier>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cluster: ClusterConfig = serde_json::from_slice(&fs::read(&cluster_path)?)?;
    let my_idx = cli.index.ok_or("missing --index for --cluster mode")?;
    let max_run_secs = cli.max_run_secs.unwrap_or(120);

    let my_spec = cluster
        .nodes
        .iter()
        .find(|n| n.idx == my_idx)
        .ok_or("index not found in cluster.json")?
        .clone();

    let mut params = ProtocolParams::devnet_v1();
    params.steady_witness_count = cluster.witness_count;

    let (genesis, peer_infos, lookup) = build_cluster_genesis_and_peers(&cluster);
    let gh = genesis.genesis_hash();
    let (my_auth, my_bls, my_iroh_sk) = derive_cluster_node_keys(my_idx);

    let bootstrap_eps: Vec<_> = if my_spec.gossip_bootstrap.is_empty() {
        peer_infos
            .iter()
            .filter(|(idx, _, _)| *idx != my_idx)
            .map(|(_, _, ep)| *ep)
            .collect()
    } else {
        my_spec
            .gossip_bootstrap
            .iter()
            .filter(|&&idx| idx != my_idx)
            .filter_map(|&idx| {
                peer_infos
                    .iter()
                    .find(|(p_idx, _, _)| *p_idx == idx)
                    .map(|(_, _, ep)| *ep)
            })
            .collect()
    };

    let node = Arc::new(
        LiveP2pNode::start_with_verifier(
            LiveNodeConfig {
                genesis,
                genesis_goals: Vec::new(),
                params,
                lips: LipRegistry::new(),
                auth_keypair: my_auth,
                bls_secret: my_bls,
                iroh_secret: my_iroh_sk,
                is_archive: my_spec.is_archive || cli.is_archive(),
                data_dir: Some(cli.data_dir.clone()),
                round_timeout: Duration::from_millis(cluster.round_timeout_ms),
                block_interval: Duration::from_millis(cluster.block_interval_ms),
                auto_produce_blocks: true,
                max_auto_height: cluster.target_height,
                byzantine: parse_byzantine(&my_spec.byzantine),
                transport: P2pTransportMode::Udp {
                    bind_addr: my_spec.addr,
                    static_lookup: lookup,
                },
            },
            bootstrap_eps,
            verifier,
        )
        .await?,
    );

    let services = attach_services(&node, &cli, &cli.data_dir).await?;

    // Register ALL cluster peers in `known_endpoints` directory (without dialing!) so dynamically
    // VRF-elected witnesses for any height can open on-demand BFT streams even on a sparse overlay!
    for &(idx, nid, ep_id) in &peer_infos {
        if idx != my_idx {
            node.register_known_endpoint(nid, ep_id).await;
        }
    }

    // Queue heavy ML-DSA-44 block body if configured and not already past `heavy_block_height`
    if cluster.heavy_block_height > 0
        && cluster.heavy_block_tx_count > 0
        && node.latest_height() < cluster.heavy_block_height
    {
        let heavy_body = if let Some(path) = &cli.heavy_body_file {
            let raw = fs::read(path)?;
            BlockBody::decode_canonical(&raw).map_err(|e| format!("decode heavy body: {e:?}"))?
        } else {
            build_heavy_mldsa_airdrop_body(
                Network::Devnet,
                gh,
                cluster.heavy_block_height - 1,
                cluster.heavy_block_tx_count,
            )
        };
        node.queue_body_for_height(cluster.heavy_block_height, heavy_body);
    }

    // Determine sparse `/lemmarium/wire/1` neighbor subset (or full mesh when `peers` is empty)
    let dial_peers: Vec<(usize, NodeId, EndpointId)> = if my_spec.peers.is_empty() {
        peer_infos
            .iter()
            .copied()
            .filter(|(idx, _, _)| *idx != my_idx)
            .collect()
    } else {
        my_spec
            .peers
            .iter()
            .filter(|&&idx| idx != my_idx)
            .filter_map(|&idx| {
                peer_infos
                    .iter()
                    .copied()
                    .find(|(p_idx, _, _)| *p_idx == idx)
            })
            .collect()
    };

    // Dial sparse neighbors concurrently in background (staggered slightly on startup for 64+ procs)
    let dial_node = node.clone();
    let dial_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis((my_idx as u64 % 32) * 20)).await;
        let dial_sem = Arc::new(tokio::sync::Semaphore::new(4));
        loop {
            let mut futs = Vec::with_capacity(dial_peers.len());
            for &(idx, nid, ep_id) in &dial_peers {
                if idx != my_idx {
                    let n = dial_node.clone();
                    let sem = dial_sem.clone();
                    futs.push(tokio::spawn(async move {
                        let Ok(_p) = sem.acquire_owned().await else {
                            return;
                        };
                        let _ = n.connect_peer(nid, ep_id).await;
                    }));
                }
            }
            for f in futs {
                let _ = f.await;
            }
            tokio::time::sleep(Duration::from_millis(1_500)).await;
        }
    });

    let deadline = if max_run_secs == 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_secs(max_run_secs))
    };

    run_event_loop(&node, cli.status_out.as_deref(), deadline).await;

    dial_task.abort();
    services.shutdown().await;
    if let Ok(owned) = Arc::try_unwrap(node) {
        owned.shutdown().await;
    }
    Ok(())
}
