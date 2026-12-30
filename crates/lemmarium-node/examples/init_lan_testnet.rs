#![forbid(unsafe_code)]
//! Generates a complete multi-host LAN Testnet bundle (`SPEC-01 §5.1` `genesis.json`,
//! Zstd-12 `genesis-goals.cbor.zst`, `SPEC-01 §5.3` `bootstrap_*.toml`, `0600` ML-DSA-44
//! `node.key.json` files, and `manifest.json`) for real multi-machine WSL2 + Hermes runs.
//!
//! Usage:
//!   cargo run --release -p lemmarium-node --example init_lan_testnet -- \
//!     <out_dir> <wsl_lan_ip> <hermes_lan_ip>

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use iroh::SecretKey;
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ML_DSA_44, sha256};
use lemmarium_node::admin::write_restricted_file;
use lemmarium_node::archive::encode_genesis_goals_zstd;
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{DevnetOverrides, GenesisConfig, GenesisGoalEntry, GenesisSeed};
use lemmarium_protocol::types::Network;
use serde::Serialize;

#[derive(Serialize)]
struct NodeKeyFileOut {
    version: u8,
    alg: String,
    alg_id: u8,
    auth_seed_hex: String,
    bls_seed_hex: String,
    iroh_seed_hex: String,
    node_id: String,
    endpoint_id: String,
}

#[derive(Clone, Serialize)]
struct NodeManifest {
    name: String,
    idx: usize,
    host: String,
    is_seed: bool,
    is_archive: bool,
    node_id: String,
    endpoint_id: String,
    p2p_addr: String,
    rpc_addr: String,
    admin_addr: String,
    reward_wallet: String,
}

fn write_bootstrap_toml(path: &Path, peers: &[&NodeManifest], rpc_urls: &[String]) {
    let mut out = String::new();
    out.push_str("# Lemmarium SPEC-01 §5.3 LAN Multi-Host Bootstrap Configuration\n");
    out.push_str("allow_public_iroh_relays = false\n");
    out.push_str("iroh_relays = []\n");
    out.push_str("default_rpc_urls = [\n");
    for url in rpc_urls {
        out.push_str(&format!("  \"{url}\",\n"));
    }
    out.push_str("]\n\n");
    for p in peers {
        out.push_str("[[bootstrap_peers]]\n");
        out.push_str(&format!("node_id = \"{}\"\n", p.node_id));
        out.push_str(&format!("endpoint_id = \"{}\"\n", p.endpoint_id));
        out.push_str(&format!("direct_addrs = [\"{}\"]\n\n", p.p2p_addr));
    }
    fs::write(path, out).expect("write bootstrap toml");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if !(4..=5).contains(&args.len()) {
        eprintln!(
            "Usage: {} <out_dir> <wsl_lan_ip> <hermes_lan_ip> [block_duration_sec]",
            args.first().map(String::as_str).unwrap_or("init_lan_testnet")
        );
        std::process::exit(2);
    }
    let out_dir = PathBuf::from(&args[1]);
    let wsl_ip = &args[2];
    let hermes_ip = &args[3];
    let block_duration_sec: u64 = args
        .get(4)
        .map(|s| {
            s.parse::<u64>()
                .expect("block_duration_sec must be positive u64")
        })
        .unwrap_or(3);
    fs::create_dir_all(&out_dir).expect("create out_dir");

    struct LanNodeSpec {
        name: &'static str,
        idx: usize,
        host: &'static str,
        is_seed: bool,
        is_archive: bool,
        p2p_port: u16,
        rpc_port: u16,
        admin_port: u16,
    }

    // 6 genesis seed validators (4 on WSL2 + 2 on Hermes, W=5, Q=4, f=1, 3 Archive DA)
    // + 1 late-joining non-seed cold Archive node `n6` on WSL2.
    let specs: &[LanNodeSpec] = &[
        LanNodeSpec { name: "n0", idx: 0, host: "wsl", is_seed: true, is_archive: true, p2p_port: 19100, rpc_port: 19150, admin_port: 19160 },
        LanNodeSpec { name: "n1", idx: 1, host: "wsl", is_seed: true, is_archive: false, p2p_port: 19101, rpc_port: 19151, admin_port: 19161 },
        LanNodeSpec { name: "n2", idx: 2, host: "wsl", is_seed: true, is_archive: true, p2p_port: 19102, rpc_port: 19152, admin_port: 19162 },
        LanNodeSpec { name: "n3", idx: 3, host: "wsl", is_seed: true, is_archive: false, p2p_port: 19103, rpc_port: 19153, admin_port: 19163 },
        LanNodeSpec { name: "n4", idx: 4, host: "hermes", is_seed: true, is_archive: true, p2p_port: 19104, rpc_port: 19154, admin_port: 19164 },
        LanNodeSpec { name: "n5", idx: 5, host: "hermes", is_seed: true, is_archive: false, p2p_port: 19105, rpc_port: 19155, admin_port: 19165 },
        LanNodeSpec { name: "n6", idx: 6, host: "wsl", is_seed: false, is_archive: true, p2p_port: 19106, rpc_port: 19156, admin_port: 19166 },
    ];

    let mut manifests = Vec::with_capacity(specs.len());
    let mut seeds = Vec::new();

    for spec in specs {
        let &LanNodeSpec {
            name,
            idx,
            host,
            is_seed,
            is_archive,
            p2p_port,
            rpc_port,
            admin_port,
        } = spec;
        let auth_seed = sha256(&format!("lemmarium-lan-v1-auth-{idx}").into_bytes());
        let bls_seed = sha256(&format!("lemmarium-lan-v1-bls-{idx}").into_bytes());
        let iroh_seed = sha256(&format!("lemmarium-lan-v1-iroh-{idx}").into_bytes());

        let auth = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &auth_seed).expect("mldsa44");
        let bls = BlsSecretKey::keygen_ietf(&bls_seed, b"lemmarium-node-bls").expect("bls");
        let iroh_sk = SecretKey::from_bytes(&iroh_seed);

        let nid = auth.public_key().derive_node_id();
        let ep_id = iroh_sk.public();
        let reward_wallet = sha256(&[b"lemmarium-lan-reward-".as_slice(), &nid].concat());

        let key_file = NodeKeyFileOut {
            version: 1,
            alg: "mldsa44".into(),
            alg_id: SIG_ALG_ML_DSA_44,
            auth_seed_hex: hex::encode(auth_seed),
            bls_seed_hex: hex::encode(bls_seed),
            iroh_seed_hex: hex::encode(iroh_seed),
            node_id: hex::encode(nid),
            endpoint_id: ep_id.to_string(),
        };
        let node_key_path = out_dir.join(format!("nodes/{name}/keys/node.key.json"));
        let key_bytes = serde_json::to_vec_pretty(&key_file).expect("serialize key");
        write_restricted_file(&node_key_path, &key_bytes).expect("write restricted node.key.json");

        if is_seed {
            seeds.push(GenesisSeed {
                auth_pubkey: auth.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet,
                is_archive,
            });
        }

        let ip = if host == "hermes" { hermes_ip } else { wsl_ip };
        manifests.push(NodeManifest {
            name: name.into(),
            idx,
            host: host.into(),
            is_seed,
            is_archive,
            node_id: hex::encode(nid),
            endpoint_id: ep_id.to_string(),
            p2p_addr: format!("{ip}:{p2p_port}"),
            rpc_addr: format!("{ip}:{rpc_port}"),
            admin_addr: format!("127.0.0.1:{admin_port}"),
            reward_wallet: hex::encode(reward_wallet),
        });
    }

    // Sort genesis seeds strictly by ascending `node_id` (`SPEC-01 §5.1`).
    seeds.sort_by_key(GenesisSeed::node_id);

    // 3 real Lean 4.36.0 seed goals (sorted by `goal_id`).
    let mut goals = vec![
        GenesisGoalEntry {
            goal_id: "lan/cube-expand".into(),
            title: "Binomial Cube Identity on Int".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 20 * LEMMA_PER_QED,
            statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := \xE2\x88\x80 a b : Int, (a + b) ^ 3 = a ^ 3 + 3 * a ^ 2 * b + 3 * a * b ^ 2 + b ^ 3\n".to_vec(),
        },
        GenesisGoalEntry {
            goal_id: "lan/sum-comm".into(),
            title: "Three-Term Int Addition Symmetry".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 15 * LEMMA_PER_QED,
            statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := \xE2\x88\x80 x y z : Int, (x + y) + z = z + (y + x)\n".to_vec(),
        },
        GenesisGoalEntry {
            goal_id: "lan/welcome-ring".into(),
            title: "Binomial Square Identity on Int".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 10 * LEMMA_PER_QED,
            statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := \xE2\x88\x80 a b : Int, (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2\n".to_vec(),
        },
    ];
    goals.sort_by(|a, b| a.goal_id.cmp(&b.goal_id));

    let goal_entries: Vec<(Vec<u8>, Vec<u8>)> = goals
        .iter()
        .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
        .collect();
    let goal_refs: Vec<(&[u8], &[u8])> = goal_entries
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let goals_root = merkle_root(&goal_refs);

    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: sha256(b"lemmarium-lan-2host-testbed-v1"),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: sha256(b"mathlib-v4.36.0-stripped-manifest"),
        genesis_seeds: seeds.clone(),
        genesis_goals_merkle_root: goals_root,
        devnet_overrides: Some(DevnetOverrides {
            block_duration_sec: Some(block_duration_sec),
            blocks_per_epoch: Some(12),
            lease_expiry_blocks: Some(30),
            medium_goal_delay_blocks: Some(2),
            ..Default::default()
        }),
    };
    genesis
        .validate_with_goals(&goals)
        .expect("genesis validate_with_goals");

    // Emit canonical CBOR + SPEC-01 §5.1 genesis.json + Zstd-12 genesis-goals.cbor.zst
    fs::write(out_dir.join("genesis.cbor"), genesis.encode_canonical()).expect("write genesis.cbor");
    let goals_cbor = encode_cbor(&CborValue::Array(
        goals.iter().map(CanonicalCbor::to_cbor).collect(),
    ));
    let goals_zstd = encode_genesis_goals_zstd(&goals_cbor).expect("encode_genesis_goals_zstd");
    fs::write(out_dir.join("genesis-goals.cbor.zst"), &goals_zstd)
        .expect("write genesis-goals.cbor.zst");

    let seeds_json: Vec<serde_json::Value> = seeds
        .iter()
        .map(|s| {
            serde_json::json!({
                "auth_pubkey": [s.auth_pubkey.alg_id, hex::encode(&s.auth_pubkey.pk_bytes)],
                "seed_pubkey": [s.seed_pubkey.seed_alg_id, hex::encode(&s.seed_pubkey.pk_bytes)],
                "reward_wallet": hex::encode(s.reward_wallet),
                "is_archive": s.is_archive,
            })
        })
        .collect();
    let genesis_json = serde_json::json!({
        "version": 1,
        "network": "devnet",
        "genesis_seed": format!("sha256:{}", hex::encode(genesis.genesis_seed)),
        "initial_foundation": genesis.initial_foundation,
        "mathlib_manifest_sha256": format!("sha256:{}", hex::encode(genesis.mathlib_manifest_sha256)),
        "genesis_seeds": seeds_json,
        "genesis_goals_merkle_root": format!("sha256:{}", hex::encode(genesis.genesis_goals_merkle_root)),
        "devnet_overrides": {
            "block_duration_sec": block_duration_sec,
            "blocks_per_epoch": 12,
            "lease_expiry_blocks": 30,
            "medium_goal_delay_blocks": 2,
        }
    });
    fs::write(
        out_dir.join("genesis.json"),
        serde_json::to_vec_pretty(&genesis_json).expect("json"),
    )
    .expect("write genesis.json");

    let seed_manifests: Vec<&NodeManifest> = manifests.iter().filter(|m| m.is_seed).collect();
    let hermes_manifests: Vec<&NodeManifest> = manifests
        .iter()
        .filter(|m| m.is_seed && m.host == "hermes")
        .collect();
    let rpc_urls: Vec<String> = vec![
        format!("http://{wsl_ip}:19150"),
        format!("http://{hermes_ip}:19154"),
    ];
    write_bootstrap_toml(&out_dir.join("bootstrap_wsl.toml"), &seed_manifests, &rpc_urls);
    write_bootstrap_toml(
        &out_dir.join("bootstrap_hermes.toml"),
        &hermes_manifests,
        &rpc_urls,
    );

    let manifest_doc = serde_json::json!({
        "genesis_hash": hex::encode(genesis.genesis_hash()),
        "genesis_goals_merkle_root": hex::encode(goals_root),
        "genesis_goals_zstd_bytes": goals_zstd.len(),
        "wsl_ip": wsl_ip,
        "hermes_ip": hermes_ip,
        "nodes": manifests,
    });
    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest_doc).expect("manifest json"),
    )
    .expect("write manifest.json");

    println!(
        "[INIT-LAN] Generated 6-validator + 1-cold-archive LAN bundle at {} | genesis_hash={} | goals=3 ({} B zstd-12)",
        out_dir.display(),
        hex::encode(genesis.genesis_hash()),
        goals_zstd.len()
    );
}
