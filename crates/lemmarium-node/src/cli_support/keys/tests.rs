use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use iroh::SecretKey;
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, sha256};
use crate::archive::{MAX_GENESIS_GOALS_ZSTD_BYTES, encode_genesis_goals_zstd};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed};
use lemmarium_protocol::types::{Network, RecoveryTuple};
use serde_json::Value as JsonValue;

use super::bootstrap::{parse_bootstrap_toml, parse_bootstrap_toml_with_options};
use super::genesis::parse_genesis_json;
use super::{
    load_bootstrap_config, load_genesis_file, load_genesis_goals_file, load_recovery_bundle,
    load_recovery_toml, validate_bootstrap_addr_str,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_keys_dir(tag: &str) -> std::path::PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "lemmarium_node_keys_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_test_seed(tag: u8) -> GenesisSeed {
    let mut s = [0u8; 32];
    s[0] = tag;
    s[1] = 0x55;
    let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&s, b"keys-test-bls").unwrap();
    GenesisSeed {
        auth_pubkey: auth.public_key(),
        seed_pubkey: bls.public_key(),
        reward_wallet: [tag; 32],
        is_archive: true,
    }
}

#[test]
fn load_genesis_goals_file_handles_empty_large_and_rejects_over_1_mib_compressed() {
    let dir = temp_keys_dir("genesis_goals");

    // 1. Empty canonical CBOR array `[]` (`0x80`) loads cleanly.
    let empty_path = dir.join("empty.cbor.zst");
    let empty_raw = encode_cbor(&CborValue::Array(Vec::new()));
    assert_eq!(empty_raw, vec![0x80]);
    fs::write(&empty_path, encode_genesis_goals_zstd(&empty_raw).unwrap()).unwrap();
    assert!(load_genesis_goals_file(&empty_path).unwrap().is_empty());

    // 2. Large (> 256 KiB raw, <= 1 MiB compressed) genesis goals file loads cleanly.
    let large_stmt = b"module\n@[expose] public def GoalStatement : Prop := True\n".repeat(400);
    let mut goals = Vec::new();
    for idx in 0..20usize {
        goals.push(GenesisGoalEntry {
            goal_id: format!("seed/goal-{idx:03}"),
            title: format!("Seed Goal #{idx}"),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 10 * LEMMA_PER_QED,
            statement_raw_bytes: large_stmt.clone(),
        });
    }
    let raw_large = encode_cbor(&CborValue::Array(
        goals.iter().map(CanonicalCbor::to_cbor).collect(),
    ));
    assert!(raw_large.len() > 262_145);
    let large_zstd = encode_genesis_goals_zstd(&raw_large).unwrap();
    assert!(large_zstd.len() <= MAX_GENESIS_GOALS_ZSTD_BYTES);
    let large_path = dir.join("large.cbor.zst");
    fs::write(&large_path, &large_zstd).unwrap();
    let loaded = load_genesis_goals_file(&large_path).unwrap();
    assert_eq!(loaded.len(), goals.len());
    assert_eq!(loaded[0].goal_id, "seed/goal-000");

    // 3. Compressed file exceeding 1 MiB (`MAX_GENESIS_GOALS_ZSTD_BYTES`) is rejected before decode.
    let oversized_path = dir.join("oversized.cbor.zst");
    fs::write(
        &oversized_path,
        vec![0xAAu8; MAX_GENESIS_GOALS_ZSTD_BYTES + 1],
    )
    .unwrap();
    let err = load_genesis_goals_file(&oversized_path)
        .expect_err("file > 1 MiB compressed must fail");
    assert!(
        err.contains("exceeds maximum compressed size"),
        "unexpected error: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_10_genesis_json_matches_cbor_hash_and_rejects_production_devnet_overrides() {
    let dir = temp_keys_dir("genesis_json");
    let mut seeds: Vec<GenesisSeed> = (1..=4).map(make_test_seed).collect();
    seeds.sort_by_key(GenesisSeed::node_id);

    let empty_root = merkle_root(&[]);
    let expected = GenesisConfig {
        version: 1,
        network: Network::Testnet,
        genesis_seed: sha256(b"audit-10-seed"),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: sha256(b"audit-10-manifest"),
        genesis_seeds: seeds.clone(),
        genesis_goals_merkle_root: empty_root,
        devnet_overrides: None,
    };

    let seeds_json: Vec<JsonValue> = seeds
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

    let json_doc = serde_json::json!({
        "version": 1,
        "network": "testnet",
        "genesis_seed": format!("sha256:{}", hex::encode(expected.genesis_seed)),
        "initial_foundation": expected.initial_foundation,
        "mathlib_manifest_sha256": format!("sha256:{}", hex::encode(expected.mathlib_manifest_sha256)),
        "genesis_seeds": seeds_json,
        "genesis_goals_merkle_root": format!("sha256:{}", hex::encode(empty_root)),
    });

    let json_path = dir.join("genesis.json");
    fs::write(&json_path, serde_json::to_vec_pretty(&json_doc).unwrap()).unwrap();
    let parsed = load_genesis_file(&json_path).expect("valid SPEC-01 genesis.json must load");
    assert_eq!(parsed, expected);
    assert_eq!(parsed.genesis_hash(), expected.genesis_hash());

    // Production network MUST reject ANY `devnet_overrides` key (even null!)
    let mut prod_with_ov = json_doc.clone();
    prod_with_ov
        .as_object_mut()
        .unwrap()
        .insert("devnet_overrides".into(), JsonValue::Null);
    let err = parse_genesis_json(&serde_json::to_string(&prod_with_ov).unwrap())
        .expect_err("production genesis.json with devnet_overrides key must fail");
    assert!(err.contains("devnet_overrides"), "{err}");

    // Devnet JSON WITH valid devnet_overrides round-trips & derives overrides cleanly!
    let mut dev_doc = json_doc;
    dev_doc
        .as_object_mut()
        .unwrap()
        .insert("network".into(), JsonValue::String("devnet".into()));
    dev_doc.as_object_mut().unwrap().insert(
        "devnet_overrides".into(),
        serde_json::json!({
            "allow_single_node_bootstrap": true,
            "block_duration_sec": 55
        }),
    );
    let parsed_dev = parse_genesis_json(&serde_json::to_string(&dev_doc).unwrap())
        .expect("valid devnet genesis.json with overrides must load");
    let params = parsed_dev.derive_protocol_params().unwrap();
    assert!(params.allow_single_node_bootstrap);
    assert_eq!(params.block_duration_sec, 55);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_10_bootstrap_toml_parses_multi_addrs_ipv6_and_relays() {
    let dir = temp_keys_dir("bootstrap_toml");
    let ep1 = SecretKey::from_bytes(&[0x11; 32]).public();
    let ep2 = SecretKey::from_bytes(&[0x22; 32]).public();
    let nid1 = hex::encode([0xA1u8; 32]);
    let nid2 = hex::encode([0xB2u8; 32]);

    let toml_text = format!(
        r#"
# Official SPEC-01 §5.3 bootstrap.toml
iroh_relays = [
  "https://relay1.lemmarium.org",
  "https://relay2.lemmarium.org",
]
allow_public_iroh_relays = true

bootstrap_peers = [
  {{ endpoint_id = "{ep1}", node_id = "{nid1}", direct_addrs = ["127.0.0.1:4001", "127.0.0.1:4002"] }},
  {{ endpoint_id = "{ep2}", node_id = "{nid2}", direct_addrs = ["[::1]:4003"] }},
]
mathlib_mirrors = ["https://r2.lemmarium.org/mathlib/"]
default_rpc_urls = ["https://rpc1.lemmarium.org"]
"#
    );

    let toml_path = dir.join("bootstrap.toml");
    fs::write(&toml_path, toml_text).unwrap();
    let cfg = load_bootstrap_config(&toml_path).expect("SPEC-01 bootstrap.toml must parse");
    assert_eq!(cfg.peers.len(), 2);
    assert_eq!(cfg.iroh_relays.len(), 2);
    assert!(cfg.allow_public_iroh_relays);
    assert!(!cfg.is_isolated());

    // Verify multi-address preservation in MemoryLookup!
    let info1 = cfg
        .lookup
        .get_endpoint_info(ep1)
        .expect("ep1 must be in MemoryLookup");
    let ips1: Vec<SocketAddr> = info1.ip_addrs().copied().collect();
    assert_eq!(ips1.len(), 2);
    assert!(ips1.contains(&"127.0.0.1:4001".parse().unwrap()));
    assert!(ips1.contains(&"127.0.0.1:4002".parse().unwrap()));

    let info2 = cfg
        .lookup
        .get_endpoint_info(ep2)
        .expect("ep2 must be in MemoryLookup");
    let ips2: Vec<SocketAddr> = info2.ip_addrs().copied().collect();
    assert_eq!(ips2, vec!["[::1]:4003".parse::<SocketAddr>().unwrap()]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_09_recovery_toml_and_bundle_cbor_roundtrip() {
    let dir = temp_keys_dir("recovery_formats");
    let mut seeds: Vec<GenesisSeed> = (11..=14).map(make_test_seed).collect();
    seeds.sort_by_key(GenesisSeed::node_id);

    let prev_ctx = sha256(b"prev-chain-ctx");
    let halt_hash = sha256(b"halt-block-hash");
    let expected = RecoveryTuple {
        version: 1,
        network: Network::Testnet,
        prev_chain_hash: prev_ctx,
        halt_block: 7,
        halt_block_hash: halt_hash,
        recovery_seeds: seeds.clone(),
    };

    let mut seed_lines = String::new();
    for s in &seeds {
        seed_lines.push_str(&format!(
            "  {{ auth_pubkey = [{}, \"{}\"], seed_pubkey = [{}, \"{}\"], reward_wallet = \"{}\", is_archive = {} }},\n",
            s.auth_pubkey.alg_id,
            hex::encode(&s.auth_pubkey.pk_bytes),
            s.seed_pubkey.seed_alg_id,
            hex::encode(&s.seed_pubkey.pk_bytes),
            hex::encode(s.reward_wallet),
            s.is_archive,
        ));
    }

    let toml_text = format!(
        "version = 1\nnetwork = \"testnet\"\nprev_chain_hash = \"sha256:{}\"\nhalt_block = 7\nhalt_block_hash = \"sha256:{}\"\nrecovery_seeds = [\n{}]\n",
        hex::encode(prev_ctx),
        hex::encode(halt_hash),
        seed_lines
    );
    let toml_path = dir.join("recovery.toml");
    fs::write(&toml_path, toml_text).unwrap();
    let parsed = load_recovery_toml(&toml_path).expect("valid recovery.toml must parse");
    assert_eq!(parsed, expected);

    // Chained 2-entry `recovery_bundle.cbor` roundtrip!
    let rec2 = RecoveryTuple {
        version: 1,
        network: Network::Testnet,
        prev_chain_hash: expected.recovery_hash(),
        halt_block: 15,
        halt_block_hash: sha256(b"halt-block-15"),
        recovery_seeds: seeds,
    };
    let bundle_cbor = encode_cbor(&CborValue::Array(vec![expected.to_cbor(), rec2.to_cbor()]));
    let bundle_path = dir.join("recovery_bundle.cbor");
    fs::write(&bundle_path, bundle_cbor).unwrap();
    let loaded_bundle = load_recovery_bundle(&bundle_path).unwrap();
    assert_eq!(loaded_bundle, vec![expected, rec2]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dns_bootstrap_addr_validation_and_resolution() {
    // 1. Canonical normalization for IPv4, IPv6, and DNS hostnames
    assert_eq!(
        validate_bootstrap_addr_str("203.0.113.5:9000", "a").unwrap(),
        "203.0.113.5:9000"
    );
    assert_eq!(
        validate_bootstrap_addr_str("[::1]:9000", "a").unwrap(),
        "[::1]:9000"
    );
    assert_eq!(
        validate_bootstrap_addr_str("Seed0.Devnet.Lemmarium.Org:9000", "a").unwrap(),
        "seed0.devnet.lemmarium.org:9000"
    );
    assert_eq!(
        validate_bootstrap_addr_str("seed0.lemmarium.org.:9000", "a").unwrap(),
        "seed0.lemmarium.org:9000"
    );

    // 2. Reject malformed addresses, schemes, paths, zero ports, and bad labels
    for bad in [
        "",
        "127.0.0.1:0",
        "localhost:0",
        "seed0.lemmarium.org",
        "https://seed0.lemmarium.org:9000",
        "seed0.lemmarium.org:9000/path",
        "999.999.999.999:9000",
        "[::1:9000",
        "-bad.lemmarium.org:9000",
        "bad..lemmarium.org:9000",
        "bad host:9000",
    ] {
        assert!(
            validate_bootstrap_addr_str(bad, "test").is_err(),
            "expected '{bad}' to be rejected"
        );
    }

    // 3. Live OS DNS resolution for `localhost:19900` inside `parse_bootstrap_toml`
    let ep1 = SecretKey::from_bytes(&[0x55; 32]).public();
    let nid1 = hex::encode([0x77u8; 32]);
    let live_toml = format!(
        r#"
allow_public_iroh_relays = false
iroh_relays = []

[[bootstrap_peers]]
node_id = "{nid1}"
endpoint_id = "{ep1}"
direct_addrs = ["localhost:19900"]
"#
    );
    let cfg = parse_bootstrap_toml(&live_toml).expect("localhost DNS bootstrap must resolve");
    assert_eq!(cfg.peers.len(), 1);
    let info = cfg
        .lookup
        .get_endpoint_info(ep1)
        .expect("resolved localhost must populate MemoryLookup");
    let ips: Vec<SocketAddr> = info.ip_addrs().copied().collect();
    assert!(
        !ips.is_empty() && ips.iter().all(|sa| sa.port() == 19900 && sa.ip().is_loopback()),
        "expected loopback port 19900, got {ips:?}"
    );

    // 4. Offline syntax-only check accepts unpropagated domain, whereas live parse fails closed
    //    when relays are disabled and DNS cannot resolve!
    let unresolvable_toml = format!(
        r#"
allow_public_iroh_relays = false
iroh_relays = []

[[bootstrap_peers]]
node_id = "{nid1}"
endpoint_id = "{ep1}"
direct_addrs = ["seed0.definitely-nonexistent.invalid:9000"]
"#
    );
    let syntax_cfg = parse_bootstrap_toml_with_options(&unresolvable_toml, false)
        .expect("syntax-only validation must accept valid DNS hostname offline");
    assert_eq!(syntax_cfg.peers.len(), 1);

    let err = parse_bootstrap_toml(&unresolvable_toml)
        .err()
        .expect("live bootstrap with relays disabled must fail closed on DNS failure");
    assert!(err.contains("failed to resolve"), "unexpected error: {err}");
}

#[test]
fn load_or_create_node_keys_uses_single_seed_and_checks_endpoint_integrity() {
    let dir = temp_keys_dir("single_seed_node_keys");
    let (auth1, bls1, iroh1) =
        super::load_or_create_node_keys(&dir, crate::cli_support::KeyAlgArg::Mldsa44).unwrap();
    let key_path = dir.join("keys").join("node.key.json");
    let raw = fs::read_to_string(&key_path).unwrap();
    let doc: JsonValue = serde_json::from_str(&raw).unwrap();
    let obj = doc.as_object().unwrap();
    assert_eq!(obj.len(), 5, "expected exact 5-field single-seed schema: {raw}");
    assert_eq!(obj.get("version").and_then(JsonValue::as_u64), Some(1));
    assert_eq!(obj.get("alg").and_then(JsonValue::as_str), Some("mldsa44"));
    assert!(obj.contains_key("seed_hex"));
    assert_eq!(
        obj.get("node_id").and_then(JsonValue::as_str),
        Some(hex::encode(auth1.public_key().derive_node_id()).as_str())
    );
    assert_eq!(
        obj.get("endpoint_id").and_then(JsonValue::as_str),
        Some(iroh1.public().to_string().as_str())
    );

    // Reloading yields identical keys (even if caller passes a different default KeyAlgArg)
    let (auth2, bls2, iroh2) =
        super::load_or_create_node_keys(&dir, crate::cli_support::KeyAlgArg::Ed25519).unwrap();
    assert_eq!(auth2.public_key(), auth1.public_key());
    assert_eq!(bls2.public_key(), bls1.public_key());
    assert_eq!(iroh2.public(), iroh1.public());

    // Tampered endpoint_id must fail closed
    let bad_ep = SecretKey::from_bytes(&[0x99; 32]).public().to_string();
    let tampered = raw.replace(&iroh1.public().to_string(), &bad_ep);
    crate::admin::write_restricted_file(&key_path, tampered.as_bytes()).unwrap();
    let err = super::load_or_create_node_keys(&dir, crate::cli_support::KeyAlgArg::Mldsa44)
        .err()
        .expect("tampered endpoint_id must fail closed");
    assert!(err.contains("endpoint_id mismatch"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}
