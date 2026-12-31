use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use lemmarium_crypto::sha256;

use super::super::KeyAlgArg;
use super::super::keys::{
    load_bootstrap_config_syntax_only, load_genesis_file, load_genesis_goals_file,
};
use super::*;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_ceremony_dir(tag: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "lemmarium_init_net_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn external_pubkey_ceremony_and_generate_keys_roundtrip() {
    let dir = temp_ceremony_dir("ceremony");
    let ops_dir = dir.join("operators");
    fs::create_dir_all(&ops_dir).unwrap();

    // 1. Simulate 4 independent operators running `lemmarium-node keygen` on separate machines
    for i in 0..4usize {
        let kg = KeygenArgs {
            home: Some(ops_dir.join(format!("op-{i}-home"))),
            alg: KeyAlgArg::Mldsa44,
            name: Some(format!("val-{i}")),
            reward_wallet: None,
            archive: i % 2 == 0,
            direct_addrs: vec![format!("127.0.0.1:{}", 19200 + i)],
            out_pub: Some(ops_dir.join(format!("val-{i}.pub.json"))),
        };
        let pub_id = run_keygen_cli(&kg).expect("keygen must succeed");
        assert_eq!(pub_id.alg, "mldsa44");
        // Ensure private seed is NOT leaked into public JSON!
        let pub_text = fs::read_to_string(ops_dir.join(format!("val-{i}.pub.json"))).unwrap();
        assert!(!pub_text.contains("seed_hex"));
    }

    // 2. Write a real canonical Lean goal file & mock foundation-manifest.json
    let goals_dir = dir.join("goals");
    fs::create_dir_all(&goals_dir).unwrap();
    fs::write(
        goals_dir.join("square.lean"),
        "module\n-- comment gets stripped by canonicalizer\n@[expose] public def GoalStatement : Prop := ∀ a b : Int, (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2\n",
    )
    .unwrap();
    let manifest_hash = hex::encode(sha256(b"test-mathlib-v4.36.0"));
    fs::write(
        dir.join("foundation-manifest.json"),
        serde_json::json!({ "mathlib_manifest_sha256": manifest_hash }).to_string(),
    )
    .unwrap();

    // 3. Coordinator compiles Testnet ceremony from ONLY public descriptors (zero private keys!)
    let spec_path = dir.join("testnet-spec.toml");
    let spec_toml = format!(
        r#"
network = "testnet"
genesis_seed = "sha256:{seed}"
initial_foundation = "mathlib-v4.36.0"
mathlib_manifest_file = "foundation-manifest.json"
allow_public_iroh_relays = false
iroh_relays = []
default_rpc_urls = ["http://127.0.0.1:18545"]

[[nodes]]
name = "val-0"
pubkey_file = "operators/val-0.pub.json"

[[nodes]]
name = "val-1"
pubkey_file = "operators/val-1.pub.json"

[[nodes]]
name = "val-2"
pubkey_file = "operators/val-2.pub.json"

[[nodes]]
name = "val-3"
pubkey_file = "operators/val-3.pub.json"

[[goals]]
goal_id = "testnet/binomial-square"
title = "Binomial Square Identity"
escrow_qed = 25
statement_file = "goals/square.lean"
"#,
        seed = hex::encode(sha256(b"testnet-ceremony-v1")),
    );
    fs::write(&spec_path, spec_toml).unwrap();

    let out_dir = dir.join("dist-testnet");
    let manifest = run_init_network_cli(&InitNetworkArgs {
        spec: spec_path,
        out: out_dir.clone(),
        generate_keys: false,
        force: false,
    })
    .expect("external-pubkey testnet ceremony must succeed");

    assert_eq!(manifest.network, "testnet");
    assert_eq!(manifest.seed_count, 4);
    assert_eq!(manifest.archive_seed_count, 2);
    assert_eq!(manifest.goal_count, 1);
    assert!(!out_dir.join("nodes").exists());

    // Verify genesis.json strictly omits devnet_overrides on testnet
    let gen_json_text = fs::read_to_string(out_dir.join("genesis.json")).unwrap();
    assert!(!gen_json_text.contains("devnet_overrides"));

    // Verify reloaded goals have canonicalized comment-free Lean source
    let loaded_goals = load_genesis_goals_file(&out_dir.join("genesis-goals.cbor.zst")).unwrap();
    assert_eq!(loaded_goals.len(), 1);
    let stmt = String::from_utf8(loaded_goals[0].statement_raw_bytes.clone()).unwrap();
    assert!(!stmt.contains("comment gets stripped"));
    assert!(stmt.contains("def GoalStatement"));

    // 4. Test self-contained Devnet `--generate-keys` with `[devnet_overrides]`
    let dev_spec_path = dir.join("devnet-spec.toml");
    let dev_toml = format!(
        r#"
network = "devnet"
initial_foundation = "mathlib-v4.36.0"
mathlib_manifest_sha256 = "sha256:{manifest_hash}"

[devnet_overrides]
block_duration_sec = 5
blocks_per_epoch = 60
lease_expiry_blocks = 30
medium_goal_delay_blocks = 2

[[nodes]]
name = "dev-0"
is_archive = true
direct_addrs = ["127.0.0.1:19300"]

[[nodes]]
name = "dev-1"
is_archive = false
direct_addrs = ["127.0.0.1:19301"]

[[nodes]]
name = "dev-2"
is_archive = true
direct_addrs = ["127.0.0.1:19302"]

[[nodes]]
name = "dev-3"
is_archive = false
direct_addrs = ["127.0.0.1:19303"]

[[goals]]
goal_id = "devnet/binomial-square"
title = "Binomial Square"
escrow_qed = 10
statement_file = "goals/square.lean"
"#
    );
    fs::write(&dev_spec_path, dev_toml).unwrap();
    let dev_out = dir.join("dist-devnet");
    let dev_manifest = run_init_network_cli(&InitNetworkArgs {
        spec: dev_spec_path,
        out: dev_out.clone(),
        generate_keys: true,
        force: false,
    })
    .expect("devnet --generate-keys ceremony must succeed");
    assert_eq!(dev_manifest.seed_count, 4);
    assert!(dev_out.join("nodes/dev-0/keys/node.key.json").is_file());
    let dev_gen = load_genesis_file(&dev_out.join("genesis.json")).unwrap();
    assert_eq!(dev_gen.derive_protocol_params().unwrap().block_duration_sec, 5);

    // 5. Production Mainnet MUST reject `--generate-keys` and `[devnet_overrides]`
    let main_spec = dir.join("mainnet-spec.toml");
    fs::write(
        &main_spec,
        format!(
            "network = \"mainnet\"\ngenesis_seed = \"sha256:{manifest_hash}\"\nmathlib_manifest_sha256 = \"sha256:{manifest_hash}\"\n[[nodes]]\nname = \"m0\"\n"
        ),
    )
    .unwrap();
    let err = run_init_network_cli(&InitNetworkArgs {
        spec: main_spec,
        out: dir.join("dist-main"),
        generate_keys: true,
        force: false,
    })
    .expect_err("mainnet must reject --generate-keys");
    assert!(err.contains("SECURITY VIOLATION"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_network_rejects_sorry_in_seed_goal() {
    let dir = temp_ceremony_dir("bad_goal");
    let manifest_hash = hex::encode(sha256(b"m"));
    let spec_path = dir.join("bad-spec.toml");
    fs::write(
        &spec_path,
        format!(
            r#"
network = "devnet"
mathlib_manifest_sha256 = "sha256:{manifest_hash}"
[devnet_overrides]
allow_single_node_bootstrap = true
[[nodes]]
name = "n0"
is_archive = true
direct_addrs = ["127.0.0.1:19400"]
[[goals]]
goal_id = "devnet/bad"
title = "Bad Goal"
escrow_qed = 10
statement = "module\n@[expose] public def GoalStatement : Prop := by sorry\n"
"#
        ),
    )
    .unwrap();
    let err = run_init_network_cli(&InitNetworkArgs {
        spec: spec_path,
        out: dir.join("out"),
        generate_keys: true,
        force: false,
    })
    .expect_err("seed goal containing sorry must be rejected");
    assert!(err.contains("static escape"), "unexpected error: {err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn single_domain_entrypoint_ceremony_decouples_identity_from_peer_addrs() {
    let dir = temp_ceremony_dir("single_domain_entrypoint");
    let ops_dir = dir.join("operators");
    fs::create_dir_all(&ops_dir).unwrap();

    // seed-0 registers ONLY a DNS domain entrypoint; seed-1..3 run keygen with ZERO direct_addrs!
    for i in 0..4usize {
        let direct_addrs = if i == 0 {
            vec!["Seed0.Devnet.Lemmarium.Invalid:9000".to_string()]
        } else {
            Vec::new()
        };
        let kg = KeygenArgs {
            home: Some(ops_dir.join(format!("seed-{i}-home"))),
            alg: KeyAlgArg::Mldsa44,
            name: Some(format!("seed-{i}")),
            reward_wallet: None,
            archive: i < 2,
            direct_addrs,
            out_pub: Some(ops_dir.join(format!("seed-{i}.pub.json"))),
        };
        let pub_id = run_keygen_cli(&kg).expect("keygen must succeed");
        if i == 0 {
            assert_eq!(
                pub_id.direct_addrs,
                vec!["seed0.devnet.lemmarium.invalid:9000".to_string()]
            );
        } else {
            assert!(pub_id.direct_addrs.is_empty());
        }
    }

    let manifest_hash = hex::encode(sha256(b"mathlib-v4.36.0"));
    let spec_path = dir.join("devnet1-spec.toml");
    let spec_toml = format!(
        r#"
network = "testnet"
genesis_seed = "sha256:{seed}"
initial_foundation = "mathlib-v4.36.0"
mathlib_manifest_sha256 = "sha256:{manifest_hash}"
allow_public_iroh_relays = true
iroh_relays = []

[[nodes]]
name = "seed-0"
pubkey_file = "operators/seed-0.pub.json"

[[nodes]]
name = "seed-1"
pubkey_file = "operators/seed-1.pub.json"

[[nodes]]
name = "seed-2"
pubkey_file = "operators/seed-2.pub.json"

[[nodes]]
name = "seed-3"
pubkey_file = "operators/seed-3.pub.json"
"#,
        seed = hex::encode(sha256(b"devnet1-domain-entrypoint")),
    );
    fs::write(&spec_path, spec_toml).unwrap();

    let out_dir = dir.join("dist-devnet1");
    let manifest = run_init_network_cli(&InitNetworkArgs {
        spec: spec_path,
        out: out_dir.clone(),
        generate_keys: false,
        force: false,
    })
    .expect("single-domain-entrypoint ceremony must succeed offline");

    // 1. Genesis MUST include all 4 seeds with ZERO IPs or domain names!
    assert_eq!(manifest.seed_count, 4);
    assert_eq!(manifest.archive_seed_count, 2);
    let gen_text = fs::read_to_string(out_dir.join("genesis.json")).unwrap();
    assert!(!gen_text.contains("seed0.devnet.lemmarium.invalid"));
    let loaded_gen = load_genesis_file(&out_dir.join("genesis.json")).unwrap();
    assert_eq!(loaded_gen.genesis_seeds.len(), 4);

    // 2. bootstrap.toml MUST emit ONLY seed-0 (the single permanent domain entrypoint)!
    let boot_text = fs::read_to_string(out_dir.join("bootstrap.toml")).unwrap();
    assert_eq!(
        boot_text.matches("[[bootstrap_peers]]").count(),
        1,
        "bootstrap.toml must list only permanent entrypoint(s), got:\n{boot_text}"
    );
    assert!(boot_text.contains("seed0.devnet.lemmarium.invalid:9000"));
    assert!(boot_text.contains("allow_public_iroh_relays = true"));

    let boot_cfg = load_bootstrap_config_syntax_only(&out_dir.join("bootstrap.toml")).unwrap();
    assert_eq!(boot_cfg.peers.len(), 1);
    assert_eq!(hex::encode(boot_cfg.peers[0].0), manifest.nodes[0].node_id);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_devnet_one_liner_separates_public_genesis_from_private_keys() {
    let dir = temp_ceremony_dir("init_devnet_one_liner");
    let manifest_hash = hex::encode(sha256(b"mathlib-v4.36.0-one-liner"));
    let manifest_file = dir.join("foundation-manifest-mathlib-v4.36.0.json");
    fs::write(
        &manifest_file,
        serde_json::json!({ "mathlib_manifest_sha256": manifest_hash }).to_string(),
    )
    .unwrap();

    let out_dir = dir.join("devnet-out");
    let manifest = run_init_devnet_cli(&InitDevnetArgs {
        entrypoint: "seed0.devnet.lemmarium.invalid".into(), // bare hostname -> auto :31415!
        manifest: Some(manifest_file),
        manifest_sha256: None,
        foundation: "mathlib-v4.36.0".into(),
        nodes: 4,
        archives: 2,
        single_node: false,
        block_time: 60,
        goals_dir: None,
        rpc_url: Some("https://rpc.devnet.lemmarium.invalid".into()),
        mathlib_mirror: None,
        no_public_relays: false,
        out: out_dir.clone(),
        force: false,
    })
    .expect("init-devnet one-liner must succeed");

    assert_eq!(manifest.seed_count, 4);
    assert_eq!(manifest.archive_seed_count, 2);
    // Public genesis/ MUST contain zero private keys and zero nodes/ subdir!
    assert!(out_dir.join("genesis/genesis.json").is_file());
    assert!(out_dir.join("genesis/bootstrap.toml").is_file());
    assert!(!out_dir.join("genesis/nodes").exists());
    let boot = fs::read_to_string(out_dir.join("genesis/bootstrap.toml")).unwrap();
    assert_eq!(boot.matches("[[bootstrap_peers]]").count(), 1);
    assert!(boot.contains("seed0.devnet.lemmarium.invalid:31415"));
    assert!(boot.contains(DEFAULT_MATHLIB_MIRROR_URL));

    // Private keys MUST live cleanly under keys/seed-{0..3}.key.json!
    for i in 0..4 {
        assert!(out_dir.join(format!("keys/seed-{i}.key.json")).is_file());
    }
    // Default 4-node mode keeps allow_single_node_bootstrap = false (real 3/4 BFT)!
    let loaded_gen = load_genesis_file(&out_dir.join("genesis/genesis.json")).unwrap();
    assert!(!loaded_gen.derive_protocol_params().unwrap().allow_single_node_bootstrap);

    // Calling init-devnet with NO --manifest falls back to the pinned official mathlib-v4.36.0 hash!
    let out_dir_default = dir.join("devnet-default-manifest");
    let manifest2 = run_init_devnet_cli(&InitDevnetArgs {
        entrypoint: "seed0.devnet.lemmarium.invalid".into(),
        manifest: None,
        manifest_sha256: None,
        foundation: "mathlib-v4.36.0".into(),
        nodes: 4,
        archives: 2,
        single_node: false,
        block_time: 60,
        goals_dir: None,
        rpc_url: None,
        mathlib_mirror: None,
        no_public_relays: false,
        out: out_dir_default.clone(),
        force: false,
    })
    .expect("init-devnet without --manifest must use official pinned mathlib-v4.36.0 hash");
    assert_eq!(manifest2.seed_count, 4);
    let gen2 = load_genesis_file(&out_dir_default.join("genesis/genesis.json")).unwrap();
    assert_eq!(
        hex::encode(gen2.mathlib_manifest_sha256),
        OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256
    );
    let boot2 = fs::read_to_string(out_dir_default.join("genesis/bootstrap.toml")).unwrap();
    assert!(boot2.contains("https://devnet.lemmarium.org"));
    assert!(boot2.contains(DEFAULT_MATHLIB_MIRROR_URL));

    let _ = fs::remove_dir_all(&dir);
}
