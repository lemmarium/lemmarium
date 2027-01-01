use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use lemmarium_crypto::{SIG_ALG_ML_DSA_44, sha256};
use lemmarium_protocol::params::{EXPORT_PROFILE_PROP_ONLY, MIN_EARNED_BOND_FLOOR_LEMMA, ProtocolParams};

use crate::cli_support::keys::{
    load_bootstrap_config_syntax_only, load_genesis_file, load_genesis_goals_file,
    load_or_create_node_keys,
};
use crate::cli_support::{
    DEFAULT_MATHLIB_MIRROR_URL, KeyAlgArg, OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256,
    PublicOperatorIdentity,
};

use super::*;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_ceremony_dir(tag: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "lemmarium_genesis_tool_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_test_operator_pub(
    home_dir: &std::path::Path,
    name: &str,
    archive: bool,
    direct_addrs: Vec<String>,
    out_pub: &std::path::Path,
) -> PublicOperatorIdentity {
    let (auth, bls, iroh_sk) = load_or_create_node_keys(home_dir, KeyAlgArg::Mldsa44).unwrap();
    let auth_pk = auth.public_key();
    let seed_pk = bls.public_key();
    let nid = auth_pk.derive_node_id();
    let reward_wallet = sha256(&[b"lemmarium-reward-wallet-".as_slice(), &nid].concat());
    let doc = PublicOperatorIdentity {
        version: 1,
        name: Some(name.to_string()),
        alg: "mldsa44".into(),
        alg_id: SIG_ALG_ML_DSA_44,
        node_id: hex::encode(nid),
        auth_pubkey: (auth_pk.alg_id, hex::encode(&auth_pk.pk_bytes)),
        seed_pubkey: (seed_pk.seed_alg_id, hex::encode(&seed_pk.pk_bytes)),
        endpoint_id: iroh_sk.public().to_string(),
        reward_wallet: hex::encode(reward_wallet),
        is_archive: archive,
        direct_addrs,
    };
    fs::write(out_pub, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    doc
}

#[test]
fn external_pubkey_testnet_ceremony_and_verify_roundtrip() {
    let dir = temp_ceremony_dir("ceremony");
    let ops_dir = dir.join("operators");
    fs::create_dir_all(&ops_dir).unwrap();

    for i in 0..4usize {
        let pub_path = ops_dir.join(format!("val-{i}.pub.json"));
        let pub_id = write_test_operator_pub(
            &ops_dir.join(format!("op-{i}-home")),
            &format!("val-{i}"),
            i % 2 == 0,
            vec![format!("127.0.0.1:{}", 19200 + i)],
            &pub_path,
        );
        assert_eq!(pub_id.alg, "mldsa44");
        let pub_text = fs::read_to_string(&pub_path).unwrap();
        assert!(!pub_text.contains("seed_hex"));
    }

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

    let spec_path = dir.join("testnet-spec.toml");
    let spec_toml = format!(
        r#"
network = "testnet"
genesis_seed = "sha256:{seed}"
initial_foundation = "mathlib-v4.36.0"
mathlib_manifest_file = "foundation-manifest.json"
allow_public_iroh_relays = false
iroh_relays = []
default_rpc_urls = ["https://testnet.lemmarium.org"]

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
    let manifest = run_ceremony_cli(&CeremonyArgs {
        spec: spec_path,
        out: out_dir.clone(),
        generate_keys: false,
        keys_dir: None,
        force: false,
    })
    .expect("external-pubkey testnet ceremony must succeed");

    assert_eq!(manifest.network, "testnet");
    assert_eq!(manifest.seed_count, 4);
    assert_eq!(manifest.archive_seed_count, 2);
    assert_eq!(manifest.goal_count, 1);
    assert!(!out_dir.join("nodes").exists());
    assert!(out_dir.join("SHA256SUMS.txt").is_file());

    // Verify Testnet derives 100% Mainnet V1 params (60s block, 1440 blocks/epoch, export_profile=0)
    let report = verify_genesis_bundle_dir(&out_dir).expect("verify must pass on clean testnet bundle");
    assert!(report.ok);
    assert_eq!(report.network, "testnet");
    assert_eq!(report.block_duration_sec, 60);
    assert_eq!(report.blocks_per_epoch, 1_440);
    assert_eq!(report.export_profile, EXPORT_PROFILE_PROP_ONLY);
    assert_eq!(report.seal_grace_blocks, 10);
    assert_eq!(report.earned_bond_floor_lemma, MIN_EARNED_BOND_FLOOR_LEMMA);
    assert!(!report.allow_single_node_bootstrap);

    // Verify genesis.json strictly omits devnet_overrides on testnet
    let gen_json_text = fs::read_to_string(out_dir.join("genesis.json")).unwrap();
    assert!(!gen_json_text.contains("devnet_overrides"));

    // Verify reloaded goals have canonicalized comment-free Lean source
    let loaded_goals = load_genesis_goals_file(&out_dir.join("genesis-goals.cbor.zst")).unwrap();
    assert_eq!(loaded_goals.len(), 1);
    let stmt = String::from_utf8(loaded_goals[0].statement_raw_bytes.clone()).unwrap();
    assert!(!stmt.contains("comment gets stripped"));
    assert!(stmt.contains("def GoalStatement"));

    // Tampering with bootstrap.toml MUST fail `verify_genesis_bundle_dir` via SHA256SUMS.txt!
    let mut tampered_boot = fs::read_to_string(out_dir.join("bootstrap.toml")).unwrap();
    tampered_boot.push_str("# tampered\n");
    fs::write(out_dir.join("bootstrap.toml"), tampered_boot).unwrap();
    let err = verify_genesis_bundle_dir(&out_dir).expect_err("tampered file must fail SHA256SUMS verify");
    assert!(err.contains("SHA-256 mismatch"), "unexpected err: {err}");

    // Production Mainnet MUST reject `--generate-keys` and `[devnet_overrides]`
    let main_spec = dir.join("mainnet-spec.toml");
    fs::write(
        &main_spec,
        format!(
            "network = \"mainnet\"\ngenesis_seed = \"sha256:{manifest_hash}\"\nmathlib_manifest_sha256 = \"sha256:{manifest_hash}\"\n[[nodes]]\nname = \"m0\"\n"
        ),
    )
    .unwrap();
    let err = run_ceremony_cli(&CeremonyArgs {
        spec: main_spec,
        out: dir.join("dist-main"),
        generate_keys: true,
        keys_dir: Some(dir.join("main-keys")),
        force: false,
    })
    .expect_err("mainnet must reject --generate-keys");
    assert!(err.contains("SECURITY VIOLATION"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ceremony_rejects_sorry_in_seed_goal() {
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
reward_wallet = "1111111111111111111111111111111111111111111111111111111111111111"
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
    let err = run_ceremony_cli(&CeremonyArgs {
        spec: spec_path,
        out: dir.join("out"),
        generate_keys: true,
        keys_dir: Some(dir.join("keys")),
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

    for i in 0..4usize {
        let direct_addrs = if i == 0 {
            vec!["seed0.devnet.lemmarium.invalid:31415".to_string()]
        } else {
            Vec::new()
        };
        let pub_path = ops_dir.join(format!("seed-{i}.pub.json"));
        let _ = write_test_operator_pub(
            &ops_dir.join(format!("seed-{i}-home")),
            &format!("seed-{i}"),
            i < 2,
            direct_addrs,
            &pub_path,
        );
    }

    let manifest_hash = hex::encode(sha256(b"mathlib-v4.36.0"));
    let spec_path = dir.join("testnet-spec.toml");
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
        seed = hex::encode(sha256(b"testnet-domain-entrypoint")),
    );
    fs::write(&spec_path, spec_toml).unwrap();

    let out_dir = dir.join("dist-testnet");
    let manifest = run_ceremony_cli(&CeremonyArgs {
        spec: spec_path,
        out: out_dir.clone(),
        generate_keys: false,
        keys_dir: None,
        force: false,
    })
    .expect("single-domain-entrypoint ceremony must succeed offline");

    assert_eq!(manifest.seed_count, 4);
    assert_eq!(manifest.archive_seed_count, 2);
    let gen_text = fs::read_to_string(out_dir.join("genesis.json")).unwrap();
    assert!(!gen_text.contains("seed0.devnet.lemmarium.invalid"));

    let boot_text = fs::read_to_string(out_dir.join("bootstrap.toml")).unwrap();
    assert_eq!(boot_text.matches("[[bootstrap_peers]]").count(), 1);
    assert!(boot_text.contains("seed0.devnet.lemmarium.invalid:31415"));

    let boot_cfg = load_bootstrap_config_syntax_only(&out_dir.join("bootstrap.toml")).unwrap();
    assert_eq!(boot_cfg.peers.len(), 1);
    assert_eq!(hex::encode(boot_cfg.peers[0].0), manifest.nodes[0].node_id);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn devnet_one_liner_defaults_to_mainnet_aligned_1node_progressive_bft_and_public_r2_dir() {
    let dir = temp_ceremony_dir("devnet_one_liner");
    let out_dir = dir.join("devnet-out");
    let test_reward_wallet = "ab".repeat(32);

    // Missing `--reward-wallet` MUST be rejected at CLI parse time
    #[derive(clap::Parser)]
    struct TestDevnetCli {
        #[command(flatten)]
        args: DevnetArgs,
    }
    assert!(
        <TestDevnetCli as clap::Parser>::try_parse_from([
            "lemmarium-genesis",
            "--entrypoint",
            "seed0.devnet.lemmarium.invalid",
        ])
        .is_err(),
        "lemmarium-genesis devnet without --reward-wallet must be rejected"
    );
    // All-zero burn address MUST be rejected at runtime
    let zero_err = run_devnet_cli(&DevnetArgs {
        entrypoint: "seed0.devnet.lemmarium.invalid".into(),
        reward_wallet: "00".repeat(32),
        manifest: None,
        manifest_sha256: None,
        foundation: "mathlib-v4.36.0".into(),
        nodes: 1,
        archives: 1,
        single_node: false,
        block_time: 60,
        epoch_blocks: 60,
        goals_manifest: None,
        goals_dir: None,
        no_goals: true,
        rpc_url: None,
        mathlib_mirror: None,
        no_public_relays: false,
        out: dir.join("devnet-zero"),
        force: false,
    })
    .expect_err("all-zero --reward-wallet must be rejected");
    assert!(zero_err.contains("all-zero"), "unexpected err: {zero_err}");

    // Default 1-node Devnet (60s block, 60 blocks/epoch, Mainnet-aligned params, official R2 Mathlib hash)
    let manifest = run_devnet_cli(&DevnetArgs {
        entrypoint: "seed0.devnet.lemmarium.invalid".into(), // bare hostname -> auto :31415!
        reward_wallet: test_reward_wallet.clone(),
        manifest: None,
        manifest_sha256: None,
        foundation: "mathlib-v4.36.0".into(),
        nodes: 1,
        archives: 1,
        single_node: false,
        block_time: 60,
        epoch_blocks: 60,
        goals_manifest: None,
        goals_dir: None,
        no_goals: true,
        rpc_url: None,
        mathlib_mirror: None,
        no_public_relays: false,
        out: out_dir.clone(),
        force: false,
    })
    .expect("lemmarium-genesis devnet default 1-node must succeed");

    assert_eq!(manifest.seed_count, 1);
    assert_eq!(manifest.archive_seed_count, 1);
    assert_eq!(manifest.nodes[0].reward_wallet, test_reward_wallet);
    assert_eq!(
        manifest.mathlib_manifest_sha256,
        OFFICIAL_MATHLIB_V4_36_0_MANIFEST_SHA256
    );

    // Public R2 directory (`public/`) contains SHA256SUMS.txt + zero private keys!
    let public_dir = out_dir.join("public");
    assert!(public_dir.join("SHA256SUMS.txt").is_file());
    assert!(public_dir.join("genesis.cbor").is_file());
    assert!(public_dir.join("genesis.json").is_file());
    assert!(public_dir.join("genesis-goals.cbor.zst").is_file());
    assert!(public_dir.join("bootstrap.toml").is_file());
    assert!(public_dir.join("network-manifest.json").is_file());
    assert!(!public_dir.join("nodes").exists());
    assert!(out_dir.join("keys/seed-0.key.json").is_file());

    let boot = fs::read_to_string(public_dir.join("bootstrap.toml")).unwrap();
    assert_eq!(boot.matches("[[bootstrap_peers]]").count(), 1);
    assert!(boot.contains("seed0.devnet.lemmarium.invalid:31415"));
    assert!(boot.contains("https://devnet-api.lemmarium.org"));
    assert!(boot.contains(DEFAULT_MATHLIB_MIRROR_URL));

    // Verify derived ProtocolParams strictly match Mainnet V1 except allow_single_node_bootstrap + blocks_per_epoch=60!
    let loaded_gen = load_genesis_file(&public_dir.join("genesis.json")).unwrap();
    let params = loaded_gen.derive_protocol_params().unwrap();
    let mut expected = ProtocolParams::mainnet_v1();
    expected.allow_single_node_bootstrap = true;
    expected.min_genesis_nodes = 1;
    expected.blocks_per_epoch = 60;
    assert_eq!(params, expected);

    // Anti-key-leak check inside `verify_genesis_bundle_dir`
    fs::write(public_dir.join("leaked.key.json"), "{}").unwrap();
    let leak_err = verify_genesis_bundle_dir(&public_dir).expect_err("leaked key file must fail verify");
    assert!(leak_err.contains("SECURITY VIOLATION"));
    fs::remove_file(public_dir.join("leaked.key.json")).unwrap();
    assert!(verify_genesis_bundle_dir(&public_dir).unwrap().ok);

    // Explicit 4-node Devnet disables single-node bootstrap by default (real 3/4 BFT)
    let out4 = dir.join("devnet-4node");
    let m4 = run_devnet_cli(&DevnetArgs {
        entrypoint: "seed0.devnet.lemmarium.invalid".into(),
        reward_wallet: test_reward_wallet.clone(),
        manifest: None,
        manifest_sha256: None,
        foundation: "mathlib-v4.36.0".into(),
        nodes: 4,
        archives: 2,
        single_node: false,
        block_time: 60,
        epoch_blocks: 60,
        goals_manifest: None,
        goals_dir: None,
        no_goals: true,
        rpc_url: None,
        mathlib_mirror: None,
        no_public_relays: false,
        out: out4.clone(),
        force: false,
    })
    .expect("4-node devnet must succeed");
    assert_eq!(m4.seed_count, 4);
    assert_eq!(m4.archive_seed_count, 2);
    let g4 = load_genesis_file(&out4.join("public/genesis.cbor")).unwrap();
    let p4 = g4.derive_protocol_params().unwrap();
    assert!(!p4.allow_single_node_bootstrap);
    assert_eq!(p4.min_genesis_nodes, 4);
    assert_eq!(p4.block_duration_sec, 60);
    assert_eq!(p4.blocks_per_epoch, 60);
    assert_eq!(p4.export_profile, EXPORT_PROFILE_PROP_ONLY);

    // Explicit `--goals-manifest` ingests `lemmarium-genesis-goals`-style manifest with custom escrows & extra metadata
    let arsenal_dir = dir.join("arsenal");
    fs::create_dir_all(arsenal_dir.join("goals/t0")).unwrap();
    fs::write(
        arsenal_dir.join("goals/t0/a.lean"),
        "module\n@[expose] public def GoalStatement : Prop := True\n",
    )
    .unwrap();
    fs::write(
        arsenal_dir.join("goals/t0/b.lean"),
        "module\n@[expose] public def GoalStatement : Prop := ∀ n : Nat, n = n\n",
    )
    .unwrap();
    let gm_path = arsenal_dir.join("manifest.toml");
    fs::write(
        &gm_path,
        r#"
[meta]
version = "0.2.2"
protocol_spec = "spec-v1.0.0-rc17"
foundation = "mathlib-v4.36.0"

[[goals]]
goal_id = "t0/a"
tier = "t0"
domain = "logic"
title = "Trivial"
escrow_qed = 15
statement_file = "goals/t0/a.lean"
mathlib_gap = "demo"

[[goals]]
goal_id = "t1/b"
tier = "t1"
domain = "nt"
title = "Refl"
escrow_qed = 300
statement_file = "goals/t0/b.lean"
reference = "test"
"#,
    )
    .unwrap();
    let out_gm = dir.join("devnet-manifest-goals");
    let m_gm = run_devnet_cli(&DevnetArgs {
        entrypoint: "devnet-n0.lemmarium.invalid".into(),
        reward_wallet: test_reward_wallet,
        manifest: None,
        manifest_sha256: None,
        foundation: "mathlib-v4.36.0".into(),
        nodes: 1,
        archives: 1,
        single_node: false,
        block_time: 60,
        epoch_blocks: 60,
        goals_manifest: Some(gm_path),
        goals_dir: None,
        no_goals: false,
        rpc_url: None,
        mathlib_mirror: None,
        no_public_relays: false,
        out: out_gm.clone(),
        force: false,
    })
    .expect("devnet with --goals-manifest must succeed");
    assert_eq!(m_gm.goal_count, 2);
    assert_eq!(m_gm.goals[0].goal_id, "t0/a");
    assert_eq!(m_gm.goals[0].escrow_lemma, 15 * lemmarium_protocol::LEMMA_PER_QED);
    assert_eq!(m_gm.goals[1].goal_id, "t1/b");
    assert_eq!(m_gm.goals[1].escrow_lemma, 300 * lemmarium_protocol::LEMMA_PER_QED);
    let rep_gm = verify_genesis_bundle_dir(&out_gm.join("public")).unwrap();
    assert_eq!(rep_gm.goal_count, 2);

    let _ = fs::remove_dir_all(&dir);
}
