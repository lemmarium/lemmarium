use super::*;
use super::bundles::*;
use super::db::*;
use super::delta::*;
use super::watch::*;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519, sha256};
use lemmarium_node::archive::encode_wire_zstd;
use lemmarium_node::bundles::compress_bundle_zstd;
use lemmarium_node::rpc::codec::{
    block_header_to_json, finality_cert_to_json, state_snapshot_manifest_to_json,
    stub_bundle_manifest_to_json, tx_execution_record_to_json, tx_header_to_json,
};
use lemmarium_protocol::bundles::{StubBundleManifest, StubBundlePayload};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::merkle::{chunk_root, merkle_root};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::snapshot::{
    MAX_SNAPSHOT_CHUNK_BYTES, SNAPSHOT_VERSION_V1, SnapshotAnchorHeader, SnapshotAuxiliaryPayloads,
    SnapshotLookbackWindow, SnapshotStateTrees, StateSnapshotManifest, StateSnapshotPayload,
    split_snapshot_chunks,
};
use lemmarium_protocol::state_leaves::{
    GoalLeaf, MemStateStore, PREFIX_GOAL, PREFIX_ROSTER_NODE, PREFIX_STUB, StubLeaf, key_hash32,
    key_str,
};
use lemmarium_protocol::types::{
    BlockHeader, CommitteeOutcome, CommitteeOutcomeCert, ContentBlobRef, ExportedDecl,
    FinalityCert, TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxExecutionRecord, TxHeader,
    TxPayloadHead, Vote,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

use crate::rpc_client::RpcClient;

static CAT_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_cat_dir(tag: &str) -> PathBuf {
    let n = CAT_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "lemmarium_cli_cat_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

type TestRosterAndKeys = (
    BTreeMap<Vec<u8>, Vec<u8>>,
    Vec<(NodeId, AuthKeypair, BlsSecretKey)>,
);

fn make_roster_and_kps() -> TestRosterAndKeys {
    let mut leaves = BTreeMap::new();
    let mut kps = Vec::new();
    for i in 0..4u8 {
        let mut s = [0u8; 32];
        s[0] = i + 10;
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&s, b"cat-test").unwrap();
        let nid = kp.node_id();
        let leaf = RosterNodeLeaf {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: sha256(&[i]),
            is_archive: true,
            joined_block: 0,
            lease_until_block: 100,
            kernel_stack: "lean-cpp-4.36.0".into(),
            supported_foundations_sorted: vec!["mathlib-v4.36.0".into()],
            supported_features_sorted: vec![],
            leave_deferred: false,
        };
        leaves.insert(key_hash32(PREFIX_ROSTER_NODE, &nid), leaf.encode_canonical());
        kps.push((nid, kp, bls));
    }
    (leaves, kps)
}

fn make_test_genesis_and_kps(
    goals: &[GenesisGoalEntry],
) -> (GenesisConfig, Vec<(NodeId, AuthKeypair, BlsSecretKey)>) {
    let mut seeds = Vec::new();
    let mut kps = Vec::new();
    for i in 0..4u8 {
        let mut s = [0u8; 32];
        s[0] = i + 30;
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&s, b"cat-gen").unwrap();
        let nid = kp.node_id();
        seeds.push(GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: sha256(&[i + 200]),
            is_archive: true,
        });
        kps.push((nid, kp, bls));
    }
    seeds.sort_by_key(GenesisSeed::node_id);
    kps.sort_by_key(|(nid, _, _)| *nid);
    let g_encoded: Vec<(Vec<u8>, Vec<u8>)> = goals
        .iter()
        .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
        .collect();
    let g_refs: Vec<(&[u8], &[u8])> = g_encoded
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: sha256(b"test-genesis-seed"),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: sha256(b"mathlib-manifest"),
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&g_refs),
        devnet_overrides: None,
    };
    (genesis, kps)
}

fn sign_fc(
    network: Network,
    ctx: &Hash32,
    hdr: &BlockHeader,
    kps: &[(NodeId, AuthKeypair, BlsSecretKey)],
    count: usize,
) -> FinalityCert {
    let hh = hdr.header_hash();
    let mut precommits = Vec::new();
    for (nid, kp, _) in kps.iter().take(count) {
        let vote = Vote {
            block_height: hdr.block_height,
            round: 0,
            header_hash_opt: Some(hh),
            witness_id: *nid,
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        let dig = vote.precommit_digest(network, ctx);
        precommits.push((*nid, kp.sign_deterministic(&dig).unwrap()));
    }
    precommits.sort_by_key(|(nid, _)| *nid);
    FinalityCert {
        round: 0,
        precommits,
    }
}

fn make_proof_tx_and_record(
    gh: Hash32,
    wallet_kp: &AuthKeypair,
    seq_num: u64,
    module_name: &str,
    stub_text: &str,
    axioms: Vec<String>,
    signer_id: NodeId,
) -> (Hash32, StubLeaf, TxExecutionRecord) {
    let src = format!("theorem t_{seq_num} : True := trivial\n");
    let bref = ContentBlobRef {
        role: 1,
        cid: sha256(src.as_bytes()),
        raw_bytes: src.len() as u32,
        chunk_root: chunk_root(src.as_bytes()).unwrap(),
    };
    let mut tx_hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: gh,
        sender: wallet_kp.wallet_id(),
        sender_pubkey_opt: Some(wallet_kp.public_key()),
        seq_num,
        block_ref: 1,
        payload_head: TxPayloadHead::ProofSubmit {
            module_name: module_name.into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: None,
            content_manifest: vec![bref],
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        },
    };
    let tx_cid = tx_hdr.tx_cid();
    tx_hdr.sig = wallet_kp.sign_deterministic(&tx_cid).unwrap();

    let stub_cid = sha256(stub_text.as_bytes());
    let stub_leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_SUBMIT,
        status: StubLeaf::STATUS_CONFIRMED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(stub_cid),
        exported_decls_hash: sha256(b"decls"),
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: None,
        orig_revoked: false,
        sender: wallet_kp.wallet_id(),
        cu_declared: 1,
        signers_sorted: vec![signer_id],
    };
    let mut outcome = CommitteeOutcome {
        tx_cid,
        block_ref: 1,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: CommitteeOutcome::REJECT_NONE,
        verdict_hash: [0u8; 32],
        stub_cid: Some(stub_cid),
        goal_match: CommitteeOutcome::GOAL_MATCH_NONE,
        matched_decl: None,
        used_dep_cids: vec![],
        transitive_axioms: axioms,
        exported_decls: vec![ExportedDecl {
            name: format!("decl_{seq_num}"),
            kind: 1,
            type_hash: sha256(b"t"),
        }],
    };
    outcome.verdict_hash = outcome.calc_verdict_hash(Network::Devnet, &gh, "mathlib-v4.36.0");
    let rec = TxExecutionRecord {
        tx_header: tx_hdr,
        outcome_cert: CommitteeOutcomeCert {
            attempt: 0,
            outcome,
            attestations: vec![],
        },
        stub_lean_zstd: Some(encode_wire_zstd(stub_text.as_bytes()).unwrap()),
        goal_statements_zstd: vec![],
    };
    (tx_cid, stub_leaf, rec)
}

#[test]
fn stream_bundle_chunk_verifier_rejects_bad_sha256_oversized_chunk_and_oversized_total() {
    let good = vec![0x42u8; 1024];
    let good_hash = sha256(&good);
    assert!(verify_single_bundle_chunk(&good, 0, 1024, &good_hash).is_ok());

    let mut bad = good.clone();
    bad[17] ^= 0x01;
    let err = verify_single_bundle_chunk(&bad, 0, 1024, &good_hash).unwrap_err();
    assert!(err.contains("SHA-256 mismatch"), "got: {err}");

    let err = verify_single_bundle_chunk(&good[..512], 0, 1024, &good_hash).unwrap_err();
    assert!(err.contains("size mismatch"), "got: {err}");

    assert!(validate_bundle_manifest_limits(MAX_SNAPSHOT_CHUNK_BYTES + 1, 1024, 1).is_err());
    assert!(
        validate_bundle_manifest_limits(1024, MAX_BUNDLE_TOTAL_PAYLOAD_BYTES + 1, 262_145)
            .is_err()
    );
}

#[test]
fn catalog_rejects_non_contiguous_header_tampered_stub_bad_fc_and_pin_mismatch() {
    let mut conn = Connection::open_in_memory().unwrap();
    init_catalog_schema(&conn).unwrap();

    let (roster_leaves, kps) = make_roster_and_kps();
    let gh = sha256(b"cat-gen");
    let prev_hh = sha256(b"block-1-hh");
    let prev_seed = sha256(b"block-1-seed");

    let mut roster_jmt = JmtTree::new();
    for (k, v) in &roster_leaves {
        roster_jmt.insert_raw(k, v);
    }
    let roster_root = roster_jmt.root();

    let mut state = CatalogTipState {
        network: Network::Devnet,
        genesis_hash: gh,
        chain_context_hash: gh,
        base_params: None,
        height: 1,
        header_hash: prev_hh,
        next_block_seed: prev_seed,
        tree1_jmt: Some(JmtTree::new()),
        tree2_jmt: Some(JmtTree::new()),
        roster_leaves: Some(roster_leaves.clone()),
    };

    let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x99; 32]).unwrap();
    let stub_text = "-- stub\naxiom t : Prop\n";
    let axioms = vec!["Classical.choice".to_string(), "propext".to_string()];
    let (tx_cid, stub_leaf, rec) = make_proof_tx_and_record(
        gh,
        &wallet_kp,
        1,
        "Demo.Cat",
        stub_text,
        axioms.clone(),
        kps[0].0,
    );
    let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
    let stub_val = stub_leaf.encode_canonical();
    let mut t1 = JmtTree::new();
    t1.insert_raw(&stub_key, &stub_val);

    let hdr2 = BlockHeader {
        genesis_hash: gh,
        block_height: 2,
        prev_block_hash: prev_hh,
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_120,
        body_hash: sha256(b"b2"),
        proposer_bls_reveal: kps[0].2.sign_pop(&prev_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: JmtTree::new().root(),
        gas_state_merkle_root: sha256(b"gas2"),
        next_block_seed: sha256(b"seed-2"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);
    let valid_blk = json!({
        "height": "2",
        "header_hash": hex::encode(hdr2.header_hash()),
        "header": block_header_to_json(&hdr2),
        "finality_cert": finality_cert_to_json(&fc2),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [],
        },
        "executed_records": [tx_execution_record_to_json(&rec)],
    });

    // 1. Non-contiguous height jump rejected
    let mut jump_blk = valid_blk.clone();
    jump_blk["height"] = json!("3");
    assert!(
        apply_result_block_to_db(&mut conn, &mut state, &jump_blk)
            .unwrap_err()
            .contains("non-contiguous")
    );

    // 2. Broken prev_block_hash rejected
    let mut bad_prev_hdr = hdr2.clone();
    bad_prev_hdr.prev_block_hash = sha256(b"wrong-prev");
    let bad_prev_fc = sign_fc(Network::Devnet, &gh, &bad_prev_hdr, &kps, 3);
    let mut bad_prev_blk = valid_blk.clone();
    bad_prev_blk["header"] = block_header_to_json(&bad_prev_hdr);
    bad_prev_blk["header_hash"] = json!(hex::encode(bad_prev_hdr.header_hash()));
    bad_prev_blk["finality_cert"] = finality_cert_to_json(&bad_prev_fc);
    assert!(
        apply_result_block_to_db(&mut conn, &mut state, &bad_prev_blk)
            .unwrap_err()
            .contains("broken hash chain")
    );

    // 3. Insufficient FinalityCert quorum rejected
    let short_fc = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 2);
    let mut bad_fc_blk = valid_blk.clone();
    bad_fc_blk["finality_cert"] = finality_cert_to_json(&short_fc);
    assert!(
        apply_result_block_to_db(&mut conn, &mut state, &bad_fc_blk)
            .unwrap_err()
            .contains("quorum failure")
    );

    // 4. Tampered stub_lean_utf8 rejected BEFORE SQLite writes
    let mut bad_stub_blk = valid_blk.clone();
    bad_stub_blk["executed_records"][0]["stub_lean_utf8_opt"] =
        json!("-- maliciously altered stub\naxiom evil : False\n");
    assert!(
        apply_result_block_to_db(&mut conn, &mut state, &bad_stub_blk)
            .unwrap_err()
            .contains("SHA256(stub_lean_utf8)")
    );
    let stub_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM active_stubs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stub_rows, 0);

    // 4b. Tampered goal_statement_utf8 rejected
    let goal_stmt = b"def GoalTest : Prop := True\n";
    let goal_cid_hash = sha256(goal_stmt);
    let goal_bref = ContentBlobRef {
        role: 2,
        cid: goal_cid_hash,
        raw_bytes: goal_stmt.len() as u32,
        chunk_root: chunk_root(goal_stmt).unwrap(),
    };
    let mut g_tx_hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: gh,
        sender: wallet_kp.wallet_id(),
        sender_pubkey_opt: Some(wallet_kp.public_key()),
        seq_num: 2,
        block_ref: 1,
        payload_head: TxPayloadHead::GoalCreate {
            goal_id: "g-tamper".into(),
            title: "Tamper Test".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            compute_units: 1,
            priority_tip_lemma: 0,
            initial_escrow_lemma: 10_000_000_000,
            content_manifest: vec![goal_bref],
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        },
    };
    let g_tx_cid = g_tx_hdr.tx_cid();
    g_tx_hdr.sig = wallet_kp.sign_deterministic(&g_tx_cid).unwrap();
    let g_leaf = GoalLeaf {
        parent_id_opt: None,
        foundation: "mathlib-v4.36.0".into(),
        statement_cid: goal_cid_hash,
        deps_lock: BTreeMap::new(),
        status: GoalLeaf::STATUS_OPEN,
        reopen_epoch: 0,
        escrow_lemma: 10_000_000_000,
        winning_route_opt: None,
        closed_by_tx_opt: None,
        blocking_case_ids_sorted: vec![],
        deferred_direct_closes_sorted: vec![],
    };
    let g_rec_json = json!({
        "tx_cid": hex::encode(g_tx_cid),
        "tx_header": tx_header_to_json(&g_tx_hdr),
        "outcome_cert": {},
        "stub_lean_utf8_opt": null,
        "goal_statements_utf8": ["def TamperedGoal : Prop := False\n"],
    });
    let g_err = verify_and_extract_block_records(
        &[g_rec_json],
        false,
        true,
        |_| Ok(None),
        |_| Ok(Some(g_leaf.clone())),
        |_| Ok(None),
    )
    .unwrap_err();
    assert!(g_err.contains("SHA256(goal_statement)"), "got: {g_err}");

    // 5. Valid block commits cleanly, persists transitive_axioms_json (`R2D-08`) & roster_history (`R2C-01`)!
    let applied_h = apply_result_block_to_db(&mut conn, &mut state, &valid_blk).unwrap();
    assert_eq!(applied_h, 2);
    assert_eq!(state.height, 2);
    let saved_axioms: Option<String> = conn
        .query_row(
            "SELECT transitive_axioms_json FROM active_stubs WHERE tx_cid = ?1",
            params![hex::encode(tx_cid)],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        saved_axioms.as_deref(),
        Some("[\"Classical.choice\",\"propext\"]")
    );
    let rh_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM roster_history WHERE height = 2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rh_count, 1);

    // 6. Re-opening DB with mismatched network or genesis_hash fails closed
    assert!(load_and_verify_tip_state(&conn, Network::Mainnet, gh, gh, None, None).is_err());
    assert!(
        load_and_verify_tip_state(&conn, Network::Devnet, sha256(b"other-gen"), gh, None, None)
            .is_err()
    );
    assert!(
        load_and_verify_tip_state(&conn, Network::Devnet, gh, gh, Some(Network::Devnet), Some(&gh))
            .is_ok()
    );
}

#[test]
fn r2c01_and_r2c02_fail_closed_without_roster_or_jmt_trees_and_on_unverified_reopen() {
    let mut conn = Connection::open_in_memory().unwrap();
    init_catalog_schema(&conn).unwrap();
    let (roster_leaves, _) = make_roster_and_kps();
    let gh = sha256(b"fc-guard-gen");
    let dummy_blk = json!({ "height": "2" });

    // 1. Missing Tree 0 Roster MUST fail closed (`R2C-01`)
    let mut no_roster_state = CatalogTipState {
        network: Network::Devnet,
        genesis_hash: gh,
        chain_context_hash: gh,
        base_params: None,
        height: 1,
        header_hash: sha256(b"hh1"),
        next_block_seed: sha256(b"s1"),
        tree1_jmt: Some(JmtTree::new()),
        tree2_jmt: Some(JmtTree::new()),
        roster_leaves: None,
    };
    let err = apply_result_block_to_db(&mut conn, &mut no_roster_state, &dummy_blk).unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION") && err.contains("Tree 0 Roster"),
        "got: {err}"
    );

    // 2. Missing Tree 1/2 JMT state MUST fail closed (`R2C-02`)
    let mut no_jmt_state = CatalogTipState {
        network: Network::Devnet,
        genesis_hash: gh,
        chain_context_hash: gh,
        base_params: None,
        height: 1,
        header_hash: sha256(b"hh1"),
        next_block_seed: sha256(b"s1"),
        tree1_jmt: None,
        tree2_jmt: Some(JmtTree::new()),
        roster_leaves: Some(roster_leaves.clone()),
    };
    let err = apply_result_block_to_db(&mut conn, &mut no_jmt_state, &dummy_blk).unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION") && err.contains("Tree 1/2 JMT"),
        "got: {err}"
    );

    // 3. Reopening catalog.sqlite at synced_height > 0 with verified_jmt_trees='0' MUST fail closed (`R2C-02`)
    let tx = conn.transaction().unwrap();
    persist_tip_meta(
        &tx,
        Network::Devnet,
        &gh,
        5,
        &hex::encode(sha256(b"hh5")),
        &hex::encode(sha256(b"s5")),
        false,
        Some(&roster_leaves),
    )
    .unwrap();
    tx.commit().unwrap();
    let err = load_and_verify_tip_state(&conn, Network::Devnet, gh, gh, None, None)
        .err()
        .expect("reopen with verified_jmt_trees='0' at height 5 MUST fail closed");
    assert!(
        err.contains("SECURITY VIOLATION") && err.contains("verified_jmt_trees"),
        "got: {err}"
    );
}

#[test]
fn r2c03_blocks_reinjection_censorship_omission_and_prunes_tainted_revoked_and_closed() {
    let mut conn = Connection::open_in_memory().unwrap();
    init_catalog_schema(&conn).unwrap();

    let (roster_leaves, kps) = make_roster_and_kps();
    let gh = sha256(b"r2c03-gen");
    let prev_hh = sha256(b"h1");
    let prev_seed = sha256(b"s1");
    let mut r_jmt = JmtTree::new();
    for (k, v) in &roster_leaves {
        r_jmt.insert_raw(k, v);
    }
    let roster_root = r_jmt.root();

    let mut state = CatalogTipState {
        network: Network::Devnet,
        genesis_hash: gh,
        chain_context_hash: gh,
        base_params: None,
        height: 1,
        header_hash: prev_hh,
        next_block_seed: prev_seed,
        tree1_jmt: Some(JmtTree::new()),
        tree2_jmt: Some(JmtTree::new()),
        roster_leaves: Some(roster_leaves.clone()),
    };

    let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x55; 32]).unwrap();
    let stub_text = "-- stub\naxiom a : Prop\n";
    let (tx_cid, stub_leaf, rec) =
        make_proof_tx_and_record(gh, &wallet_kp, 1, "Demo.A", stub_text, vec![], kps[0].0);
    let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
    let stub_val = stub_leaf.encode_canonical();

    // Goal creation in Block #2 as well
    let goal_stmt = "def OpenGoal : Prop := True\n";
    let goal_stmt_cid = sha256(goal_stmt.as_bytes());
    let goal_bref = ContentBlobRef {
        role: 2,
        cid: goal_stmt_cid,
        raw_bytes: goal_stmt.len() as u32,
        chunk_root: chunk_root(goal_stmt.as_bytes()).unwrap(),
    };
    let mut g_hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: gh,
        sender: wallet_kp.wallet_id(),
        sender_pubkey_opt: Some(wallet_kp.public_key()),
        seq_num: 2,
        block_ref: 1,
        payload_head: TxPayloadHead::GoalCreate {
            goal_id: "g/open".into(),
            title: "Open Goal".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            compute_units: 1,
            priority_tip_lemma: 0,
            initial_escrow_lemma: 10_000_000_000,
            content_manifest: vec![goal_bref],
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        },
    };
    let g_cid = g_hdr.tx_cid();
    g_hdr.sig = wallet_kp.sign_deterministic(&g_cid).unwrap();
    let g_leaf = GoalLeaf {
        parent_id_opt: None,
        foundation: "mathlib-v4.36.0".into(),
        statement_cid: goal_stmt_cid,
        deps_lock: BTreeMap::new(),
        status: GoalLeaf::STATUS_OPEN,
        reopen_epoch: 0,
        escrow_lemma: 10_000_000_000,
        winning_route_opt: None,
        closed_by_tx_opt: None,
        blocking_case_ids_sorted: vec![],
        deferred_direct_closes_sorted: vec![],
    };
    let g_key = key_str(PREFIX_GOAL, "g/open");
    let g_val = g_leaf.encode_canonical();
    let g_rec_json = json!({
        "tx_cid": hex::encode(g_cid),
        "tx_header": tx_header_to_json(&g_hdr),
        "outcome_cert": {},
        "stub_lean_utf8_opt": null,
        "goal_statements_utf8": [goal_stmt],
    });

    let mut t1 = JmtTree::new();
    t1.insert_raw(&stub_key, &stub_val);
    let mut t2 = JmtTree::new();
    t2.insert_raw(&g_key, &g_val);
    let hdr2 = BlockHeader {
        genesis_hash: gh,
        block_height: 2,
        prev_block_hash: prev_hh,
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_120,
        body_hash: sha256(b"b2"),
        proposer_bls_reveal: kps[0].2.sign_pop(&prev_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"gas2"),
        next_block_seed: sha256(b"seed-2"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);

    // 1. Omitting active stub from executed_records (censorship) MUST fail closed!
    let omitted_stub_blk = json!({
        "height": "2",
        "header_hash": hex::encode(hdr2.header_hash()),
        "header": block_header_to_json(&hdr2),
        "finality_cert": finality_cert_to_json(&fc2),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [{
                "leaf_key_hex": hex::encode(&g_key),
                "leaf_value_cbor_hex": hex::encode(&g_val),
            }],
        },
        "executed_records": [g_rec_json],
    });
    let err = apply_result_block_to_db(&mut conn, &mut state, &omitted_stub_blk).unwrap_err();
    assert!(
        err.contains("omitted active Stub.lean"),
        "expected stub omission error, got: {err}"
    );

    // 2. Omitting open goal statement from executed_records MUST fail closed!
    let omitted_goal_blk = json!({
        "height": "2",
        "header_hash": hex::encode(hdr2.header_hash()),
        "header": block_header_to_json(&hdr2),
        "finality_cert": finality_cert_to_json(&fc2),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [{
                "leaf_key_hex": hex::encode(&g_key),
                "leaf_value_cbor_hex": hex::encode(&g_val),
            }],
        },
        "executed_records": [tx_execution_record_to_json(&rec)],
    });
    let err = apply_result_block_to_db(&mut conn, &mut state, &omitted_goal_blk).unwrap_err();
    assert!(
        err.contains("omitted open goal statement"),
        "expected goal omission error, got: {err}"
    );

    // 3. Valid Block #2 with both records commits cleanly!
    let valid_blk2 = json!({
        "height": "2",
        "header_hash": hex::encode(hdr2.header_hash()),
        "header": block_header_to_json(&hdr2),
        "finality_cert": finality_cert_to_json(&fc2),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [{
                "leaf_key_hex": hex::encode(&g_key),
                "leaf_value_cbor_hex": hex::encode(&g_val),
            }],
        },
        "executed_records": [tx_execution_record_to_json(&rec), g_rec_json],
    });
    apply_result_block_to_db(&mut conn, &mut state, &valid_blk2).unwrap();

    // 4. Block #3 taints the stub (STATUS_TAINTED) AND closes the goal (STATUS_PROVED)!
    let mut tainted_leaf = stub_leaf.clone();
    tainted_leaf.status = StubLeaf::STATUS_TAINTED;
    tainted_leaf.taint_reasons_sorted = vec![sha256(b"upstream-bad")];
    let tainted_val = tainted_leaf.encode_canonical();

    let mut closed_goal = g_leaf.clone();
    closed_goal.status = GoalLeaf::STATUS_PROVED;
    let closed_goal_val = closed_goal.encode_canonical();

    t1.insert_raw(&stub_key, &tainted_val);
    t2.insert_raw(&g_key, &closed_goal_val);
    let hdr3 = BlockHeader {
        genesis_hash: gh,
        block_height: 3,
        prev_block_hash: hdr2.header_hash(),
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_180,
        body_hash: sha256(b"b3"),
        proposer_bls_reveal: kps[0].2.sign_pop(&hdr2.next_block_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"gas3"),
        next_block_seed: sha256(b"seed-3"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc3 = sign_fc(Network::Devnet, &gh, &hdr3, &kps, 3);

    // 4a. Malicious RPC trying to re-inject the tainted stub in Block #3 MUST FAIL CLOSED!
    let reinject_stub_blk3 = json!({
        "height": "3",
        "header_hash": hex::encode(hdr3.header_hash()),
        "header": block_header_to_json(&hdr3),
        "finality_cert": finality_cert_to_json(&fc3),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&tainted_val),
            }],
            "tree2_goal_changes": [{
                "leaf_key_hex": hex::encode(&g_key),
                "leaf_value_cbor_hex": hex::encode(&closed_goal_val),
            }],
        },
        "executed_records": [tx_execution_record_to_json(&rec)],
    });
    let err = apply_result_block_to_db(&mut conn, &mut state, &reinject_stub_blk3).unwrap_err();
    assert!(
        err.contains("unhealthy or patch-superseded"),
        "expected tainted stub re-injection error, got: {err}"
    );

    // 4b. Malicious RPC trying to re-inject the closed goal statement in Block #3 MUST FAIL CLOSED!
    let reinject_goal_blk3 = json!({
        "height": "3",
        "header_hash": hex::encode(hdr3.header_hash()),
        "header": block_header_to_json(&hdr3),
        "finality_cert": finality_cert_to_json(&fc3),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&tainted_val),
            }],
            "tree2_goal_changes": [{
                "leaf_key_hex": hex::encode(&g_key),
                "leaf_value_cbor_hex": hex::encode(&closed_goal_val),
            }],
        },
        "executed_records": [g_rec_json],
    });
    let err = apply_result_block_to_db(&mut conn, &mut state, &reinject_goal_blk3).unwrap_err();
    assert!(
        err.contains("non-open goal"),
        "expected closed goal re-injection error, got: {err}"
    );

    // 4c. Clean Block #3 prunes BOTH the tainted stub AND the closed goal!
    let valid_blk3 = json!({
        "height": "3",
        "header_hash": hex::encode(hdr3.header_hash()),
        "header": block_header_to_json(&hdr3),
        "finality_cert": finality_cert_to_json(&fc3),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&tainted_val),
            }],
            "tree2_goal_changes": [{
                "leaf_key_hex": hex::encode(&g_key),
                "leaf_value_cbor_hex": hex::encode(&closed_goal_val),
            }],
        },
        "executed_records": [],
    });
    apply_result_block_to_db(&mut conn, &mut state, &valid_blk3).unwrap();
    let active_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM active_stubs", [], |r| r.get(0))
        .unwrap();
    let goal_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM open_goal_statements", [], |r| r.get(0))
        .unwrap();
    assert_eq!(active_cnt, 0, "tainted stub MUST be pruned from active_stubs");
    assert_eq!(goal_cnt, 0, "closed goal MUST be pruned from open_goal_statements");
}

#[test]
fn r2d08_legacy_active_stubs_table_migrates_transitive_axioms_column() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE active_stubs (tx_cid TEXT PRIMARY KEY, stub_lean_utf8 TEXT NOT NULL);
         INSERT INTO active_stubs (tx_cid, stub_lean_utf8) VALUES ('aa', '-- legacy');",
    )
    .unwrap();
    init_catalog_schema(&conn).unwrap();
    let row: (String, Option<String>) = conn
        .query_row(
            "SELECT stub_lean_utf8, transitive_axioms_json FROM active_stubs WHERE tx_cid = 'aa'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row.0, "-- legacy");
    assert_eq!(row.1, None);
}

#[tokio::test]
async fn r2c01_and_r2d08_trusted_checkpoint_cold_boot_populates_roster_history_and_axioms() {
    let dir = temp_cat_dir("checkpoint");
    let goals = vec![GenesisGoalEntry {
        goal_id: "g/init".into(),
        title: "Init".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 10_000_000_000,
        statement_raw_bytes: b"def InitGoal : Prop := True\n".to_vec(),
    }];
    let (genesis, kps) = make_test_genesis_and_kps(&goals);
    let gh = genesis.genesis_hash();
    let params = ProtocolParams::devnet_v1();
    let (mem0, roots0) = MemStateStore::from_genesis(&genesis, &goals, &params).unwrap();
    let roster0_vec: Vec<(Vec<u8>, Vec<u8>)> =
        mem0.trees()[0].iter().map(|(k, v)| (k.clone(), v.clone())).collect();

    // Write genesis CBOR file (needed since checkpoint height=1 lookback reaches height 0/1)
    let gen_path = dir.join("genesis.cbor");
    fs::write(&gen_path, genesis.encode_canonical()).unwrap();

    // Build Block #1 with 1 active stub + transitive_axioms
    let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x88; 32]).unwrap();
    let stub_body = "-- certified stub\naxiom cp_ok : Prop\n";
    let axioms = vec![
        "Classical.choice".to_string(),
        "Quot.sound".to_string(),
        "propext".to_string(),
    ];
    let (tx_cid, stub_leaf, _rec) = make_proof_tx_and_record(
        gh,
        &wallet_kp,
        1,
        "Demo.Cp",
        stub_body,
        axioms.clone(),
        kps[0].0,
    );
    let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
    let stub_val = stub_leaf.encode_canonical();
    let mut t1 = JmtTree::new();
    t1.insert_raw(&stub_key, &stub_val);

    let hdr1 = BlockHeader {
        genesis_hash: gh,
        block_height: 1,
        prev_block_hash: roots0.genesis_state_hash,
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_060,
        body_hash: sha256(b"b1"),
        proposer_bls_reveal: kps[0].2.sign_pop(&genesis.genesis_seed),
        roster_merkle_root: roots0.roster_merkle_root_0,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: roots0.goals_merkle_root_0,
        gas_state_merkle_root: roots0.gas_merkle_root_0,
        next_block_seed: sha256(b"seed-1"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc1 = sign_fc(Network::Devnet, &gh, &hdr1, &kps, 3);

    let snap_payload = StateSnapshotPayload {
        anchor_header: SnapshotAnchorHeader::Block {
            header: hdr1.clone(),
            finality_cert: fc1.clone(),
            recovery_bundle: vec![],
        },
        state_trees: SnapshotStateTrees {
            trees: [
                roster0_vec.clone(),
                vec![(stub_key.clone(), stub_val.clone())],
                mem0.trees()[2]
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                mem0.trees()[3]
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ],
        },
        certified_lookback_window: SnapshotLookbackWindow {
            headers_sorted: vec![(hdr1.clone(), fc1)],
            rosters_sorted: vec![(0, roster0_vec.clone()), (1, roster0_vec)],
        },
        active_auxiliary_payloads: SnapshotAuxiliaryPayloads {
            open_goal_statements: vec![(
                "g/init".into(),
                b"def InitGoal : Prop := True\n".to_vec(),
            )],
            active_case_evidence: vec![],
        },
        archivable_metadata_index: vec![],
    };
    let snap_cbor = snap_payload.encode_canonical();
    let (snap_chunks, snap_hashes) = split_snapshot_chunks(&snap_cbor, 65_536);
    let snap_manifest = StateSnapshotManifest {
        version: SNAPSHOT_VERSION_V1,
        network: Network::Devnet,
        genesis_hash: gh,
        height: 1,
        block_header_hash: hdr1.header_hash(),
        state_roots: [
            hdr1.roster_merkle_root,
            hdr1.stubs_merkle_root,
            hdr1.goals_state_merkle_root,
            hdr1.gas_state_merkle_root,
        ],
        chunk_size_bytes: 65_536,
        total_payload_bytes: snap_cbor.len() as u64,
        chunk_hashes: snap_hashes,
    };
    let snap_sha = snap_manifest.manifest_sha256();
    let snap_man_json =
        state_snapshot_manifest_to_json(&snap_manifest, &hex::encode(snap_sha));

    let stub_bundle_payload = StubBundlePayload {
        tree1_leaves_sorted: vec![(stub_key, stub_val)],
        active_stubs_sorted: vec![(tx_cid, stub_body.as_bytes().to_vec())],
        active_stub_axioms_sorted: vec![(tx_cid, axioms.clone())],
    };
    let stub_bundle_zstd =
        compress_bundle_zstd(&stub_bundle_payload.encode_canonical()).unwrap();
    let (stub_chunks, stub_hashes) = split_snapshot_chunks(&stub_bundle_zstd, 65_536);
    let stub_manifest = StubBundleManifest {
        version: SNAPSHOT_VERSION_V1,
        network: Network::Devnet,
        genesis_hash: gh,
        height: 1,
        block_header_hash: hdr1.header_hash(),
        stubs_merkle_root: hdr1.stubs_merkle_root,
        active_stub_count: 1,
        chunk_size_bytes: 65_536,
        total_payload_bytes: stub_bundle_zstd.len() as u64,
        chunk_hashes: stub_hashes,
    };
    let stub_man_json = stub_bundle_manifest_to_json(
        &stub_manifest,
        &hex::encode(stub_manifest.manifest_sha256()),
    );

    // Spawn loopback HTTP mock serving status, manifests, chunks, and empty catch-up
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gh_hex = hex::encode(gh);
    let hh1_hex = hex::encode(hdr1.header_hash());
    let snap_chunks_srv = snap_chunks.clone();
    let stub_chunks_srv = stub_chunks.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 16_384];
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req_txt = String::from_utf8_lossy(&buf[..n]);
            let first_line = req_txt.lines().next().unwrap_or("");
            if first_line.starts_with("GET /bundles/state/1/chunk/0 ") {
                let body = &snap_chunks_srv[0];
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(body).await;
            } else if first_line.starts_with("GET /bundles/stubs/1/chunk/0 ") {
                let body = &stub_chunks_srv[0];
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(body).await;
            } else if let Some((_, body_str)) = req_txt.split_once("\r\n\r\n") {
                let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                let result = match method {
                    "lmr_getStatus" => json!({
                        "chain": {
                            "network": "devnet",
                            "genesis_hash": gh_hex,
                            "chain_context_hash": gh_hex,
                            "latest_height": "1",
                            "latest_header_hash": hh1_hex,
                        }
                    }),
                    "lmr_getBundleManifest" => {
                        match req_v["params"]["kind"].as_str().unwrap_or("") {
                            "state" => snap_man_json.clone(),
                            "stubs" => stub_man_json.clone(),
                            _ => Value::Null,
                        }
                    }
                    "lmr_getBlocks" => json!({ "blocks": [], "next_height_opt": null }),
                    _ => Value::Null,
                };
                let resp_body = json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = s.write_all(hdr.as_bytes()).await;
            }
            let _ = s.shutdown().await;
        }
    });

    let client = RpcClient::new(&format!("http://{addr}"));
    let cat_out = dir.join("cat_out");

    // 1. Cold-boot WITHOUT --genesis or --trusted-checkpoint at height 1 MUST fail closed (`R2C-01`)!
    let err = run_catalog_sync(&client, &cat_out, CatalogSyncOptions::default())
        .await
        .unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION") && err.contains("trust anchor"),
        "expected unanchored cold-boot rejection, got: {err}"
    );

    // 2. Cold-boot WITH --trusted-checkpoint + --genesis SUCCEEDS and populates roster_history + axioms!
    let rep = run_catalog_sync(
        &client,
        &cat_out,
        CatalogSyncOptions {
            genesis_path: Some(gen_path),
            trusted_checkpoint: Some((1, snap_sha)),
            ..CatalogSyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(rep.cold_boot_height, Some(1));
    assert_eq!(rep.synced_height, 1);
    assert_eq!(rep.stubs_verified, 1);
    assert_eq!(rep.goals_verified, 1);

    // Verify `transitive_axioms_json` persisted from `StubBundlePayload.active_stub_axioms_sorted` (`R2D-08`)!
    let conn = Connection::open(cat_out.join("catalog.sqlite")).unwrap();
    let saved_ax: String = conn
        .query_row(
            "SELECT transitive_axioms_json FROM active_stubs WHERE tx_cid = ?1",
            params![hex::encode(tx_cid)],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        saved_ax,
        "[\"Classical.choice\",\"Quot.sound\",\"propext\"]"
    );

    // Verify `load_catalog_trust_context` resolves `prev_roster_for_target` at height 1 AND `roster_and_seed_at_ref`!
    let ctx = load_catalog_trust_context(&cat_out, 1, Some(1)).unwrap();
    assert_eq!(ctx.header_hash_at_target, Some(hdr1.header_hash()));
    assert!(ctx.prev_roster_for_target.is_some());
    assert_eq!(ctx.prev_seed_at_target, Some(genesis.genesis_seed));
    let (ref_roster, ref_seed) = ctx.roster_and_seed_at_ref.unwrap();
    assert_eq!(ref_roster.len(), 4);
    assert_eq!(ref_seed, hdr1.next_block_seed);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn r2c02_malicious_latest_height_zero_cannot_bypass_jmt_verification() {
    let dir = temp_cat_dir("h0_bypass");
    let gh = sha256(b"h0-bypass-gen");
    let gh_hex = hex::encode(gh);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8_192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req_txt = String::from_utf8_lossy(&buf[..n]);
            if let Some((_, body_str)) = req_txt.split_once("\r\n\r\n") {
                let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                let result = match method {
                    "lmr_getStatus" => json!({
                        "chain": {
                            "network": "devnet",
                            "genesis_hash": gh_hex,
                            "chain_context_hash": gh_hex,
                            "latest_height": "0",
                            "latest_header_hash": hex::encode([0u8; 32]),
                        }
                    }),
                    // Malicious RPC would try to serve forged block #1 if Step 2 ran!
                    "lmr_getBlocks" => json!({
                        "blocks": [{ "height": "1", "header": {} }],
                        "next_height_opt": null,
                    }),
                    _ => Value::Null,
                };
                let resp_body =
                    json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = s.write_all(hdr.as_bytes()).await;
            }
            let _ = s.shutdown().await;
        }
    });

    let client = RpcClient::new(&format!("http://{addr}"));
    let rep = run_catalog_sync(&client, &dir, CatalogSyncOptions::default())
        .await
        .unwrap();
    assert_eq!(rep.synced_height, 0);
    assert_eq!(rep.blocks_applied, 0);
    let conn = Connection::open(dir.join("catalog.sqlite")).unwrap();
    // Must NOT have poisoned meta with verified_jmt_trees='0'
    assert_eq!(get_meta_str(&conn, "verified_jmt_trees").unwrap(), None);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn r2c09_watch_handles_lagged_latest_height_and_propagates_disconnect() {
    // 1. Unit-check notification height extraction for BOTH `header` and `lagged` events
    let hdr_ev = json!({
        "jsonrpc": "2.0",
        "method": "lmr_subscription",
        "params": {
            "subscription_id": "sub-1",
            "event": "header",
            "data": { "height": "42" }
        }
    });
    assert_eq!(
        extract_watch_notification_height(&hdr_ev, Some("sub-1")).unwrap(),
        Some(42)
    );
    let lag_ev = json!({
        "jsonrpc": "2.0",
        "method": "lmr_subscription",
        "params": {
            "subscription_id": "sub-1",
            "event": "lagged",
            "data": { "skipped": "50", "from_height": "10", "latest_height": "99" }
        }
    });
    assert_eq!(
        extract_watch_notification_height(&lag_ev, Some("sub-1")).unwrap(),
        Some(99)
    );
    let err_ev = json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": { "code": -32000, "message": "rate limited" }
    });
    assert!(extract_watch_notification_height(&err_ev, Some("sub-1")).is_err());

    // 2. Disconnecting WS server MUST return Err (never Ok(()) / exit 0!)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await
            && let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
        {
            let _ = ws.next().await;
            let ack = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "subscription_id": "sub-1" }
            });
            let _ = ws.send(Message::Text(ack.to_string().into())).await;
            let _ = ws.close(None).await;
        }
    });
    let client = RpcClient::new(&format!("http://{addr}"));
    let mut conn = Connection::open_in_memory().unwrap();
    init_catalog_schema(&conn).unwrap();
    let mut state = CatalogTipState {
        network: Network::Devnet,
        genesis_hash: sha256(b"w-gen"),
        chain_context_hash: sha256(b"w-gen"),
        base_params: None,
        height: 1,
        header_hash: sha256(b"w-hh"),
        next_block_seed: sha256(b"w-seed"),
        tree1_jmt: Some(JmtTree::new()),
        tree2_jmt: Some(JmtTree::new()),
        roster_leaves: Some(BTreeMap::new()),
    };
    let mut applied = 0u64;
    let err = watch_catalog_headers_with_timeouts(
        &client,
        &mut conn,
        &mut state,
        &mut applied,
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("WS closed") || err.contains("WS connection closed"),
        "expected WS disconnect error propagation, got: {err}"
    );
}

#[tokio::test]
async fn r2c01_genesis_cold_boot_replays_block_one_with_quorum_and_jmt_and_rejects_bad_patch() {
    let dir = temp_cat_dir("genesis_boot");
    let goals = vec![GenesisGoalEntry {
        goal_id: "g/genesis".into(),
        title: "Genesis Goal".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 10_000_000_000,
        statement_raw_bytes: b"def GenGoal : Prop := True\n".to_vec(),
    }];
    let (genesis, kps) = make_test_genesis_and_kps(&goals);
    let gh = genesis.genesis_hash();
    let params = ProtocolParams::devnet_v1();
    let (mem0, roots0) = MemStateStore::from_genesis(&genesis, &goals, &params).unwrap();

    let gen_path = dir.join("genesis.cbor");
    fs::write(&gen_path, genesis.encode_canonical()).unwrap();
    let gg_cbor = lemmarium_protocol::cbor::encode_cbor(
        &lemmarium_protocol::cbor::CborValue::Array(
            goals.iter().map(CanonicalCbor::to_cbor).collect(),
        ),
    );
    let gg_path = dir.join("genesis-goals.cbor.zst");
    fs::write(&gg_path, encode_wire_zstd(&gg_cbor).unwrap()).unwrap();

    // Build Block #1 linking to `roots0.genesis_state_hash` and signed by 3-of-4 genesis seeds!
    let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x66; 32]).unwrap();
    let stub_body = "-- block 1 stub\naxiom b1 : Prop\n";
    let (tx_cid, stub_leaf, rec) = make_proof_tx_and_record(
        gh,
        &wallet_kp,
        1,
        "Demo.B1",
        stub_body,
        vec!["propext".into()],
        kps[0].0,
    );
    let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
    let stub_val = stub_leaf.encode_canonical();
    let mut t1 = JmtTree::new();
    t1.insert_raw(&stub_key, &stub_val);

    let hdr1 = BlockHeader {
        genesis_hash: gh,
        block_height: 1,
        prev_block_hash: roots0.genesis_state_hash,
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_060,
        body_hash: sha256(b"gb1"),
        proposer_bls_reveal: kps[0].2.sign_pop(&genesis.genesis_seed),
        roster_merkle_root: roots0.roster_merkle_root_0,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: roots0.goals_merkle_root_0,
        gas_state_merkle_root: roots0.gas_merkle_root_0,
        next_block_seed: sha256(b"g-seed-1"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc1 = sign_fc(Network::Devnet, &gh, &hdr1, &kps, 3);
    let blk1_json = json!({
        "height": "1",
        "header_hash": hex::encode(hdr1.header_hash()),
        "header": block_header_to_json(&hdr1),
        "finality_cert": finality_cert_to_json(&fc1),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [],
        },
        "executed_records": [tx_execution_record_to_json(&rec)],
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gh_hex = hex::encode(gh);
    let hh1_hex = hex::encode(hdr1.header_hash());
    let blk1_srv = blk1_json.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 16_384];
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req_txt = String::from_utf8_lossy(&buf[..n]);
            if let Some((_, body_str)) = req_txt.split_once("\r\n\r\n") {
                let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                let result = match method {
                    "lmr_getStatus" => json!({
                        "chain": {
                            "network": "devnet",
                            "genesis_hash": gh_hex,
                            "chain_context_hash": gh_hex,
                            "latest_height": "1",
                            "latest_header_hash": hh1_hex,
                        }
                    }),
                    "lmr_getBlocks" => {
                        if req_v["params"]["from_height"].as_str() == Some("1") {
                            json!({ "blocks": [blk1_srv], "next_height_opt": null })
                        } else {
                            json!({ "blocks": [], "next_height_opt": null })
                        }
                    }
                    _ => Value::Null,
                };
                let resp_body =
                    json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = s.write_all(hdr.as_bytes()).await;
            }
            let _ = s.shutdown().await;
        }
    });

    let client = RpcClient::new(&format!("http://{addr}"));
    let cat_out = dir.join("cat");
    let rep = run_catalog_sync(
        &client,
        &cat_out,
        CatalogSyncOptions {
            genesis_path: Some(gen_path),
            genesis_goals_path: Some(gg_path),
            ..CatalogSyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(rep.cold_boot_height, Some(0));
    assert_eq!(rep.blocks_applied, 1);
    assert_eq!(rep.synced_height, 1);
    assert_eq!(rep.goals_verified, 1);

    // Verify unreferenced `0x03 ProofPatch` injection is rejected by `verify_and_extract_block_records` (`R2C-03`)!
    let patch_src = b"theorem patched : True := trivial\n";
    let patch_bref = ContentBlobRef {
        role: 1,
        cid: sha256(patch_src),
        raw_bytes: patch_src.len() as u32,
        chunk_root: chunk_root(patch_src).unwrap(),
    };
    let mut p_hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: gh,
        sender: wallet_kp.wallet_id(),
        sender_pubkey_opt: Some(wallet_kp.public_key()),
        seq_num: 9,
        block_ref: 1,
        payload_head: TxPayloadHead::ProofPatch {
            target_tx_cid: tx_cid,
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            content_manifest: vec![patch_bref],
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        },
    };
    let patch_cid = p_hdr.tx_cid();
    p_hdr.sig = wallet_kp.sign_deterministic(&patch_cid).unwrap();
    let patch_stub = "-- patch stub\naxiom b1 : Prop\n";
    let patch_scid = sha256(patch_stub.as_bytes());
    let patch_leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_PATCH,
        status: StubLeaf::STATUS_CONFIRMED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(patch_scid),
        exported_decls_hash: stub_leaf.exported_decls_hash,
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: None,
        orig_revoked: false,
        sender: wallet_kp.wallet_id(),
        cu_declared: 1,
        signers_sorted: vec![kps[0].0],
    };
    let mut p_outcome = CommitteeOutcome {
        tx_cid: patch_cid,
        block_ref: 1,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: CommitteeOutcome::REJECT_NONE,
        verdict_hash: [0u8; 32],
        stub_cid: Some(patch_scid),
        goal_match: CommitteeOutcome::GOAL_MATCH_NONE,
        matched_decl: None,
        used_dep_cids: vec![],
        transitive_axioms: vec!["propext".into()],
        exported_decls: vec![],
    };
    p_outcome.verdict_hash = p_outcome.calc_verdict_hash(Network::Devnet, &gh, "mathlib-v4.36.0");
    let p_rec = TxExecutionRecord {
        tx_header: p_hdr,
        outcome_cert: CommitteeOutcomeCert {
            attempt: 0,
            outcome: p_outcome,
            attestations: vec![],
        },
        stub_lean_zstd: Some(encode_wire_zstd(patch_stub.as_bytes()).unwrap()),
        goal_statements_zstd: vec![],
    };
    let p_rec_json = tx_execution_record_to_json(&p_rec);

    // Root does NOT point `active_patch_cid_opt` to `patch_cid` -> MUST REJECT!
    let err = verify_and_extract_block_records(
        std::slice::from_ref(&p_rec_json),
        true,
        false,
        |cid| {
            if *cid == patch_cid {
                Ok(Some(patch_leaf.clone()))
            } else if *cid == tx_cid {
                Ok(Some(stub_leaf.clone()))
            } else {
                Ok(None)
            }
        },
        |_| Ok(None),
        |_| Ok(None),
    )
    .unwrap_err();
    assert!(
        err.contains("not actively referenced"),
        "expected unreferenced 0x03 patch rejection, got: {err}"
    );

    // When healthy 0x01 root points `active_patch_cid_opt = Some(patch_cid)` -> ACCEPTS!
    let mut healed_root = stub_leaf.clone();
    healed_root.status = StubLeaf::STATUS_HEALED;
    healed_root.active_patch_cid_opt = Some(patch_cid);
    let extracted = verify_and_extract_block_records(
        &[p_rec_json],
        true,
        false,
        |cid| {
            if *cid == patch_cid {
                Ok(Some(patch_leaf.clone()))
            } else if *cid == tx_cid {
                Ok(Some(healed_root.clone()))
            } else {
                Ok(None)
            }
        },
        |_| Ok(None),
        |_| Ok(None),
    )
    .unwrap();
    assert_eq!(extracted.stubs.len(), 1);
    assert_eq!(extracted.stubs[0].tx_cid, patch_cid);

    // Also test `bridge_lagging_bundle_tree` rejecting an omitted active stub (`R2C-03`)!
    let omit_blk1 = json!({
        "height": "1",
        "header_hash": hex::encode(hdr1.header_hash()),
        "header": block_header_to_json(&hdr1),
        "finality_cert": finality_cert_to_json(&fc1),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [],
        },
        "executed_records": [],
    });
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener2.accept().await {
            let mut buf = vec![0u8; 8_192];
            let _ = s.read(&mut buf).await;
            let resp_body = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "blocks": [omit_blk1], "next_height_opt": null }
            })
            .to_string();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = s.write_all(hdr.as_bytes()).await;
            let _ = s.shutdown().await;
        }
    });
    let client2 = RpcClient::new(&format!("http://{addr2}"));
    let mut t1_map = BTreeMap::new();
    let mut t1_jmt = JmtTree::new();
    let mut s_map = BTreeMap::new();
    let mut ax_map = BTreeMap::new();
    let mut arch_s_map = BTreeMap::new();
    let mut t2_map = BTreeMap::new();
    let mut t2_jmt = JmtTree::new();
    let mut g_map = BTreeMap::new();
    let mut arch_g_map = BTreeMap::new();
    let mut b_hdrs = Vec::new();
    let err = bridge_lagging_bundle_tree(
        &client2,
        Network::Devnet,
        &gh,
        &gh,
        None,
        0,
        roots0.genesis_state_hash,
        genesis.genesis_seed,
        mem0.trees()[0].clone(),
        1,
        hdr1.header_hash(),
        true,
        &mut t1_map,
        &mut t1_jmt,
        &mut s_map,
        &mut ax_map,
        &mut arch_s_map,
        &mut t2_map,
        &mut t2_jmt,
        &mut g_map,
        &mut arch_g_map,
        &mut b_hdrs,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("omitted active Stub.lean"),
        "expected bridge completeness rejection, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

fn make_goal_create_rec_and_leaf(
    gh: Hash32,
    wallet_kp: &AuthKeypair,
    seq_num: u64,
    goal_id: &str,
    stmt: &str,
    status: u8,
) -> (Vec<u8>, GoalLeaf, Value) {
    let stmt_cid = sha256(stmt.as_bytes());
    let bref = ContentBlobRef {
        role: 2,
        cid: stmt_cid,
        raw_bytes: stmt.len() as u32,
        chunk_root: chunk_root(stmt.as_bytes()).unwrap(),
    };
    let mut hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: gh,
        sender: wallet_kp.wallet_id(),
        sender_pubkey_opt: Some(wallet_kp.public_key()),
        seq_num,
        block_ref: 1,
        payload_head: TxPayloadHead::GoalCreate {
            goal_id: goal_id.into(),
            title: format!("Title {goal_id}"),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            compute_units: 1,
            priority_tip_lemma: 0,
            initial_escrow_lemma: 10_000_000_000,
            content_manifest: vec![bref],
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        },
    };
    let tx_cid = hdr.tx_cid();
    hdr.sig = wallet_kp.sign_deterministic(&tx_cid).unwrap();
    let leaf = GoalLeaf {
        parent_id_opt: None,
        foundation: "mathlib-v4.36.0".into(),
        statement_cid: stmt_cid,
        deps_lock: BTreeMap::new(),
        status,
        reopen_epoch: 0,
        escrow_lemma: 10_000_000_000,
        winning_route_opt: None,
        closed_by_tx_opt: None,
        blocking_case_ids_sorted: vec![],
        deferred_direct_closes_sorted: vec![],
    };
    let rec_json = json!({
        "tx_cid": hex::encode(tx_cid),
        "tx_header": tx_header_to_json(&hdr),
        "outcome_cert": {},
        "stub_lean_utf8_opt": null,
        "goal_statements_utf8": [stmt],
    });
    (key_str(PREFIX_GOAL, goal_id), leaf, rec_json)
}

#[test]
fn r3c01_rejects_duplicate_leaf_key_hex_null_and_reinsert_before_modifying_sqlite() {
    // 1. Direct `parse_leaf_changes` rejects exact AND case-variant hex duplicate keys
    let dup_items = vec![
        json!({ "leaf_key_hex": "11aabb", "leaf_value_cbor_hex": null }),
        json!({ "leaf_key_hex": "11AABB", "leaf_value_cbor_hex": "01" }),
    ];
    let err = parse_leaf_changes(&dup_items).unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION: duplicate leaf_key_hex in state_deltas"),
        "expected duplicate leaf_key_hex violation, got: {err}"
    );

    // 2. Full block attack: `null` + re-insert unchanged stub/goal keeps JMT root equal,
    //    but MUST be rejected BEFORE any SQLite write!
    let mut conn = Connection::open_in_memory().unwrap();
    init_catalog_schema(&conn).unwrap();

    let (roster_leaves, kps) = make_roster_and_kps();
    let gh = sha256(b"r3c01-gen");
    let prev_hh = sha256(b"r3c01-h1");
    let prev_seed = sha256(b"r3c01-s1");
    let mut r_jmt = JmtTree::new();
    for (k, v) in &roster_leaves {
        r_jmt.insert_raw(k, v);
    }
    let roster_root = r_jmt.root();

    let mut state = CatalogTipState {
        network: Network::Devnet,
        genesis_hash: gh,
        chain_context_hash: gh,
        base_params: None,
        height: 1,
        header_hash: prev_hh,
        next_block_seed: prev_seed,
        tree1_jmt: Some(JmtTree::new()),
        tree2_jmt: Some(JmtTree::new()),
        roster_leaves: Some(roster_leaves),
    };

    let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x41; 32]).unwrap();
    let stub_text = "-- stub\naxiom keep_me : Prop\n";
    let (tx_cid, stub_leaf, rec) = make_proof_tx_and_record(
        gh,
        &wallet_kp,
        1,
        "Demo.Keep",
        stub_text,
        vec!["propext".into()],
        kps[0].0,
    );
    let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
    let stub_val = stub_leaf.encode_canonical();

    let (g_key, g_leaf, g_rec) = make_goal_create_rec_and_leaf(
        gh,
        &wallet_kp,
        2,
        "g/keep",
        "def KeepGoal : Prop := True\n",
        GoalLeaf::STATUS_OPEN,
    );
    let g_val = g_leaf.encode_canonical();

    let mut t1 = JmtTree::new();
    t1.insert_raw(&stub_key, &stub_val);
    let mut t2 = JmtTree::new();
    t2.insert_raw(&g_key, &g_val);
    let hdr2 = BlockHeader {
        genesis_hash: gh,
        block_height: 2,
        prev_block_hash: prev_hh,
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_120,
        body_hash: sha256(b"r3c01-b2"),
        proposer_bls_reveal: kps[0].2.sign_pop(&prev_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"r3c01-gas2"),
        next_block_seed: sha256(b"r3c01-s2"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);
    let blk2 = json!({
        "height": "2",
        "header_hash": hex::encode(hdr2.header_hash()),
        "header": block_header_to_json(&hdr2),
        "finality_cert": finality_cert_to_json(&fc2),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [{
                "leaf_key_hex": hex::encode(&g_key),
                "leaf_value_cbor_hex": hex::encode(&g_val),
            }],
        },
        "executed_records": [tx_execution_record_to_json(&rec), g_rec],
    });
    apply_result_block_to_db(&mut conn, &mut state, &blk2).unwrap();

    // Craft Block #3 with identical JMT roots (`null` + re-insert unchanged leaf) on Tree 1
    let hdr3 = BlockHeader {
        genesis_hash: gh,
        block_height: 3,
        prev_block_hash: hdr2.header_hash(),
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_180,
        body_hash: sha256(b"r3c01-b3"),
        proposer_bls_reveal: kps[0].2.sign_pop(&hdr2.next_block_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"r3c01-gas3"),
        next_block_seed: sha256(b"r3c01-s3"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc3 = sign_fc(Network::Devnet, &gh, &hdr3, &kps, 3);
    let dup_tree1_blk3 = json!({
        "height": "3",
        "header_hash": hex::encode(hdr3.header_hash()),
        "header": block_header_to_json(&hdr3),
        "finality_cert": finality_cert_to_json(&fc3),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [
                { "leaf_key_hex": hex::encode(&stub_key), "leaf_value_cbor_hex": null },
                { "leaf_key_hex": hex::encode(&stub_key), "leaf_value_cbor_hex": hex::encode(&stub_val) },
            ],
            "tree2_goal_changes": [],
        },
        "executed_records": [],
    });
    let err = apply_result_block_to_db(&mut conn, &mut state, &dup_tree1_blk3).unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION: duplicate leaf_key_hex in state_deltas"),
        "expected duplicate tree1 leaf_key_hex rejection, got: {err}"
    );

    // Also test duplicate `null` + re-insert on Tree 2!
    let dup_tree2_blk3 = json!({
        "height": "3",
        "header_hash": hex::encode(hdr3.header_hash()),
        "header": block_header_to_json(&hdr3),
        "finality_cert": finality_cert_to_json(&fc3),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [],
            "tree2_goal_changes": [
                { "leaf_key_hex": hex::encode(&g_key), "leaf_value_cbor_hex": null },
                { "leaf_key_hex": hex::encode(&g_key), "leaf_value_cbor_hex": hex::encode(&g_val) },
            ],
        },
        "executed_records": [],
    });
    let err = apply_result_block_to_db(&mut conn, &mut state, &dup_tree2_blk3).unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION: duplicate leaf_key_hex in state_deltas"),
        "expected duplicate tree2 leaf_key_hex rejection, got: {err}"
    );

    // SQLite and tip state MUST remain completely untouched at height 2!
    assert_eq!(state.height, 2);
    let active_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM active_stubs", [], |r| r.get(0))
        .unwrap();
    let goal_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM open_goal_statements", [], |r| r.get(0))
        .unwrap();
    let hdr3_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM headers WHERE height = 3", [], |r| r.get(0))
        .unwrap();
    assert_eq!(active_cnt, 1, "active_stubs MUST NOT be modified on duplicate delta rejection");
    assert_eq!(goal_cnt, 1, "open_goal_statements MUST NOT be modified on duplicate delta rejection");
    assert_eq!(hdr3_cnt, 0, "headers table MUST NOT contain rejected block #3");
}

#[test]
fn r3c02_archives_and_restores_untainted_stubs_reopened_goals_and_pending_supersede() {
    let mut conn = Connection::open_in_memory().unwrap();
    init_catalog_schema(&conn).unwrap();

    let (roster_leaves, kps) = make_roster_and_kps();
    let gh = sha256(b"r3c02-gen");
    let prev_hh = sha256(b"r3c02-h1");
    let prev_seed = sha256(b"r3c02-s1");
    let mut r_jmt = JmtTree::new();
    for (k, v) in &roster_leaves {
        r_jmt.insert_raw(k, v);
    }
    let roster_root = r_jmt.root();

    let mut state = CatalogTipState {
        network: Network::Devnet,
        genesis_hash: gh,
        chain_context_hash: gh,
        base_params: None,
        height: 1,
        header_hash: prev_hh,
        next_block_seed: prev_seed,
        tree1_jmt: Some(JmtTree::new()),
        tree2_jmt: Some(JmtTree::new()),
        roster_leaves: Some(roster_leaves),
    };

    let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x42; 32]).unwrap();
    let stub_text = "-- downstream stub\naxiom downstream : Prop\n";
    let axioms = vec!["Classical.choice".to_string(), "propext".to_string()];
    let (tx_cid, stub_leaf, rec) = make_proof_tx_and_record(
        gh,
        &wallet_kp,
        1,
        "Demo.Downstream",
        stub_text,
        axioms,
        kps[0].0,
    );
    let tx_cid_hex = hex::encode(tx_cid);
    let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
    let stub_val = stub_leaf.encode_canonical();

    let reopen_stmt = "def ReopenGoal : Prop := True\n";
    let (g_reopen_key, g_reopen_leaf, g_reopen_rec) = make_goal_create_rec_and_leaf(
        gh,
        &wallet_kp,
        2,
        "g/reopen",
        reopen_stmt,
        GoalLeaf::STATUS_OPEN,
    );
    let g_reopen_val = g_reopen_leaf.encode_canonical();

    let ps_stmt = "def PendingSupersedeGoal : Prop := True\n";
    let (g_ps_key, g_ps_leaf, g_ps_rec) = make_goal_create_rec_and_leaf(
        gh,
        &wallet_kp,
        3,
        "g/pending",
        ps_stmt,
        GoalLeaf::STATUS_OPEN,
    );
    let g_ps_val = g_ps_leaf.encode_canonical();

    // Block #2: Create active stub + two open goals
    let mut t1 = JmtTree::new();
    t1.insert_raw(&stub_key, &stub_val);
    let mut t2 = JmtTree::new();
    t2.insert_raw(&g_reopen_key, &g_reopen_val);
    t2.insert_raw(&g_ps_key, &g_ps_val);

    let hdr2 = BlockHeader {
        genesis_hash: gh,
        block_height: 2,
        prev_block_hash: prev_hh,
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_120,
        body_hash: sha256(b"r3c02-b2"),
        proposer_bls_reveal: kps[0].2.sign_pop(&prev_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"r3c02-gas2"),
        next_block_seed: sha256(b"r3c02-s2"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);
    let blk2 = json!({
        "height": "2",
        "header_hash": hex::encode(hdr2.header_hash()),
        "header": block_header_to_json(&hdr2),
        "finality_cert": finality_cert_to_json(&fc2),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [
                { "leaf_key_hex": hex::encode(&g_reopen_key), "leaf_value_cbor_hex": hex::encode(&g_reopen_val) },
                { "leaf_key_hex": hex::encode(&g_ps_key), "leaf_value_cbor_hex": hex::encode(&g_ps_val) },
            ],
        },
        "executed_records": [tx_execution_record_to_json(&rec), g_reopen_rec, g_ps_rec],
    });
    apply_result_block_to_db(&mut conn, &mut state, &blk2).unwrap();

    // Block #3: Transitively taint stub, close `g/reopen` (`STATUS_PROVED`), and move
    // `g/pending` to `STATUS_PENDING_SUPERSEDE`!
    let mut tainted_leaf = stub_leaf;
    tainted_leaf.status = StubLeaf::STATUS_TAINTED;
    tainted_leaf.taint_reasons_sorted = vec![sha256(b"upstream-dep")];
    let tainted_val = tainted_leaf.encode_canonical();

    let mut proved_goal = g_reopen_leaf.clone();
    proved_goal.status = GoalLeaf::STATUS_PROVED;
    let proved_val = proved_goal.encode_canonical();

    let mut ps_goal = g_ps_leaf.clone();
    ps_goal.status = GoalLeaf::STATUS_PENDING_SUPERSEDE;
    let ps_val = ps_goal.encode_canonical();

    t1.insert_raw(&stub_key, &tainted_val);
    t2.insert_raw(&g_reopen_key, &proved_val);
    t2.insert_raw(&g_ps_key, &ps_val);
    let hdr3 = BlockHeader {
        genesis_hash: gh,
        block_height: 3,
        prev_block_hash: hdr2.header_hash(),
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_180,
        body_hash: sha256(b"r3c02-b3"),
        proposer_bls_reveal: kps[0].2.sign_pop(&hdr2.next_block_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"r3c02-gas3"),
        next_block_seed: sha256(b"r3c02-s3"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc3 = sign_fc(Network::Devnet, &gh, &hdr3, &kps, 3);
    let blk3 = json!({
        "height": "3",
        "header_hash": hex::encode(hdr3.header_hash()),
        "header": block_header_to_json(&hdr3),
        "finality_cert": finality_cert_to_json(&fc3),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&tainted_val),
            }],
            "tree2_goal_changes": [
                { "leaf_key_hex": hex::encode(&g_reopen_key), "leaf_value_cbor_hex": hex::encode(&proved_val) },
                { "leaf_key_hex": hex::encode(&g_ps_key), "leaf_value_cbor_hex": hex::encode(&ps_val) },
            ],
        },
        "executed_records": [],
    });
    apply_result_block_to_db(&mut conn, &mut state, &blk3).unwrap();

    // Active tables stay clean (tainted stub & proved goal pruned; PENDING_SUPERSEDE kept!)
    let active_stubs_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM active_stubs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(active_stubs_cnt, 0);
    let open_reopen: Option<String> = conn
        .query_row(
            "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'g/reopen'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap();
    assert_eq!(open_reopen, None);
    let open_ps: Option<String> = conn
        .query_row(
            "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'g/pending'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap();
    assert_eq!(open_ps.as_deref(), Some(ps_stmt));

    // Archive tables hold verified copies before deletion
    let (arch_stub, arch_ax): (String, Option<String>) = conn
        .query_row(
            "SELECT stub_lean_utf8, transitive_axioms_json FROM archived_stubs WHERE tx_cid = ?1",
            params![&tx_cid_hex],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(arch_stub, stub_text);
    assert_eq!(arch_ax.as_deref(), Some("[\"Classical.choice\",\"propext\"]"));
    let arch_goal: String = conn
        .query_row(
            "SELECT statement_utf8 FROM archived_goal_statements WHERE goal_id = 'g/reopen'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(arch_goal, reopen_stmt);

    // Block #4: Upstream heals -> downstream stub un-tainted (`STATUS_CONFIRMED`), `g/reopen`
    // reopened via dispute uphold (`STATUS_REOPENED`), and `g/pending` finalized as
    // `STATUS_SUPERSEDED` — all with EMPTY `executed_records`!
    let mut reopened_goal = g_reopen_leaf;
    reopened_goal.status = GoalLeaf::STATUS_REOPENED;
    reopened_goal.reopen_epoch = 1;
    let reopened_val = reopened_goal.encode_canonical();

    let mut superseded_goal = g_ps_leaf;
    superseded_goal.status = GoalLeaf::STATUS_SUPERSEDED;
    let superseded_val = superseded_goal.encode_canonical();

    t1.insert_raw(&stub_key, &stub_val);
    t2.insert_raw(&g_reopen_key, &reopened_val);
    t2.insert_raw(&g_ps_key, &superseded_val);
    let hdr4 = BlockHeader {
        genesis_hash: gh,
        block_height: 4,
        prev_block_hash: hdr3.header_hash(),
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_240,
        body_hash: sha256(b"r3c02-b4"),
        proposer_bls_reveal: kps[0].2.sign_pop(&hdr3.next_block_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"r3c02-gas4"),
        next_block_seed: sha256(b"r3c02-s4"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc4 = sign_fc(Network::Devnet, &gh, &hdr4, &kps, 3);
    let blk4 = json!({
        "height": "4",
        "header_hash": hex::encode(hdr4.header_hash()),
        "header": block_header_to_json(&hdr4),
        "finality_cert": finality_cert_to_json(&fc4),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [
                { "leaf_key_hex": hex::encode(&g_reopen_key), "leaf_value_cbor_hex": hex::encode(&reopened_val) },
                { "leaf_key_hex": hex::encode(&g_ps_key), "leaf_value_cbor_hex": hex::encode(&superseded_val) },
            ],
        },
        "executed_records": [],
    });
    apply_result_block_to_db(&mut conn, &mut state, &blk4).unwrap();

    // Un-tainted stub + preserved transitive_axioms_json auto-restored into `active_stubs`!
    let (restored_stub, restored_ax): (String, Option<String>) = conn
        .query_row(
            "SELECT stub_lean_utf8, transitive_axioms_json FROM active_stubs WHERE tx_cid = ?1",
            params![&tx_cid_hex],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(restored_stub, stub_text);
    assert_eq!(restored_ax.as_deref(), Some("[\"Classical.choice\",\"propext\"]"));

    // Reopened goal auto-restored into `open_goal_statements`, while `g/pending` (`SUPERSEDED`)
    // is archived and pruned from `open_goal_statements`!
    let restored_goal: String = conn
        .query_row(
            "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'g/reopen'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(restored_goal, reopen_stmt);
    let open_ps_after: Option<String> = conn
        .query_row(
            "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'g/pending'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap();
    assert_eq!(open_ps_after, None);
    let arch_ps: String = conn
        .query_row(
            "SELECT statement_utf8 FROM archived_goal_statements WHERE goal_id = 'g/pending'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(arch_ps, ps_stmt);

    // Block #5 taints stub again; corrupting `archived_stubs` MUST cause Block #6 heal to FAIL CLOSED!
    t1.insert_raw(&stub_key, &tainted_val);
    let hdr5 = BlockHeader {
        genesis_hash: gh,
        block_height: 5,
        prev_block_hash: hdr4.header_hash(),
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_300,
        body_hash: sha256(b"r3c02-b5"),
        proposer_bls_reveal: kps[0].2.sign_pop(&hdr4.next_block_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"r3c02-gas5"),
        next_block_seed: sha256(b"r3c02-s5"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc5 = sign_fc(Network::Devnet, &gh, &hdr5, &kps, 3);
    let blk5 = json!({
        "height": "5",
        "header_hash": hex::encode(hdr5.header_hash()),
        "header": block_header_to_json(&hdr5),
        "finality_cert": finality_cert_to_json(&fc5),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&tainted_val),
            }],
            "tree2_goal_changes": [],
        },
        "executed_records": [],
    });
    apply_result_block_to_db(&mut conn, &mut state, &blk5).unwrap();

    conn.execute(
        "UPDATE archived_stubs SET stub_lean_utf8 = '-- corrupted archive' WHERE tx_cid = ?1",
        params![&tx_cid_hex],
    )
    .unwrap();

    t1.insert_raw(&stub_key, &stub_val);
    let hdr6 = BlockHeader {
        genesis_hash: gh,
        block_height: 6,
        prev_block_hash: hdr5.header_hash(),
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_360,
        body_hash: sha256(b"r3c02-b6"),
        proposer_bls_reveal: kps[0].2.sign_pop(&hdr5.next_block_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"r3c02-gas6"),
        next_block_seed: sha256(b"r3c02-s6"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc6 = sign_fc(Network::Devnet, &gh, &hdr6, &kps, 3);
    let blk6 = json!({
        "height": "6",
        "header_hash": hex::encode(hdr6.header_hash()),
        "header": block_header_to_json(&hdr6),
        "finality_cert": finality_cert_to_json(&fc6),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [],
        },
        "executed_records": [],
    });
    let err = apply_result_block_to_db(&mut conn, &mut state, &blk6).unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION") && err.contains("omitted active Stub.lean"),
        "corrupted archived_stubs row MUST fail closed on restore, got: {err}"
    );
}

#[test]
fn r3c02_same_block_goal_create_and_close_archives_while_rejecting_preexisting_closed_injection()
{
    let mut conn = Connection::open_in_memory().unwrap();
    init_catalog_schema(&conn).unwrap();

    let (roster_leaves, kps) = make_roster_and_kps();
    let gh = sha256(b"r3c02-sameblk-gen");
    let prev_hh = sha256(b"r3c02-sameblk-h1");
    let prev_seed = sha256(b"r3c02-sameblk-s1");
    let mut r_jmt = JmtTree::new();
    for (k, v) in &roster_leaves {
        r_jmt.insert_raw(k, v);
    }
    let roster_root = r_jmt.root();

    let mut state = CatalogTipState {
        network: Network::Devnet,
        genesis_hash: gh,
        chain_context_hash: gh,
        base_params: None,
        height: 1,
        header_hash: prev_hh,
        next_block_seed: prev_seed,
        tree1_jmt: Some(JmtTree::new()),
        tree2_jmt: Some(JmtTree::new()),
        roster_leaves: Some(roster_leaves),
    };

    let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x43; 32]).unwrap();
    let old_stmt = "def OldGoal : Prop := True\n";
    let (old_key, old_open_leaf, old_rec) = make_goal_create_rec_and_leaf(
        gh,
        &wallet_kp,
        1,
        "g/old",
        old_stmt,
        GoalLeaf::STATUS_OPEN,
    );
    let old_open_val = old_open_leaf.encode_canonical();

    // Block #2: Create pre-existing goal `g/old` (OPEN)
    let t1 = JmtTree::new();
    let mut t2 = JmtTree::new();
    t2.insert_raw(&old_key, &old_open_val);
    let hdr2 = BlockHeader {
        genesis_hash: gh,
        block_height: 2,
        prev_block_hash: prev_hh,
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_120,
        body_hash: sha256(b"sb-b2"),
        proposer_bls_reveal: kps[0].2.sign_pop(&prev_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"sb-gas2"),
        next_block_seed: sha256(b"sb-s2"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);
    let blk2 = json!({
        "height": "2",
        "header_hash": hex::encode(hdr2.header_hash()),
        "header": block_header_to_json(&hdr2),
        "finality_cert": finality_cert_to_json(&fc2),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [],
            "tree2_goal_changes": [{
                "leaf_key_hex": hex::encode(&old_key),
                "leaf_value_cbor_hex": hex::encode(&old_open_val),
            }],
        },
        "executed_records": [old_rec.clone()],
    });
    apply_result_block_to_db(&mut conn, &mut state, &blk2).unwrap();

    // Block #3: Close pre-existing `g/old` (`STATUS_PROVED`) AND create+close brand-new
    // `g/instant` (`STATUS_PROVED`) in the SAME block!
    let mut old_closed_leaf = old_open_leaf;
    old_closed_leaf.status = GoalLeaf::STATUS_PROVED;
    let old_closed_val = old_closed_leaf.encode_canonical();

    let instant_stmt = "def InstantGoal : Prop := True\n";
    let (inst_key, inst_closed_leaf, inst_rec) = make_goal_create_rec_and_leaf(
        gh,
        &wallet_kp,
        2,
        "g/instant",
        instant_stmt,
        GoalLeaf::STATUS_PROVED,
    );
    let inst_closed_val = inst_closed_leaf.encode_canonical();

    t2.insert_raw(&old_key, &old_closed_val);
    t2.insert_raw(&inst_key, &inst_closed_val);
    let hdr3 = BlockHeader {
        genesis_hash: gh,
        block_height: 3,
        prev_block_hash: hdr2.header_hash(),
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_180,
        body_hash: sha256(b"sb-b3"),
        proposer_bls_reveal: kps[0].2.sign_pop(&hdr2.next_block_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"sb-gas3"),
        next_block_seed: sha256(b"sb-s3"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc3 = sign_fc(Network::Devnet, &gh, &hdr3, &kps, 3);

    // 1. Malicious RPC trying to re-inject pre-existing closed goal `g/old` MUST STILL REJECT!
    let bad_blk3 = json!({
        "height": "3",
        "header_hash": hex::encode(hdr3.header_hash()),
        "header": block_header_to_json(&hdr3),
        "finality_cert": finality_cert_to_json(&fc3),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [],
            "tree2_goal_changes": [
                { "leaf_key_hex": hex::encode(&old_key), "leaf_value_cbor_hex": hex::encode(&old_closed_val) },
                { "leaf_key_hex": hex::encode(&inst_key), "leaf_value_cbor_hex": hex::encode(&inst_closed_val) },
            ],
        },
        "executed_records": [old_rec, inst_rec.clone()],
    });
    let err = apply_result_block_to_db(&mut conn, &mut state, &bad_blk3).unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION") && err.contains("non-open goal 'g/old'"),
        "pre-existing closed goal injection MUST be rejected, got: {err}"
    );

    // 2. Legitimate Block #3 carrying ONLY the brand-new same-block create+close `g/instant` SUCCEEDS!
    let ok_blk3 = json!({
        "height": "3",
        "header_hash": hex::encode(hdr3.header_hash()),
        "header": block_header_to_json(&hdr3),
        "finality_cert": finality_cert_to_json(&fc3),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [],
            "tree2_goal_changes": [
                { "leaf_key_hex": hex::encode(&old_key), "leaf_value_cbor_hex": hex::encode(&old_closed_val) },
                { "leaf_key_hex": hex::encode(&inst_key), "leaf_value_cbor_hex": hex::encode(&inst_closed_val) },
            ],
        },
        "executed_records": [inst_rec],
    });
    apply_result_block_to_db(&mut conn, &mut state, &ok_blk3).unwrap();

    // `open_goal_statements` stays 100% clean; BOTH `g/old` and `g/instant` are archived!
    let open_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM open_goal_statements", [], |r| r.get(0))
        .unwrap();
    assert_eq!(open_cnt, 0);
    let arch_inst: String = conn
        .query_row(
            "SELECT statement_utf8 FROM archived_goal_statements WHERE goal_id = 'g/instant'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(arch_inst, instant_stmt);

    // 3. Block #4 reopens `g/instant` (`STATUS_REOPENED`) with empty `executed_records` ->
    //    auto-restores from `archived_goal_statements` into `open_goal_statements`!
    let mut inst_reopened = inst_closed_leaf;
    inst_reopened.status = GoalLeaf::STATUS_REOPENED;
    inst_reopened.reopen_epoch = 1;
    let inst_reopened_val = inst_reopened.encode_canonical();
    t2.insert_raw(&inst_key, &inst_reopened_val);
    let hdr4 = BlockHeader {
        genesis_hash: gh,
        block_height: 4,
        prev_block_hash: hdr3.header_hash(),
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_240,
        body_hash: sha256(b"sb-b4"),
        proposer_bls_reveal: kps[0].2.sign_pop(&hdr3.next_block_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1.root(),
        goals_state_merkle_root: t2.root(),
        gas_state_merkle_root: sha256(b"sb-gas4"),
        next_block_seed: sha256(b"sb-s4"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc4 = sign_fc(Network::Devnet, &gh, &hdr4, &kps, 3);
    let blk4 = json!({
        "height": "4",
        "header_hash": hex::encode(hdr4.header_hash()),
        "header": block_header_to_json(&hdr4),
        "finality_cert": finality_cert_to_json(&fc4),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [],
            "tree2_goal_changes": [{
                "leaf_key_hex": hex::encode(&inst_key),
                "leaf_value_cbor_hex": hex::encode(&inst_reopened_val),
            }],
        },
        "executed_records": [],
    });
    apply_result_block_to_db(&mut conn, &mut state, &blk4).unwrap();
    let restored_inst: String = conn
        .query_row(
            "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'g/instant'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(restored_inst, instant_stmt);
}

#[tokio::test]
async fn r3c02_bridge_lagging_bundle_tree_archives_and_restores_untainted_stub() {
    let (roster_leaves, kps) = make_roster_and_kps();
    let gh = sha256(b"r3c02-bridge-gen");
    let h0_hh = sha256(b"r3c02-bridge-h0");
    let s0 = sha256(b"r3c02-bridge-s0");
    let mut r_jmt = JmtTree::new();
    for (k, v) in &roster_leaves {
        r_jmt.insert_raw(k, v);
    }
    let roster_root = r_jmt.root();

    let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x44; 32]).unwrap();
    let stub_text = "-- bridged stub\naxiom br : Prop\n";
    let axioms = vec!["propext".to_string()];
    let (tx_cid, stub_leaf, _rec) = make_proof_tx_and_record(
        gh,
        &wallet_kp,
        1,
        "Demo.Br",
        stub_text,
        axioms.clone(),
        kps[0].0,
    );
    let tx_cid_hex = hex::encode(tx_cid);
    let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
    let stub_val = stub_leaf.encode_canonical();

    let mut tainted_leaf = stub_leaf;
    tainted_leaf.status = StubLeaf::STATUS_TAINTED;
    tainted_leaf.taint_reasons_sorted = vec![sha256(b"bad-up")];
    let tainted_val = tainted_leaf.encode_canonical();

    let mut t1_map = BTreeMap::new();
    let mut t1_jmt = JmtTree::new();
    t1_map.insert(stub_key.clone(), stub_val.clone());
    t1_jmt.insert_raw(&stub_key, &stub_val);

    // Block #1 taints stub, Block #2 un-taints stub (both with empty `executed_records`)
    let mut t1_h1 = t1_jmt.clone();
    t1_h1.insert_raw(&stub_key, &tainted_val);
    let hdr1 = BlockHeader {
        genesis_hash: gh,
        block_height: 1,
        prev_block_hash: h0_hh,
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_060,
        body_hash: sha256(b"br-b1"),
        proposer_bls_reveal: kps[0].2.sign_pop(&s0),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1_h1.root(),
        goals_state_merkle_root: JmtTree::new().root(),
        gas_state_merkle_root: sha256(b"br-g1"),
        next_block_seed: sha256(b"br-s1"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc1 = sign_fc(Network::Devnet, &gh, &hdr1, &kps, 3);
    let blk1 = json!({
        "height": "1",
        "header_hash": hex::encode(hdr1.header_hash()),
        "header": block_header_to_json(&hdr1),
        "finality_cert": finality_cert_to_json(&fc1),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&tainted_val),
            }],
            "tree2_goal_changes": [],
        },
        "executed_records": [],
    });

    let mut t1_h2 = t1_h1;
    t1_h2.insert_raw(&stub_key, &stub_val);
    let hdr2 = BlockHeader {
        genesis_hash: gh,
        block_height: 2,
        prev_block_hash: hdr1.header_hash(),
        orig_proposer_id: kps[0].0,
        orig_round: 0,
        timestamp_utc: 1_700_000_120,
        body_hash: sha256(b"br-b2"),
        proposer_bls_reveal: kps[0].2.sign_pop(&hdr1.next_block_seed),
        roster_merkle_root: roster_root,
        stubs_merkle_root: t1_h2.root(),
        goals_state_merkle_root: JmtTree::new().root(),
        gas_state_merkle_root: sha256(b"br-g2"),
        next_block_seed: sha256(b"br-s2"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);
    let blk2 = json!({
        "height": "2",
        "header_hash": hex::encode(hdr2.header_hash()),
        "header": block_header_to_json(&hdr2),
        "finality_cert": finality_cert_to_json(&fc2),
        "state_deltas": {
            "tree0_roster_changes": [],
            "tree1_stub_and_name_changes": [{
                "leaf_key_hex": hex::encode(&stub_key),
                "leaf_value_cbor_hex": hex::encode(&stub_val),
            }],
            "tree2_goal_changes": [],
        },
        "executed_records": [],
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8_192];
            let _ = s.read(&mut buf).await;
            let resp_body = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "blocks": [blk1, blk2], "next_height_opt": null }
            })
            .to_string();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = s.write_all(hdr.as_bytes()).await;
            let _ = s.shutdown().await;
        }
    });

    let client = RpcClient::new(&format!("http://{addr}"));
    let mut s_map = BTreeMap::from([(tx_cid_hex.clone(), stub_text.to_string())]);
    let mut ax_map = BTreeMap::from([(tx_cid_hex.clone(), axioms.clone())]);
    let mut arch_s_map = BTreeMap::new();
    let mut t2_map = BTreeMap::new();
    let mut t2_jmt = JmtTree::new();
    let mut g_map = BTreeMap::new();
    let mut arch_g_map = BTreeMap::new();
    let mut b_hdrs = Vec::new();
    bridge_lagging_bundle_tree(
        &client,
        Network::Devnet,
        &gh,
        &gh,
        None,
        0,
        h0_hh,
        s0,
        roster_leaves,
        2,
        hdr2.header_hash(),
        true,
        &mut t1_map,
        &mut t1_jmt,
        &mut s_map,
        &mut ax_map,
        &mut arch_s_map,
        &mut t2_map,
        &mut t2_jmt,
        &mut g_map,
        &mut arch_g_map,
        &mut b_hdrs,
    )
    .await
    .unwrap();
    assert_eq!(s_map.get(&tx_cid_hex).map(String::as_str), Some(stub_text));
    assert_eq!(ax_map.get(&tx_cid_hex), Some(&axioms));
    assert!(arch_s_map.contains_key(&tx_cid_hex));
}

#[test]
fn devnet_overrides_blocks_per_epoch_persisted_and_applied_to_witness_quorum() {
    use lemmarium_crypto::BlsSecretKey;
    use lemmarium_protocol::params::{DevnetOverrides, GenesisSeed};

    let conn = Connection::open_in_memory().unwrap();
    init_catalog_schema(&conn).unwrap();

    let mut seeds = Vec::new();
    for i in 0u8..4 {
        let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xA0 + i; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0xB0 + i; 32], b"dev-ovr-test").unwrap();
        seeds.push(GenesisSeed {
            auth_pubkey: auth.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0xC0 + i; 32],
            is_archive: i == 0,
        });
    }
    seeds.sort_by_key(GenesisSeed::node_id);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: sha256(b"dev-ovr-seed"),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: sha256(b"dev-ovr-manifest"),
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: Some(DevnetOverrides {
            block_duration_sec: Some(3),
            blocks_per_epoch: Some(12),
            lease_expiry_blocks: Some(30),
            ..Default::default()
        }),
    };
    let gh = genesis.genesis_hash();
    let params0 = genesis.derive_protocol_params().unwrap();
    assert_eq!(params0.blocks_per_epoch, 12);

    conn.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('genesis_cbor_hex', ?1)",
        params![hex::encode(genesis.encode_canonical())],
    )
    .unwrap();

    // Reloading tip state MUST restore `blocks_per_epoch = 12` from persisted genesis!
    let state = load_and_verify_tip_state(&conn, Network::Devnet, gh, gh, None, None).unwrap();
    let eff = state.effective_params(8);
    assert_eq!(
        eff.blocks_per_epoch, 12,
        "persisted devnet_overrides.blocks_per_epoch must survive catalog reopen"
    );
    assert_eq!(eff.lease_expiry_blocks, 30);
}
