use super::*;
use super::query_verify::*;
use super::tx_ledger::*;
use std::collections::BTreeMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519, sha256};
use lemmarium_common::rpc_codec::{
    block_header_to_json, finality_cert_to_json, smt_proof_to_json, stub_leaf_to_json,
    tx_execution_record_to_json, tx_header_to_json,
};
use lemmarium_protocol::bundles::{FreshnessStatus, PreconfirmAnchor};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::select_committee;
use lemmarium_protocol::merkle::{JmtTree, chunk_root};
use lemmarium_protocol::params::MIN_BASE_RATE_LEMMA;
use lemmarium_protocol::state_leaves::{
    Hash32Leaf, PREFIX_DECL_LOCK, PREFIX_MODULE_LOCK, PREFIX_REJECT, PREFIX_STUB, RosterNodeLeaf,
    StubLeaf, key_hash32, key_str,
};
use lemmarium_protocol::types::{
    BlockHeader, CommitteeAttestation, CommitteeOutcome, CommitteeOutcomeCert, ContentBlobRef,
    ExportedDecl, FinalityCert, TAG_TX_PROOF_SUBMIT, TxExecutionRecord, TxHeader, TxPayloadHead,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::rpc_client::RpcClient;
use crate::AdminAction;

fn test_header(h: u64, stubs_root: Hash32) -> BlockHeader {
    let bls = BlsSecretKey::keygen_ietf(&[0x33; 32], b"cmd-test").unwrap();
    BlockHeader {
        genesis_hash: sha256(b"cmd-gen"),
        block_height: h,
        prev_block_hash: sha256(b"prev"),
        orig_proposer_id: [0x11; 32],
        orig_round: 0,
        timestamp_utc: 1_700_000_000,
        body_hash: sha256(b"body"),
        proposer_bls_reveal: bls.sign_pop(&sha256(b"seed")),
        roster_merkle_root: sha256(b"r"),
        stubs_merkle_root: stubs_root,
        goals_state_merkle_root: sha256(b"g"),
        gas_state_merkle_root: sha256(b"gas"),
        next_block_seed: sha256(b"ns"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    }
}

#[test]
fn signing_guards_reject_exorbitant_rpc_transfer_fee_and_compile_fee() {
    // Normal transfer fee (0.002 QED) -> 2x = 0.004 QED <= 5 QED cap
    assert_eq!(
        compute_bounded_transfer_max_fee(2_000_000, None, None).unwrap(),
        4_000_000
    );
    // Malicious RPC quoting 10 QED transfer fee MUST be rejected by default 5 QED safety cap!
    let err = compute_bounded_transfer_max_fee(10 * LEMMA_PER_QED, None, None).unwrap_err();
    assert!(err.contains("SECURITY VIOLATION"), "got: {err}");
    // Explicit override `--max-fee-qed 20` allows it when user opts in
    assert_eq!(
        compute_bounded_transfer_max_fee(10 * LEMMA_PER_QED, None, Some(20)).unwrap(),
        20 * LEMMA_PER_QED
    );
    // Compile fee cap uses exact consensus u128 formula (`R2C-05`):
    // `cu * (base_rate + tip) + ceil(canon_bytes / 1024) * calc_storage_rate_per_kib(ema, params)`
    let params = ProtocolParams::devnet_v1();
    assert!(
        enforce_compile_fee_cap(10, LEMMA_PER_QED, MIN_BASE_RATE_LEMMA, 0, 1024, &params, None)
            .is_err()
    );
    let ok_fee =
        enforce_compile_fee_cap(10, 1_000_000, MIN_BASE_RATE_LEMMA, 0, 1024, &params, None)
            .unwrap();
    assert_eq!(ok_fee, 10_500_000); // 10 * 1_000_000 + 1 KiB * 500_000

    // R2C-05: tip_lemma MUST be multiplied by `cu` AND storage fee MUST be included!
    // cu=10, base=100M, tip=400M -> compute = 10*(500M) = 5.0 QED;
    // canon_bytes=2049 (3 KiB), ema=1_000M -> stor_rate=500M -> storage = 1.5 QED;
    // exact total = 6.5 QED > 5 QED cap -> REJECTED!
    let err = enforce_compile_fee_cap(
        10,
        100_000_000,
        1_000_000_000,
        400_000_000,
        2_049,
        &params,
        None,
    )
    .unwrap_err();
    assert!(err.contains("SECURITY VIOLATION"), "got: {err}");
    // Passing --max-fee-qed 7 succeeds with exact 6_500_000_000 lemma!
    let exact = enforce_compile_fee_cap(
        10,
        100_000_000,
        1_000_000_000,
        400_000_000,
        2_049,
        &params,
        Some(7),
    )
    .unwrap();
    assert_eq!(exact, 6_500_000_000u128);
}

#[test]
fn source_blob_integrity_rejects_tampered_chunk_root_or_sha256() {
    let tx_cid = sha256(b"src-tx");
    let src = "theorem ok : True := trivial\n";
    let raw = src.as_bytes();
    let croot = chunk_root(raw).unwrap();
    let cid = sha256(raw);
    let bref = ContentBlobRef {
        role: 1,
        cid,
        raw_bytes: raw.len() as u32,
        chunk_root: croot,
    };
    let valid_resp = json!({
        "tx_cid": hex::encode(tx_cid),
        "blob_index": 0,
        "content_role": 1,
        "raw_bytes": raw.len(),
        "chunk_root": hex::encode(croot),
        "source_utf8": src,
        "evicted": false,
    });
    assert_eq!(
        verify_source_blob_integrity(&tx_cid, 0, &valid_resp, Some(&cid), Some(&bref)).unwrap(),
        src
    );

    // Tampered source body -> chunk_root mismatch rejected!
    let mut tampered = valid_resp.clone();
    tampered["source_utf8"] = json!("theorem no : True := trivial\n");
    assert!(
        verify_source_blob_integrity(&tx_cid, 0, &tampered, Some(&cid), Some(&bref)).is_err()
    );

    // RPC lies about BOTH source_utf8 and chunk_root -> signed TxHeader ContentBlobRef catches it!
    let evil_src = "theorem evil : False := sorry";
    let mut lying_rpc = valid_resp.clone();
    lying_rpc["source_utf8"] = json!(evil_src);
    lying_rpc["raw_bytes"] = json!(evil_src.len());
    lying_rpc["chunk_root"] = json!(hex::encode(chunk_root(evil_src.as_bytes()).unwrap()));
    assert!(
        verify_source_blob_integrity(&tx_cid, 0, &lying_rpc, None, Some(&bref))
            .unwrap_err()
            .contains("content_manifest.cid")
    );

    // R2C-04: Neither --expected-cid nor signed TxHeader content_manifest -> MUST FAIL CLOSED!
    let err = verify_source_blob_integrity(&tx_cid, 0, &valid_resp, None, None).unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION") && err.contains("unauthenticated"),
        "expected fail-closed unauthenticated source error, got: {err}"
    );
}

#[test]
fn stub_verify_rejects_null_tx_cid_without_proofs_enforces_lock_and_marks_stale_false() {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x44; 32]).unwrap();
    let tx_cid = sha256(b"stub-tx");
    let other_cid = sha256(b"other-tx");
    let stub_body = "-- stub\naxiom foo : Prop\n";
    let leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_SUBMIT,
        status: StubLeaf::STATUS_CONFIRMED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(stub_body.as_bytes())),
        exported_decls_hash: sha256(b"d"),
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: None,
        orig_revoked: false,
        sender: kp.wallet_id(),
        cu_declared: 1,
        signers_sorted: vec![[0x01; 32]],
    };

    let mut tree = JmtTree::new();
    tree.insert_raw(&key_hash32(PREFIX_STUB, &tx_cid), &leaf.encode_canonical());
    tree.insert_raw(
        &key_str(PREFIX_MODULE_LOCK, "Demo.Mod"),
        &Hash32Leaf(tx_cid).encode_canonical(),
    );
    let hdr = test_header(10, tree.root());
    let stub_proof = tree.prove(&key_hash32(PREFIX_STUB, &tx_cid));
    let lock_proof = tree.prove(&key_str(PREFIX_MODULE_LOCK, "Demo.Mod"));
    let absent_lock_proof = tree.prove(&key_str(PREFIX_MODULE_LOCK, "Demo.Missing"));

    // 1. `tx_cid_opt == null` WITHOUT non-existence proofs MUST FAIL-CLOSED (P3C-01)!
    let null_no_proof = json!({
        "found": false,
        "tx_cid_opt": null,
        "at_height": "10",
        "state_status": "UNKNOWN",
        "smt_proof_opt": null,
        "lock_smt_proof_opt": null,
    });
    assert!(
        verify_stub_payload_zero_trust(
            &StubQueryKey::ModuleName("Demo.Missing".into()),
            &hdr,
            &null_no_proof,
            false,
            &FreshnessStatus::Fresh,
            None,
        )
        .is_err()
    );
    assert!(
        verify_stub_payload_zero_trust(
            &StubQueryKey::TxCid(other_cid),
            &hdr,
            &null_no_proof,
            false,
            &FreshnessStatus::Fresh,
            None,
        )
        .is_err()
    );

    // 2. `tx_cid_opt == null` WITH valid 0x12 `lock_smt_proof_opt` non-existence proof SUCCEEDS!
    let null_with_lock_proof = json!({
        "found": false,
        "tx_cid_opt": null,
        "at_height": "10",
        "state_status": "UNKNOWN",
        "lock_smt_proof_opt": smt_proof_to_json(&absent_lock_proof),
    });
    let ok_absent = verify_stub_payload_zero_trust(
        &StubQueryKey::ModuleName("Demo.Missing".into()),
        &hdr,
        &null_with_lock_proof,
        false,
        &FreshnessStatus::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(ok_absent["verified"], true);
    assert_eq!(ok_absent["lock_verified"], true);

    // 3. Query by `--tx-cid` with mismatched `tx_cid_opt` MUST FAIL-CLOSED!
    let full_resp = json!({
        "found": true,
        "tx_cid_opt": hex::encode(tx_cid),
        "at_height": "10",
        "state_status": "FINALIZED",
        "stub_leaf_opt": stub_leaf_to_json(&leaf),
        "stub_lean_utf8_opt": stub_body,
        "active_patch_cid_opt": null,
        "patch_stub_leaf_opt": null,
        "da_confirmed_block_opt": null,
        "smt_proof_opt": smt_proof_to_json(&stub_proof),
        "patch_smt_proof_opt": null,
        "da_smt_proof_opt": null,
        "reject_smt_proof_opt": null,
        "lock_smt_proof_opt": smt_proof_to_json(&lock_proof),
        "preconfirm_record_opt": null,
    });
    assert!(
        verify_stub_payload_zero_trust(
            &StubQueryKey::TxCid(other_cid),
            &hdr,
            &full_resp,
            true,
            &FreshnessStatus::Fresh,
            None,
        )
        .is_err()
    );

    // 4. Query by `--module` missing `lock_smt_proof_opt` MUST FAIL-CLOSED!
    let mut missing_lock = full_resp.clone();
    missing_lock["lock_smt_proof_opt"] = Value::Null;
    assert!(
        verify_stub_payload_zero_trust(
            &StubQueryKey::ModuleName("Demo.Mod".into()),
            &hdr,
            &missing_lock,
            true,
            &FreshnessStatus::Fresh,
            None,
        )
        .is_err()
    );

    // 5. `StaleHeader` MUST return `"verified": false` (NEVER `true`)!
    let stale_out = verify_stub_payload_zero_trust(
        &StubQueryKey::ModuleName("Demo.Mod".into()),
        &hdr,
        &full_resp,
        true,
        &FreshnessStatus::StaleHeader {
            reason: "STALE_HEADER: lags wall clock".into(),
        },
        None,
    )
    .unwrap();
    assert_eq!(stale_out["verified"], false);
    assert_eq!(stale_out["stale_header"], true);

    // Fresh header returns `"verified": true`!
    let fresh_out = verify_stub_payload_zero_trust(
        &StubQueryKey::ModuleName("Demo.Mod".into()),
        &hdr,
        &full_resp,
        true,
        &FreshnessStatus::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(fresh_out["verified"], true);
    assert_eq!(fresh_out["stale_header"], false);
}

#[test]
fn stub_verify_preconfirmed_requires_reject_non_existence_and_valid_anchor() {
    let mut roster = BTreeMap::new();
    let mut checker_kps = BTreeMap::new();
    for i in 0..7u8 {
        let mut s = [0u8; 32];
        s[0] = i + 20;
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&s, b"pre-test").unwrap();
        let nid = kp.node_id();
        roster.insert(
            nid,
            RosterNodeLeaf {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: sha256(&[i + 50]),
                is_archive: true,
                joined_block: 0,
                lease_until_block: 100,
                kernel_stack: "lean-cpp-4.36.0".into(),
                supported_foundations_sorted: vec!["mathlib-v4.36.0".into()],
                supported_features_sorted: vec![],
                leave_deferred: false,
            },
        );
        checker_kps.insert(nid, kp);
    }
    let sender_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x77; 32]).unwrap();
    let gh = sha256(b"cmd-gen");
    let seed_ref = sha256(b"seed-ref");
    let params = ProtocolParams::devnet_v1();
    let src = b"theorem pre_ok : True := trivial\n";
    let bref = ContentBlobRef {
        role: 1,
        cid: sha256(src),
        raw_bytes: src.len() as u32,
        chunk_root: chunk_root(src).unwrap(),
    };
    let mut tx_hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: gh,
        sender: sender_kp.wallet_id(),
        sender_pubkey_opt: Some(sender_kp.public_key()),
        seq_num: 1,
        block_ref: 10,
        payload_head: TxPayloadHead::ProofSubmit {
            module_name: "Demo.Pre".into(),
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
    tx_hdr.sig = sender_kp.sign_deterministic(&tx_cid).unwrap();

    let stub_body = "-- pre stub\naxiom pre_ok : Prop\n";
    let mut outcome = CommitteeOutcome {
        tx_cid,
        block_ref: 10,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: CommitteeOutcome::REJECT_NONE,
        verdict_hash: [0u8; 32],
        stub_cid: Some(sha256(stub_body.as_bytes())),
        goal_match: CommitteeOutcome::GOAL_MATCH_NONE,
        matched_decl: None,
        used_dep_cids: vec![],
        transitive_axioms: vec![],
        exported_decls: vec![ExportedDecl {
            name: "pre_ok".into(),
            kind: 1,
            type_hash: sha256(b"pre_ok"),
        }],
    };
    outcome.verdict_hash = outcome.calc_verdict_hash(Network::Devnet, &gh, "mathlib-v4.36.0");
    let outcome_hash = outcome.outcome_hash();
    let (pool, req_k) = select_committee(
        &roster,
        &seed_ref,
        10,
        &sender_kp.wallet_id(),
        1,
        "mathlib-v4.36.0",
        0,
        Network::Devnet,
        &params,
    )
    .unwrap();
    let mut atts = Vec::new();
    for nid in pool.into_iter().take(req_k) {
        let mut att = CommitteeAttestation {
            checker_node_id: nid,
            nonce: sha256(&nid),
            heartbeats_raw: 1_000_000,
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        let dig = att.reveal_digest(Network::Devnet, &gh, &tx_cid, 0, &outcome_hash);
        att.sig = checker_kps[&nid].sign_deterministic(&dig).unwrap();
        atts.push(att);
    }
    atts.sort_by_key(|a| a.checker_node_id);
    let rec = TxExecutionRecord {
        tx_header: tx_hdr,
        outcome_cert: CommitteeOutcomeCert {
            attempt: 0,
            outcome,
            attestations: atts,
        },
        stub_lean_zstd: Some(lemmarium_common::zstd_codec::encode_wire_zstd(stub_body.as_bytes()).unwrap()),
        goal_statements_zstd: vec![],
    };

    let tree = JmtTree::new();
    let hdr = test_header(10, tree.root());
    let stub_non_exist = tree.prove(&key_hash32(PREFIX_STUB, &tx_cid));
    let reject_non_exist = tree.prove(&key_hash32(PREFIX_REJECT, &tx_cid));

    let pre_resp = json!({
        "found": true,
        "tx_cid_opt": null,
        "at_height": "10",
        "state_status": "PRECONFIRMED",
        "stub_leaf_opt": null,
        "stub_lean_utf8_opt": stub_body,
        "smt_proof_opt": smt_proof_to_json(&stub_non_exist),
        "reject_smt_proof_opt": smt_proof_to_json(&reject_non_exist),
        "preconfirm_record_opt": tx_execution_record_to_json(&rec),
    });
    let anchor = PreconfirmAnchor {
        network: Network::Devnet,
        genesis_hash: gh,
        chain_context_hash: gh,
        block_ref: 10,
        roster_at_ref: &roster,
        seed_at_ref: seed_ref,
        params_at_ref: &params,
    };

    // Valid PRECONFIRMED with 0x11 + 0x15 non-existence + valid anchor SUCCEEDS!
    let ok = verify_stub_payload_zero_trust(
        &StubQueryKey::TxCid(tx_cid),
        &hdr,
        &pre_resp,
        true,
        &FreshnessStatus::Fresh,
        Some(&anchor),
    )
    .unwrap();
    assert_eq!(ok["verified"], true);
    assert_eq!(ok["status"], "PRECONFIRMED");

    // Missing `reject_smt_proof_opt` MUST FAIL-CLOSED!
    let mut no_rej = pre_resp.clone();
    no_rej["reject_smt_proof_opt"] = Value::Null;
    assert!(
        verify_stub_payload_zero_trust(
            &StubQueryKey::TxCid(tx_cid),
            &hdr,
            &no_rej,
            true,
            &FreshnessStatus::Fresh,
            Some(&anchor),
        )
        .is_err()
    );

    // Missing `PreconfirmAnchor` MUST FAIL-CLOSED!
    assert!(
        verify_stub_payload_zero_trust(
            &StubQueryKey::TxCid(tx_cid),
            &hdr,
            &pre_resp,
            true,
            &FreshnessStatus::Fresh,
            None,
        )
        .is_err()
    );

    // R2C-06: PRECONFIRMED queries by `--module` or `--decl` MUST unconditionally require `lock_smt_proof_opt`!
    let mod_absent_proof = tree.prove(&key_str(PREFIX_MODULE_LOCK, "Demo.Pre"));
    let decl_absent_proof = tree.prove(&key_str(PREFIX_DECL_LOCK, "pre_ok"));

    // Missing `lock_smt_proof_opt` on `--module` (tx_cid_opt == null AND tx_cid_opt == Some) MUST FAIL CLOSED!
    let err = verify_stub_payload_zero_trust(
        &StubQueryKey::ModuleName("Demo.Pre".into()),
        &hdr,
        &pre_resp,
        true,
        &FreshnessStatus::Fresh,
        Some(&anchor),
    )
    .unwrap_err();
    assert!(
        err.contains("lock_smt_proof_opt"),
        "expected missing lock proof rejection for PRECONFIRMED --module, got: {err}"
    );

    let mut pre_with_cid = pre_resp.clone();
    pre_with_cid["tx_cid_opt"] = json!(hex::encode(tx_cid));
    let err = verify_stub_payload_zero_trust(
        &StubQueryKey::DeclFqn("pre_ok".into()),
        &hdr,
        &pre_with_cid,
        true,
        &FreshnessStatus::Fresh,
        Some(&anchor),
    )
    .unwrap_err();
    assert!(
        err.contains("lock_smt_proof_opt"),
        "expected missing lock proof rejection for PRECONFIRMED --decl, got: {err}"
    );

    // With valid `lock_smt_proof_opt` non-existence proof, both `--module` and `--decl` SUCCEED!
    let mut pre_mod_ok = pre_resp.clone();
    pre_mod_ok["lock_smt_proof_opt"] = smt_proof_to_json(&mod_absent_proof);
    let ok_mod = verify_stub_payload_zero_trust(
        &StubQueryKey::ModuleName("Demo.Pre".into()),
        &hdr,
        &pre_mod_ok,
        true,
        &FreshnessStatus::Fresh,
        Some(&anchor),
    )
    .unwrap();
    assert_eq!(ok_mod["verified"], true);
    assert_eq!(ok_mod["lock_verified"], true);

    let mut pre_decl_ok = pre_with_cid;
    pre_decl_ok["lock_smt_proof_opt"] = smt_proof_to_json(&decl_absent_proof);
    let ok_decl = verify_stub_payload_zero_trust(
        &StubQueryKey::DeclFqn("pre_ok".into()),
        &hdr,
        &pre_decl_ok,
        true,
        &FreshnessStatus::Fresh,
        Some(&anchor),
    )
    .unwrap();
    assert_eq!(ok_decl["verified"], true);
    assert_eq!(ok_decl["lock_verified"], true);
}

#[tokio::test]
async fn admin_command_rejects_non_loopback_before_reading_token_file() {
    let err = execute(Commands::Admin {
        admin_rpc: "http://evil.example:8546".into(),
        token_file: Some(std::path::PathBuf::from("this_token_file_does_not_exist.token")),
        action: AdminAction::Info,
    })
    .await
    .unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION") && err.contains("non-loopback"),
        "expected loopback SECURITY VIOLATION before reading token_file, got: {err}"
    );
}

#[tokio::test]
async fn r2c10_admin_command_enforces_token_file_permissions_before_calling_rpc() {
    let missing = std::env::temp_dir().join(format!(
        "lemmarium_cli_missing_tok_{}.token",
        std::process::id()
    ));
    let _ = fs::remove_file(&missing);
    let err = execute(Commands::Admin {
        admin_rpc: "http://127.0.0.1:1".into(),
        token_file: Some(missing),
        action: AdminAction::Info,
    })
    .await
    .unwrap_err();
    assert!(
        err.contains("failed to inspect secret file"),
        "expected verify_restricted_file_permissions failure before RPC call, got: {err}"
    );

    let dir_err = execute(Commands::Admin {
        admin_rpc: "http://127.0.0.1:1".into(),
        token_file: Some(std::env::temp_dir()),
        action: AdminAction::Info,
    })
    .await
    .unwrap_err();
    assert!(
        dir_err.contains("SECURITY VIOLATION") && dir_err.contains("not a regular file"),
        "expected non-regular-file rejection on webui.token, got: {dir_err}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm_tok = std::env::temp_dir().join(format!(
            "lemmarium_cli_world_tok_{}.token",
            std::process::id()
        ));
        fs::write(&perm_tok, "secret-admin-token").unwrap();
        fs::set_permissions(&perm_tok, fs::Permissions::from_mode(0o644)).unwrap();
        let err = execute(Commands::Admin {
            admin_rpc: "http://127.0.0.1:1".into(),
            token_file: Some(perm_tok.clone()),
            action: AdminAction::Info,
        })
        .await
        .unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("overly permissive"),
            "expected 0600 permission rejection on webui.token, got: {err}"
        );
        let _ = fs::remove_file(&perm_tok);
    }
}

#[tokio::test]
async fn fetch_submit_context_refuses_cross_network_signing_trick() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let fake_gh = hex::encode(sha256(b"mainnet-gen"));
    let status_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "chain": {
                "network": "mainnet",
                "genesis_hash": fake_gh,
                "chain_context_hash": fake_gh,
                "recommended_block_ref": "10",
                "active_foundations": ["mathlib-v4.36.0"],
            },
            "fees": {
                "base_rate": "1000000",
                "ema_base_rate": "1000000",
                "transfer_fee": "2000000",
            }
        }
    })
    .to_string();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                status_body.len(),
                status_body
            );
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.shutdown().await;
        }
    });

    let client = RpcClient::new(&format!("http://{addr}"));
    let err = fetch_submit_context(&client, &[0x11; 32], Some(Network::Devnet), None)
        .await
        .err()
        .expect("cross-network RPC MUST be refused before signing");
    assert!(
        err.contains("cross-network mismatch"),
        "expected cross-network mismatch error, got: {err}"
    );
}

#[test]
fn r2c01_stub_trust_anchor_fails_closed_without_anchor_and_forbids_override_on_prod() {
    // Without any anchor and without override -> FAIL CLOSED on all networks
    assert!(check_stub_trust_anchor(Network::Mainnet, 10, false, false, false, false).is_err());
    assert!(check_stub_trust_anchor(Network::Testnet, 10, false, false, false, false).is_err());
    assert!(check_stub_trust_anchor(Network::Devnet, 10, false, false, false, false).is_err());

    // `--allow-unanchored-devnet` is STRICTLY FORBIDDEN on Mainnet and Testnet (even with `--peer-rpc`)!
    assert!(check_stub_trust_anchor(Network::Mainnet, 10, false, false, false, true).is_err());
    assert!(check_stub_trust_anchor(Network::Testnet, 10, false, false, false, true).is_err());
    assert!(check_stub_trust_anchor(Network::Mainnet, 10, false, false, true, true).is_err());
    assert_eq!(
        check_stub_trust_anchor(Network::Devnet, 10, false, false, false, true).unwrap(),
        ("unanchored_devnet_override", false)
    );

    // Cryptographic trust anchors (`catalog_finality_quorum` / `catalog_header_hash`) return `anchored = true`!
    assert_eq!(
        check_stub_trust_anchor(Network::Mainnet, 10, true, false, false, false).unwrap(),
        ("catalog_finality_quorum", true)
    );
    assert_eq!(
        check_stub_trust_anchor(Network::Mainnet, 10, false, true, false, false).unwrap(),
        ("catalog_header_hash", true)
    );
    // I8: Unauthenticated `--peer-rpc` header match without finality quorum / catalog is NOT cryptographically anchored!
    assert_eq!(
        check_stub_trust_anchor(Network::Mainnet, 10, false, false, true, false).unwrap(),
        ("peer_rpc_unverified_crosscheck", false)
    );
}

#[tokio::test]
async fn r2c01_stub_verify_peer_rpc_crosschecks_header_hash_and_stubs_merkle_root() {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x45; 32]).unwrap();
    let tx_cid = sha256(b"peer-stub-tx");
    let stub_body = "-- peer stub\naxiom peer_ok : Prop\n";
    let leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_SUBMIT,
        status: StubLeaf::STATUS_CONFIRMED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(stub_body.as_bytes())),
        exported_decls_hash: sha256(b"d"),
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: None,
        orig_revoked: false,
        sender: kp.wallet_id(),
        cu_declared: 1,
        signers_sorted: vec![kp.node_id()],
    };
    let mut tree = JmtTree::new();
    tree.insert_raw(&key_hash32(PREFIX_STUB, &tx_cid), &leaf.encode_canonical());
    let stub_proof = tree.prove(&key_hash32(PREFIX_STUB, &tx_cid));

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut hdr = test_header(10, tree.root());
    hdr.timestamp_utc = now;
    let gh = hdr.genesis_hash;
    let fc = FinalityCert {
        round: 0,
        precommits: vec![(
            kp.node_id(),
            AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0x11; 64],
            },
        )],
    };
    let stub_resp = json!({
        "found": true,
        "tx_cid_opt": hex::encode(tx_cid),
        "at_height": "10",
        "state_status": "FINALIZED",
        "stub_leaf_opt": stub_leaf_to_json(&leaf),
        "stub_lean_utf8_opt": stub_body,
        "active_patch_cid_opt": null,
        "patch_stub_leaf_opt": null,
        "da_confirmed_block_opt": null,
        "smt_proof_opt": smt_proof_to_json(&stub_proof),
        "patch_smt_proof_opt": null,
        "da_smt_proof_opt": null,
        "reject_smt_proof_opt": null,
        "lock_smt_proof_opt": null,
        "preconfirm_record_opt": null,
    });

    async fn spawn_header_rpc(hdr: BlockHeader, fc: FinalityCert) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gh_hex = hex::encode(hdr.genesis_hash);
        let hh_hex = hex::encode(hdr.header_hash());
        let hdr_j = block_header_to_json(&hdr);
        let fc_j = finality_cert_to_json(&fc);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8_192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let txt = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body_str)) = txt.split_once("\r\n\r\n") {
                    let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                    let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                    let result = match method {
                        "lmr_getStatus" => json!({
                            "chain": {
                                "network": "devnet",
                                "genesis_hash": gh_hex,
                                "chain_context_hash": gh_hex,
                                "latest_height": "10",
                                "latest_header_hash": hh_hex,
                            }
                        }),
                        "lmr_getBlocks" => json!({
                            "blocks": [{
                                "height": "10",
                                "header_hash": hh_hex,
                                "header": hdr_j,
                                "finality_cert": fc_j,
                            }],
                            "next_height_opt": null,
                        }),
                        _ => Value::Null,
                    };
                    let resp_body =
                        json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(http.as_bytes()).await;
                }
                let _ = s.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    let primary_url = spawn_header_rpc(hdr.clone(), fc.clone()).await;
    let matching_peer_url = spawn_header_rpc(hdr.clone(), fc.clone()).await;
    let mut diverging_hdr = hdr;
    diverging_hdr.stubs_merkle_root = sha256(b"different-stubs-root");
    let diverging_peer_url = spawn_header_rpc(diverging_hdr, fc).await;

    let primary = RpcClient::new(&primary_url);

    // 1. No --catalog and no --peer-rpc MUST FAIL CLOSED!
    let err = run_light_stub_verification(
        &primary,
        &StubQueryKey::TxCid(tx_cid),
        None,
        &stub_resp,
        true,
        Some(Network::Devnet),
        Some(&gh),
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("NOT cryptographically anchored"),
        "expected unanchored rejection, got: {err}"
    );

    // 2. Diverging --peer-rpc header_hash / stubs_merkle_root MUST FAIL CLOSED!
    let err = run_light_stub_verification(
        &primary,
        &StubQueryKey::TxCid(tx_cid),
        Some(&diverging_peer_url),
        &stub_resp,
        true,
        Some(Network::Devnet),
        Some(&gh),
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("--peer-rpc BlockHeader #10 mismatch"),
        "expected peer header mismatch rejection, got: {err}"
    );

    // 3. I8: Matching `--peer-rpc` WITHOUT `--catalog` / finality quorum verification MUST NOT mark
    //    `verified: true` — it records `peer_header_matched: true`, `cryptographically_anchored: false`,
    //    `verified: false`, and an explicit `trust_warning`!
    let ok = run_light_stub_verification(
        &primary,
        &StubQueryKey::TxCid(tx_cid),
        Some(&matching_peer_url),
        &stub_resp,
        true,
        Some(Network::Devnet),
        Some(&gh),
        None,
        false,
    )
    .await
    .unwrap();
    assert_eq!(ok["verified"], false);
    assert_eq!(ok["cryptographically_anchored"], false);
    assert_eq!(ok["finality_quorum_verified"], false);
    assert_eq!(ok["peer_header_matched"], true);
    assert_eq!(ok["trust_anchor"], "peer_rpc_unverified_crosscheck");
    assert!(
        ok["trust_warning"]
            .as_str()
            .unwrap()
            .contains("finality quorum"),
        "expected trust_warning explaining unverified finality quorum, got: {ok}"
    );
}

#[tokio::test]
async fn r2c04_source_command_verifies_without_out_and_supports_0x02_dispute_body_fallback() {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x61; 32]).unwrap();
    let evidence = "theorem counterexample : False := sorry\n";
    let raw = evidence.as_bytes();
    let croot = chunk_root(raw).unwrap();
    let bref = ContentBlobRef {
        role: 5,
        cid: sha256(raw),
        raw_bytes: raw.len() as u32,
        chunk_root: croot,
    };
    let mut dispute_hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: sha256(b"disp-gen"),
        sender: kp.wallet_id(),
        sender_pubkey_opt: Some(kp.public_key()),
        seq_num: 1,
        block_ref: 4,
        payload_head: TxPayloadHead::ProofChallenge {
            challenge_kind: 1,
            target_tx_cid: sha256(b"target"),
            foundation: "mathlib-v4.36.0".into(),
            max_bond_lemma: 10 * LEMMA_PER_QED,
            max_fee_lemma: 10_000_000,
            content_manifest: vec![bref],
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        },
    };
    let disp_cid = dispute_hdr.tx_cid();
    dispute_hdr.sig = kp.sign_deterministic(&disp_cid).unwrap();
    let disp_cid_hex = hex::encode(disp_cid);
    let disp_hdr_json = tx_header_to_json(&dispute_hdr);

    // Helper server returning lmr_getSource + lmr_getTx (execution_record_opt=null) + lmr_getBlocks(body)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let disp_cid_srv = disp_cid_hex.clone();
    let croot_hex = hex::encode(croot);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8_192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let txt = String::from_utf8_lossy(&buf[..n]);
            if let Some((_, body_str)) = txt.split_once("\r\n\r\n") {
                let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                let result = match method {
                    "lmr_getSource" => json!({
                        "tx_cid": disp_cid_srv,
                        "blob_index": 0,
                        "content_role": 5,
                        "raw_bytes": evidence.len(),
                        "chunk_root": croot_hex,
                        "source_utf8": evidence,
                        "evicted": false,
                    }),
                    "lmr_getTx" => json!({
                        "tx_cid": disp_cid_srv,
                        "status": "FINALIZED",
                        "included_block": "5",
                        "execution_record_opt": null,
                    }),
                    "lmr_getBlocks" => json!({
                        "blocks": [{
                            "height": "5",
                            "body": {
                                "filed_disputes": [disp_hdr_json],
                                "ledger_txs": [],
                            }
                        }],
                        "next_height_opt": null,
                    }),
                    _ => Value::Null,
                };
                let resp_body =
                    json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = s.write_all(http.as_bytes()).await;
            }
            let _ = s.shutdown().await;
        }
    });

    // 1. Valid 0x02 dispute source verified WITHOUT `--out` via `lmr_getBlocks(detail="body")` fallback!
    let ok = execute(Commands::Source {
        rpc: format!("http://{addr}"),
        tx_cid: disp_cid_hex.clone(),
        blob_index: 0,
        out: None,
        expected_cid: None,
    })
    .await
    .unwrap();
    assert_eq!(ok["source_utf8"], evidence);

    // 2. When `lmr_getTx` errors and `--expected-cid` is absent, MUST FAIL CLOSED even WITHOUT `--out`!
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let disp_cid_srv2 = disp_cid_hex.clone();
    let croot_hex2 = hex::encode(croot);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener2.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8_192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let txt = String::from_utf8_lossy(&buf[..n]);
            if let Some((_, body_str)) = txt.split_once("\r\n\r\n") {
                let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                let resp_body = if method == "lmr_getSource" {
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "tx_cid": disp_cid_srv2,
                            "blob_index": 0,
                            "content_role": 5,
                            "raw_bytes": evidence.len(),
                            "chunk_root": croot_hex2,
                            "source_utf8": evidence,
                            "evicted": false,
                        }
                    })
                    .to_string()
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": { "code": -32004, "message": "tx not found" }
                    })
                    .to_string()
                };
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = s.write_all(http.as_bytes()).await;
            }
            let _ = s.shutdown().await;
        }
    });
    let err = execute(Commands::Source {
        rpc: format!("http://{addr2}"),
        tx_cid: disp_cid_hex,
        blob_index: 0,
        out: None,
        expected_cid: None,
    })
    .await
    .unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION") && err.contains("lmr_getTx failed"),
        "expected fail-closed when lmr_getTx fails without --expected-cid, got: {err}"
    );
}

#[tokio::test]
async fn r2c05_verify_block_ref_fee_rates_detects_lying_status_and_peer_mismatch() {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x72; 32]).unwrap();
    let mut hdr = test_header(10, sha256(b"s"));
    hdr.next_base_rate = 250_000_000;
    hdr.next_ema_base_rate = 120_000_000;
    let gh = hdr.genesis_hash;
    let fc = FinalityCert {
        round: 0,
        precommits: vec![(
            kp.node_id(),
            AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0x22; 64],
            },
        )],
    };

    async fn spawn_fee_rpc(hdr: BlockHeader, fc: FinalityCert) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gh_hex = hex::encode(hdr.genesis_hash);
        let hh_hex = hex::encode(hdr.header_hash());
        let hdr_j = block_header_to_json(&hdr);
        let fc_j = finality_cert_to_json(&fc);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8_192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let txt = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body_str)) = txt.split_once("\r\n\r\n") {
                    let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                    let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                    let result = match method {
                        "lmr_getStatus" => json!({
                            "chain": {
                                "network": "devnet",
                                "genesis_hash": gh_hex,
                                "chain_context_hash": gh_hex,
                                "latest_height": "10",
                            }
                        }),
                        "lmr_getBlocks" => json!({
                            "blocks": [{
                                "height": "10",
                                "header_hash": hh_hex,
                                "header": hdr_j,
                                "finality_cert": fc_j,
                            }],
                            "next_height_opt": null,
                        }),
                        _ => Value::Null,
                    };
                    let resp_body =
                        json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(http.as_bytes()).await;
                }
                let _ = s.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    let primary_url = spawn_fee_rpc(hdr.clone(), fc.clone()).await;
    let matching_peer_url = spawn_fee_rpc(hdr.clone(), fc.clone()).await;
    let mut alt_hdr = hdr;
    alt_hdr.next_base_rate = 500_000_000;
    let lying_peer_url = spawn_fee_rpc(alt_hdr, fc).await;

    let primary = RpcClient::new(&primary_url);

    // 1. Lying status quoting lower base_rate (1M) vs BlockHeader (250M) MUST FAIL CLOSED!
    let err = verify_block_ref_fee_rates(
        &primary,
        10,
        Network::Devnet,
        &gh,
        &gh,
        1_000_000,
        120_000_000,
        None,
        None,
        true,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("mismatch BlockHeader #10"),
        "expected BlockHeader fee rate mismatch, got: {err}"
    );

    // 2. Diverging --peer-rpc MUST FAIL CLOSED!
    let err = verify_block_ref_fee_rates(
        &primary,
        10,
        Network::Devnet,
        &gh,
        &gh,
        250_000_000,
        120_000_000,
        None,
        Some(&lying_peer_url),
        false,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("--peer-rpc BlockHeader #10"),
        "expected peer BlockHeader fee mismatch, got: {err}"
    );

    // 3. Matching primary + matching peer SUCCEEDS!
    verify_block_ref_fee_rates(
        &primary,
        10,
        Network::Devnet,
        &gh,
        &gh,
        250_000_000,
        120_000_000,
        None,
        Some(&matching_peer_url),
        false,
    )
    .await
    .unwrap();

    // 4. R3C-03: `block_ref > 0` without `--catalog` or `--peer-rpc` MUST FAIL CLOSED
    //    on Mainnet, Testnet, AND Devnet unless Devnet-only `--allow-unanchored-devnet` is set!
    for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
        let err = verify_block_ref_fee_rates(
            &primary,
            10,
            net,
            &gh,
            &gh,
            250_000_000,
            120_000_000,
            None,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("NOT cryptographically anchored"),
            "expected unanchored fail-closed on {net:?}, got: {err}"
        );
    }

    // 5. R3C-03: `--allow-unanchored-devnet` is STRICTLY FORBIDDEN on Mainnet and Testnet!
    for prod_net in [Network::Mainnet, Network::Testnet] {
        let err = verify_block_ref_fee_rates(
            &primary,
            10,
            prod_net,
            &gh,
            &gh,
            250_000_000,
            120_000_000,
            None,
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("strictly forbidden"),
            "expected --allow-unanchored-devnet rejection on {prod_net:?}, got: {err}"
        );
    }

    // 6. R3C-03: `--allow-unanchored-devnet` permits Devnet (still verifying BlockHeader rates)!
    verify_block_ref_fee_rates(
        &primary,
        10,
        Network::Devnet,
        &gh,
        &gh,
        250_000_000,
        120_000_000,
        None,
        None,
        true,
    )
    .await
    .unwrap();

    // 7. R3C-03: `block_ref == 0` is already anchored to `MIN_BASE_RATE_LEMMA` (succeeds without anchor)!
    verify_block_ref_fee_rates(
        &primary,
        0,
        Network::Mainnet,
        &gh,
        &gh,
        MIN_BASE_RATE_LEMMA,
        MIN_BASE_RATE_LEMMA,
        None,
        None,
        false,
    )
    .await
    .unwrap();
}

#[test]
fn cli_submit_zstd_uses_level6_default_and_escalates_past_64kib_preserving_window_log() {
    use lemmarium_common::zstd_codec::{
        CLI_SUBMIT_ZSTD_DEFAULT_LEVEL, decode_wire_zstd, encode_wire_zstd_with_level,
    };

    // 1. Small proof compresses at default level = 6 and roundtrips via bounded single-frame decoder.
    let small = b"theorem demo : True := trivial\n";
    let (z_small, lvl_small) = super::compress_cli_wire_zstd(small).unwrap();
    assert_eq!(lvl_small, CLI_SUBMIT_ZSTD_DEFAULT_LEVEL);
    assert_eq!(decode_wire_zstd(&z_small, 65_536).unwrap(), small);

    // 2. Construct a deterministic ~180 KiB payload whose level-6 compressed frame exceeds
    //    64 KiB (65,536 B), so `compress_cli_wire_zstd` MUST auto-escalate (15 -> 19) and
    //    still produce a valid single-frame `window_log <= 19` stream.
    let mut raw = Vec::with_capacity(180 * 1024);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut block = [0u8; 4096];
    for b in &mut block {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *b = (state >> 24) as u8;
    }
    for chunk_idx in 0..44usize {
        let mut seg = block;
        for (j, byte) in seg.iter_mut().enumerate() {
            if (chunk_idx % 2 == 0) || j < 2200 {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *byte = ((state >> 24) as u8) & 0x7F;
            }
        }
        raw.extend_from_slice(&seg);
    }
    assert!(raw.len() <= lemmarium_common::zstd_codec::MAX_RAW_BLOB_BYTES);

    let l6 = encode_wire_zstd_with_level(&raw, CLI_SUBMIT_ZSTD_DEFAULT_LEVEL).unwrap();
    assert!(
        l6.len() > super::CLI_SUBMIT_ESCALATION_THRESHOLD_BYTES,
        "test fixture must exceed 64 KiB at level 6 (got {} B)",
        l6.len()
    );
    let (escalated, used_level) = super::compress_cli_wire_zstd(&raw).unwrap();
    assert!(
        used_level > CLI_SUBMIT_ZSTD_DEFAULT_LEVEL,
        "expected escalation past level 6 when l6={} B > 64 KiB, got level={used_level}",
        l6.len()
    );
    assert!(
        escalated.len() <= l6.len(),
        "escalated frame ({}) must be <= level-6 frame ({})",
        escalated.len(),
        l6.len()
    );
    assert_eq!(
        decode_wire_zstd(&escalated, raw.len()).unwrap(),
        raw,
        "escalated single-frame window_log=19 Zstd must roundtrip losslessly"
    );
}

#[test]
fn block2_cli_parsers_for_challenge_kind_subgoal_and_all_new_subcommands() {
    use clap::Parser;

    assert_eq!(super::parse_challenge_kind("1").unwrap(), 1);
    assert_eq!(super::parse_challenge_kind("unsound-reverify").unwrap(), 1);
    assert_eq!(super::parse_challenge_kind("axiom-violation").unwrap(), 2);
    assert_eq!(super::parse_challenge_kind("counterexample").unwrap(), 3);
    assert_eq!(super::parse_challenge_kind("soundness-witness").unwrap(), 4);
    assert_eq!(super::parse_challenge_kind("wrongful-reject").unwrap(), 5);
    assert!(super::parse_challenge_kind("99").is_err());

    let (gid, w, p) = super::parse_subgoal_arg("devnet/sub-a=4500=C:\\work\\sub_a.lean").unwrap();
    assert_eq!(gid, "devnet/sub-a");
    assert_eq!(w, 4500);
    assert_eq!(p, std::path::PathBuf::from("C:\\work\\sub_a.lean"));
    assert!(super::parse_subgoal_arg("bad=10001=x.lean").is_err());
    assert!(super::parse_subgoal_arg("missing_sep").is_err());

    // Verify all 5 new Block 2 CLI subcommands parse cleanly via clap
    assert!(crate::Cli::try_parse_from([
        "lemmarium-cli", "submit-patch", "--key", "w.json", "--target-tx-cid", &"aa".repeat(32), "--file", "p.lean", "--cu", "3"
    ]).is_ok());
    assert!(crate::Cli::try_parse_from([
        "lemmarium-cli", "goal-decompose", "--key", "w.json", "--parent-goal-id", "g/0",
        "--bridge-file", "b.lean", "--bridge-weight-bps", "1000",
        "--subgoal", "g/1=4500=s1.lean", "--subgoal", "g/2=4500=s2.lean"
    ]).is_ok());
    assert!(crate::Cli::try_parse_from([
        "lemmarium-cli", "proof-challenge", "--key", "w.json", "--kind", "unsound-reverify",
        "--target-tx-cid", &"bb".repeat(32)
    ]).is_ok());
    assert!(crate::Cli::try_parse_from([
        "lemmarium-cli", "check", "--file", "p.lean", "--local", "--strict"
    ]).is_ok());
    assert!(crate::Cli::try_parse_from([
        "lemmarium-cli", "shake", "--file", "raw.lean", "--local", "--out", "out.lean"
    ]).is_ok());

    // Verify built-in official network RPC defaults (`devnet` default = https://devnet-api.lemmarium.org,
    // `mainnet` = https://mainnet-api.lemmarium.org), `network` switching subcommands, human-friendly aliases,
    // optional `--key` / `--out` / `--token-file`, and loopback Admin RPC `31417`!
    assert_eq!(crate::DEFAULT_RPC_URL, "https://devnet-api.lemmarium.org");
    assert_eq!(crate::config::MAINNET_RPC_URL, "https://mainnet-api.lemmarium.org");
    assert_eq!(crate::config::TESTNET_RPC_URL, "https://testnet-api.lemmarium.org");
    assert_eq!(crate::config::LOCAL_RPC_URL, "http://127.0.0.1:31416");
    let expected_rpc = crate::default_rpc_url();

    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "config", "show"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "config", "init", "--force"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "config", "set", "max_fee_qed", "10"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "config", "reset"]).is_ok());
    // Stripped repetitive guardrail flags must no longer parse on CLI
    assert!(crate::Cli::try_parse_from([
        "lemmarium-cli", "send", "--to", &"cc".repeat(32), "--amount", "1000", "--max-fee-qed", "5"
    ]).is_err());
    assert!(crate::Cli::try_parse_from([
        "lemmarium-cli", "goal-commit", "--goal-id", "g/1", "--file", "p.lean", "--window-blocks", "10"
    ]).is_err());
    assert!(crate::Cli::try_parse_from([
        "lemmarium-cli", "proof-challenge", "--kind", "1", "--target-tx-cid", &"bb".repeat(32), "--max-bond-qed", "50"
    ]).is_err());

    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "network"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "network", "mainnet"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "network", "use", "devnet"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "net", "local"]).is_ok());
    assert!(crate::Cli::try_parse_from([
        "lemmarium-cli", "network", "devnet", "--rpc", "https://devnet-api.lemmarium.org"
    ]).is_ok());

    let status_cli = crate::Cli::try_parse_from(["lemmarium-cli", "status"]).unwrap();
    match status_cli.command {
        Commands::Status { rpc } => assert_eq!(rpc, expected_rpc),
        _ => panic!("expected Status"),
    }
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "wallet", "new"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "wallet", "info"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "balance"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "balance", "--json"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "--json", "balance"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "account", "--full"]).is_ok());
    assert!(crate::Cli::try_parse_from(["lemmarium-cli", "faucet", "--wait"]).is_ok());
    assert!(crate::Cli::try_parse_from([
        "lemmarium-cli", "send", "--to", &"cc".repeat(32), "--amount", "1000"
    ]).is_ok());
    let bond_cli = crate::Cli::try_parse_from(["lemmarium-cli", "bond", "--archive"]).unwrap();
    match bond_cli.command {
        Commands::Bond {
            rpc,
            admin_rpc,
            token_file,
            key,
            archive,
            no_wait,
            ..
        } => {
            assert_eq!(rpc, expected_rpc);
            assert_eq!(admin_rpc, crate::DEFAULT_ADMIN_RPC_URL);
            assert!(token_file.is_none());
            assert!(key.is_none());
            assert!(archive);
            assert!(!no_wait);
        }
        _ => panic!("expected Bond"),
    }
    let admin_cli = crate::Cli::try_parse_from(["lemmarium-cli", "admin", "info"]).unwrap();
    match admin_cli.command {
        Commands::Admin {
            admin_rpc,
            token_file,
            ..
        } => {
            assert_eq!(admin_rpc, crate::DEFAULT_ADMIN_RPC_URL);
            assert!(token_file.is_none());
        }
        _ => panic!("expected Admin"),
    }
}

#[tokio::test]
async fn faucet_refuses_mainnet_rpc_endpoint_before_touching_network() {
    let err = execute(Commands::Airdrop {
        rpc: crate::config::MAINNET_RPC_URL.into(),
        key: None,
        to: None,
        wait: false,
        network: None,
        genesis_hash: None,
    })
    .await
    .unwrap_err();
    assert!(
        err.contains("SECURITY VIOLATION") && err.contains("devnet"),
        "expected fail-closed devnet-only error on mainnet RPC, got: {err}"
    );
}

#[test]
fn balance_output_compacts_cached_mldsa44_pubkey_by_default_and_formats_qed() {
    use super::query_verify::format_account_output;
    use crate::display::format_lemma_as_qed_str;

    assert_eq!(format_lemma_as_qed_str(0), "0");
    assert_eq!(format_lemma_as_qed_str(1_000_000_000), "1");
    assert_eq!(format_lemma_as_qed_str(1_250_000_000), "1.25");
    assert_eq!(format_lemma_as_qed_str(1), "0.000000001");

    let raw = json!({
        "wallet": "1c".repeat(32),
        "balance_lemma": "1000000000",
        "base_seq": "1",
        "pending_seqs": [],
        "pubkey_cached": true,
        "recommended_window_w": 16,
        "seq_bitmap_u64": "0",
        "auth_pubkey_opt": {
            "alg_id": 2,
            "bytes_hex": "aa".repeat(1312)
        }
    });

    let compact = format_account_output(raw.clone(), false);
    assert!(compact.get("auth_pubkey_opt").is_none());
    assert_eq!(compact["balance_qed"], "1");
    assert_eq!(compact["balance_lemma"], "1000000000");
    assert_eq!(compact["pubkey_cached"], true);
    assert_eq!(compact["pubkey_alg"], "mldsa44");
    assert_eq!(compact["pubkey_bytes"], 1312);

    let full = format_account_output(raw, true);
    assert_eq!(full["balance_qed"], "1");
    assert_eq!(
        full["auth_pubkey_opt"]["bytes_hex"].as_str().unwrap().len(),
        2624
    );
}

#[tokio::test]
async fn n4_submit_proof_rejects_static_escapes_and_oversized_source_before_touching_network() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use lemmarium_protocol::types::MAX_BLOB_RAW_BYTES;

    use crate::wallet::WalletKeystore;

    let tmp_dir = std::env::temp_dir().join(format!(
        "lemmarium_cli_n4_submit_proof_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&tmp_dir).unwrap();

    let wallet_path = tmp_dir.join("wallet.json");
    let (ks, kp) = WalletKeystore::generate("ed25519", Some([0x59; 32])).unwrap();
    ks.save_restricted(&wallet_path).unwrap();
    let mod_name = format!("U_{}.N4Test", hex::encode(&kp.wallet_id()[..8]));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let touched_network = Arc::new(AtomicBool::new(false));
    let touched_srv = Arc::clone(&touched_network);
    let srv_handle = tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            touched_srv.store(true, Ordering::SeqCst);
        }
    });

    // 1. Static escape token (`sorry`) MUST fail closed locally BEFORE touching the network!
    let escape_file = tmp_dir.join("escape.lean");
    fs::write(
        &escape_file,
        "module\npublic theorem bad : False := by\n  sorry\n",
    )
    .unwrap();
    let err = execute(Commands::SubmitProof {
        rpc: format!("http://{addr}"),
        key: Some(wallet_path.clone()),
        module: mod_name.clone(),
        file: escape_file,
        foundation: Some("mathlib-v4.36.0".into()),
        cu: Some(1),
        tip: 0,
        deps: vec![],
        goal_id: None,
        target_decl: None,
        commit_salt: None,
        preflight_only: false,
        wait: false,
        network: None,
        genesis_hash: None,
        catalog: None,
        peer_rpc: None,
        allow_unanchored_devnet: true,
        seq: None,
        block_ref: None,
    })
    .await
    .unwrap_err();
    assert!(
        err.contains("static escape preflight failed"),
        "expected static escape preflight rejection, got: {err}"
    );
    assert!(
        !touched_network.load(Ordering::SeqCst),
        "submit-proof MUST NOT touch the network when static escape preflight fails"
    );

    // 2. Oversized canonical source (> MAX_BLOB_RAW_BYTES) MUST fail closed locally BEFORE touching the network!
    let oversized_file = tmp_dir.join("oversized.lean");
    let line = "public theorem ok : True := trivial\n";
    let repeat_cnt = (MAX_BLOB_RAW_BYTES as usize / line.len()) + 16;
    let mut big_src = String::from("module\n");
    for _ in 0..repeat_cnt {
        big_src.push_str(line);
    }
    fs::write(&oversized_file, big_src).unwrap();
    let err = execute(Commands::SubmitProof {
        rpc: format!("http://{addr}"),
        key: Some(wallet_path),
        module: mod_name,
        file: oversized_file,
        foundation: Some("mathlib-v4.36.0".into()),
        cu: Some(1),
        tip: 0,
        deps: vec![],
        goal_id: None,
        target_decl: None,
        commit_salt: None,
        preflight_only: false,
        wait: false,
        network: None,
        genesis_hash: None,
        catalog: None,
        peer_rpc: None,
        allow_unanchored_devnet: true,
        seq: None,
        block_ref: None,
    })
    .await
    .unwrap_err();
    assert!(
        err.contains("outside 1..="),
        "expected oversized source rejection, got: {err}"
    );
    assert!(
        !touched_network.load(Ordering::SeqCst),
        "submit-proof MUST NOT touch the network when source exceeds MAX_BLOB_RAW_BYTES"
    );

    srv_handle.abort();
    let _ = fs::remove_dir_all(&tmp_dir);
}
