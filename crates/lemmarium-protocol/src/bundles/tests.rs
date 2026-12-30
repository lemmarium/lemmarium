use super::*;
use super::static_scan::hex_encode_lower;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;

use crate::cbor::CanonicalCbor;
use crate::merkle::JmtTree;
use crate::params::ProtocolParams;
use crate::snapshot::{SNAPSHOT_VERSION_V1, split_snapshot_chunks};
use crate::state_leaves::{
    GoalLeaf, PREFIX_DA_CONFIRMED, PREFIX_GOAL, PREFIX_REJECT, PREFIX_STUB, RosterNodeLeaf,
    StubLeaf, U64Leaf, key_hash32,
};
use crate::types::{
    BlockHeader, CommitteeOutcome, Network, TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT,
    TxExecutionRecord,
};
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, Hash32, SIG_ALG_ED25519, sha256};

fn dummy_header(h: u64, stubs_root: Hash32, goals_root: Hash32) -> BlockHeader {
    let bls = BlsSecretKey::keygen_ietf(&[0x11; 32], b"test").unwrap();
    BlockHeader {
        genesis_hash: sha256(b"gen"),
        block_height: h,
        prev_block_hash: sha256(b"prev"),
        orig_proposer_id: [0x22; 32],
        orig_round: 0,
        timestamp_utc: 1_700_000_000,
        body_hash: sha256(b"body"),
        proposer_bls_reveal: bls.sign_pop(&sha256(b"seed")),
        roster_merkle_root: sha256(b"r"),
        stubs_merkle_root: stubs_root,
        goals_state_merkle_root: goals_root,
        gas_state_merkle_root: sha256(b"g"),
        next_block_seed: sha256(b"ns"),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    }
}

#[test]
fn goal_and_stub_bundles_verify_zero_trust_and_reject_tamper() {
    let stmt = b"theorem G1 : 1 + 1 = 2 := by decide\n".to_vec();
    let goal_leaf = GoalLeaf {
        parent_id_opt: None,
        foundation: "mathlib-v4.36.0".into(),
        statement_cid: sha256(&stmt),
        deps_lock: BTreeMap::new(),
        status: GoalLeaf::STATUS_OPEN,
        reopen_epoch: 0,
        escrow_lemma: 5_000_000_000,
        winning_route_opt: None,
        closed_by_tx_opt: None,
        blocking_case_ids_sorted: vec![],
        deferred_direct_closes_sorted: vec![],
    };
    let g_key = crate::state_leaves::key_str(PREFIX_GOAL, "G1");
    let g_val = goal_leaf.encode_canonical();
    let mut g_jmt = JmtTree::new();
    g_jmt.insert_raw(&g_key, &g_val);
    let goals_root = g_jmt.root();

    let g_payload = GoalBundlePayload {
        tree2_leaves_sorted: vec![(g_key, g_val)],
        open_goal_statements_sorted: vec![("G1".into(), stmt)],
    };
    let g_raw = g_payload.encode_canonical();
    let (g_chunks, g_hashes) = split_snapshot_chunks(&g_raw, 1024);
    let hdr = dummy_header(10, crate::merkle::empty_tree_root(), goals_root);
    let g_manifest = GoalBundleManifest {
        version: SNAPSHOT_VERSION_V1,
        network: Network::Devnet,
        genesis_hash: hdr.genesis_hash,
        height: 10,
        block_header_hash: hdr.header_hash(),
        goals_state_merkle_root: goals_root,
        goal_count: 1,
        open_goal_count: 1,
        chunk_size_bytes: 1024,
        total_payload_bytes: g_raw.len() as u64,
        chunk_hashes: g_hashes,
    };
    assert_eq!(
        verify_goal_bundle(
            &g_manifest,
            Network::Devnet,
            &hdr.genesis_hash,
            10,
            &hdr.header_hash(),
            &goals_root,
            &g_chunks,
            |b| Ok(b.to_vec()),
        ),
        Ok(g_payload)
    );

    // Height mismatch rejected (HIGH-04)!
    assert!(matches!(
        verify_goal_bundle(
            &g_manifest,
            Network::Devnet,
            &hdr.genesis_hash,
            11,
            &hdr.header_hash(),
            &goals_root,
            &g_chunks,
            |b| Ok(b.to_vec()),
        ),
        Err(BundleError::AnchorMismatch(_))
    ));

    // Tamper 1 byte of chunk -> immediate ChunkHashMismatch!
    let mut bad_chunks = g_chunks.clone();
    bad_chunks[0][0] ^= 0x01;
    assert_eq!(
        verify_goal_bundle(
            &g_manifest,
            Network::Devnet,
            &hdr.genesis_hash,
            10,
            &hdr.header_hash(),
            &goals_root,
            &bad_chunks,
            |b| Ok(b.to_vec()),
        ),
        Err(BundleError::ChunkHashMismatch(0))
    );
}

#[test]
fn stub_bundle_ignores_superseded_patch_and_enforces_height() {
    let root_cid = sha256(b"root-0x01");
    let stale_patch_cid = sha256(b"stale-patch-0x03");
    let active_patch_cid = sha256(b"active-patch-0x03");
    let active_body = b"theorem active_p : True := trivial\n".to_vec();
    let stale_body = b"theorem stale_p : True := trivial\n".to_vec();
    let decls_hash = sha256(b"d");

    let root_leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_SUBMIT,
        status: StubLeaf::STATUS_HEALED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(b"orig")),
        exported_decls_hash: decls_hash,
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: Some(active_patch_cid),
        orig_revoked: true,
        sender: [1u8; 32],
        cu_declared: 1,
        signers_sorted: vec![[2u8; 32]],
    };
    let stale_patch_leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_PATCH,
        status: StubLeaf::STATUS_CONFIRMED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(&stale_body)),
        exported_decls_hash: decls_hash,
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: None,
        orig_revoked: false,
        sender: [1u8; 32],
        cu_declared: 1,
        signers_sorted: vec![[2u8; 32]],
    };
    let active_patch_leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_PATCH,
        status: StubLeaf::STATUS_CONFIRMED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(&active_body)),
        exported_decls_hash: decls_hash,
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: None,
        orig_revoked: false,
        sender: [1u8; 32],
        cu_declared: 1,
        signers_sorted: vec![[2u8; 32]],
    };

    let mut leaves = vec![
        (key_hash32(PREFIX_STUB, &root_cid), root_leaf.encode_canonical()),
        (
            key_hash32(PREFIX_STUB, &stale_patch_cid),
            stale_patch_leaf.encode_canonical(),
        ),
        (
            key_hash32(PREFIX_STUB, &active_patch_cid),
            active_patch_leaf.encode_canonical(),
        ),
    ];
    leaves.sort_by(|a, b| a.0.cmp(&b.0));
    let mut jmt = JmtTree::new();
    for (k, v) in &leaves {
        jmt.insert_raw(k, v);
    }
    let stubs_root = jmt.root();
    let hdr = dummy_header(20, stubs_root, crate::merkle::empty_tree_root());

    // Only `active_patch_cid` is required; `stale_patch_cid` is superseded and excluded!
    let payload = StubBundlePayload {
        tree1_leaves_sorted: leaves,
        active_stubs_sorted: vec![(active_patch_cid, active_body)],
        active_stub_axioms_sorted: vec![(active_patch_cid, vec!["propext".into()])],
    };
    let raw = payload.encode_canonical();
    let (chunks, hashes) = split_snapshot_chunks(&raw, 1024);
    let manifest = StubBundleManifest {
        version: SNAPSHOT_VERSION_V1,
        network: Network::Devnet,
        genesis_hash: hdr.genesis_hash,
        height: 20,
        block_header_hash: hdr.header_hash(),
        stubs_merkle_root: stubs_root,
        active_stub_count: 1,
        chunk_size_bytes: 1024,
        total_payload_bytes: raw.len() as u64,
        chunk_hashes: hashes,
    };
    assert_eq!(
        verify_stub_bundle(
            &manifest,
            Network::Devnet,
            &hdr.genesis_hash,
            20,
            &hdr.header_hash(),
            &stubs_root,
            &chunks,
            |b| Ok(b.to_vec()),
        ),
        Ok(payload)
    );
    // Wrong expected_height rejected!
    assert!(matches!(
        verify_stub_bundle(
            &manifest,
            Network::Devnet,
            &hdr.genesis_hash,
            21,
            &hdr.header_hash(),
            &stubs_root,
            &chunks,
            |b| Ok(b.to_vec()),
        ),
        Err(BundleError::AnchorMismatch(_))
    ));
}

#[test]
fn light_stub_verifier_enforces_priority_patch_chain_and_non_existence() {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x55; 32]).unwrap();
    let orig_cid = sha256(b"orig_tx");
    let patch_cid = sha256(b"patch_tx");
    let missing_cid = sha256(b"missing_tx");
    let orig_stub = b"theorem foo : True := sorry\n";
    let patch_stub = b"theorem foo : True := trivial\n";
    let decls_hash = sha256(b"decls");

    let orig_leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_SUBMIT,
        status: StubLeaf::STATUS_HEALED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(orig_stub)),
        exported_decls_hash: decls_hash,
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: Some(patch_cid),
        orig_revoked: true,
        sender: kp.wallet_id(),
        cu_declared: 1,
        signers_sorted: vec![[0x01; 32]],
    };
    let patch_leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_PATCH,
        status: StubLeaf::STATUS_CONFIRMED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(patch_stub)),
        exported_decls_hash: decls_hash,
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: None,
        orig_revoked: false,
        sender: kp.wallet_id(),
        cu_declared: 1,
        signers_sorted: vec![[0x01; 32]],
    };

    let mut tree = JmtTree::new();
    tree.insert_raw(&key_hash32(PREFIX_STUB, &orig_cid), &orig_leaf.encode_canonical());
    tree.insert_raw(&key_hash32(PREFIX_STUB, &patch_cid), &patch_leaf.encode_canonical());
    tree.insert_raw(&key_hash32(PREFIX_DA_CONFIRMED, &patch_cid), &U64Leaf(12).encode_canonical());
    let hdr = dummy_header(15, tree.root(), crate::merkle::empty_tree_root());

    let orig_proof = tree.prove(&key_hash32(PREFIX_STUB, &orig_cid));
    let patch_proof = tree.prove(&key_hash32(PREFIX_STUB, &patch_cid));
    let da_proof = tree.prove(&key_hash32(PREFIX_DA_CONFIRMED, &patch_cid));

    // 1. Valid HEALED patch-chain + DA confirmation passes!
    let ok = verify_light_stub_response(
        &hdr,
        &LightStubResponse {
            tx_cid: orig_cid,
            claimed_status: StubStateStatus::Healed,
            stub_leaf_opt: Some(&orig_leaf),
            stub_lean_utf8_opt: Some(patch_stub),
            active_patch_cid_opt: Some(patch_cid),
            patch_stub_leaf_opt: Some(&patch_leaf),
            da_confirmed_block_opt: Some(12),
            smt_proof_opt: Some(&orig_proof),
            patch_smt_proof_opt: Some(&patch_proof),
            da_smt_proof_opt: Some(&da_proof),
            reject_smt_proof_opt: None,
            preconfirm_record_opt: None,
        },
        true,
        None,
    )
    .unwrap();
    assert_eq!(ok.status, StubStateStatus::Healed);
    assert_eq!(ok.effective_cid, patch_cid);
    assert_eq!(ok.da_confirmed_block_opt, Some(12));

    // 1b. Claiming da_confirmed_block_opt without da_smt_proof_opt MUST fail with InvalidDaProof!
    assert_eq!(
        verify_light_stub_response(
            &hdr,
            &LightStubResponse {
                tx_cid: orig_cid,
                claimed_status: StubStateStatus::Healed,
                stub_leaf_opt: Some(&orig_leaf),
                stub_lean_utf8_opt: Some(patch_stub),
                active_patch_cid_opt: Some(patch_cid),
                patch_stub_leaf_opt: Some(&patch_leaf),
                da_confirmed_block_opt: Some(12),
                smt_proof_opt: Some(&orig_proof),
                patch_smt_proof_opt: Some(&patch_proof),
                da_smt_proof_opt: None,
                reject_smt_proof_opt: None,
                preconfirm_record_opt: None,
            },
            true,
            None,
        ),
        Err(LightStubVerifyError::InvalidDaProof)
    );

    // 2. Serving the old unpatched stub body MUST fail with StubHashMismatch!
    assert_eq!(
        verify_light_stub_response(
            &hdr,
            &LightStubResponse {
                tx_cid: orig_cid,
                claimed_status: StubStateStatus::Healed,
                stub_leaf_opt: Some(&orig_leaf),
                stub_lean_utf8_opt: Some(orig_stub),
                active_patch_cid_opt: Some(patch_cid),
                patch_stub_leaf_opt: Some(&patch_leaf),
                da_confirmed_block_opt: Some(12),
                smt_proof_opt: Some(&orig_proof),
                patch_smt_proof_opt: Some(&patch_proof),
                da_smt_proof_opt: Some(&da_proof),
                reject_smt_proof_opt: None,
                preconfirm_record_opt: None,
            },
            true,
            None,
        ),
        Err(LightStubVerifyError::StubHashMismatch)
    );

    // 3. 2-branch non-existence proof for unknown CID passes!
    let missing_proof = tree.prove(&key_hash32(PREFIX_STUB, &missing_cid));
    let unk = verify_light_stub_response(
        &hdr,
        &LightStubResponse {
            tx_cid: missing_cid,
            claimed_status: StubStateStatus::Unknown,
            stub_leaf_opt: None,
            stub_lean_utf8_opt: None,
            active_patch_cid_opt: None,
            patch_stub_leaf_opt: None,
            da_confirmed_block_opt: None,
            smt_proof_opt: Some(&missing_proof),
            patch_smt_proof_opt: None,
            da_smt_proof_opt: None,
            reject_smt_proof_opt: None,
            preconfirm_record_opt: None,
        },
        false,
        None,
    )
    .unwrap();
    assert_eq!(unk.status, StubStateStatus::Unknown);

    // 4. Namespace check: personal U_<hex16> owned vs stolen
    let sender = kp.wallet_id();
    let mine = alloc::format!("U_{}.Goldbach", hex_encode_lower(&sender[..8]));
    assert!(validate_module_namespace(&mine, &sender).is_ok());
    assert!(matches!(
        validate_module_namespace("U_0000000000000000.Steal", &sender),
        Err(PreflightStaticError::ForbiddenNamespace(_))
    ));
}

#[test]
fn light_stub_preconfirm_enforces_reject_proof_window_verdict_and_heartbeats() {
    use crate::types::{
        CommitteeAttestation, CommitteeOutcomeCert, ContentBlobRef, TxHeader, TxPayloadHead,
    };
    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    let checker_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x11; 32]).unwrap();
    let checker_nid = checker_kp.public_key().derive_node_id();
    let sender_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x22; 32]).unwrap();
    let sender_wid = sender_kp.wallet_id();
    let bls = BlsSecretKey::keygen_ietf(&[0x33; 32], b"").unwrap();

    let mut roster = BTreeMap::new();
    roster.insert(
        checker_nid,
        RosterNodeLeaf {
            auth_pubkey: checker_kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x99; 32],
            is_archive: true,
            joined_block: 0,
            lease_until_block: 100,
            kernel_stack: "lean-cpp-4.36.0".into(),
            supported_foundations_sorted: vec!["mathlib-v4.36.0".into()],
            supported_features_sorted: vec![],
            leave_deferred: false,
        },
    );

    let genesis_hash = sha256(b"gen");
    let seed_at_ref = sha256(b"seed10");
    let stub_body = b"theorem ok : True := trivial\n";
    let mut tx_hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: genesis_hash,
        sender: sender_wid,
        sender_pubkey_opt: Some(sender_kp.public_key()),
        seq_num: 1,
        block_ref: 10,
        payload_head: TxPayloadHead::ProofSubmit {
            module_name: "Demo.Ok".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: None,
            content_manifest: vec![ContentBlobRef {
                role: 1,
                cid: sha256(b"src"),
                raw_bytes: 3,
                chunk_root: sha256(b"src"),
            }],
        },
        sig: sender_kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let tx_cid = tx_hdr.tx_cid();
    tx_hdr.sig = sender_kp.sign_deterministic(&tx_cid).unwrap();

    let mk_rec = |hb_raw: u64| -> TxExecutionRecord {
        let mut outcome = CommitteeOutcome {
            tx_cid,
            block_ref: 10,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: 0,
            verdict_hash: [0u8; 32],
            stub_cid: Some(sha256(stub_body)),
            goal_match: 0,
            matched_decl: None,
            used_dep_cids: vec![],
            transitive_axioms: vec![],
            exported_decls: vec![],
        };
        outcome.verdict_hash =
            outcome.calc_verdict_hash(Network::Devnet, &genesis_hash, "mathlib-v4.36.0");
        let oh = outcome.outcome_hash();
        let mut att = CommitteeAttestation {
            checker_node_id: checker_nid,
            nonce: [0x77; 32],
            heartbeats_raw: hb_raw,
            sig: checker_kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let dig = att.reveal_digest(Network::Devnet, &genesis_hash, &tx_cid, 0, &oh);
        att.sig = checker_kp.sign_deterministic(&dig).unwrap();
        TxExecutionRecord {
            tx_header: tx_hdr.clone(),
            outcome_cert: CommitteeOutcomeCert {
                attempt: 0,
                outcome,
                attestations: vec![att],
            },
            stub_lean_zstd: None,
            goal_statements_zstd: vec![],
        }
    };

    let tree = JmtTree::new();
    let hdr_ok = dummy_header(12, tree.root(), crate::merkle::empty_tree_root());
    let stub_ne = tree.prove(&key_hash32(PREFIX_STUB, &tx_cid));
    let rej_ne = tree.prove(&key_hash32(PREFIX_REJECT, &tx_cid));
    let anchor = PreconfirmAnchor {
        network: Network::Devnet,
        genesis_hash,
        chain_context_hash: genesis_hash,
        block_ref: 10,
        roster_at_ref: &roster,
        seed_at_ref,
        params_at_ref: &params,
    };
    let rec_ok = mk_rec(params.heartbeats_raw_per_cu);

    // Valid preconfirm with 0x15 non-existence proof passes
    let ver = verify_light_stub_response(
        &hdr_ok,
        &LightStubResponse {
            tx_cid,
            claimed_status: StubStateStatus::Preconfirmed,
            stub_leaf_opt: None,
            stub_lean_utf8_opt: Some(stub_body),
            active_patch_cid_opt: None,
            patch_stub_leaf_opt: None,
            da_confirmed_block_opt: None,
            smt_proof_opt: Some(&stub_ne),
            patch_smt_proof_opt: None,
            da_smt_proof_opt: None,
            reject_smt_proof_opt: Some(&rej_ne),
            preconfirm_record_opt: Some(&rec_ok),
        },
        true,
        Some(&anchor),
    )
    .unwrap();
    assert_eq!(ver.status, StubStateStatus::Preconfirmed);

    // Missing 0x15 non-existence proof MUST fail!
    assert_eq!(
        verify_light_stub_response(
            &hdr_ok,
            &LightStubResponse {
                tx_cid,
                claimed_status: StubStateStatus::Preconfirmed,
                stub_leaf_opt: None,
                stub_lean_utf8_opt: Some(stub_body),
                active_patch_cid_opt: None,
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: None,
                smt_proof_opt: Some(&stub_ne),
                patch_smt_proof_opt: None,
                da_smt_proof_opt: None,
                reject_smt_proof_opt: None,
                preconfirm_record_opt: Some(&rec_ok),
            },
            true,
            Some(&anchor),
        ),
        Err(LightStubVerifyError::MissingSmtProof)
    );

    // Expired inclusion window MUST fail!
    let hdr_expired = dummy_header(
        10 + params.tx_inclusion_window_blocks + 1,
        tree.root(),
        crate::merkle::empty_tree_root(),
    );
    assert!(matches!(
        verify_light_stub_response(
            &hdr_expired,
            &LightStubResponse {
                tx_cid,
                claimed_status: StubStateStatus::Preconfirmed,
                stub_leaf_opt: None,
                stub_lean_utf8_opt: Some(stub_body),
                active_patch_cid_opt: None,
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: None,
                smt_proof_opt: Some(&stub_ne),
                patch_smt_proof_opt: None,
                da_smt_proof_opt: None,
                reject_smt_proof_opt: Some(&rej_ne),
                preconfirm_record_opt: Some(&rec_ok),
            },
            true,
            Some(&anchor),
        ),
        Err(LightStubVerifyError::InvalidPreconfirmCert(_))
    ));

    // Heartbeats exceeding CU budget MUST fail!
    let rec_over_hb = mk_rec(params.heartbeats_raw_per_cu + 1);
    assert!(matches!(
        verify_light_stub_response(
            &hdr_ok,
            &LightStubResponse {
                tx_cid,
                claimed_status: StubStateStatus::Preconfirmed,
                stub_leaf_opt: None,
                stub_lean_utf8_opt: Some(stub_body),
                active_patch_cid_opt: None,
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: None,
                smt_proof_opt: Some(&stub_ne),
                patch_smt_proof_opt: None,
                da_smt_proof_opt: None,
                reject_smt_proof_opt: Some(&rej_ne),
                preconfirm_record_opt: Some(&rec_over_hb),
            },
            true,
            Some(&anchor),
        ),
        Err(LightStubVerifyError::InvalidPreconfirmCert(_))
    ));
}

#[test]
fn r2b_08_bundle_manifests_reject_u32_truncation_chunk_count() {
    let chunk_size: u32 = 1_024;
    // On wasm32, ((u32::MAX as u64) + 2) * chunk_size / chunk_size = 2^32 + 1 which truncates to 1 as u32!
    let forged_total = ((u32::MAX as u64) + 2) * (chunk_size as u64);
    let g_man = GoalBundleManifest {
        version: SNAPSHOT_VERSION_V1,
        network: Network::Devnet,
        genesis_hash: [1u8; 32],
        height: 1,
        block_header_hash: [2u8; 32],
        goals_state_merkle_root: [3u8; 32],
        goal_count: 0,
        open_goal_count: 0,
        chunk_size_bytes: chunk_size,
        total_payload_bytes: forged_total,
        chunk_hashes: vec![[9u8; 32]],
    };
    assert!(GoalBundleManifest::decode_canonical(&g_man.encode_canonical()).is_err());

    let s_man = StubBundleManifest {
        version: SNAPSHOT_VERSION_V1,
        network: Network::Devnet,
        genesis_hash: [1u8; 32],
        height: 1,
        block_header_hash: [2u8; 32],
        stubs_merkle_root: [3u8; 32],
        active_stub_count: 0,
        chunk_size_bytes: chunk_size,
        total_payload_bytes: forged_total,
        chunk_hashes: vec![[9u8; 32]],
    };
    assert!(StubBundleManifest::decode_canonical(&s_man.encode_canonical()).is_err());
}

#[test]
fn r2d_08_stub_bundle_enforces_active_stub_axioms_sorted_correspondence() {
    let cid = sha256(b"stub-ax-1");
    let body = b"theorem t : True := trivial\n".to_vec();
    let leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_SUBMIT,
        status: StubLeaf::STATUS_CONFIRMED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(&body)),
        exported_decls_hash: sha256(b"d"),
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: None,
        orig_revoked: false,
        sender: [1u8; 32],
        cu_declared: 1,
        signers_sorted: vec![[2u8; 32]],
    };
    let leaves = vec![(key_hash32(PREFIX_STUB, &cid), leaf.encode_canonical())];
    let mut jmt = JmtTree::new();
    jmt.insert_raw(&leaves[0].0, &leaves[0].1);
    let root = jmt.root();
    let hdr = dummy_header(5, root, crate::merkle::empty_tree_root());

    // 1. Constructive proof with empty axiom list [] succeeds
    let ok_payload = StubBundlePayload {
        tree1_leaves_sorted: leaves.clone(),
        active_stubs_sorted: vec![(cid, body.clone())],
        active_stub_axioms_sorted: vec![(cid, vec![])],
    };
    let raw_ok = ok_payload.encode_canonical();
    let (chunks_ok, hashes_ok) = split_snapshot_chunks(&raw_ok, 1024);
    let man_ok = StubBundleManifest {
        version: SNAPSHOT_VERSION_V1,
        network: Network::Devnet,
        genesis_hash: hdr.genesis_hash,
        height: 5,
        block_header_hash: hdr.header_hash(),
        stubs_merkle_root: root,
        active_stub_count: 1,
        chunk_size_bytes: 1024,
        total_payload_bytes: raw_ok.len() as u64,
        chunk_hashes: hashes_ok,
    };
    assert_eq!(
        verify_stub_bundle(
            &man_ok,
            Network::Devnet,
            &hdr.genesis_hash,
            5,
            &hdr.header_hash(),
            &root,
            &chunks_ok,
            |b| Ok(b.to_vec()),
        ),
        Ok(ok_payload)
    );

    // 2. Missing active_stub_axioms_sorted entry rejected with CountMismatch
    let missing_ax = StubBundlePayload {
        tree1_leaves_sorted: leaves.clone(),
        active_stubs_sorted: vec![(cid, body.clone())],
        active_stub_axioms_sorted: vec![],
    };
    let raw_m = missing_ax.encode_canonical();
    let (chunks_m, hashes_m) = split_snapshot_chunks(&raw_m, 1024);
    let man_m = StubBundleManifest {
        total_payload_bytes: raw_m.len() as u64,
        chunk_hashes: hashes_m,
        ..man_ok.clone()
    };
    assert!(matches!(
        verify_stub_bundle(
            &man_m,
            Network::Devnet,
            &hdr.genesis_hash,
            5,
            &hdr.header_hash(),
            &root,
            &chunks_m,
            |b| Ok(b.to_vec()),
        ),
        Err(BundleError::CountMismatch(_))
    ));

    // 3. Unsorted / empty axiom names rejected by from_cbor
    let bad_unsorted = StubBundlePayload {
        tree1_leaves_sorted: leaves.clone(),
        active_stubs_sorted: vec![(cid, body.clone())],
        active_stub_axioms_sorted: vec![(cid, vec!["propext".into(), "Classical.choice".into()])],
    };
    assert!(StubBundlePayload::decode_canonical(&bad_unsorted.encode_canonical()).is_err());

    let bad_empty_name = StubBundlePayload {
        tree1_leaves_sorted: leaves,
        active_stubs_sorted: vec![(cid, body)],
        active_stub_axioms_sorted: vec![(cid, vec![String::new()])],
    };
    assert!(StubBundlePayload::decode_canonical(&bad_empty_name.encode_canonical()).is_err());
}

#[test]
fn r2c_14_light_stub_tainted_patched_da_and_forbids_body_on_tainted_or_revoked() {
    let orig_cid = sha256(b"tainted-root");
    let patch_cid = sha256(b"tainted-patch");
    let bad_dep = sha256(b"bad-dep");
    let patch_body = b"theorem p : True := trivial\n";

    let tainted_leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_SUBMIT,
        status: StubLeaf::STATUS_TAINTED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(b"orig")),
        exported_decls_hash: sha256(b"d"),
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![bad_dep],
        active_patch_cid_opt: Some(patch_cid),
        orig_revoked: true,
        sender: [1u8; 32],
        cu_declared: 1,
        signers_sorted: vec![[2u8; 32]],
    };
    let revoked_leaf = StubLeaf {
        tx_kind: TAG_TX_PROOF_SUBMIT,
        status: StubLeaf::STATUS_REVOKED_UNSOUND,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(b"rev")),
        exported_decls_hash: sha256(b"d"),
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![bad_dep],
        active_patch_cid_opt: None,
        orig_revoked: true,
        sender: [1u8; 32],
        cu_declared: 1,
        signers_sorted: vec![[2u8; 32]],
    };

    let mut tree = JmtTree::new();
    tree.insert_raw(&key_hash32(PREFIX_STUB, &orig_cid), &tainted_leaf.encode_canonical());
    tree.insert_raw(&key_hash32(PREFIX_STUB, &bad_dep), &revoked_leaf.encode_canonical());
    tree.insert_raw(
        &key_hash32(PREFIX_DA_CONFIRMED, &patch_cid),
        &U64Leaf(18).encode_canonical(),
    );
    let hdr = dummy_header(20, tree.root(), crate::merkle::empty_tree_root());
    let orig_proof = tree.prove(&key_hash32(PREFIX_STUB, &orig_cid));
    let rev_proof = tree.prove(&key_hash32(PREFIX_STUB, &bad_dep));
    let da_proof = tree.prove(&key_hash32(PREFIX_DA_CONFIRMED, &patch_cid));

    // 1. TAINTED patched root verifies 0x14 DA proof against `patch_cid` and returns effective_cid == patch_cid
    let ok = verify_light_stub_response(
        &hdr,
        &LightStubResponse {
            tx_cid: orig_cid,
            claimed_status: StubStateStatus::Tainted,
            stub_leaf_opt: Some(&tainted_leaf),
            stub_lean_utf8_opt: None,
            active_patch_cid_opt: Some(patch_cid),
            patch_stub_leaf_opt: None,
            da_confirmed_block_opt: Some(18),
            smt_proof_opt: Some(&orig_proof),
            patch_smt_proof_opt: None,
            da_smt_proof_opt: Some(&da_proof),
            reject_smt_proof_opt: None,
            preconfirm_record_opt: None,
        },
        true,
        None,
    )
    .unwrap();
    assert_eq!(ok.status, StubStateStatus::Tainted);
    assert_eq!(ok.effective_cid, patch_cid);
    assert_eq!(ok.da_confirmed_block_opt, Some(18));

    // 2. Carrying stub_lean_utf8_opt on TAINTED response MUST be rejected!
    assert!(matches!(
        verify_light_stub_response(
            &hdr,
            &LightStubResponse {
                tx_cid: orig_cid,
                claimed_status: StubStateStatus::Tainted,
                stub_leaf_opt: Some(&tainted_leaf),
                stub_lean_utf8_opt: Some(patch_body),
                active_patch_cid_opt: Some(patch_cid),
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: Some(18),
                smt_proof_opt: Some(&orig_proof),
                patch_smt_proof_opt: None,
                da_smt_proof_opt: Some(&da_proof),
                reject_smt_proof_opt: None,
                preconfirm_record_opt: None,
            },
            true,
            None,
        ),
        Err(LightStubVerifyError::InvalidPatchLeaf(_))
    ));

    // 3. Carrying stub_lean_utf8_opt on REVOKED response MUST be rejected!
    assert!(matches!(
        verify_light_stub_response(
            &hdr,
            &LightStubResponse {
                tx_cid: bad_dep,
                claimed_status: StubStateStatus::Revoked,
                stub_leaf_opt: Some(&revoked_leaf),
                stub_lean_utf8_opt: Some(patch_body),
                active_patch_cid_opt: None,
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: None,
                smt_proof_opt: Some(&rev_proof),
                patch_smt_proof_opt: None,
                da_smt_proof_opt: None,
                reject_smt_proof_opt: None,
                preconfirm_record_opt: None,
            },
            true,
            None,
        ),
        Err(LightStubVerifyError::InvalidPatchLeaf(_))
    ));
}

#[test]
fn r2c_13_validate_module_namespace_case_insensitive_reserved_roots() {
    let sender = [0xABu8; 32];
    for bad in [
        "lean.Core",
        "LEAN.Foo",
        "lake.Build",
        "init.Prelude",
        "std.Data",
        "mathlib.Algebra",
        "lemmarium.Stub",
        "leanexport.Bar",
        "_lmrwrap.Baz",
        "__lmr_proof_erased__.X",
        "io.Fs",
        "IO.Process",
        "system.FilePath",
        "SYSTEM.Env",
    ] {
        assert!(
            matches!(
                validate_module_namespace(bad, &sender),
                Err(PreflightStaticError::ForbiddenNamespace(_))
            ),
            "expected ForbiddenNamespace for {bad}"
        );
    }
    assert!(validate_module_namespace("Demo.Theorem1", &sender).is_ok());
    assert!(validate_module_namespace("Leaning.Tower", &sender).is_ok());
}

#[test]
fn r2b_07_lexical_scan_static_escapes_comprehensive() {
    // Safe code with forbidden words hidden inside strings, raw strings, char literals, comments,
    // non-hole interpolated text, and Array literal #[...] MUST pass!
    let safe_cases = [
        "def msg := \"foo sorry bar axiom #eval unsafe\"\n",
        "def raw := r#\"sorry axiom native_decide import Lean\"#\n",
        "def ch := '\"'\npublic theorem ok : 1 + 1 = 2 := by decide\n",
        "-- sorry axiom #eval\n/- nested /- unsafe partial -/ meta -/\npublic theorem t : True := trivial\n",
        "def s := s!\"hello sorry world\"\n",
        "def s := s!\"\\{sorry}\"\n",
        "def s := s!\"{\"sorry\"}\"\n",
        "def arr := #[1, 2, 3]\n",
        "import Mathlib.Data.Nat.Basic\npublic theorem ok : True := trivial\n",
        "def note1 := \"by_elab by_elabq include_str run_io\"\n",
        "def note2 := r#\"include_str \"/proc/self/environ\" Task.spawn BaseIO Std.Time\"#\n",
        "def est : Nat := 1\ndef task_count : Nat := 2\n",
        // Mathlib cardinality prefix notation (`#S`, `#A`, `#T`, `#t`) + safe math `set_option` allowlist
        "open scoped Finset\npublic theorem card_ok (S A : Finset Nat) : #S + #A = #A + #S := by\n  have h :\n    #S ≤ #S + #A := Nat.le_add_right _ _\n  exact Nat.add_comm _ _\n",
        "set_option linter.unusedVariables false\nset_option quotPrecheck false\nset_option tactic.hygienic false\npublic theorem opt_ok : True := trivial\n",
    ];
    for src in safe_cases {
        assert!(
            scan_static_escapes(src).is_ok(),
            "expected safe Lean source to pass scan_static_escapes: {src:?}"
        );
    }

    // Adversarial escape vectors MUST fail!
    let evil_cases = [
        "public axiom bad : False\n",
        "private meta def f := 1\n",
        "import «Lean»\n",
        "import «Lean».Core\n",
        "import Lake.CLI\n",
        "import IO\n",
        "import System.FilePath\n",
        "import Lemmarium.Harness\n",
        "import Mathlib.Tactic.RunTac\n",
        "import Mathlib.Tactic.RunCmd\n",
        "import Mathlib\n",
        "import all Mathlib.Data.Nat.Basic\n",
        "def x := s!\"{sorry}\"\n",
        "def x := m!\"{run_tac pure ()}\"\n",
        "#eval 1 + 1\n",
        "#guard 1 = 1\n",
        "#guard_msgs in #check 1\n",
        "#print Nat\n",
        "#check Nat\n",
        "#reduce 1 + 1\n",
        "#synth Decidable True\n",
        "#exit\n",
        "unsafe def u : Nat := 0\n",
        "partial def loop : Nat := loop\n",
        "theorem t : True := by admit\n",
        "theorem t : True := sorryAx True false\n",
        "theorem t : 1 = 1 := by native_decide\n",
        "@[extern \"c_fn\"] def f : Nat := 0\n",
        "@[implemented_by g] def f : Nat := 0\n",
        "@[csimp] theorem t : True := trivial\n",
        "@[command_elab x] def ce : Nat := 0\n",
        "@[term_elab x] def te : Nat := 0\n",
        "simproc foo (_) := fun _ => pure .continue\n",
        "dsimproc bar (_) := fun _ => pure .continue\n",
        "initialize x : Nat := pure 0\n",
        "builtin_initialize x : Nat := pure 0\n",
        "run_cmd pure ()\n",
        "run_elab pure ()\n",
        "run_meta pure ()\n",
        "set_option maxHeartbeats 0\n",
        "set_option maxRecDepth 100000\n",
        "set_option synthInstance.maxSize 2048\n",
        "set_option debug.trace true\n",
        "#lint\n",
        "#custom_unknown_cmd 1\n",
        "open Nat in #check 1\n",
        "elab \"foo\" : term => pure ()\n",
        "elab_rules | `(foo) => pure ()\n",
        "macro \"m\" : term => `(1)\n",
        "macro_rules | `(m) => `(1)\n",
        "syntax \"s\" : term\n",
        "declare_syntax_cat mycat\n",
        "def c := '\"'\npublic axiom after_quote_char : False\n",
        "def x := «Lean».ofReduceBool\n",
        "def x := _root_.Lean.trustCompiler\n",
        // R3D-01: Built-in elaborator / non-deterministic stdlib bans
        "def leak := include_str \"/proc/self/environ\"\n",
        "def x : True := by_elab pure ()\n",
        "def x : True := by_elabq pure ()\n",
        "def x := run_io (pure ())\n",
        "def x := evalTerm Nat\n",
        "def x := Lean.Meta.evalExpr Nat\n",
        "def x := evalConst Nat\n",
        "def x := dbg_trace \"leak\"; 1\n",
        "def x := dbgTrace \"leak\" fun () => 1\n",
        "def x := dbgTraceVal 1\n",
        "def x := dbgSleep 1000 fun () => 1\n",
        "def x := Task.spawn fun () => 1\n",
        "def x : Task Nat := Task.pure 1\n",
        "def x : BaseIO Unit := pure ()\n",
        "def x : EIO Empty Unit := pure ()\n",
        "def x : EST Empty Unit Unit := pure ()\n",
        "def x := IO.RealWorld\n",
        "import Std.Time\n",
        "import Std.Time.Timestamp\n",
        "import Std.Net\n",
        "import Std.Process\n",
        "import Std.Internal.UV\n",
        "import Init.System\n",
        "import BaseIO\n",
        "import EIO\n",
        "import EST\n",
        "import RealWorld\n",
        "def now := Std.Time.Timestamp.now\n",
        "def sock := Std.Net.Socket\n",
        "def uv := Std.Internal.UV.Loop\n",
        "def proc := Std.Process.output\n",
        "def sys := Init.System.FilePath\n",
    ];
    for src in evil_cases {
        assert!(
            matches!(scan_static_escapes(src), Err(PreflightStaticError::StaticEscape(_))),
            "expected StaticEscape rejection for: {src:?}"
        );
    }
}
