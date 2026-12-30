use super::*;
use std::collections::BTreeMap;
use std::io::Cursor;

use lemmarium_crypto::{AuthKeypair, SIG_ALG_ED25519};
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::types::{ContentBlobRef, GoalCloseSpec, SubgoalHeadSpec, TxHeader};

fn sign_test_tx(payload_head: TxPayloadHead) -> TxHeader {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x31; 32]).unwrap();
    let mut hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: [0x44; 32],
        sender: kp.wallet_id(),
        sender_pubkey_opt: Some(kp.public_key()),
        seq_num: 1,
        block_ref: 0,
        payload_head,
        sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let cid = hdr.tx_cid();
    hdr.sig = kp.sign_deterministic(&cid).unwrap();
    hdr
}

fn make_proof_submit_tx(
    module_name: &str,
    deps_lock: BTreeMap<String, Hash32>,
    goal_close: Option<GoalCloseSpec>,
    src: &str,
) -> TxHeader {
    sign_test_tx(TxPayloadHead::ProofSubmit {
        module_name: module_name.into(),
        foundation: "mathlib-v4.36.0".into(),
        compute_units: 1,
        priority_tip_lemma: 0,
        deps_lock,
        tags: vec![],
        goal_close,
        content_manifest: vec![ContentBlobRef {
            role: 1,
            cid: sha256(src.as_bytes()),
            raw_bytes: src.len() as u32,
            chunk_root: sha256(src.as_bytes()),
        }],
    })
}

#[test]
fn strict_module_name_and_lean_ident_validation() {
    for good_mod in [
        "U_demo.Thm1",
        "U_0123456789abcdef.IpcTest",
        "A",
        "Foo.Bar_2.Baz",
    ] {
        assert!(
            validate_strict_module_name(good_mod).is_ok(),
            "expected valid module name '{good_mod}'"
        );
    }

    let too_long_mod = "A".repeat(129);
    for bad_mod in [
        "",
        too_long_mod.as_str(),
        "foo\n#eval IO.println 1",
        "/etc/passwd",
        "../pwn",
        "Foo..Bar",
        ".Foo",
        "Foo.",
        "Lemmarium.Harness",
        "Lean.Elab",
        "Lake.DSL",
        "Init.Prelude",
        "Std.Data",
        "Mathlib.Algebra",
        "LeanExport.Core",
        "_LmrWrap.Mod",
        "mathlib.LowerCase",
        "123.Bad",
        "_leading_underscore",
        "Foo.Bar'",
        "Foo Bar",
        "Foo\\Bar",
        "Foo\"Bar",
        "Foo.α",
    ] {
        assert!(
            validate_strict_module_name(bad_mod).is_err(),
            "expected invalid module name '{bad_mod}'"
        );
    }

    for good_ident in ["solve_g1", "_helper", "Nat.add_comm'", "A.B_1.c'2"] {
        assert!(
            validate_strict_lean_ident(good_ident).is_ok(),
            "expected valid Lean ident '{good_ident}'"
        );
    }

    let too_long_ident = "a".repeat(257);
    for bad_ident in [
        "",
        too_long_ident.as_str(),
        "foo\n#eval 1",
        "/etc/passwd",
        "../pwn",
        "Foo..Bar",
        ".foo",
        "foo.",
        "foo bar",
        "foo\"bar",
        "'bad",
        "1bad",
        "foo\\bar",
        "foo;bar",
        "foo«bar»",
    ] {
        assert!(
            validate_strict_lean_ident(bad_ident).is_err(),
            "expected invalid Lean ident '{bad_ident}'"
        );
    }
}

#[test]
fn validate_for_network_enforces_production_isolation() {
    let mut cfg = HarnessIpcConfig::new(HarnessBackend::Sandbox, PathBuf::from("."));
    assert!(cfg.validate_for_network(Network::Devnet).is_ok());

    #[cfg(target_os = "linux")]
    {
        assert!(cfg.validate_for_network(Network::Mainnet).is_err());
        assert!(cfg.validate_for_network(Network::Testnet).is_err());
        cfg.use_bwrap = true;
        assert!(cfg.validate_for_network(Network::Mainnet).is_err());
        cfg.use_bwrap = false;
        cfg.use_cgroup = true;
        assert!(cfg.validate_for_network(Network::Testnet).is_err());
        cfg.use_bwrap = true;
        assert!(cfg.validate_for_network(Network::Mainnet).is_ok());
        assert!(cfg.validate_for_network(Network::Testnet).is_ok());
        cfg.enforce_prescreen = false;
        assert!(cfg.validate_for_network(Network::Mainnet).is_err());
    }

    #[cfg(not(target_os = "linux"))]
    {
        cfg.use_bwrap = true;
        cfg.use_cgroup = true;
        let err_main = cfg.validate_for_network(Network::Mainnet).unwrap_err();
        let err_test = cfg.validate_for_network(Network::Testnet).unwrap_err();
        assert!(err_main.to_string().contains("bwrap"));
        assert!(err_test.to_string().contains("cgroup v2"));
    }
}

#[test]
fn pre_spawn_rejects_invalid_identifiers_without_spawning() {
    let params = ProtocolParams::devnet_v1();
    let src = "public theorem ok : True := trivial\n";
    let mut cfg = HarnessIpcConfig::new(HarnessBackend::Mock, PathBuf::from("."));
    cfg.python_bin = "__nonexistent_python_binary_for_test__".to_string();
    let verifier = HarnessIpcVerifier { cfg };

    // 1. Reserved module prefix (`Lemmarium.Harness`) -> REJECT(4) without spawning Python
    let bad_mod_tx = make_proof_submit_tx("Lemmarium.Harness", BTreeMap::new(), None, src);
    let req_bad_mod = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        bad_mod_tx,
        src.into(),
        [0x09; 32],
        &params,
    );
    let res_bad_mod = verifier
        .verify(&req_bad_mod)
        .expect("must return deterministic REJECT(4) without spawning");
    assert_eq!(
        res_bad_mod.outcome.verdict_kind,
        CommitteeOutcome::VERDICT_REJECT
    );
    assert_eq!(
        res_bad_mod.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );

    // 2. Malicious dep module_name (`../pwn`) -> REJECT(4) without spawning Python
    let ok_tx = make_proof_submit_tx("Demo.Safe", BTreeMap::new(), None, src);
    let req_bad_dep = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        ok_tx,
        src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(
        vec![DepStubInput {
            module_name: "../pwn".into(),
            tx_cid: [0x11; 32],
            active_cid: [0x11; 32],
            stub_lean_utf8: "axiom x : Prop\n".into(),
            transitive_axioms: vec![],
        }],
        None,
    );
    let res_bad_dep = verifier
        .verify(&req_bad_dep)
        .expect("must reject malicious dep module_name pre-spawn");
    assert_eq!(
        res_bad_dep.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );

    // 3. Injection in goal_close.target_decl (`foo\n#eval 1`) -> REJECT(4) without spawning
    let bad_gc_tx = make_proof_submit_tx(
        "Demo.SafeGc",
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "g-1".into(),
            reopen_epoch: 0,
            target_decl: "foo\n#eval 1".into(),
            commit_salt_opt: None,
        }),
        src,
    );
    let req_bad_gc = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        bad_gc_tx,
        src.into(),
        [0x09; 32],
        &params,
    );
    let res_bad_gc = verifier
        .verify(&req_bad_gc)
        .expect("must reject injected target_decl pre-spawn");
    assert_eq!(
        res_bad_gc.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );
}

#[test]
fn verify_tx_json_serialization_for_0x22_and_0x03_and_patched_deps() {
    let params = ProtocolParams::devnet_v1();
    let cfg = HarnessIpcConfig::new(HarnessBackend::Sandbox, PathBuf::from("."));

    let dep_root = [0xAA; 32];
    let dep_active = [0xBB; 32];
    let patched_dep = DepStubInput {
        module_name: "U_up.Base".into(),
        tx_cid: dep_root,
        active_cid: dep_active,
        stub_lean_utf8: "axiom up_thm : True\n".into(),
        transitive_axioms: vec!["propext".into()],
    };

    // --- 0x22 GOAL_DECOMPOSE ---
    let bridge_src = "public theorem bridge : True := trivial\n";
    let make_0x22_tx = |count: usize| {
        let mut manifest = vec![ContentBlobRef {
            role: 3,
            cid: sha256(bridge_src.as_bytes()),
            raw_bytes: bridge_src.len() as u32,
            chunk_root: sha256(bridge_src.as_bytes()),
        }];
        let mut subgoals = Vec::with_capacity(count);
        for i in 0..count {
            let s = format!("def GoalStatement : Prop := True -- sg{i}\n");
            manifest.push(ContentBlobRef {
                role: 4,
                cid: sha256(s.as_bytes()),
                raw_bytes: s.len() as u32,
                chunk_root: sha256(s.as_bytes()),
            });
            subgoals.push(SubgoalHeadSpec {
                goal_id: format!("sg-{i}"),
                weight_bps: 500,
            });
        }
        let mut deps_lock = BTreeMap::new();
        deps_lock.insert("U_up.Base".into(), dep_root);
        sign_test_tx(TxPayloadHead::GoalDecompose {
            parent_goal_id: "g-parent".into(),
            foundation: "mathlib-v4.36.0".into(),
            bridge_weight_bps: 1_000,
            subgoals,
            sincerity_deposit_lemma: 1_000,
            compute_units: 2,
            priority_tip_lemma: 0,
            deps_lock,
            content_manifest: manifest,
        })
    };

    // Invalid count (1 subgoal) -> deterministic REJECT(4)
    let req_sg1 = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        make_0x22_tx(1),
        bridge_src.into(),
        [0x09; 32],
        &params,
    )
    .with_decompose_context(Some("parent".into()), vec!["sg0".into()]);
    match prepare_verify_tx(&cfg, &req_sg1).unwrap() {
        PreSpawnDecision::DeterministicReject(r) => {
            assert_eq!(
                r.outcome.reject_kind,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
            );
        }
        PreSpawnDecision::Ready { .. } => panic!("expected REJECT(4) for 1 subgoal"),
    }

    // Missing parent_goal_statement_utf8 -> VerifierInfraError::DepsUnavailable
    let req_no_parent = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        make_0x22_tx(2),
        bridge_src.into(),
        [0x09; 32],
        &params,
    )
    .with_decompose_context(None, vec!["sg0".into(), "sg1".into()]);
    assert!(matches!(
        prepare_verify_tx(&cfg, &req_no_parent),
        Err(VerifierInfraError::DepsUnavailable(_))
    ));

    // Valid 0x22 -> verify serialized JSON fields
    let req_0x22 = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        make_0x22_tx(2),
        bridge_src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(vec![patched_dep.clone()], None)
    .with_decompose_context(
        Some("def GoalStatement : Prop := True\n".into()),
        vec!["sg_stmt_0".into(), "sg_stmt_1".into()],
    );
    let PreSpawnDecision::Ready { payload, .. } = prepare_verify_tx(&cfg, &req_0x22).unwrap()
    else {
        panic!("expected Ready for valid 0x22");
    };
    assert_eq!(payload["op"], "verify_tx");
    assert_eq!(payload["action_tag"], TAG_TX_GOAL_DECOMPOSE);
    assert_eq!(payload["heartbeats_raw_per_cu"], params.heartbeats_raw_per_cu);
    assert_eq!(payload["subgoals_utf8"], json!(["sg_stmt_0", "sg_stmt_1"]));
    assert_eq!(
        payload["parent_goal_statement_utf8"],
        "def GoalStatement : Prop := True\n"
    );
    assert_eq!(payload["deps"][0]["tx_cid"], hex::encode(dep_root));
    assert_eq!(payload["deps"][0]["active_cid"], hex::encode(dep_active));
    assert!(payload["patch_target_tx_cid"].is_null());
    assert!(payload["root_stub_lean"].is_null());

    // --- 0x03 PROOF_PATCH ---
    let root_target = [0xCC; 32];
    let patch_src = "public theorem fixed : True := trivial\n";
    let mut patch_deps = BTreeMap::new();
    patch_deps.insert("U_up.Base".into(), dep_root);
    let tx_0x03 = sign_test_tx(TxPayloadHead::ProofPatch {
        target_tx_cid: root_target,
        foundation: "mathlib-v4.36.0".into(),
        compute_units: 1,
        priority_tip_lemma: 0,
        deps_lock: patch_deps,
        content_manifest: vec![ContentBlobRef {
            role: 6,
            cid: sha256(patch_src.as_bytes()),
            raw_bytes: patch_src.len() as u32,
            chunk_root: sha256(patch_src.as_bytes()),
        }],
    });

    // Missing root_stub_lean_utf8 -> VerifierInfraError::DepsUnavailable (fail-closed!)
    let req_0x03_missing = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x03.clone(),
        patch_src.into(),
        [0x09; 32],
        &params,
    );
    assert!(matches!(
        prepare_verify_tx(&cfg, &req_0x03_missing),
        Err(VerifierInfraError::DepsUnavailable(_))
    ));

    // Valid 0x03 -> verify serialized JSON fields
    let req_0x03 = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x03,
        patch_src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(vec![patched_dep], None)
    .with_patch_context(root_target, "axiom fixed : True\n".into());
    let PreSpawnDecision::Ready { payload: p3, .. } =
        prepare_verify_tx(&cfg, &req_0x03).unwrap()
    else {
        panic!("expected Ready for valid 0x03");
    };
    assert_eq!(p3["action_tag"], TAG_TX_PROOF_PATCH);
    assert_eq!(p3["patch_target_tx_cid"], hex::encode(root_target));
    assert_eq!(p3["root_stub_lean"], "axiom fixed : True\n");
    assert_eq!(p3["deps"][0]["tx_cid"], hex::encode(dep_root));
    assert_eq!(p3["deps"][0]["active_cid"], hex::encode(dep_active));

    // --- 0x01 with goal_close ---
    let gc_src = "public theorem solve_g : True := trivial\n";
    let tx_0x01_gc = make_proof_submit_tx(
        "Demo.SolveG",
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "g-7".into(),
            reopen_epoch: 0,
            target_decl: "solve_g".into(),
            commit_salt_opt: None,
        }),
        gc_src,
    );
    let req_0x01_gc = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x01_gc,
        gc_src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(vec![], Some("def GoalStatement : Prop := True\n".into()));
    let PreSpawnDecision::Ready { payload: p1, .. } =
        prepare_verify_tx(&cfg, &req_0x01_gc).unwrap()
    else {
        panic!("expected Ready for valid 0x01 goal_close");
    };
    assert_eq!(p1["goal_close"]["goal_id"], "g-7");
    assert_eq!(p1["goal_close"]["target_decl"], "solve_g");
    assert_eq!(
        p1["goal_close"]["statement_lean"],
        "def GoalStatement : Prop := True\n"
    );
    assert_eq!(
        p1["goal_close"]["statement_utf8"],
        "def GoalStatement : Prop := True\n"
    );
}

#[test]
fn output_consensus_hardening_checks() {
    let params = ProtocolParams::devnet_v1();
    let zero_hash = hex::encode([0x11u8; 32]);

    // 1. 0x20 GOAL_CREATE PASS with non-empty exported_decls -> VerifierInfraError
    let gc_src = "def GoalStatement : Prop := True\n";
    let gc_tx = sign_test_tx(TxPayloadHead::GoalCreate {
        goal_id: "g-1".into(),
        title: "Goal".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        compute_units: 1,
        priority_tip_lemma: 0,
        initial_escrow_lemma: 1_000,
        content_manifest: vec![ContentBlobRef {
            role: 2,
            cid: sha256(gc_src.as_bytes()),
            raw_bytes: gc_src.len() as u32,
            chunk_root: sha256(gc_src.as_bytes()),
        }],
    });
    let gc_cid = gc_tx.tx_cid();
    let gc_req = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        gc_tx,
        gc_src.into(),
        [0x09; 32],
        &params,
    );
    let bad_0x20_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 0,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 100,
            "exported_decls": [{ "name": "GoalStatement", "kind": 2, "pe_type_hash": zero_hash }],
            "transitive_axioms": [],
            "used_dep_cids": [],
            "stub_sha256": ""
        },
        "goal_match": 0,
        "matched_decl": null,
        "stub_text": null
    })
    .to_string();
    assert!(matches!(
        parse_and_harden_response(
            &gc_req,
            gc_cid,
            TAG_TX_GOAL_CREATE,
            "mathlib-v4.36.0",
            &bad_0x20_resp,
        ),
        Err(VerifierInfraError::InternalExporterError(_))
    ));

    // 2. 0x01 PASS with goal_close where matched_decl is kind=2 (non-theorem) -> REJECT(5)
    let src = "public def solve_g : Nat := 1\n";
    let dep_root_a = [0x10; 32];
    let dep_root_b = [0x20; 32];
    let dep_patch_a = [0x99; 32];
    let tx_gc = make_proof_submit_tx(
        "Demo.Solve",
        BTreeMap::from([
            ("U_a.A".into(), dep_root_a),
            ("U_b.B".into(), dep_root_b),
        ]),
        Some(GoalCloseSpec {
            goal_id: "g-1".into(),
            reopen_epoch: 0,
            target_decl: "solve_g".into(),
            commit_salt_opt: None,
        }),
        src,
    );
    let tx_gc_cid = tx_gc.tx_cid();
    let req_gc = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_gc,
        src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(
        vec![
            DepStubInput {
                module_name: "U_a.A".into(),
                tx_cid: dep_root_a,
                active_cid: dep_patch_a,
                stub_lean_utf8: "axiom a : True\n".into(),
                transitive_axioms: vec![],
            },
            DepStubInput {
                module_name: "U_b.B".into(),
                tx_cid: dep_root_b,
                active_cid: dep_root_b,
                stub_lean_utf8: "axiom b : True\n".into(),
                transitive_axioms: vec![],
            },
        ],
        Some("def GoalStatement : Prop := True\n".into()),
    );
    let stub_txt = "axiom solve_g : True\n";
    let stub_hex = hex::encode(sha256(stub_txt.as_bytes()));

    let kind2_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 1,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 500,
            "exported_decls": [{ "name": "solve_g", "kind": 2, "pe_type_hash": zero_hash }],
            "transitive_axioms": [],
            "used_dep_cids": [],
            "stub_sha256": stub_hex
        },
        "goal_match": 1,
        "matched_decl": "solve_g",
        "stub_text": stub_txt
    })
    .to_string();
    let res_downgraded = parse_and_harden_response(
        &req_gc,
        tx_gc_cid,
        TAG_TX_PROOF_SUBMIT,
        "mathlib-v4.36.0",
        &kind2_resp,
    )
    .unwrap();
    assert_eq!(
        res_downgraded.outcome.verdict_kind,
        CommitteeOutcome::VERDICT_REJECT
    );
    assert_eq!(
        res_downgraded.outcome.reject_kind,
        CommitteeOutcome::REJECT_INVALID_GOAL_OR_BRIDGE
    );

    // 2b. 0x01 PASS with goal_close where matched_decl != goal_close.target_decl -> REJECT(5)
    let spoof_decl_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 0,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 500,
            "exported_decls": [
                { "name": "other_thm", "kind": 1, "pe_type_hash": zero_hash },
                { "name": "solve_g", "kind": 1, "pe_type_hash": zero_hash }
            ],
            "transitive_axioms": [],
            "used_dep_cids": [],
            "stub_sha256": stub_hex
        },
        "goal_match": 1,
        "matched_decl": "other_thm",
        "stub_text": stub_txt
    })
    .to_string();
    let res_spoof = parse_and_harden_response(
        &req_gc,
        tx_gc_cid,
        TAG_TX_PROOF_SUBMIT,
        "mathlib-v4.36.0",
        &spoof_decl_resp,
    )
    .unwrap();
    assert_eq!(res_spoof.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
    assert_eq!(
        res_spoof.outcome.reject_kind,
        CommitteeOutcome::REJECT_INVALID_GOAL_OR_BRIDGE
    );

    // 2c. 0x22 PASS unexpectedly returning stub_text -> VerifierInfraError
    let bad_0x22_stub_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 0,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 100,
            "exported_decls": [],
            "transitive_axioms": [],
            "used_dep_cids": [],
            "stub_sha256": stub_hex
        },
        "goal_match": 0,
        "matched_decl": null,
        "stub_text": stub_txt
    })
    .to_string();
    assert!(matches!(
        parse_and_harden_response(
            &gc_req,
            gc_cid,
            TAG_TX_GOAL_DECOMPOSE,
            "mathlib-v4.36.0",
            &bad_0x22_stub_resp,
        ),
        Err(VerifierInfraError::InternalExporterError(_))
    ));

    // 3. used_dep_cids returning active_cid (patch_cid) instead of root tx_cid -> InfraError
    let bad_dep_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 0,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 500,
            "exported_decls": [{ "name": "solve_g", "kind": 1, "pe_type_hash": zero_hash }],
            "transitive_axioms": [],
            "used_dep_cids": [hex::encode(dep_patch_a)],
            "stub_sha256": stub_hex
        },
        "goal_match": 1,
        "matched_decl": "solve_g",
        "stub_text": stub_txt
    })
    .to_string();
    assert!(matches!(
        parse_and_harden_response(
            &req_gc,
            tx_gc_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &bad_dep_resp,
        ),
        Err(VerifierInfraError::InternalExporterError(_))
    ));

    // 4. Valid unsorted/duplicate root used_dep_cids -> sorted & deduplicated PASS
    let valid_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 0,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 500,
            "exported_decls": [{ "name": "solve_g", "kind": 1, "pe_type_hash": zero_hash }],
            "transitive_axioms": ["propext"],
            "used_dep_cids": [hex::encode(dep_root_b), hex::encode(dep_root_a), hex::encode(dep_root_b)],
            "stub_sha256": stub_hex
        },
        "goal_match": 1,
        "matched_decl": "solve_g",
        "stub_text": stub_txt
    })
    .to_string();
    let res_ok = parse_and_harden_response(
        &req_gc,
        tx_gc_cid,
        TAG_TX_PROOF_SUBMIT,
        "mathlib-v4.36.0",
        &valid_resp,
    )
    .unwrap();
    assert_eq!(res_ok.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
    assert_eq!(res_ok.outcome.used_dep_cids, vec![dep_root_a, dep_root_b]);
    assert_eq!(res_ok.outcome.matched_decl.as_deref(), Some("solve_g"));

    // 5. Personal `U_<sender[0..8]>.*` module exporting decl outside sender prefix -> paid REJECT(4)
    let mut tx_u = make_proof_submit_tx("U_0101010101010101.BadDecl", BTreeMap::new(), None, src);
    tx_u.sender = [0x01u8; 32];
    let tx_u_cid = tx_u.tx_cid();
    let req_u = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_u,
        src.into(),
        [0x09; 32],
        &params,
    );
    let unprefixed_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 0,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 500,
            "exported_decls": [{ "name": "solve_g", "kind": 1, "pe_type_hash": zero_hash }],
            "transitive_axioms": [],
            "used_dep_cids": [],
            "stub_sha256": stub_hex
        },
        "goal_match": 0,
        "matched_decl": null,
        "stub_text": stub_txt
    })
    .to_string();
    let res_u = parse_and_harden_response(
        &req_u,
        tx_u_cid,
        TAG_TX_PROOF_SUBMIT,
        "mathlib-v4.36.0",
        &unprefixed_resp,
    )
    .unwrap();
    assert_eq!(res_u.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
    assert_eq!(
        res_u.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );
}

#[test]
fn bounded_pipe_reader_caps_output_at_limit() {
    let (buf_over, trunc_over) = read_bounded(Cursor::new(vec![b'x'; 200]), 128).unwrap();
    assert_eq!(buf_over.len(), 128);
    assert!(trunc_over);

    let (buf_exact, trunc_exact) = read_bounded(Cursor::new(vec![b'y'; 128]), 128).unwrap();
    assert_eq!(buf_exact.len(), 128);
    assert!(!trunc_exact);
}

#[test]
fn harness_ipc_mock_backend_roundtrip_if_available() {
    let harness_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("lemmarium-harness");
    if !harness_dir.join("verifier").join("cli.py").is_file() {
        return;
    }
    // Probe available Python executable (`python3` or `python`)
    let py = if Command::new("python3").arg("--version").output().is_ok() {
        "python3"
    } else if Command::new("python").arg("--version").output().is_ok() {
        "python"
    } else {
        return;
    };

    let mut cfg = HarnessIpcConfig::new(HarnessBackend::Mock, harness_dir);
    cfg.python_bin = py.to_string();
    let verifier = HarnessIpcVerifier::new(cfg).expect("init HarnessIpcVerifier");

    let src = "module\npublic theorem ipc_ok : True := trivial\n";
    let hdr = make_proof_submit_tx("Demo.IpcTest", BTreeMap::new(), None, src);

    let params = ProtocolParams::devnet_v1();
    let req = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        hdr,
        src.to_string(),
        [0x09; 32],
        &params,
    );
    let res = verifier.verify(&req).expect("IPC mock verify");
    assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
    assert!(res.stub_lean_raw.is_some());
    assert_eq!(
        res.outcome.stub_cid,
        res.stub_lean_raw.as_deref().map(sha256)
    );
}

#[test]
fn r2d06_foreign_u_namespace_rejected_pre_spawn_without_spawning_python() {
    let params = ProtocolParams::devnet_v1();
    let src = "public theorem burn : True := trivial\n";
    let mut cfg = HarnessIpcConfig::new(HarnessBackend::Mock, PathBuf::from("."));
    cfg.python_bin = "__nonexistent_python_binary_for_r2d06_test__".to_string();
    let verifier = HarnessIpcVerifier { cfg };

    // 1. Foreign `U_<victim_hex16>.Foo` -> deterministic paid REJECT(4) without spawning Python!
    let foreign_tx =
        make_proof_submit_tx("U_0000000000000000.Foo", BTreeMap::new(), None, src);
    let own_prefix = hex::encode(&foreign_tx.sender[..8]);
    assert_ne!(own_prefix, "0000000000000000");

    let req_foreign = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        foreign_tx,
        src.into(),
        [0x09; 32],
        &params,
    );
    let res_foreign = verifier
        .verify(&req_foreign)
        .expect("foreign U_<victim> must return paid REJECT(4) without spawning Python");
    assert_eq!(
        res_foreign.outcome.verdict_kind,
        CommitteeOutcome::VERDICT_REJECT
    );
    assert_eq!(
        res_foreign.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );
    assert_eq!(res_foreign.heartbeats_raw, 0);
    assert!(res_foreign.stub_lean_raw.is_none());
    assert!(res_foreign.outcome.validate_invariants().is_ok());
    assert_eq!(
        res_foreign.outcome.verdict_hash,
        res_foreign.outcome.calc_verdict_hash(
            Network::Devnet,
            &[0x44; 32],
            "mathlib-v4.36.0"
        )
    );

    // 2. Malformed short `U_short.Foo` -> paid REJECT(4) without spawning Python!
    let short_u_tx = make_proof_submit_tx("U_short.Foo", BTreeMap::new(), None, src);
    let req_short_u = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        short_u_tx,
        src.into(),
        [0x09; 32],
        &params,
    );
    let res_short_u = verifier
        .verify(&req_short_u)
        .expect("malformed U_short must return paid REJECT(4) pre-spawn");
    assert_eq!(
        res_short_u.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );

    // 3. Own `U_<sender_hex16>.Mine` and non-U_ `Demo.Allowed` -> PreSpawnDecision::Ready!
    let own_tx =
        make_proof_submit_tx(&format!("U_{own_prefix}.Mine"), BTreeMap::new(), None, src);
    let req_own = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        own_tx,
        src.into(),
        [0x09; 32],
        &params,
    );
    assert!(matches!(
        prepare_verify_tx(verifier.config(), &req_own),
        Ok(PreSpawnDecision::Ready { .. })
    ));

    let demo_tx = make_proof_submit_tx("Demo.Allowed", BTreeMap::new(), None, src);
    let req_demo = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        demo_tx,
        src.into(),
        [0x09; 32],
        &params,
    );
    assert!(matches!(
        prepare_verify_tx(verifier.config(), &req_demo),
        Ok(PreSpawnDecision::Ready { .. })
    ));
}

#[test]
fn r2d06_overlong_and_excess_exported_decls_downgraded_to_paid_reject4() {
    let params = ProtocolParams::devnet_v1();
    let zero_hash = hex::encode([0x11u8; 32]);
    let src = "public theorem ok : True := trivial\n";
    let tx = make_proof_submit_tx("Demo.LongDecl", BTreeMap::new(), None, src);
    let tx_cid = tx.tx_cid();
    let req = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx,
        src.into(),
        [0x09; 32],
        &params,
    );
    let stub_txt = "axiom long_decl : True\n";
    let stub_hex = hex::encode(sha256(stub_txt.as_bytes()));

    // 1. 150-byte exported declaration name -> deterministic paid REJECT(4), preserving heartbeats_raw!
    let long_name = "a".repeat(150);
    let long_decl_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 0,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 777,
            "exported_decls": [{ "name": long_name, "kind": 1, "pe_type_hash": zero_hash }],
            "transitive_axioms": [],
            "used_dep_cids": [],
            "stub_sha256": stub_hex
        },
        "goal_match": 0,
        "matched_decl": null,
        "stub_text": stub_txt
    })
    .to_string();
    let res_long = parse_and_harden_response(
        &req,
        tx_cid,
        TAG_TX_PROOF_SUBMIT,
        "mathlib-v4.36.0",
        &long_decl_resp,
    )
    .expect("150 B decl name must downgrade to paid REJECT(4), not InternalExporterError");
    assert_eq!(
        res_long.outcome.verdict_kind,
        CommitteeOutcome::VERDICT_REJECT
    );
    assert_eq!(
        res_long.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );
    assert_eq!(res_long.heartbeats_raw, 777);
    assert!(res_long.stub_lean_raw.is_none());
    assert!(res_long.outcome.stub_cid.is_none());
    assert!(res_long.outcome.exported_decls.is_empty());
    assert!(res_long.outcome.validate_invariants().is_ok());
    assert_eq!(
        res_long.outcome.verdict_hash,
        res_long
            .outcome
            .calc_verdict_hash(Network::Devnet, &[0x44; 32], "mathlib-v4.36.0")
    );

    // 2. 129 exported declarations (> MAX_EXPORTED_DECLS = 128) -> deterministic paid REJECT(4)!
    let many_decls: Vec<serde_json::Value> = (0..129)
        .map(|i| json!({ "name": format!("thm_{i:03}"), "kind": 1, "pe_type_hash": zero_hash }))
        .collect();
    let many_decls_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 0,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 888,
            "exported_decls": many_decls,
            "transitive_axioms": [],
            "used_dep_cids": [],
            "stub_sha256": stub_hex
        },
        "goal_match": 0,
        "matched_decl": null,
        "stub_text": stub_txt
    })
    .to_string();
    let res_many = parse_and_harden_response(
        &req,
        tx_cid,
        TAG_TX_PROOF_SUBMIT,
        "mathlib-v4.36.0",
        &many_decls_resp,
    )
    .expect("129 exported_decls must downgrade to paid REJECT(4)");
    assert_eq!(
        res_many.outcome.verdict_kind,
        CommitteeOutcome::VERDICT_REJECT
    );
    assert_eq!(
        res_many.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );
    assert_eq!(res_many.heartbeats_raw, 888);
    assert!(res_many.outcome.validate_invariants().is_ok());

    // 3. Non-ASCII Lean declaration name (`foo_α`) -> deterministic paid REJECT(4)!
    let unicode_decl_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 0,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 555,
            "exported_decls": [{ "name": "foo_α", "kind": 1, "pe_type_hash": zero_hash }],
            "transitive_axioms": [],
            "used_dep_cids": [],
            "stub_sha256": stub_hex
        },
        "goal_match": 0,
        "matched_decl": null,
        "stub_text": stub_txt
    })
    .to_string();
    let res_unicode = parse_and_harden_response(
        &req,
        tx_cid,
        TAG_TX_PROOF_SUBMIT,
        "mathlib-v4.36.0",
        &unicode_decl_resp,
    )
    .expect("non-ASCII decl name must downgrade to paid REJECT(4)");
    assert_eq!(
        res_unicode.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );
    assert_eq!(res_unicode.heartbeats_raw, 555);

    // 4. Genuine exporter bugs (malformed JSON, mismatched stub_sha256, empty decl name) MUST remain InternalExporterError!
    assert!(matches!(
        parse_and_harden_response(&req, tx_cid, TAG_TX_PROOF_SUBMIT, "mathlib-v4.36.0", "{bad json"),
        Err(VerifierInfraError::InternalExporterError(_))
    ));
    let bad_stub_hash_resp = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "verify": {
            "schema_version": HARNESS_SCHEMA_VERSION,
            "export_profile": 0,
            "verdict_kind": 1,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 100,
            "exported_decls": [{ "name": "ok_thm", "kind": 1, "pe_type_hash": zero_hash }],
            "transitive_axioms": [],
            "used_dep_cids": [],
            "stub_sha256": zero_hash
        },
        "goal_match": 0,
        "matched_decl": null,
        "stub_text": stub_txt
    })
    .to_string();
    assert!(matches!(
        parse_and_harden_response(
            &req,
            tx_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &bad_stub_hash_resp,
        ),
        Err(VerifierInfraError::InternalExporterError(_))
    ));
}

#[test]
fn r2d10_validate_for_network_rejects_mock_on_mainnet_and_testnet() {
    let mut cfg = HarnessIpcConfig::new(HarnessBackend::Mock, PathBuf::from("."));
    cfg.use_bwrap = true;
    cfg.use_cgroup = true;
    cfg.enforce_prescreen = true;

    assert!(
        cfg.validate_for_network(Network::Devnet).is_ok(),
        "Devnet must continue to allow HarnessBackend::Mock"
    );

    let err_main = cfg
        .validate_for_network(Network::Mainnet)
        .expect_err("Mainnet must reject HarnessBackend::Mock");
    assert!(matches!(err_main, VerifierInfraError::SandboxStartupFailed(_)));
    assert!(
        err_main.to_string().contains("HarnessBackend::Mock"),
        "unexpected Mainnet error: {err_main}"
    );

    let err_test = cfg
        .validate_for_network(Network::Testnet)
        .expect_err("Testnet must reject HarnessBackend::Mock");
    assert!(matches!(err_test, VerifierInfraError::SandboxStartupFailed(_)));
    assert!(
        err_test.to_string().contains("HarnessBackend::Mock"),
        "unexpected Testnet error: {err_test}"
    );
}

#[test]
fn r2d03b_patch_root_dep_stubs_serialized_into_root_deps_json() {
    let params = ProtocolParams::devnet_v1();
    let cfg = HarnessIpcConfig::new(HarnessBackend::Sandbox, PathBuf::from("."));

    let root_target = [0xCC; 32];
    let patch_dep_root = [0x11; 32];
    let patch_dep_active = [0x22; 32];
    let orig_dep_root = [0x33; 32];
    let orig_dep_active = [0x44; 32];

    let patch_dep = DepStubInput {
        module_name: "Demo.CleanDep".into(),
        tx_cid: patch_dep_root,
        active_cid: patch_dep_active,
        stub_lean_utf8: "axiom clean_thm : True\n".into(),
        transitive_axioms: vec!["propext".into()],
    };
    let orig_root_dep = DepStubInput {
        module_name: "Demo.RevokedDep".into(),
        tx_cid: orig_dep_root,
        active_cid: orig_dep_active,
        stub_lean_utf8: "axiom revoked_thm : True\n".into(),
        transitive_axioms: vec!["Classical.choice".into()],
    };

    let patch_src = "public theorem fixed : True := trivial\n";
    let tx_0x03 = sign_test_tx(TxPayloadHead::ProofPatch {
        target_tx_cid: root_target,
        foundation: "mathlib-v4.36.0".into(),
        compute_units: 1,
        priority_tip_lemma: 0,
        deps_lock: BTreeMap::from([("Demo.CleanDep".into(), patch_dep_root)]),
        content_manifest: vec![ContentBlobRef {
            role: 6,
            cid: sha256(patch_src.as_bytes()),
            raw_bytes: patch_src.len() as u32,
            chunk_root: sha256(patch_src.as_bytes()),
        }],
    });

    // 1. 0x03 with `with_patch_root_deps(...)` serializes `"root_deps"` with exact `"deps"` schema
    let req_with_root_deps = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x03.clone(),
        patch_src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(vec![patch_dep.clone()], None)
    .with_patch_context(root_target, "axiom fixed : True\n".into())
    .with_patch_root_deps(vec![orig_root_dep]);

    let PreSpawnDecision::Ready { payload, .. } =
        prepare_verify_tx(&cfg, &req_with_root_deps).expect("0x03 with valid root_deps ready")
    else {
        panic!("expected PreSpawnDecision::Ready for valid 0x03 with root_deps");
    };
    assert_eq!(payload["action_tag"], TAG_TX_PROOF_PATCH);
    assert_eq!(
        payload["deps"],
        json!([{
            "mod_name": "Demo.CleanDep",
            "tx_cid": hex::encode(patch_dep_root),
            "active_cid": hex::encode(patch_dep_active),
            "stub_lean": "axiom clean_thm : True\n",
            "transitive_axioms": ["propext"],
        }])
    );
    assert_eq!(
        payload["root_deps"],
        json!([{
            "mod_name": "Demo.RevokedDep",
            "tx_cid": hex::encode(orig_dep_root),
            "active_cid": hex::encode(orig_dep_active),
            "stub_lean": "axiom revoked_thm : True\n",
            "transitive_axioms": ["Classical.choice"],
        }])
    );

    // 2. 0x03 without `root_dep_stubs` omits `"root_deps"` for backwards compatibility
    let req_without_root_deps = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x03.clone(),
        patch_src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(vec![patch_dep], None)
    .with_patch_context(root_target, "axiom fixed : True\n".into());
    let PreSpawnDecision::Ready { payload: p_empty, .. } =
        prepare_verify_tx(&cfg, &req_without_root_deps).unwrap()
    else {
        panic!("expected Ready for 0x03 without root_deps");
    };
    assert!(p_empty.get("root_deps").is_none());

    // 3. Invalid `root_dep` module name -> deterministic pre-spawn REJECT(4)
    let bad_root_dep = DepStubInput {
        module_name: "../evil".into(),
        tx_cid: orig_dep_root,
        active_cid: orig_dep_active,
        stub_lean_utf8: "axiom bad : True\n".into(),
        transitive_axioms: vec![],
    };
    let req_bad_root_dep = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x03,
        patch_src.into(),
        [0x09; 32],
        &params,
    )
    .with_patch_context(root_target, "axiom fixed : True\n".into())
    .with_patch_root_deps(vec![bad_root_dep]);
    match prepare_verify_tx(&cfg, &req_bad_root_dep).unwrap() {
        PreSpawnDecision::DeterministicReject(res) => {
            assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
            assert_eq!(
                res.outcome.reject_kind,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
            );
        }
        PreSpawnDecision::Ready { .. } => {
            panic!("expected pre-spawn REJECT(4) for invalid root_dep module_name");
        }
    }

    // 4. Non-0x03 tx (`0x01 PROOF_SUBMIT`) with `root_dep_stubs` attached does NOT emit `"root_deps"`
    let tx_0x01 = make_proof_submit_tx("Demo.NoRootDeps", BTreeMap::new(), None, patch_src);
    let req_0x01 = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x01,
        patch_src.into(),
        [0x09; 32],
        &params,
    )
    .with_patch_root_deps(vec![DepStubInput {
        module_name: "Demo.IgnoredOn0x01".into(),
        tx_cid: orig_dep_root,
        active_cid: orig_dep_active,
        stub_lean_utf8: "axiom ignored : True\n".into(),
        transitive_axioms: vec![],
    }]);
    let PreSpawnDecision::Ready { payload: p_0x01, .. } =
        prepare_verify_tx(&cfg, &req_0x01).unwrap()
    else {
        panic!("expected Ready for 0x01");
    };
    assert!(p_0x01.get("root_deps").is_none());
}

#[test]
fn r3d02_reserved_root_exported_decl_downgraded_to_billed_reject4() {
    let params = ProtocolParams::devnet_v1();
    let zero_hash = hex::encode([0x11u8; 32]);
    let src = "public theorem ok : True := trivial\n";
    let stub_txt = "axiom burn : True\n";
    let stub_hex = hex::encode(sha256(stub_txt.as_bytes()));

    let make_pass_resp = |decl_names: &[&str], hb: u64| {
        let decls: Vec<serde_json::Value> = decl_names
            .iter()
            .map(|name| json!({ "name": name, "kind": 1, "pe_type_hash": zero_hash }))
            .collect();
        json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": hb,
                "exported_decls": decls,
                "transitive_axioms": [],
                "used_dep_cids": [],
                "stub_sha256": stub_hex
            },
            "goal_match": 0,
            "matched_decl": null,
            "stub_text": stub_txt
        })
        .to_string()
    };

    // 1. 0x01 ProofSubmit exporting reserved root decls (`Mathlib.burn`, `mathlib.burn`, `IO.burn`) -> billed REJECT(4)
    let tx_0x01 = make_proof_submit_tx("Demo.Burn", BTreeMap::new(), None, src);
    let tx_0x01_cid = tx_0x01.tx_cid();
    let req_0x01 = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x01,
        src.into(),
        [0x09; 32],
        &params,
    );
    for (decl_names, hb) in [
        (&["Mathlib.burn"][..], 612u64),
        (&["mathlib.burn"][..], 613u64),
        (&["Demo.safe", "IO.burn"][..], 614u64),
    ] {
        let resp = make_pass_resp(decl_names, hb);
        let res = parse_and_harden_response(
            &req_0x01,
            tx_0x01_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &resp,
        )
        .expect("0x01 reserved-root exported decl must downgrade cleanly to REJECT(4)");
        assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            res.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );
        assert_eq!(res.heartbeats_raw, hb);
        assert!(res.stub_lean_raw.is_none());
        assert!(res.outcome.stub_cid.is_none());
        assert!(res.outcome.exported_decls.is_empty());
        assert!(res.outcome.validate_invariants().is_ok());
        assert_eq!(
            res.outcome.verdict_hash,
            res.outcome
                .calc_verdict_hash(Network::Devnet, &[0x44; 32], "mathlib-v4.36.0")
        );
    }

    // Positive control on 0x01: non-reserved `Demo.safe` stays PASS
    let ok_resp_0x01 = make_pass_resp(&["Demo.safe"], 615);
    let res_ok_0x01 = parse_and_harden_response(
        &req_0x01,
        tx_0x01_cid,
        TAG_TX_PROOF_SUBMIT,
        "mathlib-v4.36.0",
        &ok_resp_0x01,
    )
    .unwrap();
    assert_eq!(res_ok_0x01.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);

    // 2. 0x03 ProofPatch exporting reserved root decls (`Mathlib.burn`, `mathlib.burn`) -> billed REJECT(4)
    let root_target = [0xCC; 32];
    let tx_0x03 = sign_test_tx(TxPayloadHead::ProofPatch {
        target_tx_cid: root_target,
        foundation: "mathlib-v4.36.0".into(),
        compute_units: 1,
        priority_tip_lemma: 0,
        deps_lock: BTreeMap::new(),
        content_manifest: vec![ContentBlobRef {
            role: 6,
            cid: sha256(src.as_bytes()),
            raw_bytes: src.len() as u32,
            chunk_root: sha256(src.as_bytes()),
        }],
    });
    let tx_0x03_cid = tx_0x03.tx_cid();
    let req_0x03 = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x03,
        src.into(),
        [0x09; 32],
        &params,
    )
    .with_patch_context(root_target, "axiom ok : True\n".into());

    for (decl_names, hb) in [
        (&["Mathlib.burn"][..], 712u64),
        (&["mathlib.burn"][..], 713u64),
    ] {
        let resp = make_pass_resp(decl_names, hb);
        let res = parse_and_harden_response(
            &req_0x03,
            tx_0x03_cid,
            TAG_TX_PROOF_PATCH,
            "mathlib-v4.36.0",
            &resp,
        )
        .expect("0x03 reserved-root exported decl must downgrade cleanly to REJECT(4)");
        assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            res.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );
        assert_eq!(res.heartbeats_raw, hb);
        assert!(res.stub_lean_raw.is_none());
        assert!(res.outcome.stub_cid.is_none());
        assert!(res.outcome.exported_decls.is_empty());
        assert!(res.outcome.validate_invariants().is_ok());
        assert_eq!(
            res.outcome.verdict_hash,
            res.outcome
                .calc_verdict_hash(Network::Devnet, &[0x44; 32], "mathlib-v4.36.0")
        );
    }

    // Positive control on 0x03: non-reserved `Demo.safe` stays PASS
    let ok_resp_0x03 = make_pass_resp(&["Demo.safe"], 714);
    let res_ok_0x03 = parse_and_harden_response(
        &req_0x03,
        tx_0x03_cid,
        TAG_TX_PROOF_PATCH,
        "mathlib-v4.36.0",
        &ok_resp_0x03,
    )
    .unwrap();
    assert_eq!(res_ok_0x03.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
}

#[test]
fn r3d02_transitive_used_dep_absent_from_deps_lock_downgraded_to_billed_reject4() {
    let params = ProtocolParams::devnet_v1();
    let zero_hash = hex::encode([0x11u8; 32]);
    let src = "public theorem use_trans : True := trivial\n";
    let stub_txt = "axiom use_trans : True\n";
    let stub_hex = hex::encode(sha256(stub_txt.as_bytes()));

    // `cid_a` is a transitive dependency present in `req.dep_stubs` (transitive closure),
    // but OMITTED from the tx's declared `deps_lock` (which only locks `cid_b`).
    let cid_a = [0xA1; 32];
    let cid_b = [0xB2; 32];
    let cid_unknown = [0xFF; 32];
    let dep_stubs = vec![
        DepStubInput {
            module_name: "Demo.DepA".into(),
            tx_cid: cid_a,
            active_cid: cid_a,
            stub_lean_utf8: "axiom dep_a : True\n".into(),
            transitive_axioms: vec![],
        },
        DepStubInput {
            module_name: "Demo.DepB".into(),
            tx_cid: cid_b,
            active_cid: cid_b,
            stub_lean_utf8: "axiom dep_b : True\n".into(),
            transitive_axioms: vec![],
        },
    ];

    let tx = make_proof_submit_tx(
        "Demo.UseTrans",
        BTreeMap::from([("Demo.DepB".into(), cid_b)]),
        None,
        src,
    );
    let tx_cid = tx.tx_cid();
    let req = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx,
        src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(dep_stubs.clone(), None);

    let make_dep_resp = |used: &[Hash32], hb: u64| {
        let used_hex: Vec<String> = used.iter().map(hex::encode).collect();
        json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": hb,
                "exported_decls": [{ "name": "use_trans", "kind": 1, "pe_type_hash": zero_hash }],
                "transitive_axioms": [],
                "used_dep_cids": used_hex,
                "stub_sha256": stub_hex
            },
            "goal_match": 0,
            "matched_decl": null,
            "stub_text": stub_txt
        })
        .to_string()
    };

    // 1. Transitive `cid_a` in `dep_stubs` but absent from `deps_lock` -> deterministic billed REJECT(4)
    let resp_undeclared = make_dep_resp(&[cid_a, cid_b], 901);
    let res_undeclared = parse_and_harden_response(
        &req,
        tx_cid,
        TAG_TX_PROOF_SUBMIT,
        "mathlib-v4.36.0",
        &resp_undeclared,
    )
    .expect("transitive used_dep absent from deps_lock must downgrade cleanly to REJECT(4)");
    assert_eq!(
        res_undeclared.outcome.verdict_kind,
        CommitteeOutcome::VERDICT_REJECT
    );
    assert_eq!(
        res_undeclared.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );
    assert_eq!(res_undeclared.heartbeats_raw, 901);
    assert!(res_undeclared.stub_lean_raw.is_none());
    assert!(res_undeclared.outcome.stub_cid.is_none());
    assert!(res_undeclared.outcome.used_dep_cids.is_empty());
    assert!(res_undeclared.outcome.validate_invariants().is_ok());
    assert_eq!(
        res_undeclared.outcome.verdict_hash,
        res_undeclared
            .outcome
            .calc_verdict_hash(Network::Devnet, &[0x44; 32], "mathlib-v4.36.0")
    );

    // 2. Declared `cid_b` only -> PASS with `used_dep_cids == [cid_b]`
    let resp_declared = make_dep_resp(&[cid_b], 902);
    let res_declared = parse_and_harden_response(
        &req,
        tx_cid,
        TAG_TX_PROOF_SUBMIT,
        "mathlib-v4.36.0",
        &resp_declared,
    )
    .unwrap();
    assert_eq!(
        res_declared.outcome.verdict_kind,
        CommitteeOutcome::VERDICT_PASS
    );
    assert_eq!(res_declared.outcome.used_dep_cids, vec![cid_b]);

    // 3. Unknown CID not even in `req.dep_stubs` -> MUST remain Priority-0 InternalExporterError
    let resp_unknown = make_dep_resp(&[cid_unknown], 903);
    assert!(matches!(
        parse_and_harden_response(
            &req,
            tx_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &resp_unknown,
        ),
        Err(VerifierInfraError::InternalExporterError(_))
    ));

    // 4. Also enforced on 0x03 ProofPatch (matches `compile_tx.rs:261-268` across all compile tx types)
    let root_target = [0xCC; 32];
    let tx_0x03 = sign_test_tx(TxPayloadHead::ProofPatch {
        target_tx_cid: root_target,
        foundation: "mathlib-v4.36.0".into(),
        compute_units: 1,
        priority_tip_lemma: 0,
        deps_lock: BTreeMap::from([("Demo.DepB".into(), cid_b)]),
        content_manifest: vec![ContentBlobRef {
            role: 6,
            cid: sha256(src.as_bytes()),
            raw_bytes: src.len() as u32,
            chunk_root: sha256(src.as_bytes()),
        }],
    });
    let tx_0x03_cid = tx_0x03.tx_cid();
    let req_0x03 = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x03,
        src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(dep_stubs, None)
    .with_patch_context(root_target, "axiom use_trans : True\n".into());
    let resp_0x03_undeclared = make_dep_resp(&[cid_a], 904);
    let res_0x03 = parse_and_harden_response(
        &req_0x03,
        tx_0x03_cid,
        TAG_TX_PROOF_PATCH,
        "mathlib-v4.36.0",
        &resp_0x03_undeclared,
    )
    .expect("0x03 undeclared transitive dep must downgrade cleanly to REJECT(4)");
    assert_eq!(res_0x03.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
    assert_eq!(
        res_0x03.outcome.reject_kind,
        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
    );
    assert_eq!(res_0x03.heartbeats_raw, 904);
}

#[test]
fn r3d03_goal_dep_stubs_serialized_into_goal_deps_json() {
    let params = ProtocolParams::devnet_v1();
    let cfg = HarnessIpcConfig::new(HarnessBackend::Sandbox, PathBuf::from("."));

    let tx_dep_root = [0x11; 32];
    let tx_dep_active = [0x12; 32];
    let goal_dep_root = [0x21; 32];
    let goal_dep_active = [0x22; 32];

    let tx_dep = DepStubInput {
        module_name: "Demo.TxDep".into(),
        tx_cid: tx_dep_root,
        active_cid: tx_dep_active,
        stub_lean_utf8: "axiom tx_dep : True\n".into(),
        transitive_axioms: vec!["propext".into()],
    };
    let goal_dep = DepStubInput {
        module_name: "Demo.GoalDep".into(),
        tx_cid: goal_dep_root,
        active_cid: goal_dep_active,
        stub_lean_utf8: "axiom goal_dep_pred : Prop\n".into(),
        transitive_axioms: vec!["Classical.choice".into()],
    };
    let expected_goal_deps_json = json!([{
        "mod_name": "Demo.GoalDep",
        "tx_cid": hex::encode(goal_dep_root),
        "active_cid": hex::encode(goal_dep_active),
        "stub_lean": "axiom goal_dep_pred : Prop\n",
        "transitive_axioms": ["Classical.choice"],
    }]);

    // 1. 0x01 ProofSubmit (`goal_close`) with `with_goal_deps(...)` serializes `"goal_deps"`
    let gc_src = "public theorem solve_g : True := trivial\n";
    let tx_0x01_gc = make_proof_submit_tx(
        "Demo.SolveGoal",
        BTreeMap::from([("Demo.TxDep".into(), tx_dep_root)]),
        Some(GoalCloseSpec {
            goal_id: "g-99".into(),
            reopen_epoch: 0,
            target_decl: "solve_g".into(),
            commit_salt_opt: None,
        }),
        gc_src,
    );
    let req_0x01 = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x01_gc.clone(),
        gc_src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(
        vec![tx_dep.clone()],
        Some("import Demo.GoalDep\ndef GoalStatement : Prop := goal_dep_pred\n".into()),
    )
    .with_goal_deps(vec![goal_dep.clone()]);

    let PreSpawnDecision::Ready { payload: p1, .. } =
        prepare_verify_tx(&cfg, &req_0x01).expect("0x01 goal_close with goal_deps ready")
    else {
        panic!("expected Ready for valid 0x01 goal_close with goal_deps");
    };
    assert_eq!(p1["action_tag"], TAG_TX_PROOF_SUBMIT);
    assert_eq!(p1["goal_deps"], expected_goal_deps_json);
    assert_eq!(p1["deps"][0]["mod_name"], "Demo.TxDep");

    // 1b. 0x01 without `goal_dep_stubs` omits `"goal_deps"` for backwards compatibility
    let req_0x01_no_gd = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x01_gc.clone(),
        gc_src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(
        vec![tx_dep.clone()],
        Some("def GoalStatement : Prop := True\n".into()),
    );
    let PreSpawnDecision::Ready {
        payload: p1_empty, ..
    } = prepare_verify_tx(&cfg, &req_0x01_no_gd).unwrap()
    else {
        panic!("expected Ready for 0x01 without goal_deps");
    };
    assert!(p1_empty.get("goal_deps").is_none());

    // 2. 0x22 GOAL_DECOMPOSE with `with_goal_deps(...)` serializes `"goal_deps"`
    let bridge_src = "public theorem bridge : True := trivial\n";
    let sg0 = "def GoalStatement : Prop := True -- 0\n";
    let sg1 = "def GoalStatement : Prop := True -- 1\n";
    let tx_0x22 = sign_test_tx(TxPayloadHead::GoalDecompose {
        parent_goal_id: "g-parent".into(),
        foundation: "mathlib-v4.36.0".into(),
        bridge_weight_bps: 1_000,
        subgoals: vec![
            SubgoalHeadSpec {
                goal_id: "sg-0".into(),
                weight_bps: 500,
            },
            SubgoalHeadSpec {
                goal_id: "sg-1".into(),
                weight_bps: 500,
            },
        ],
        sincerity_deposit_lemma: 1_000,
        compute_units: 2,
        priority_tip_lemma: 0,
        deps_lock: BTreeMap::from([("Demo.TxDep".into(), tx_dep_root)]),
        content_manifest: vec![
            ContentBlobRef {
                role: 3,
                cid: sha256(bridge_src.as_bytes()),
                raw_bytes: bridge_src.len() as u32,
                chunk_root: sha256(bridge_src.as_bytes()),
            },
            ContentBlobRef {
                role: 4,
                cid: sha256(sg0.as_bytes()),
                raw_bytes: sg0.len() as u32,
                chunk_root: sha256(sg0.as_bytes()),
            },
            ContentBlobRef {
                role: 4,
                cid: sha256(sg1.as_bytes()),
                raw_bytes: sg1.len() as u32,
                chunk_root: sha256(sg1.as_bytes()),
            },
        ],
    });
    let req_0x22 = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x22.clone(),
        bridge_src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(vec![tx_dep], None)
    .with_decompose_context(
        Some("import Demo.GoalDep\ndef GoalStatement : Prop := goal_dep_pred\n".into()),
        vec![sg0.into(), sg1.into()],
    )
    .with_goal_deps(vec![goal_dep.clone()]);

    let PreSpawnDecision::Ready { payload: p22, .. } =
        prepare_verify_tx(&cfg, &req_0x22).expect("0x22 GOAL_DECOMPOSE with goal_deps ready")
    else {
        panic!("expected Ready for valid 0x22 with goal_deps");
    };
    assert_eq!(p22["action_tag"], TAG_TX_GOAL_DECOMPOSE);
    assert_eq!(p22["goal_deps"], expected_goal_deps_json);

    // 2b. 0x22 without `goal_dep_stubs` omits `"goal_deps"`
    let req_0x22_no_gd = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x22.clone(),
        bridge_src.into(),
        [0x09; 32],
        &params,
    )
    .with_decompose_context(
        Some("def GoalStatement : Prop := True\n".into()),
        vec![sg0.into(), sg1.into()],
    );
    let PreSpawnDecision::Ready {
        payload: p22_empty, ..
    } = prepare_verify_tx(&cfg, &req_0x22_no_gd).unwrap()
    else {
        panic!("expected Ready for 0x22 without goal_deps");
    };
    assert!(p22_empty.get("goal_deps").is_none());

    // 3. Invalid `goal_dep` module_name on both 0x01 and 0x22 -> pre-spawn paid REJECT(4)
    let bad_goal_dep = DepStubInput {
        module_name: "../evil".into(),
        tx_cid: goal_dep_root,
        active_cid: goal_dep_active,
        stub_lean_utf8: "axiom bad : True\n".into(),
        transitive_axioms: vec![],
    };
    let req_0x01_bad_gd = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x01_gc,
        gc_src.into(),
        [0x09; 32],
        &params,
    )
    .with_context(vec![], Some("def GoalStatement : Prop := True\n".into()))
    .with_goal_deps(vec![bad_goal_dep.clone()]);
    match prepare_verify_tx(&cfg, &req_0x01_bad_gd).unwrap() {
        PreSpawnDecision::DeterministicReject(res) => {
            assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
            assert_eq!(
                res.outcome.reject_kind,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
            );
            assert_eq!(res.heartbeats_raw, 0);
        }
        PreSpawnDecision::Ready { .. } => {
            panic!("expected pre-spawn REJECT(4) for invalid goal_dep module_name on 0x01");
        }
    }

    let req_0x22_bad_gd = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x22,
        bridge_src.into(),
        [0x09; 32],
        &params,
    )
    .with_decompose_context(
        Some("def GoalStatement : Prop := True\n".into()),
        vec![sg0.into(), sg1.into()],
    )
    .with_goal_deps(vec![bad_goal_dep]);
    match prepare_verify_tx(&cfg, &req_0x22_bad_gd).unwrap() {
        PreSpawnDecision::DeterministicReject(res) => {
            assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
            assert_eq!(
                res.outcome.reject_kind,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
            );
            assert_eq!(res.heartbeats_raw, 0);
        }
        PreSpawnDecision::Ready { .. } => {
            panic!("expected pre-spawn REJECT(4) for invalid goal_dep module_name on 0x22");
        }
    }

    // 4. Non-{0x01, 0x22} tx (`0x03 PROOF_PATCH`) with `goal_dep_stubs` attached does NOT emit `"goal_deps"`
    let root_target = [0xCC; 32];
    let tx_0x03 = sign_test_tx(TxPayloadHead::ProofPatch {
        target_tx_cid: root_target,
        foundation: "mathlib-v4.36.0".into(),
        compute_units: 1,
        priority_tip_lemma: 0,
        deps_lock: BTreeMap::new(),
        content_manifest: vec![ContentBlobRef {
            role: 6,
            cid: sha256(gc_src.as_bytes()),
            raw_bytes: gc_src.len() as u32,
            chunk_root: sha256(gc_src.as_bytes()),
        }],
    });
    let req_0x03 = VerifyRequest::from_tx(
        Network::Devnet,
        [0x44; 32],
        tx_0x03,
        gc_src.into(),
        [0x09; 32],
        &params,
    )
    .with_patch_context(root_target, "axiom solve_g : True\n".into())
    .with_goal_deps(vec![goal_dep]);
    let PreSpawnDecision::Ready { payload: p3, .. } =
        prepare_verify_tx(&cfg, &req_0x03).unwrap()
    else {
        panic!("expected Ready for 0x03");
    };
    assert!(p3.get("goal_deps").is_none());
}
