use std::collections::BTreeMap;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering};

use lemmarium_crypto::{AuthSig, SIG_ALG_ED25519, sha256};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::{
    CommitteeOutcome, CommitteeOutcomeCert, Network, TxExecutionRecord, TxHeader,
    TxPayloadHead, TxRecordResponse,
};

use super::ingest_audit::{
    FetchedTxRecord, FetchedTxRecordItem, encode_tx_record_response_off_mutex,
};
use super::{AtomicFlagGuard, acquire_peer_upload_slot};

fn dummy_tx_record(seq: u64) -> TxExecutionRecord {
    let tx_header = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: [0x11; 32],
        sender: [0x22; 32],
        sender_pubkey_opt: None,
        seq_num: seq,
        block_ref: 0,
        payload_head: TxPayloadHead::ProofSubmit {
            module_name: format!("U_1122334455667788.TestMod{seq}"),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            compute_units: 1,
            priority_tip_lemma: 0,
            tags: vec![],
            goal_close: None,
            content_manifest: vec![],
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        },
    };
    let tx_cid = tx_header.tx_cid();
    let outcome = CommitteeOutcome {
        tx_cid,
        block_ref: 0,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: 0,
        stub_cid: None,
        exported_decls: vec![],
        used_dep_cids: vec![],
        transitive_axioms: vec!["propext".into()],
        goal_match: 0,
        matched_decl: None,
        verdict_hash: sha256(b"vh"),
    };
    TxExecutionRecord {
        tx_header,
        outcome_cert: CommitteeOutcomeCert {
            attempt: 0,
            outcome,
            attestations: vec![],
        },
        stub_lean_zstd: None,
        goal_statements_zstd: vec![],
    }
}

#[test]
fn off_mutex_tx_record_response_cbor_matches_canonical_encoding() {
    let rec1 = dummy_tx_record(1);
    let rec2 = dummy_tx_record(2);
    let missing_cid = [0x99; 32];
    let missing_ch = Some([0x88; 32]);

    let expected = TxRecordResponse {
        records: vec![rec1.clone(), rec2.clone()],
        missing: vec![(missing_cid, missing_ch)],
        consumed_count: 3,
        has_more: false,
    };
    let expected_cbor = expected.encode_canonical();

    let fetched = vec![
        FetchedTxRecordItem {
            tx_cid: rec1.tx_header.tx_cid(),
            cert_hash_opt: None,
            record: FetchedTxRecord::InMem(Box::new(rec1)),
        },
        FetchedTxRecordItem {
            tx_cid: rec2.tx_header.tx_cid(),
            cert_hash_opt: Some(rec2.outcome_cert.cert_hash()),
            record: FetchedTxRecord::RawCbor(rec2.encode_canonical()),
        },
        FetchedTxRecordItem {
            tx_cid: missing_cid,
            cert_hash_opt: missing_ch,
            record: FetchedTxRecord::Missing,
        },
    ];
    let spliced_cbor = encode_tx_record_response_off_mutex(fetched);
    assert_eq!(
        spliced_cbor, expected_cbor,
        "spliced off-mutex 0x71 CBOR MUST be byte-for-byte identical to TxRecordResponse::encode_canonical()"
    );
    assert_eq!(
        TxRecordResponse::decode_canonical(&spliced_cbor).unwrap(),
        expected
    );
}

#[test]
fn peer_upload_guard_and_atomic_flag_guard_enforce_caps_and_cleanup() {
    let map = StdMutex::new(BTreeMap::new());
    let peer_a = [0xAA; 32];
    let peer_b = [0xBB; 32];

    let g1 = acquire_peer_upload_slot(&map, peer_a, 2).expect("slot 1");
    let g2 = acquire_peer_upload_slot(&map, peer_a, 2).expect("slot 2");
    assert!(
        acquire_peer_upload_slot(&map, peer_a, 2).is_none(),
        "3rd slot exceeds per-peer cap of 2"
    );
    let gb = acquire_peer_upload_slot(&map, peer_b, 1).expect("peer_b slot 1");
    assert!(acquire_peer_upload_slot(&map, peer_b, 1).is_none());

    drop(g1);
    let g3 = acquire_peer_upload_slot(&map, peer_a, 2).expect("slot freed on drop");
    drop(g2);
    drop(g3);
    drop(gb);
    assert!(
        map.lock().unwrap().is_empty(),
        "active peer upload map MUST remove entries when count drops to 0"
    );

    let flag = AtomicBool::new(true);
    {
        let _guard = AtomicFlagGuard(&flag);
        assert!(flag.load(Ordering::Acquire));
    }
    assert!(
        !flag.load(Ordering::Acquire),
        "AtomicFlagGuard MUST reset flag to false on drop"
    );
}

#[test]
fn push_0x77_receipt_read_accepts_receipt_and_clean_eof_but_rejects_wrong_tag_and_errors() {
    use lemmarium_protocol::types::{
        DaReceipt, FrameError, StreamStatus, TAG_BLOCK_PROPOSE, TAG_BLOCK_RESPONSE,
        TAG_DA_RECEIPT, WireFrame,
    };

    use crate::p2p::wire::WireIoError;

    use super::decode_0x77_receipt_read;

    let rcpt = DaReceipt {
        tx_cid: [0x11; 32],
        manifest_hash: [0x22; 32],
        archive_node_id: [0x33; 32],
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0x44; 64],
        },
    };
    let ok_frame = WireFrame {
        msg_tag: TAG_DA_RECEIPT,
        payload_cbor: rcpt.encode_canonical(),
    };
    assert_eq!(
        decode_0x77_receipt_read(Ok((ok_frame, rcpt.to_cbor()))).unwrap(),
        Some(rcpt)
    );

    // Single-byte `0x00` ack followed by clean stream FIN -> `Ok(None)`
    assert_eq!(
        decode_0x77_receipt_read(Err(WireIoError::StreamRead(
            "unexpected EOF while reading wire frame header".into(),
        )))
        .unwrap(),
        None
    );

    // Malicious peer replying with `0x61`/`0x75` header rejected BEFORE allocation MUST err!
    assert!(
        decode_0x77_receipt_read(Err(WireIoError::UnexpectedTag {
            expected: TAG_DA_RECEIPT,
            actual: TAG_BLOCK_PROPOSE,
        }))
        .is_err()
    );
    assert!(
        decode_0x77_receipt_read(Err(WireIoError::UnexpectedTag {
            expected: TAG_DA_RECEIPT,
            actual: TAG_BLOCK_RESPONSE,
        }))
        .is_err()
    );
    assert!(
        decode_0x77_receipt_read(Err(WireIoError::RejectedByHeader(
            StreamStatus::InvalidMsg,
        )))
        .is_err()
    );
    assert!(
        decode_0x77_receipt_read(Err(WireIoError::Frame(
            FrameError::ExceedsMaxFrameBytes {
                tag: TAG_DA_RECEIPT,
                len: 8 * 1024 * 1024,
                max: 16 * 1024,
            },
        )))
        .is_err()
    );
    assert!(
        decode_0x77_receipt_read(Err(WireIoError::StreamRead(
            "unexpected EOF before wire frame body complete".into(),
        )))
        .is_err()
    );
    assert!(decode_0x77_receipt_read(Err(WireIoError::Timeout)).is_err());
}

#[test]
fn i7_rejects_tampered_goal_statements_zstd_in_tx_execution_record() {
    use lemmarium_protocol::merkle::chunk_root;
    use lemmarium_protocol::types::{ContentBlobRef, SubgoalHeadSpec};

    use crate::archive::encode_wire_zstd;

    use super::ingest_audit::verify_tx_record_auxiliary_zstd;

    let stmt_a = b"def GoalI7 : Prop := True\n";
    let stmt_tampered = b"def GoalI7 : Prop := Fals\n"; // exact same length, different SHA-256!
    assert_eq!(stmt_a.len(), stmt_tampered.len());
    let z_a = encode_wire_zstd(stmt_a).unwrap();
    let z_tampered = encode_wire_zstd(stmt_tampered).unwrap();

    // 1. Valid 0x20 GoalCreate PASS record with matching goal_statements_zstd
    let mut gc_rec = dummy_tx_record(10);
    gc_rec.tx_header.payload_head = TxPayloadHead::GoalCreate {
        goal_id: "G_i7_node".into(),
        title: "I7 Node Goal".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        compute_units: 1,
        priority_tip_lemma: 0,
        initial_escrow_lemma: 1_000_000,
        content_manifest: vec![ContentBlobRef {
            role: 2,
            cid: sha256(stmt_a),
            raw_bytes: stmt_a.len() as u32,
            chunk_root: chunk_root(stmt_a).unwrap(),
        }],
    };
    gc_rec.outcome_cert.outcome.tx_cid = gc_rec.tx_header.tx_cid();
    gc_rec.goal_statements_zstd = vec![z_a.clone()];
    assert!(verify_tx_record_auxiliary_zstd(&gc_rec));

    // Tampered goal statement bytes (valid Zstd, same raw length, mismatched content_cid) -> REJECTED!
    let mut tampered = gc_rec.clone();
    tampered.goal_statements_zstd = vec![z_tampered.clone()];
    assert!(!verify_tx_record_auxiliary_zstd(&tampered));

    // Corrupt Zstd, missing blob, or extra blob -> REJECTED!
    let mut corrupt = gc_rec.clone();
    corrupt.goal_statements_zstd = vec![vec![0xDE, 0xAD, 0xBE, 0xEF]];
    assert!(!verify_tx_record_auxiliary_zstd(&corrupt));

    let mut missing = gc_rec.clone();
    missing.goal_statements_zstd.clear();
    assert!(!verify_tx_record_auxiliary_zstd(&missing));

    let mut extra = gc_rec.clone();
    extra.goal_statements_zstd.push(z_a.clone());
    assert!(!verify_tx_record_auxiliary_zstd(&extra));

    // 2. Valid 0x22 GoalDecompose PASS record with 2 subgoals
    let bridge = b"theorem bridge : True := trivial\n";
    let sub1 = b"def Sub1 : Prop := True\n";
    let sub2 = b"def Sub2 : Prop := True\n";
    let z_sub1 = encode_wire_zstd(sub1).unwrap();
    let z_sub2 = encode_wire_zstd(sub2).unwrap();

    let mut dec_rec = dummy_tx_record(11);
    dec_rec.tx_header.payload_head = TxPayloadHead::GoalDecompose {
        parent_goal_id: "G_i7_node".into(),
        foundation: "mathlib-v4.36.0".into(),
        bridge_weight_bps: 2_000,
        subgoals: vec![
            SubgoalHeadSpec {
                goal_id: "G_sub1".into(),
                weight_bps: 4_000,
            },
            SubgoalHeadSpec {
                goal_id: "G_sub2".into(),
                weight_bps: 4_000,
            },
        ],
        sincerity_deposit_lemma: 1_000_000,
        compute_units: 1,
        priority_tip_lemma: 0,
        deps_lock: BTreeMap::new(),
        content_manifest: vec![
            ContentBlobRef {
                role: 3,
                cid: sha256(bridge),
                raw_bytes: bridge.len() as u32,
                chunk_root: chunk_root(bridge).unwrap(),
            },
            ContentBlobRef {
                role: 4,
                cid: sha256(sub1),
                raw_bytes: sub1.len() as u32,
                chunk_root: chunk_root(sub1).unwrap(),
            },
            ContentBlobRef {
                role: 4,
                cid: sha256(sub2),
                raw_bytes: sub2.len() as u32,
                chunk_root: chunk_root(sub2).unwrap(),
            },
        ],
    };
    dec_rec.outcome_cert.outcome.tx_cid = dec_rec.tx_header.tx_cid();
    dec_rec.goal_statements_zstd = vec![z_sub1.clone(), z_sub2.clone()];
    assert!(verify_tx_record_auxiliary_zstd(&dec_rec));

    // Swapping subgoal statements breaks content_cid match -> REJECTED!
    let mut swapped = dec_rec.clone();
    swapped.goal_statements_zstd = vec![z_sub2, z_sub1.clone()];
    assert!(!verify_tx_record_auxiliary_zstd(&swapped));

    // Tampering subgoal[1] -> REJECTED!
    let mut bad_sub = dec_rec.clone();
    bad_sub.goal_statements_zstd = vec![z_sub1, z_tampered];
    assert!(!verify_tx_record_auxiliary_zstd(&bad_sub));

    // 3. Non-goal-creating tx (ProofSubmit) or REJECT carrying non-empty goal_statements_zstd -> REJECTED!
    let mut ps_rec = dummy_tx_record(12);
    ps_rec.goal_statements_zstd = vec![z_a.clone()];
    assert!(!verify_tx_record_auxiliary_zstd(&ps_rec));

    let mut rej_rec = gc_rec;
    rej_rec.outcome_cert.outcome.verdict_kind = CommitteeOutcome::VERDICT_REJECT;
    rej_rec.outcome_cert.outcome.reject_kind = CommitteeOutcome::REJECT_TYPE_ERROR;
    assert!(!verify_tx_record_auxiliary_zstd(&rej_rec));
    rej_rec.goal_statements_zstd.clear();
    assert!(verify_tx_record_auxiliary_zstd(&rej_rec));
}
