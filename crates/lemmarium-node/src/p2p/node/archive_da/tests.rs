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
