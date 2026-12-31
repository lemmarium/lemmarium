use std::collections::BTreeMap;
use std::time::Instant;

use lemmarium_crypto::{AuthSig, SIG_ALG_ED25519};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::state_view::StateTreeId;
use lemmarium_protocol::types::{
    CommitteeOutcome, CommitteeOutcomeCert, Network, TxEnvelope, TxExecutionRecord, TxHeader,
    TxPayloadHead,
};

use crate::archive::encode_wire_zstd;
use crate::p2p::node::RpcTrackedTx;

use super::blocks_bundles::{estimate_state_deltas_json_bytes, estimate_tx_record_json_bytes};
use super::state_queries::lookup_uncommitted_tx_info;

fn dummy_tx_header(seq: u64) -> TxHeader {
    TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: [1u8; 32],
        sender: [2u8; 32],
        sender_pubkey_opt: None,
        seq_num: seq,
        block_ref: 0,
        payload_head: TxPayloadHead::DevnetAirdrop { recipient: [3u8; 32] },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: vec![0u8; 64],
        },
    }
}

#[test]
fn r2c_08_estimator_counts_decompressed_zstd_and_hex_expansion() {
    let stub_plain = "theorem foo : True := trivial\n".repeat(2_000); // 60,000 B raw
    let goal_plain = "def GoalStmt : Prop := True\n".repeat(4_000); // 112,000 B raw
    let stub_z = encode_wire_zstd(stub_plain.as_bytes()).unwrap();
    let goal_z = encode_wire_zstd(goal_plain.as_bytes()).unwrap();
    assert!(
        stub_z.len() < 512 && goal_z.len() < 512,
        "test payloads should be highly compressed"
    );

    let hdr = dummy_tx_header(1);
    let rec = TxExecutionRecord {
        tx_header: hdr.clone(),
        outcome_cert: CommitteeOutcomeCert {
            attempt: 0,
            outcome: CommitteeOutcome {
                tx_cid: hdr.tx_cid(),
                block_ref: 0,
                verdict_kind: CommitteeOutcome::VERDICT_PASS,
                reject_kind: 0,
                verdict_hash: [4u8; 32],
                stub_cid: Some([5u8; 32]),
                goal_match: 0,
                matched_decl: None,
                used_dep_cids: Vec::new(),
                transitive_axioms: Vec::new(),
                exported_decls: Vec::new(),
            },
            attestations: Vec::new(),
        },
        stub_lean_zstd: Some(stub_z),
        goal_statements_zstd: vec![goal_z],
    };

    let raw_cbor_len = rec.encode_canonical().len();
    let est_json_len = estimate_tx_record_json_bytes(&rec);
    assert!(raw_cbor_len < 4_096);
    assert!(
        est_json_len >= stub_plain.len() + goal_plain.len(),
        "estimator ({est_json_len}) MUST reflect decompressed UTF-8 sizes, not compressed CBOR ({raw_cbor_len})"
    );

    let deltas = [(StateTreeId::Stubs, vec![0x11; 33], Some(vec![0xAB; 10_000]))];
    let delta_est = estimate_state_deltas_json_bytes(&deltas);
    assert!(
        delta_est >= 20_066,
        "state delta estimator ({delta_est}) MUST reflect 2x hex expansion"
    );
}

#[test]
fn r2c_11_superseded_and_expired_override_stale_committee_escalation() {
    let hdr_sup = dummy_tx_header(10);
    let cid_sup = hdr_sup.tx_cid();
    let hdr_exp = dummy_tx_header(11);
    let cid_exp = hdr_exp.tx_cid();
    let hdr_act = dummy_tx_header(12);
    let cid_act = hdr_act.tx_cid();

    let mut rpc_tracked = BTreeMap::new();
    rpc_tracked.insert(
        cid_sup,
        RpcTrackedTx {
            sender: hdr_sup.sender,
            seq_num: hdr_sup.seq_num,
            expires_at_block: 100,
            in_flight_compile: false,
            status: "SUPERSEDED".to_string(),
            stderr_preview: None,
        },
    );
    rpc_tracked.insert(
        cid_exp,
        RpcTrackedTx {
            sender: hdr_exp.sender,
            seq_num: hdr_exp.seq_num,
            expires_at_block: 1,
            in_flight_compile: false,
            status: "EXPIRED".to_string(),
            stderr_preview: None,
        },
    );

    let mut escalations = BTreeMap::new();
    for (cid, hdr) in [(cid_sup, hdr_sup), (cid_exp, hdr_exp), (cid_act, hdr_act)] {
        escalations.insert(
            cid,
            (
                TxEnvelope {
                    header: hdr,
                    blobs: Vec::new(),
                },
                0u8,
                Instant::now(),
            ),
        );
    }

    let empty_rec = BTreeMap::new();
    let empty_cert = BTreeMap::new();
    let empty_stderr = crate::p2p::node::CommitteeStderrCache::default();

    let sup_info = lookup_uncommitted_tx_info(
        &cid_sup,
        &rpc_tracked,
        &empty_stderr,
        &empty_rec,
        &empty_cert,
        &escalations,
        &[],
        &[],
    )
    .expect("superseded tx must resolve");
    assert_eq!(sup_info.status, "SUPERSEDED");

    let exp_info = lookup_uncommitted_tx_info(
        &cid_exp,
        &rpc_tracked,
        &empty_stderr,
        &empty_rec,
        &empty_cert,
        &escalations,
        &[],
        &[],
    )
    .expect("expired tx must resolve");
    assert_eq!(exp_info.status, "EXPIRED");

    let act_info = lookup_uncommitted_tx_info(
        &cid_act,
        &rpc_tracked,
        &empty_stderr,
        &empty_rec,
        &empty_cert,
        &escalations,
        &[],
        &[],
    )
    .expect("active escalation tx must resolve");
    assert_eq!(act_info.status, "IN_COMMITTEE");
}

#[test]
fn non_ingress_committee_stderr_cache_serves_sanitized_preview_and_evicts_fifo() {
    use crate::p2p::node::{CommitteeStderrCache, MAX_COMMITTEE_STDERR_PREVIEWS};

    let mut cache = CommitteeStderrCache::default();
    let hdr = dummy_tx_header(99);
    let tx_cid = hdr.tx_cid();
    let raw_err = "\x1b[31merror\x1b[0m: /home/secret/work/LanBadType.lean:3:33: type mismatch";
    let sanitized = cache
        .record(tx_cid, raw_err)
        .expect("non-empty error should be cached");
    assert!(!sanitized.contains('\x1b'));
    assert!(!sanitized.contains("/home/secret/"));
    assert!(sanitized.contains("type mismatch"));

    // Non-ingress committee node has empty `rpc_tracked`, yet `lookup_uncommitted_tx_info`
    // serves the sanitized preview from `committee_stderr_previews`.
    let mut pending_records = BTreeMap::new();
    pending_records.insert(
        tx_cid,
        TxExecutionRecord {
            tx_header: hdr,
            outcome_cert: CommitteeOutcomeCert {
                attempt: 0,
                outcome: CommitteeOutcome {
                    tx_cid,
                    block_ref: 0,
                    verdict_kind: CommitteeOutcome::VERDICT_REJECT,
                    reject_kind: 2,
                    verdict_hash: [9u8; 32],
                    stub_cid: None,
                    goal_match: 0,
                    matched_decl: None,
                    used_dep_cids: Vec::new(),
                    transitive_axioms: Vec::new(),
                    exported_decls: Vec::new(),
                },
                attestations: Vec::new(),
            },
            stub_lean_zstd: None,
            goal_statements_zstd: Vec::new(),
        },
    );
    let info = lookup_uncommitted_tx_info(
        &tx_cid,
        &BTreeMap::new(),
        &cache,
        &pending_records,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[],
        &[],
    )
    .expect("rejected uncommitted record must resolve");
    assert_eq!(info.status, "REJECTED_UNINCLUDED");
    assert_eq!(info.stderr_preview.as_deref(), Some(sanitized.as_str()));

    // Verify strict FIFO eviction at `MAX_COMMITTEE_STDERR_PREVIEWS` (256).
    let mut fifo = CommitteeStderrCache::default();
    let total = MAX_COMMITTEE_STDERR_PREVIEWS + 44;
    for i in 0..total {
        let mut cid = [0u8; 32];
        cid[..8].copy_from_slice(&(i as u64).to_be_bytes());
        fifo.record(cid, &format!("err #{i}"));
    }
    for i in 0..44 {
        let mut cid = [0u8; 32];
        cid[..8].copy_from_slice(&(i as u64).to_be_bytes());
        assert!(fifo.get(&cid).is_none(), "oldest entry {i} must be evicted");
    }
    for i in 44..total {
        let mut cid = [0u8; 32];
        cid[..8].copy_from_slice(&(i as u64).to_be_bytes());
        assert_eq!(
            fifo.get(&cid).map(String::as_str),
            Some(format!("err #{i}").as_str())
        );
    }
}
