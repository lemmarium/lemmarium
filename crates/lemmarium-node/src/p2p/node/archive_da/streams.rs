//! Inbound Archive DA wire stream handlers (`0x70`, `0x72`, `0x76`, `0x77`, `0x78`).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use iroh::endpoint::SendStream;
use lemmarium_crypto::NodeId;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{BlockHistoryView, verify_proof_challenge_for_pool};
use lemmarium_protocol::types::{
    ArchiveAuditProof, DaPushSource, DaReceipt, SourceResponse, StreamStatus, TAG_DA_RECEIPT,
    TAG_SOURCE_RESPONSE, TAG_TX_RECORD_RESPONSE, TxPayloadHead, WantSource, WantTxRecord,
};

use crate::archive::{
    ArchiveDaStore, ArchiveError, DaPushOutcome, SourceLookupOutcome, SourceLookupPlan,
};
use crate::p2p::wire::{write_status, write_status_and_frame, write_status_and_frame_timeout};

use super::super::committee_disputes::verify_tx_header_signature_only;
use super::super::wire_server::is_on_chain_roster_peer;
use super::super::NodeInner;
use super::ingest_audit::{
    broadcast_da_receipt_to_witnesses, encode_tx_record_response_off_mutex,
    snapshot_tx_records_for_0x70, verify_and_store_archive_audit, verify_and_store_da_receipt,
};
use super::{
    MAX_SOURCE_UPLOAD_PER_ROSTER_PEER, MAX_SOURCE_UPLOAD_PER_UNBONDED_PEER,
    MAX_TX_REC_UPLOAD_PER_ROSTER_PEER, MAX_TX_REC_UPLOAD_PER_UNBONDED_PEER,
    acquire_peer_upload_slot,
};

// ---------------------------------------------------------------------------
// Inbound Wire Stream Handlers (`0x70`, `0x72`, `0x76`, `0x77`, `0x78`)
// ---------------------------------------------------------------------------

pub(in crate::p2p::node) async fn handle_want_tx_record_0x70(
    node: &NodeInner,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(req) = WantTxRecord::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    // R2A-08 + R2D-05: Isolate Roster vs unbonded `0x70` upload semaphores & per-peer caps!
    let is_roster = is_on_chain_roster_peer(node, &peer_node_id);
    let tier_sem = if is_roster {
        node.tx_rec_upload_roster_sem.clone()
    } else {
        node.tx_rec_upload_unbonded_sem.clone()
    };
    let Ok(_tier_permit) = tier_sem.try_acquire_owned() else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };
    let per_peer_cap = if is_roster {
        MAX_TX_REC_UPLOAD_PER_ROSTER_PEER
    } else {
        MAX_TX_REC_UPLOAD_PER_UNBONDED_PEER
    };
    let Some(_peer_guard) =
        acquire_peer_upload_slot(&node.active_tx_rec_upload_peers, peer_node_id, per_peer_cap)
    else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };

    // R2D-05: Fetch raw SQLite `record_cbor` / in-memory `TxExecutionRecord` under brief lock,
    // then drop `node.core` BEFORE CBOR encoding on a blocking worker!
    let fetched = snapshot_tx_records_for_0x70(node, &req);
    let Ok(payload_cbor) =
        tokio::task::spawn_blocking(move || encode_tx_record_response_off_mutex(fetched)).await
    else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };
    let _ = write_status_and_frame_timeout(
        &mut send,
        TAG_TX_RECORD_RESPONSE,
        payload_cbor,
        Duration::from_secs(25),
    )
    .await;
    let _ = send.finish();
}

pub(in crate::p2p::node) async fn handle_want_source_0x72(
    node: &NodeInner,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(req) = WantSource::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    // R2A-08 + R2D-05: Isolate Roster vs unbonded `0x72` upload semaphores & per-peer caps!
    let is_roster = is_on_chain_roster_peer(node, &peer_node_id);
    let tier_sem = if is_roster {
        node.source_upload_roster_sem.clone()
    } else {
        node.source_upload_unbonded_sem.clone()
    };
    let Ok(_tier_permit) = tier_sem.try_acquire_owned() else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };
    let per_peer_cap = if is_roster {
        MAX_SOURCE_UPLOAD_PER_ROSTER_PEER
    } else {
        MAX_SOURCE_UPLOAD_PER_UNBONDED_PEER
    };
    let Some(_peer_guard) =
        acquire_peer_upload_slot(&node.active_source_upload_peers, peer_node_id, per_peer_cap)
    else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };

    // R2D-05: Snapshot immutable sector/blob read plan under brief lock, drop `node.core`, and
    // run Sloth-256 decryption + SHA-256/Merkle verify + Zstd recompression inside `spawn_blocking`!
    let plan_res = {
        let core = node.core.lock().unwrap();
        let known = core
            .store
            .has_archivable_item(&req.tx_cid, req.blob_index)
            .unwrap_or(false);
        core.archive
            .prepare_source_lookup_plan(&req.tx_cid, req.blob_index, known)
    };
    let tx_cid = req.tx_cid;
    let blob_index = req.blob_index;
    match plan_res {
        Ok(SourceLookupPlan::NotFound) => {
            let _ = write_status(&mut send, StreamStatus::NotFound).await;
        }
        Ok(SourceLookupPlan::Evicted) => {
            let resp = SourceResponse {
                tx_cid,
                blob_index,
                blob_zstd: None,
            };
            let _ = write_status_and_frame_timeout(
                &mut send,
                TAG_SOURCE_RESPONSE,
                resp.encode_canonical(),
                Duration::from_secs(15),
            )
            .await;
        }
        Ok(plan @ SourceLookupPlan::Read(_)) => {
            let outcome = tokio::task::spawn_blocking(move || {
                ArchiveDaStore::execute_source_lookup_plan(tx_cid, blob_index, plan)
                    .map(|out| match out {
                        SourceLookupOutcome::Hit(resp) | SourceLookupOutcome::Evicted(resp) => {
                            Some(resp.encode_canonical())
                        }
                        SourceLookupOutcome::NotFound => None,
                    })
            })
            .await;
            match outcome {
                Ok(Ok(Some(encoded))) => {
                    let _ = write_status_and_frame_timeout(
                        &mut send,
                        TAG_SOURCE_RESPONSE,
                        encoded,
                        Duration::from_secs(15),
                    )
                    .await;
                }
                Ok(Ok(None)) => {
                    let _ = write_status(&mut send, StreamStatus::NotFound).await;
                }
                Ok(Err(_)) => {
                    let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                }
                Err(_) => {
                    let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
                }
            }
        }
        Err(_) => {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        }
    }
    let _ = send.finish();
}

pub(in crate::p2p::node) async fn handle_archive_audit_proof_0x76(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(proof) = ArchiveAuditProof::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    let accepted = verify_and_store_archive_audit(node, proof);
    let _ = write_status(
        &mut send,
        if accepted {
            StreamStatus::Ok
        } else {
            StreamStatus::InvalidMsg
        },
    )
    .await;
    let _ = send.finish();
}

pub(in crate::p2p::node) async fn handle_da_push_0x77(
    node: Arc<NodeInner>,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(push) = DaPushSource::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    node.metrics
        .da_pushes_received
        .fetch_add(1, Ordering::Relaxed);
    if verify_tx_header_signature_only(&node, &push.tx_header).is_err() {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    }
    let tx_cid = push.tx_header.tx_cid();
    let is_challenge = matches!(
        push.tx_header.payload_head,
        TxPayloadHead::ProofChallenge { .. }
    );

    // P3D-13: For `0x02 PROOF_CHALLENGE`, strictly validate `block_ref` inclusion window,
    // `chain_context_hash`, target stub existence, challenger bond balance, and role=5 manifest
    // bounds BEFORE decompressing blobs, inserting into `challenge_pool`, or signing `0x78`!
    let checked_challenge_height = if is_challenge {
        let (latest_h, valid) = {
            let core = node.core.lock().unwrap();
            let latest_h = core.store.latest_height();
            let h_next = latest_h + 1;
            let params_h = core.store.params_at(h_next);
            let win = params_h.tx_inclusion_window_blocks;
            let expected_ctx = core.store.active_chain_hash(h_next);
            let valid = push.tx_header.block_ref >= latest_h.saturating_sub(win)
                && push.tx_header.block_ref <= latest_h
                && push.tx_header.chain_context_hash == expected_ctx
                && verify_proof_challenge_for_pool(
                    &core.store,
                    &core.store,
                    &push.tx_header,
                    h_next,
                )
                .is_ok();
            (latest_h, valid)
        };
        if !valid {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
            return;
        }
        Some(latest_h)
    } else {
        None
    };

    // P3D-12: Run CPU-heavy Zstd decompression, SHA-256, and `chunk_root` Merkle hashing
    // strictly OUTSIDE the global `node.core` Mutex!
    let Ok(decoded) = ArchiveDaStore::validate_da_push_blobs(&push) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };

    let outcome = {
        let mut core = node.core.lock().unwrap();
        let latest_h = core.store.latest_height();
        let h_next = latest_h + 1;
        let ctx = core.store.active_chain_hash(h_next);
        let params_h = core.store.params_at(h_next);
        let win = params_h.tx_inclusion_window_blocks;
        core.archive.set_chain_tip_params(latest_h, win);
        let challenge_still_valid = if let Some(prev_h) = checked_challenge_height
            && prev_h != latest_h
        {
            push.tx_header.block_ref >= latest_h.saturating_sub(win)
                && push.tx_header.block_ref <= latest_h
                && push.tx_header.chain_context_hash == ctx
                && verify_proof_challenge_for_pool(
                    &core.store,
                    &core.store,
                    &push.tx_header,
                    h_next,
                )
                .is_ok()
        } else {
            true
        };
        if !challenge_still_valid {
            Err(ArchiveError::IntegrityMismatch(
                "0x02 challenge invalidated at new tip",
            ))
        } else {
            core.archive.ingest_prevalidated_da_push(
                &push.tx_header,
                decoded,
                node.network,
                &ctx,
                node.node_id,
                &node.auth_keypair,
                Instant::now(),
            )
        }
    };
    match outcome {
        Ok(DaPushOutcome::SignedReceipt(rcpt)) => {
            node.metrics
                .da_receipts_signed
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_status_and_frame(&mut send, TAG_DA_RECEIPT, rcpt.encode_canonical())
                .await;
            let _ = send.finish();
            if !is_challenge {
                let _ = verify_and_store_da_receipt(&node, rcpt.clone());
                broadcast_da_receipt_to_witnesses(node, rcpt).await;
            }
        }
        Ok(DaPushOutcome::ChallengeAckOnly) | Ok(DaPushOutcome::CachedHotOnly) => {
            // Non-archive witness replies single byte `0x00` and NEVER forges `0x78` (`SPEC-03 §2.1 #2`).
            let _ = write_status(&mut send, StreamStatus::Ok).await;
            let _ = send.finish();
        }
        Ok(DaPushOutcome::StagedWaitingConfirm) => {
            // Out-of-order `0x77` arrived before `0x80`: wait up to `2 s` for `0x80` (`SPEC-03 §2.1 #3`),
            // replying strictly ONCE on this stream!
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut maybe_rcpt: Option<DaReceipt> = None;
            loop {
                let existing = {
                    let mut core = node.core.lock().unwrap();
                    core.local_promoted_receipts.remove(&tx_cid)
                };
                if let Some(r) = existing {
                    maybe_rcpt = Some(r);
                    break;
                }
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                let notified = node.confirm_notify.notified();
                if tokio::time::timeout(rem, notified).await.is_err() {
                    break;
                }
            }
            if let Some(rcpt) = maybe_rcpt {
                let _ = write_status_and_frame(&mut send, TAG_DA_RECEIPT, rcpt.encode_canonical())
                    .await;
            } else {
                // Single `0x01 NOT_FOUND` reply on timeout; staged blobs remain in bounded 32 MiB LRU
                // and will auto-promote + push `0x78` when `0x80` arrives later!
                let _ = write_status(&mut send, StreamStatus::NotFound).await;
            }
            let _ = send.finish();
        }
        Err(ArchiveError::ChallengePoolFull) => {
            let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
            let _ = send.finish();
        }
        Err(_) => {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
        }
    }
}

pub(in crate::p2p::node) async fn handle_da_receipt_0x78(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(rcpt) = DaReceipt::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    let ok = verify_and_store_da_receipt(node, rcpt);
    let _ = write_status(
        &mut send,
        if ok {
            StreamStatus::Ok
        } else {
            StreamStatus::InvalidMsg
        },
    )
    .await;
    let _ = send.finish();
}
