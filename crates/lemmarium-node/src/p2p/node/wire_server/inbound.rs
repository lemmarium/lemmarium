//! Inbound `/lemmarium/wire/1` protocol handler, authenticated stream loop, and frame dispatcher.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use iroh::{EndpointId, TransportAddr};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use lemmarium_crypto::NodeId;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::types::{
    BlockPropose, BlockShardPush, CommitteePropose, StreamStatus, TAG_ARCHIVE_AUDIT_PROOF,
    TAG_BLOCK_FINALIZED_ANNOUNCE, TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE, TAG_BLOCK_PROPOSE,
    TAG_BLOCK_RESPONSE, TAG_BLOCK_SHARD_PUSH, TAG_BLOCK_SHARD_SYNC, TAG_COMMITTEE_COMMIT,
    TAG_COMMITTEE_CONFIRM, TAG_COMMITTEE_PROPOSE, TAG_COMMITTEE_REJECT, TAG_COMMITTEE_REVEAL,
    TAG_DA_PUSH_SOURCE, TAG_DA_RECEIPT, TAG_DOUBLE_SIGN_REPORT, TAG_GENESIS_READY,
    TAG_LEDGER_TX_FORWARD, TAG_NODE_HEARTBEAT, TAG_NODE_LEAVE, TAG_PEER_HELLO, TAG_REVIEW_CERT,
    TAG_REVIEW_VOTE, TAG_SOURCE_RESPONSE, TAG_TX_RECORD_RESPONSE, TAG_WANT_BLOCK,
    TAG_WANT_PROPOSAL, TAG_WANT_SOURCE, TAG_WANT_TX_RECORD,
};
use tokio::sync::Semaphore;

use crate::p2p::direct_path::{DIRECT_PATH_REQUIRED_ERR_CODE, has_selected_direct_path};
use crate::p2p::handshake::perform_inbound_handshake_checked_budgeted;
use crate::p2p::wire::{WireIoError, read_frame_budgeted_checked, write_status};

use super::conn_pool::{admit_peer_connection, remove_peer_if_matching};
use super::{
    MAX_CONCURRENT_HANDSHAKES_PER_EP, MAX_UNBONDED_INBOUND_FRAME_BYTES,
    acquire_endpoint_handshake_slot, check_inbound_hard_ban, insert_known_endpoint_bounded,
    is_handshake_protocol_violation, is_known_roster_endpoint, is_node_revoked_local,
    is_on_chain_roster_peer, is_stream_read_protocol_violation, lookup_roster_pk, make_local_hello,
    maybe_upgrade_peer_byte_sem_for_roster, replay_wal_votes_to_peer,
};
use super::super::{NodeInner, archive_da, bft_driver, committee_disputes, s2d_sync};

#[derive(Clone)]
pub(in crate::p2p::node) struct LemmariumWireHandler {
    pub(in crate::p2p::node) node: Arc<NodeInner>,
}

impl std::fmt::Debug for LemmariumWireHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LemmariumWireHandler")
            .field("node_id", &hex::encode(&self.node.node_id[..4]))
            .finish()
    }
}

impl ProtocolHandler for LemmariumWireHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let node = self.node.clone();
        let remote_ep = conn.remote_id();
        // R3A-02: Enforce per-`EndpointId` concurrent handshake cap (`<= 2`) first!
        let Some(ep_handshake_guard) = acquire_endpoint_handshake_slot(
            &node.active_handshakes_by_ep,
            remote_ep,
            MAX_CONCURRENT_HANDSHAKES_PER_EP,
        ) else {
            node.metrics
                .handshakes_rejected
                .fetch_add(1, Ordering::Relaxed);
            conn.close(3u32.into(), b"handshake_busy");
            return Ok(());
        };
        // R3A-02: Isolate `handshake_sem(64)` between known on-chain Roster endpoints (`>= 48`)
        // and unbonded endpoints (`<= 16`), acquiring `unbonded_handshake_sem` BEFORE `handshake_sem`!
        let is_roster_ep = is_known_roster_endpoint(&node, &remote_ep).await;
        let unbonded_handshake_permit = if !is_roster_ep {
            match node.unbonded_handshake_sem.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    drop(ep_handshake_guard);
                    node.metrics
                        .handshakes_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    conn.close(3u32.into(), b"handshake_busy");
                    return Ok(());
                }
            }
        } else {
            None
        };
        // R2A-02: Bound total pre-handshake accept concurrency before running Stream 0 `0x40`!
        let Ok(handshake_permit) = node.handshake_sem.clone().try_acquire_owned() else {
            drop(unbonded_handshake_permit);
            drop(ep_handshake_guard);
            node.metrics
                .handshakes_rejected
                .fetch_add(1, Ordering::Relaxed);
            conn.close(3u32.into(), b"handshake_busy");
            return Ok(());
        };
        let verified = {
            let _ep_handshake_guard = ep_handshake_guard;
            let _unbonded_handshake_permit = unbonded_handshake_permit;
            let _handshake_permit = handshake_permit;
            let local_hello = make_local_hello(&node);
            let enabled_algs = {
                let core = node.core.lock().unwrap();
                let h = core.store.latest_height() + 1;
                core.store.params_at(h).enabled_sig_algs
            };
            // R3A-01: Enforce 5-byte header `TAG_PEER_HELLO` check + upfront inbound byte budget
            // reservation (releasing the guard right after `PeerHello` decode).
            let handshake_budget_sem = if is_roster_ep {
                &node.inbound_bytes_sem
            } else {
                &node.unbonded_inbound_bytes_sem
            };
            match perform_inbound_handshake_checked_budgeted(
                &conn,
                &local_hello,
                node.network,
                &node.genesis_hash,
                &enabled_algs,
                |nid| lookup_roster_pk(&node, nid),
                |nid| is_node_revoked_local(&node, nid),
                handshake_budget_sem,
            )
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    node.metrics
                        .handshakes_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    if is_handshake_protocol_violation(&err) {
                        node.core
                            .lock()
                            .unwrap()
                            .peer_scores
                            .record_endpoint_protocol_violation(remote_ep, Instant::now());
                    }
                    conn.close(1u32.into(), b"peer_hello_rejected");
                    return Ok(());
                }
            }
        };

        let peer_nid = verified.node_id;
        // PeerScoreTable inbound hard-ban gate (with active-witness red-line exemption;
        // soft `dial_cooldown_until` NEVER rejects inbound handshakes!).
        let is_hard_banned = {
            let core = node.core.lock().unwrap();
            check_inbound_hard_ban(&core, &peer_nid, &remote_ep, Instant::now())
        };
        if is_hard_banned {
            node.metrics
                .handshakes_rejected
                .fetch_add(1, Ordering::Relaxed);
            conn.close(1u32.into(), b"peer_hard_banned");
            return Ok(());
        }

        let Some(limits) = admit_peer_connection(&node, peer_nid, conn.clone(), true).await else {
            node.metrics
                .handshakes_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };

        node.metrics.handshakes_ok.fetch_add(1, Ordering::Relaxed);
        let is_roster = is_on_chain_roster_peer(&node, &peer_nid);
        {
            let mut core = node.core.lock().unwrap();
            let now = Instant::now();
            core.geo.record_rtt(peer_nid, verified.initial_rtt);
            core.peer_scores.record_rtt_sample(
                peer_nid,
                is_roster,
                verified.initial_rtt.as_secs_f64() * 1_000.0,
                now,
            );
            // F-16: Only trust `latest_block` hints from bonded on-chain `Roster` peers, and
            // NEVER populate `archive_peers` from self-asserted `0x40.is_archive`!
            if is_roster {
                core.max_seen_peer_height = core.max_seen_peer_height.max(verified.latest_block);
            }
        }
        insert_known_endpoint_bounded(&node, peer_nid, verified.endpoint_id).await;
        if is_roster
            && let Some(observed_sa) = conn.paths().iter().find_map(|p| {
                if !p.is_selected() {
                    return None;
                }
                match p.remote_addr() {
                    TransportAddr::Ip(sa) => Some(*sa),
                    _ => None,
                }
            })
        {
            committee_disputes::record_observed_direct_addr(
                &node,
                verified.endpoint_id,
                observed_sa,
            );
        }
        // F-22: Replay our current-round WAL votes to reconnecting current-height witnesses!
        replay_wal_votes_to_peer(node.clone(), peer_nid, conn.clone());

        run_authenticated_connection_loop(
            node,
            peer_nid,
            conn,
            limits.stream_sem,
            limits.byte_sem,
            limits.byte_sem_is_roster,
        )
        .await;
        Ok(())
    }
}

pub(super) fn run_authenticated_connection_loop(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    conn: Connection,
    peer_stream_sem: Arc<Semaphore>,
    peer_byte_sem: Arc<Semaphore>,
    peer_byte_sem_is_roster: Arc<AtomicBool>,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        let conn_id = conn.stable_id();
        let remote_ep = conn.remote_id();
        while !node.stopped.load(Ordering::Acquire) {
            // F-06 / R2A-02: Bound concurrent streams per authenticated `NodeId` via QUIC backpressure.
            let Ok(stream_permit) = peer_stream_sem.clone().acquire_owned().await else {
                break;
            };
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                drop(stream_permit);
                break;
            };
            if !has_selected_direct_path(&conn) {
                let _ = recv.stop(DIRECT_PATH_REQUIRED_ERR_CODE.into());
                let _ = send.reset(DIRECT_PATH_REQUIRED_ERR_CODE.into());
                drop(stream_permit);
                continue;
            }
            let node_c = node.clone();
            let byte_sem_c = peer_byte_sem.clone();
            let byte_sem_is_roster_c = peer_byte_sem_is_roster.clone();
            tokio::spawn(async move {
                let _stream_permit = stream_permit;
                handle_wire_stream(
                    node_c,
                    peer_node_id,
                    remote_ep,
                    byte_sem_c,
                    byte_sem_is_roster_c,
                    send,
                    recv,
                )
                .await;
            });
        }
        // F-06 / R3A-03: Remove closed connection entry from `node.peers` only if it still matches `conn_id`!
        remove_peer_if_matching(&node, &peer_node_id, conn_id).await;
    })
}

async fn handle_wire_stream(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    remote_ep: EndpointId,
    peer_byte_sem: Arc<Semaphore>,
    peer_byte_sem_is_roster: Arc<AtomicBool>,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    // R2A-03: Resolve peer role ONCE before reading payload so Roster vs Unbonded pools stay
    // strictly isolated and response-only / unauthorized large frames are rejected on the 5-byte header!
    let (is_roster, is_current_witness) = {
        let mut core = node.core.lock().unwrap();
        let is_w = core.bft.cfg.witnesses.contains(&peer_node_id);
        let is_r = is_w || core.active_roster_ids().contains(&peer_node_id);
        (is_r, is_w)
    };
    // R3A-04: If this peer connected before bonding and is now on-chain `Roster`, dynamically
    // upgrade its per-peer inbound byte semaphore from `2 MiB` to `8 MiB`!
    maybe_upgrade_peer_byte_sem_for_roster(&peer_byte_sem, &peer_byte_sem_is_roster, is_roster);
    let pool_sem = if is_roster {
        &node.inbound_bytes_sem
    } else {
        &node.unbonded_inbound_bytes_sem
    };

    let mut header_violation = false;
    let (frame, val, byte_guard) = match read_frame_budgeted_checked(
        &mut recv,
        Duration::from_secs(25),
        &peer_byte_sem,
        pool_sem,
        |msg_tag, body_len| {
            // Reject response-only, Stream-0-only, and gossip-only tags before payload read!
            if matches!(
                msg_tag,
                TAG_PEER_HELLO
                    | TAG_TX_RECORD_RESPONSE
                    | TAG_SOURCE_RESPONSE
                    | TAG_BLOCK_RESPONSE
                    | TAG_COMMITTEE_CONFIRM
                    | TAG_COMMITTEE_REJECT
                    | TAG_BLOCK_FINALIZED_ANNOUNCE
            ) {
                header_violation = true;
                return Err(StreamStatus::InvalidMsg);
            }
            if msg_tag == TAG_BLOCK_PROPOSE && !is_current_witness {
                // Benign height skew (`h-1`/`h+1`) is normal for bonded Roster peers whose
                // witness set differs from our local height; only hard-ban unbonded peers!
                if !is_roster {
                    header_violation = true;
                }
                return Err(StreamStatus::InvalidMsg);
            }
            if !is_roster && body_len > MAX_UNBONDED_INBOUND_FRAME_BYTES {
                header_violation = true;
                return Err(StreamStatus::InvalidMsg);
            }
            Ok(())
        },
    )
    .await
    {
        Ok(x) => x,
        Err(WireIoError::BudgetExhausted) => {
            let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
            let _ = send.finish();
            return;
        }
        Err(WireIoError::RejectedByHeader(status)) => {
            if header_violation {
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
            }
            let _ = write_status(&mut send, status).await;
            let _ = send.finish();
            return;
        }
        Err(err) => {
            if is_stream_read_protocol_violation(&err) {
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
            } else if matches!(err, WireIoError::Timeout) {
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_timeout(peer_node_id, is_roster, Instant::now());
            }
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
            return;
        }
    };

    let msg_tag = frame.msg_tag;
    // Drop raw CBOR buffer immediately; decode large payloads and release `byte_guard` BEFORE
    // any async wait (`ensure_missing_tx_records`, `verifier.verify`, `confirm_notify`, uploads)!
    drop(frame);

    match msg_tag {
        TAG_BLOCK_PROPOSE => {
            let Ok(prop) = BlockPropose::from_cbor(&val) else {
                drop(val);
                drop(byte_guard);
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            drop(val);
            drop(byte_guard);
            bft_driver::handle_block_propose(node, peer_node_id, remote_ep, prop, send).await;
        }
        TAG_BLOCK_PREVOTE => {
            drop(byte_guard);
            bft_driver::handle_bft_vote(node, peer_node_id, remote_ep, &val, false, send).await;
        }
        TAG_BLOCK_PRECOMMIT => {
            drop(byte_guard);
            bft_driver::handle_bft_vote(node, peer_node_id, remote_ep, &val, true, send).await;
        }
        TAG_LEDGER_TX_FORWARD => {
            drop(byte_guard);
            committee_disputes::handle_ledger_tx_forward(&node, &val, send).await;
        }
        TAG_NODE_HEARTBEAT | TAG_NODE_LEAVE => {
            drop(byte_guard);
            committee_disputes::handle_node_control(&node, msg_tag, &val, send).await;
        }
        TAG_COMMITTEE_PROPOSE => {
            let Ok(prop) = CommitteePropose::from_cbor(&val) else {
                drop(val);
                drop(byte_guard);
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            drop(val);
            drop(byte_guard);
            committee_disputes::handle_committee_propose_stream(node, prop, send).await;
        }
        TAG_COMMITTEE_COMMIT => {
            drop(byte_guard);
            committee_disputes::handle_committee_commit_stream(node, peer_node_id, &val, send)
                .await;
        }
        TAG_COMMITTEE_REVEAL => {
            drop(byte_guard);
            committee_disputes::handle_committee_reveal_stream(node, peer_node_id, &val, send)
                .await;
        }
        TAG_REVIEW_VOTE => {
            drop(byte_guard);
            committee_disputes::handle_review_vote_stream(node, &val, send).await;
        }
        TAG_REVIEW_CERT => {
            drop(byte_guard);
            committee_disputes::handle_review_cert_stream(&node, &val, send).await;
        }
        TAG_GENESIS_READY => {
            drop(byte_guard);
            bft_driver::handle_genesis_ready(node, peer_node_id, &val, send).await;
        }
        TAG_WANT_PROPOSAL => {
            drop(byte_guard);
            bft_driver::handle_want_proposal(&node, peer_node_id, &val, send).await;
        }
        TAG_DOUBLE_SIGN_REPORT => {
            drop(byte_guard);
            bft_driver::handle_double_sign_report(&node, &val, send).await;
        }
        TAG_WANT_TX_RECORD => {
            drop(byte_guard);
            archive_da::handle_want_tx_record_0x70(&node, peer_node_id, &val, send).await;
        }
        TAG_WANT_SOURCE => {
            drop(byte_guard);
            archive_da::handle_want_source_0x72(&node, peer_node_id, &val, send).await;
        }
        TAG_ARCHIVE_AUDIT_PROOF => {
            drop(byte_guard);
            archive_da::handle_archive_audit_proof_0x76(&node, &val, send).await;
        }
        TAG_DA_PUSH_SOURCE => {
            drop(byte_guard);
            archive_da::handle_da_push_0x77(node, &val, send).await;
        }
        TAG_DA_RECEIPT => {
            drop(byte_guard);
            archive_da::handle_da_receipt_0x78(&node, &val, send).await;
        }
        TAG_WANT_BLOCK => {
            drop(byte_guard);
            s2d_sync::handle_want_block_0x74(&node, peer_node_id, &val, send).await;
        }
        TAG_BLOCK_SHARD_PUSH => {
            let Ok(push) = BlockShardPush::from_cbor(&val) else {
                drop(val);
                drop(byte_guard);
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            drop(val);
            drop(byte_guard);
            s2d_sync::handle_shard_push_0x79(node, peer_node_id, push, send).await;
        }
        TAG_BLOCK_SHARD_SYNC => {
            drop(byte_guard);
            s2d_sync::handle_want_shard_0x7a(node, peer_node_id, &val, send).await;
        }
        _ => {
            drop(byte_guard);
            node.core
                .lock()
                .unwrap()
                .peer_scores
                .record_protocol_violation(
                    peer_node_id,
                    Some(remote_ep),
                    is_roster,
                    Instant::now(),
                );
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
        }
    }
}
