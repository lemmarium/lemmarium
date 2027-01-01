//! Dispute review panels (`0x55 REVIEW_VOTE` / `0x56 REVIEW_CERT`) and Channel 2 node control
//! (`0x31 NODE_LEAVE` / `0x32 NODE_HEARTBEAT` auto reconciliation).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use iroh::endpoint::SendStream;
use lemmarium_crypto::{AuthSig, NodeId};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{
    BlockHistoryView, verify_node_control_envelope, verify_review_cert_for_pool,
    verify_review_vote_for_pool,
};
use lemmarium_protocol::types::{
    ArchiveSealCommitment, NodeControl, NodeControlEnvelope, NodeHeartbeatUpdate, ReviewCert,
    ReviewRuling, ReviewVote, StreamStatus, TAG_REVIEW_CERT, TAG_REVIEW_VOTE,
};

use crate::p2p::wire::write_status;

use super::super::archive_da::on_chain_sealed_sectors;
use super::super::wire_server::{get_or_connect_peer, send_one_way_typed_timeout};
use super::super::{NodeCore, NodeInner};
use super::{
    MAX_PENDING_REVIEW_CERTS, MAX_PENDING_REVIEW_VOTE_BUCKETS, PendingLocalHeartbeat,
};

/// Unified deterministic precedence comparator for `NodeControlEnvelope` (`#29`, `SPEC-01:291`):
/// 1. Higher `block_ref` always wins (prevents stale `h-2` from overwriting `h-1`).
/// 2. At equal `block_ref`: `NodeControl::Leave > NodeControl::Heartbeat`.
/// 3. At equal `block_ref` and same control kind: strictly greater canonical CBOR bytes win.
pub(in crate::p2p::node) fn compare_node_control_precedence(
    a: &NodeControlEnvelope,
    b: &NodeControlEnvelope,
) -> std::cmp::Ordering {
    let kind_rank = |c: &NodeControl| match c {
        NodeControl::Leave => 1u8,
        NodeControl::Heartbeat { .. } => 0u8,
    };
    a.block_ref
        .cmp(&b.block_ref)
        .then_with(|| kind_rank(&a.control).cmp(&kind_rank(&b.control)))
        .then_with(|| a.encode_canonical().cmp(&b.encode_canonical()))
}

/// F-19 & #29: Order-independent monotonic `block_ref` + `NODE_LEAVE >` canonical CBOR byte-order
/// node control admission shared identically by BOTH network (`handle_node_control`) and local
/// (`emit_node_control_*`) entrypoints (`SPEC-01:291`).
pub(in crate::p2p::node) fn insert_pending_node_control(core: &mut NodeCore, env: NodeControlEnvelope) -> bool {
    if core
        .last_committed_control_ref
        .get(&env.node_id)
        .is_some_and(|&last_ref| env.block_ref <= last_ref)
    {
        return false;
    }
    let existing = core
        .pending_node_leaves
        .get(&env.node_id)
        .or_else(|| core.pending_node_updates.get(&env.node_id).map(|(e, _)| e));

    if let Some(prev) = existing {
        match compare_node_control_precedence(&env, prev) {
            std::cmp::Ordering::Less | std::cmp::Ordering::Equal => return false,
            std::cmp::Ordering::Greater => {}
        }
    }

    match &env.control {
        NodeControl::Leave => {
            core.pending_node_updates.remove(&env.node_id);
            core.pending_node_leaves.insert(env.node_id, env);
            true
        }
        NodeControl::Heartbeat {
            is_archive,
            supported_foundations,
            supported_features,
            seal_commitment_opt,
        } => {
            core.pending_node_leaves.remove(&env.node_id);
            let upd = NodeHeartbeatUpdate {
                node_id: env.node_id,
                is_archive: *is_archive,
                supported_foundations: supported_foundations.clone(),
                supported_features: supported_features.clone(),
                seal_commitment_opt: *seal_commitment_opt,
            };
            core.pending_node_updates.insert(env.node_id, (env, upd));
            true
        }
    }
}

pub(in crate::p2p::node) async fn handle_node_control(
    node: &NodeInner,
    msg_tag: u8,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(env) = NodeControlEnvelope::from_cbor(val)
        && env.control.tag() == msg_tag
    {
        let accepted = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            if verify_node_control_envelope(&core.store, &core.store, &env, h_next).is_ok() {
                insert_pending_node_control(&mut core, env)
            } else {
                false
            }
        };
        let _ = write_status(
            &mut send,
            if accepted {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

pub(in crate::p2p::node) async fn handle_review_vote_stream(
    node: Arc<NodeInner>,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(vote) = ReviewVote::from_cbor(val) {
        match ingest_review_vote(&node, vote) {
            Ok(maybe_cert) => {
                let _ = write_status(&mut send, StreamStatus::Ok).await;
                let _ = send.finish();
                if let Some(cert) = maybe_cert {
                    broadcast_review_cert_to_witnesses(node, cert).await;
                }
                return;
            }
            Err(_) => {
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            }
        }
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

pub(in crate::p2p::node) async fn handle_review_cert_stream(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(cert) = ReviewCert::from_cbor(val) {
        let accepted = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            let case_id = cert.ruling.case_id;
            // F-20: Verify first so a fresh-epoch cert can replace any stale-epoch cert for `case_id`!
            if verify_review_cert_for_pool(&core.store, &core.store, &cert, h_next).is_err() {
                false
            } else if let Some(existing) = core.pending_review_certs.get(&case_id) {
                if (existing.ruling.panel_height, existing.ruling.panel_epoch)
                    == (cert.ruling.panel_height, cert.ruling.panel_epoch)
                {
                    true
                } else if (cert.ruling.panel_height, cert.ruling.panel_epoch)
                    > (existing.ruling.panel_height, existing.ruling.panel_epoch)
                {
                    let (ph, pe) = (cert.ruling.panel_height, cert.ruling.panel_epoch);
                    core.pending_review_certs.insert(case_id, cert);
                    core.pending_review_votes
                        .retain(|(k_cid, k_ph, k_pe, _), _| {
                            *k_cid != case_id || (*k_ph == ph && *k_pe == pe)
                        });
                    true
                } else {
                    false
                }
            } else if core.pending_review_certs.len() >= MAX_PENDING_REVIEW_CERTS {
                false
            } else {
                core.pending_review_certs.insert(case_id, cert);
                true
            }
        };
        let _ = write_status(
            &mut send,
            if accepted {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

// ---------------------------------------------------------------------------
// Channel 2 Auto `0x32 NODE_HEARTBEAT` & `0x31 NODE_LEAVE` (`SPEC-01 §2`)
// ---------------------------------------------------------------------------

/// Closed-loop `0x32 NODE_HEARTBEAT` target reconciliation & 2-block re-anchor driver (`#28`, `#30`, `SPEC-01:289-291`):
/// Compares on-chain `Roster[h]` against `core.local_heartbeat_target` on every finalized height:
/// - Lease renewal (`<= h + lease_window / 2`)
/// - Archive capability toggle (`is_archive` on/off) & new sector seal commitment advancement
/// - Verified foundation list updates (`supported_foundations`)
/// - LIP voting window entry, expiry withdrawal, and post-`LOCKED_IN`/`ACTIVE` cleanup (`supported_features`)
/// - `#28` four-seat guard recovery (`leave_deferred && !local_leave_intended`)
///
/// Tracks unfinalized attempts in `core.pending_local_hb`: clears once on-chain `0x01` matches
/// target, and re-anchors + retries after `>= 2` blocks if still unconfirmed (or immediately on a
/// newer height when high-priority lease/withdrawal/archive/clear-deferred intent changed!).
pub(in crate::p2p) async fn maybe_emit_auto_heartbeat(node: Arc<NodeInner>) {
    let should_send = {
        let mut core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        if core.local_leave_intended {
            false
        } else if let Some(roster) = core.store.roster_at(h)
            && let Some(me) = roster.get(&node.node_id)
        {
            let desired_archive = core.local_heartbeat_target.is_archive;
            let desired_foundations = core
                .local_heartbeat_target
                .normalized_foundations(&me.supported_foundations_sorted);
            let desired_features = core
                .local_heartbeat_target
                .effective_features_at(&core.store, h + 1);
            let local_sealed = if desired_archive {
                core.archive
                    .seal_commitment()
                    .map_or(0, |c| c.sealed_sectors)
            } else {
                0
            };
            let onchain_sealed = on_chain_sealed_sectors(&core.store, &node.node_id);

            let lease_window = core.store.params_at(h + 1).lease_expiry_blocks;
            let need_clear_deferred = me.leave_deferred;
            let need_lease =
                !me.leave_deferred && me.lease_until_block <= h.saturating_add(lease_window / 2);
            let need_archive_change = me.is_archive != desired_archive;
            let need_foundations_change = me.supported_foundations_sorted != desired_foundations;
            let need_features_change = me.supported_features_sorted != desired_features;
            let need_seal = desired_archive && !me.leave_deferred && local_sealed > onchain_sealed;

            let any_needed = need_clear_deferred
                || need_lease
                || need_archive_change
                || need_foundations_change
                || need_features_change
                || need_seal;

            if !any_needed {
                core.pending_local_hb = None;
                false
            } else {
                match core.pending_local_hb.as_ref() {
                    None => true,
                    Some(prev) => {
                        let target_changed = prev.is_archive != desired_archive
                            || prev.supported_foundations != desired_foundations
                            || prev.supported_features != desired_features
                            || prev.sealed_sectors != local_sealed
                            || prev.clear_deferred != need_clear_deferred;
                        if h >= prev.sent_at_height.saturating_add(2) {
                            // Unconfirmed after 2 finalized blocks -> re-anchor at `block_ref = h` and retry!
                            true
                        } else if target_changed
                            && (h > prev.sent_at_height || local_sealed > prev.sealed_sectors)
                        {
                            // Desired heartbeat payload changed (e.g. new sealed sector, archive toggle,
                            // LIP window enter/withdrawal, foundation update) on a strictly newer height ->
                            // emit freshly anchored update immediately!
                            true
                        } else {
                            false
                        }
                    }
                }
            }
        } else {
            core.pending_local_hb = None;
            false
        }
    };
    if should_send {
        let _ = emit_node_control_now(node, false).await;
    }
}

pub(in crate::p2p) async fn emit_node_control_now(
    node: Arc<NodeInner>,
    is_leave: bool,
) -> Result<(), String> {
    emit_node_control_with_seal_override(node, is_leave, None).await
}

pub(super) async fn emit_node_control_with_seal_override(
    node: Arc<NodeInner>,
    is_leave: bool,
    seal_override: Option<Option<ArchiveSealCommitment>>,
) -> Result<(), String> {
    let (env, msg_tag, witnesses) = {
        let mut core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        let roster = core
            .store
            .roster_at(h)
            .ok_or_else(|| "missing Roster[h]".to_string())?;
        let me = roster
            .get(&node.node_id)
            .ok_or_else(|| "local node not in Roster[h]".to_string())?
            .clone();
        let desired_archive = core.local_heartbeat_target.is_archive;
        let desired_foundations = core
            .local_heartbeat_target
            .normalized_foundations(&me.supported_foundations_sorted);
        let desired_features = core
            .local_heartbeat_target
            .effective_features_at(&core.store, h + 1);
        let seal_commitment_opt = match seal_override {
            Some(ov) => ov,
            None => {
                if desired_archive {
                    core.archive.seal_commitment()
                } else {
                    None
                }
            }
        };
        let sealed_sectors_sent = seal_commitment_opt.map_or(0, |c| c.sealed_sectors);
        let control = if is_leave {
            NodeControl::Leave
        } else {
            NodeControl::Heartbeat {
                is_archive: desired_archive,
                supported_foundations: desired_foundations.clone(),
                supported_features: desired_features.clone(),
                seal_commitment_opt,
            }
        };
        let msg_tag = control.tag();
        let ctx = core.store.active_chain_hash(h + 1);
        let mut env = NodeControlEnvelope {
            version: 1,
            node_id: node.node_id,
            block_ref: h,
            control,
            sig: AuthSig {
                alg_id: node.auth_keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let dig = env.sign_digest(node.network, &ctx);
        env.sig = node
            .auth_keypair
            .sign_deterministic(&dig)
            .map_err(|e| e.to_string())?;

        // Also store locally via the unified `#29` comparator so local & network paths agree 100%.
        // #28: Track local graceful leave intent so auto-heartbeat does not undo an explicit
        // operator `0x31 NODE_LEAVE`, while an explicit `0x32 NODE_HEARTBEAT` clears leave intent.
        if is_leave {
            core.local_leave_intended = true;
            core.pending_local_hb = None;
        } else {
            core.local_leave_intended = false;
            core.pending_local_hb = Some(PendingLocalHeartbeat {
                sent_at_height: h,
                is_archive: desired_archive,
                supported_foundations: desired_foundations,
                supported_features: desired_features,
                sealed_sectors: sealed_sectors_sent,
                clear_deferred: me.leave_deferred,
            });
        }
        insert_pending_node_control(&mut core, env.clone());
        (env, msg_tag, core.bft.cfg.witnesses.clone())
    };

    if !is_leave {
        node.metrics.heartbeats_sent.fetch_add(1, Ordering::Relaxed);
    }
    for w in witnesses {
        if w == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let ec = env.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, w, None).await {
                let _ = send_one_way_typed_timeout(&conn, msg_tag, &ec, Duration::from_secs(3))
                    .await;
            }
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Dispute Review Panel (`0x55 -> 0x56`), Committee Escalation, & Tx Submission
// ---------------------------------------------------------------------------

pub(super) fn ingest_review_vote(node: &NodeInner, vote: ReviewVote) -> Result<Option<ReviewCert>, String> {
    let mut core = node.core.lock().unwrap();
    let (_, quorum) = verify_review_vote_for_pool(&core.store, &core.store, &vote)
        .map_err(|e| e.to_string())?;
    let case_id = vote.ruling.case_id;
    let ph = vote.ruling.panel_height;
    let pe = vote.ruling.panel_epoch;

    // F-20: If a cert already exists for THIS epoch, ignore; if it's stale-epoch, evict it!
    if let Some(existing) = core.pending_review_certs.get(&case_id) {
        if (existing.ruling.panel_height, existing.ruling.panel_epoch) >= (ph, pe) {
            return Ok(None);
        }
        core.pending_review_certs.remove(&case_id);
        core.pending_review_votes
            .retain(|(k_cid, k_ph, k_pe, _), _| *k_cid != case_id || (*k_ph == ph && *k_pe == pe));
    }

    // F-20: Deduplicate `0x55` votes per `(case_id, panel_height, panel_epoch, reviewer_node_id)`
    // across ALL `ruling_hash` buckets so an equivocating reviewer cannot vote in multiple buckets!
    let already_voted_epoch = core.pending_review_votes.iter().any(|((k_cid, k_ph, k_pe, _), bucket)| {
        *k_cid == case_id
            && *k_ph == ph
            && *k_pe == pe
            && bucket.contains_key(&vote.reviewer_node_id)
    });
    if already_voted_epoch {
        return Ok(None);
    }

    node.metrics
        .review_votes_received
        .fetch_add(1, Ordering::Relaxed);
    let key = (case_id, ph, pe, vote.ruling.ruling_hash());
    if !core.pending_review_votes.contains_key(&key)
        && core.pending_review_votes.len() >= MAX_PENDING_REVIEW_VOTE_BUCKETS
    {
        return Ok(None);
    }
    let votes_map = core.pending_review_votes.entry(key).or_default();
    votes_map.insert(vote.reviewer_node_id, (vote.ruling.clone(), vote.sig));
    if votes_map.len() >= quorum {
        // `votes_map` is a `BTreeMap<NodeId, _>`, so iteration is already sorted ascending by `NodeId`.
        let sorted_votes: Vec<(NodeId, AuthSig)> = votes_map
            .iter()
            .map(|(nid, (_, sig))| (*nid, sig.clone()))
            .collect();
        let cert = ReviewCert {
            ruling: vote.ruling,
            votes: sorted_votes,
        };
        if core.pending_review_certs.len() < MAX_PENDING_REVIEW_CERTS {
            core.pending_review_certs.insert(case_id, cert.clone());
        }
        node.metrics
            .review_certs_sealed
            .fetch_add(1, Ordering::Relaxed);
        return Ok(Some(cert));
    }
    Ok(None)
}

pub(super) async fn sign_and_broadcast_review_vote(
    node: &Arc<NodeInner>,
    ruling: ReviewRuling,
) -> Result<Option<ReviewCert>, String> {
    let (vote, targets) = {
        let core = node.core.lock().unwrap();
        let panel_ctx = core.store.active_chain_hash(ruling.panel_height);
        let mut vote = ReviewVote {
            ruling,
            reviewer_node_id: node.node_id,
            sig: AuthSig {
                alg_id: node.auth_keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let dig = vote.sign_digest(node.network, &panel_ctx);
        vote.sig = node
            .auth_keypair
            .sign_deterministic(&dig)
            .map_err(|e| e.to_string())?;
        let (panel, _) = verify_review_vote_for_pool(&core.store, &core.store, &vote)
            .map_err(|e| e.to_string())?;
        let mut targets: BTreeSet<NodeId> = panel.into_iter().collect();
        targets.extend(core.bft.cfg.witnesses.iter().copied());
        (vote, targets)
    };

    let maybe_cert = ingest_review_vote(node, vote.clone())?;
    for t in targets {
        if t == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let vc = vote.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_REVIEW_VOTE,
                    &vc,
                    Duration::from_secs(3),
                )
                .await;
            }
        });
    }
    if let Some(ref cert) = maybe_cert {
        broadcast_review_cert_to_witnesses(node.clone(), cert.clone()).await;
    }
    Ok(maybe_cert)
}

pub(super) async fn broadcast_review_cert_to_witnesses(node: Arc<NodeInner>, cert: ReviewCert) {
    let targets: Vec<NodeId> = {
        let core = node.core.lock().unwrap();
        core.bft.cfg.witnesses.clone()
    };
    for t in targets {
        if t == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let cc = cert.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                let _ =
                    send_one_way_typed_timeout(&conn, TAG_REVIEW_CERT, &cc, Duration::from_secs(5))
                        .await;
            }
        });
    }
}
