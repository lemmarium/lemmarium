//! Pre-roster resolution and `0x60 GENESIS_READY` ignition barrier (`SPEC-01`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::SendStream;
use lemmarium_crypto::{AuthPubKey, AuthSig, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{BlockHistoryView, build_recovery_view};
use lemmarium_protocol::state_leaves::RosterNodeLeaf;
use lemmarium_protocol::types::{GenesisReady, Network, TAG_GENESIS_READY};

use crate::storage::SqliteChainStore;

use super::super::wire_server::{get_or_connect_peer, send_one_way_typed_timeout};
use super::super::{NodeCore, NodeInner};

/// Resolve the authoritative pre-block roster for `height` (`F-13`):
/// uses `build_recovery_view` whenever `store.recovery_for_block(height)` is active,
/// otherwise `store.roster_at(height - 1)`.
pub(in crate::p2p::node) fn resolve_effective_pre_roster(
    store: &SqliteChainStore,
    height: u64,
) -> Option<BTreeMap<NodeId, RosterNodeLeaf>> {
    if height == 0 {
        return store.roster_at(0);
    }
    let prev_roster = store.roster_at(height - 1)?;
    if let Some(recovery) = store.recovery_for_block(height) {
        if recovery.halt_block.saturating_add(1) != height {
            return None;
        }
        let prev_meta = store.block_meta(height - 1)?;
        if recovery.network != store.network()
            || recovery.halt_block_hash != prev_meta.header_hash
            || recovery.prev_chain_hash != store.active_chain_hash(recovery.halt_block)
        {
            return None;
        }
        let params_h = store.params_at(height);
        let active_foundations = store.active_foundations_at(recovery.halt_block);
        build_recovery_view(store, recovery, &prev_roster, &active_foundations, &params_h).ok()
    } else {
        Some(prev_roster)
    }
}

/// Returns `true` iff `h_next` is an ignition barrier height (`Block #1` or `Block #(halt_block + 1)`).
pub(in crate::p2p::node) fn is_ignition_height(store: &SqliteChainStore, h_next: u64) -> bool {
    h_next == 1 || store.recovery_for_block(h_next).is_some()
}

/// Resolve valid `0x60 GENESIS_READY` seed pubkeys for `h_next` (`F-23`):
/// - At a social-recovery height: strictly `recovery.recovery_seeds`.
/// - At genesis ignition (`h_next == 1`): `Roster[0]`.
/// - On `Devnet`, permits a brief bootstrap grace window (`h_next <= 6`) against `Roster[0]`
///   for automated multi-node tests where blocks auto-produce while `0x60` is broadcast.
/// - On `Mainnet | Testnet`, strictly rejects all non-ignition heights (`None`).
pub(in crate::p2p::node) fn ignition_seed_pubkeys(
    store: &SqliteChainStore,
    h_next: u64,
) -> Option<BTreeMap<NodeId, AuthPubKey>> {
    if let Some(recovery) = store.recovery_for_block(h_next) {
        let mut map = BTreeMap::new();
        for s in &recovery.recovery_seeds {
            map.insert(s.node_id(), s.auth_pubkey.clone());
        }
        return Some(map);
    }
    if h_next == 1 || (!store.network().is_production() && h_next <= 6) {
        let r0 = store.roster_at(0)?;
        return Some(
            r0.into_iter()
                .map(|(nid, leaf)| (nid, leaf.auth_pubkey))
                .collect(),
        );
    }
    None
}

/// Enforce `SPEC-01 §3.3` 100% (`N-of-N`) `0x60 GENESIS_READY` ignition barrier on production
/// networks (`Mainnet | Testnet`), persisting ignition state in SQLite so restarts never re-block (`R2A-10`, `#08`).
pub(in crate::p2p::node) fn ignition_barrier_satisfied(core: &NodeCore, height: u64) -> bool {
    if !core.store.network().is_production() || !is_ignition_height(&core.store, height) {
        return true;
    }
    let ctx = core.store.active_chain_hash(height);
    if core.store.is_ignition_persisted(&ctx) {
        return true;
    }
    let Some(seeds) = ignition_seed_pubkeys(&core.store, height) else {
        return false;
    };
    if seeds.is_empty() {
        return false;
    }
    let count = core
        .genesis_ready_sigs
        .get(&ctx)
        .map_or(0, |by_seed| by_seed.keys().filter(|id| seeds.contains_key(*id)).count());
    if count >= seeds.len() {
        if let Err(e) = core.store.persist_ignition(&ctx) {
            eprintln!(
                "[ERROR][IGNITION] failed to persist ignition for ctx={}: {e}",
                hex::encode(&ctx[..4])
            );
            return false;
        }
        true
    } else {
        false
    }
}

/// Sign and return our local `0x60 GENESIS_READY` when on a production network at an unpersisted
/// ignition or social-recovery height where our node is an authorized seed (`#08`, `#09`).
pub(in crate::p2p::node) fn build_self_genesis_ready_if_seed(
    network: Network,
    auth_keypair: &lemmarium_crypto::AuthKeypair,
    node_id: NodeId,
    store: &SqliteChainStore,
    next_h: u64,
) -> Result<Option<(Hash32, GenesisReady)>, String> {
    let active_ctx = store.active_chain_hash(next_h);
    if !network.is_production()
        || !is_ignition_height(store, next_h)
        || store.is_ignition_persisted(&active_ctx)
    {
        return Ok(None);
    }
    let Some(seeds) = ignition_seed_pubkeys(store, next_h) else {
        return Ok(None);
    };
    if !seeds.contains_key(&node_id) {
        return Ok(None);
    }
    let mut gr = GenesisReady {
        chain_context_hash: active_ctx,
        seed_node_id: node_id,
        sig: AuthSig {
            alg_id: auth_keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let dig = gr.sign_digest(network);
    gr.sig = auth_keypair
        .sign_deterministic(&dig)
        .map_err(|e| format!("failed to self-sign GenesisReady: {e}"))?;
    Ok(Some((active_ctx, gr)))
}

/// Check `ignition_barrier_satisfied` and reset `core.round_started_at = Instant::now()`
/// whenever ignition transitions from not-yet-persisted to newly satisfied (`#03`).
pub(super) fn check_ignition_barrier_and_reset_clock(core: &mut NodeCore, height: u64) -> bool {
    let needs_barrier =
        core.store.network().is_production() && is_ignition_height(&core.store, height);
    let was_persisted = if needs_barrier {
        let ctx = core.store.active_chain_hash(height);
        core.store.is_ignition_persisted(&ctx)
    } else {
        true
    };
    let satisfied = ignition_barrier_satisfied(core, height);
    if !was_persisted && satisfied {
        core.round_started_at = Instant::now();
    }
    satisfied
}

/// Fetch or sign our local `0x60 GENESIS_READY` for `candidate_h` if both our node and `peer_nid`
/// are authorized seeds for `candidate_h` AND our node has already authorized/completed ignition
/// (either cached its own `GenesisReady` in `core.genesis_ready_sigs`, persisted ignition in SQLite,
/// or already committed past an ignition height) (`#08`).
pub(super) fn build_local_genesis_ready_for_height(
    node: &NodeInner,
    core: &NodeCore,
    candidate_h: u64,
    peer_nid: NodeId,
) -> Option<GenesisReady> {
    if peer_nid == node.node_id {
        return None;
    }
    let seeds = ignition_seed_pubkeys(&core.store, candidate_h)?;
    if !seeds.contains_key(&node.node_id) || !seeds.contains_key(&peer_nid) {
        return None;
    }
    let ctx = core.store.active_chain_hash(candidate_h);
    if let Some(existing) = core
        .genesis_ready_sigs
        .get(&ctx)
        .and_then(|by_seed| by_seed.get(&node.node_id))
    {
        return Some(existing.clone());
    }
    let already_ignited = core.store.is_ignition_persisted(&ctx)
        || (core.store.network().is_production()
            && is_ignition_height(&core.store, candidate_h)
            && core.store.latest_height() >= candidate_h);
    if !already_ignited {
        return None;
    }
    let mut msg = GenesisReady {
        chain_context_hash: ctx,
        seed_node_id: node.node_id,
        sig: AuthSig {
            alg_id: node.auth_keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let dig = msg.sign_digest(node.network);
    msg.sig = node.auth_keypair.sign_deterministic(&dig).ok()?;
    Some(msg)
}

/// Resolve a signed local `0x60 GENESIS_READY` to send to a newly connected/reconnected seed peer
/// at the current ignition height `h_next` OR the immediately preceding ignition height `h_next - 1`
/// (e.g. `h_next == 2` or `halt_block + 2`) so lagging seeds can always complete ignition (`#08`).
pub(in crate::p2p::node) fn local_genesis_ready_for_peer(
    node: &NodeInner,
    core: &NodeCore,
    peer_nid: NodeId,
) -> Option<GenesisReady> {
    let h_next = core.store.latest_height() + 1;
    if let Some(msg) = build_local_genesis_ready_for_height(node, core, h_next, peer_nid) {
        return Some(msg);
    }
    if let Some(h_prev) = h_next.checked_sub(1)
        && h_prev >= 1
        && (h_next <= 2 || is_ignition_height(&core.store, h_prev))
    {
        return build_local_genesis_ready_for_height(node, core, h_prev, peer_nid);
    }
    None
}

/// Inbound `0x60 GENESIS_READY` wrapper (`#03`, `#08`):
/// - Delegates canonical validation, persistence, and `StreamStatus` reply to `committee_disputes`.
/// - Resets `core.round_started_at = Instant::now()` when ignition transitions from
///   not-yet-satisfied to satisfied so round 0 gets a full `round_timeout` after ignition (`#03`).
/// - If our node is an authorized seed for `ctx` and already has its own `GenesisReady` (or
///   persisted ignition) for `ctx`, sends a one-shot reciprocal `0x60` reply to a lagging peer (`#08`).
pub(in crate::p2p::node) async fn handle_genesis_ready(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    val: &CborValue,
    send: SendStream,
) {
    let parsed_gr = GenesisReady::from_cbor(val).ok();
    let (h_before, was_ignited, had_sender_sig) = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height() + 1;
        let was_ig = ignition_barrier_satisfied(&core, h);
        let had_sig = parsed_gr.as_ref().is_some_and(|gr| {
            core.genesis_ready_sigs
                .get(&gr.chain_context_hash)
                .is_some_and(|by_seed| by_seed.contains_key(&gr.seed_node_id))
        });
        (h, was_ig, had_sig)
    };

    super::committee_disputes::handle_genesis_ready_stream(&node, val, send).await;

    let reply_msg = {
        let mut core = node.core.lock().unwrap();
        let h_now = core.store.latest_height() + 1;
        let now_ignited = ignition_barrier_satisfied(&core, h_now);
        if h_now == h_before && !was_ignited && now_ignited {
            core.round_started_at = Instant::now();
        }
        if let Some(gr) = parsed_gr
            && !had_sender_sig
            && gr.seed_node_id != node.node_id
        {
            if core
                .genesis_ready_sigs
                .get(&gr.chain_context_hash)
                .is_some_and(|by_seed| by_seed.contains_key(&gr.seed_node_id))
            {
                build_local_genesis_ready_for_height(&node, &core, h_now, peer_node_id)
                    .filter(|m| m.chain_context_hash == gr.chain_context_hash)
            } else if let Some(h_prev) = h_now.checked_sub(1)
                && h_prev >= 1
                && (h_now <= 2 || is_ignition_height(&core.store, h_prev))
                && gr.chain_context_hash == core.store.active_chain_hash(h_prev)
                && gr.seed_node_id == peer_node_id
                && let Some(seeds) = ignition_seed_pubkeys(&core.store, h_prev)
                && let Some(pk) = seeds.get(&gr.seed_node_id)
                && verify_auth_sig(
                    pk,
                    &gr.sign_digest(node.network),
                    &gr.sig,
                    &core.store.params_at(h_prev).enabled_sig_algs,
                )
                .is_ok()
            {
                build_local_genesis_ready_for_height(&node, &core, h_prev, peer_node_id)
                    .filter(|m| m.chain_context_hash == gr.chain_context_hash)
            } else {
                None
            }
        } else {
            None
        }
    };

    if let Some(msg) = reply_msg {
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node, peer_node_id, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_GENESIS_READY,
                    &msg,
                    Duration::from_secs(3),
                )
                .await;
            }
        });
    }
}

