//! RPC transaction preflight, admission, fee estimation, and N07 sequence lock tracking (`SPEC-05 §3.2`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex as StdMutex, OnceLock};

use lemmarium_crypto::{Hash32, WalletId, sha256, verify_auth_sig};
use lemmarium_protocol::bundles::{
    PreflightStaticError, is_reserved_lean_root, scan_static_escapes, validate_module_namespace,
    wallet_concurrency_window,
};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::consensus::{consume_window64, resolve_wallet_pubkey};
use lemmarium_protocol::economics::{
    calc_decompose_sincerity, calc_min_goal_escrow, calc_required_challenge_bond,
    calc_required_commit_deposit, calc_storage_rate_per_kib, calc_transfer_fee_lemma,
};
use lemmarium_protocol::executor::{
    BlockHistoryView, bft_quorum_for_roster, verify_ledger_tx_header_for_pool,
};
use lemmarium_protocol::lean_canon::verify_canonical_source;
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::params::{MAX_GOAL_DEPTH, MIN_BASE_RATE_LEMMA};
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, GoalLeaf, PREFIX_GOAL, PREFIX_REJECT, PREFIX_STUB, PREFIX_WALLET, RejectLeaf,
    StubLeaf, WalletLeaf, key_gas_singleton, key_hash32, key_str,
};
use lemmarium_protocol::state_view::{BlockError, StateTreeId, StateView};
use lemmarium_protocol::types::{
    Lemma, MAX_BLOB_RAW_BYTES, Network, TAG_TX_PROOF_SUBMIT, TxEnvelope, TxHeader, TxPayloadHead,
    is_valid_lean_ident, is_valid_lean_module_name,
};
use tokio::sync::broadcast;

use crate::archive::decode_wire_zstd;
use crate::p2p::node::{NodeCore, RpcTrackedTx, submit_tx_envelope_inner};

use super::{LiveNodeHandle, NodeEvent, PreflightResult, RpcTxError};

const MAX_RPC_TRACKED: usize = 8192;
const MAX_AGGREGATE_MULTI_BLOB_RAW_BYTES: usize = 384 * 1024;

type ReservedFeesTable = BTreeMap<usize, BTreeMap<Hash32, (WalletId, Lemma)>>;

/// Per-`NodeCore` reserved balance ledger for active in-flight `rpc_tracked` transactions (`P3C-06`),
/// preventing concurrent RPC submissions from double-spending a single wallet balance.
static RESERVED_FEES: OnceLock<StdMutex<ReservedFeesTable>> = OnceLock::new();

fn reserved_fees_table() -> &'static StdMutex<ReservedFeesTable> {
    RESERVED_FEES.get_or_init(|| StdMutex::new(BTreeMap::new()))
}

fn core_table_key(core: &NodeCore) -> usize {
    std::ptr::from_ref(core).addr()
}

fn is_active_rpc_status(status: &str) -> bool {
    matches!(
        status,
        "QUEUED_RPC" | "IN_COMMITTEE" | "PRECONFIRMED" | "REJECTED_UNINCLUDED"
    )
}

fn record_reserved_fee(core: &NodeCore, tx_cid: Hash32, sender: WalletId, reserved_lemma: Lemma) {
    if reserved_lemma == 0 {
        return;
    }
    let key = core_table_key(core);
    let mut table = reserved_fees_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    table
        .entry(key)
        .or_default()
        .insert(tx_cid, (sender, reserved_lemma));
}

fn remove_reserved_fee(core: &NodeCore, tx_cid: &Hash32) {
    let key = core_table_key(core);
    let mut table = reserved_fees_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(per_core) = table.get_mut(&key) {
        per_core.remove(tx_cid);
        if per_core.is_empty() {
            table.remove(&key);
        }
    }
}

fn reconcile_reserved_fees(core: &NodeCore) {
    let key = core_table_key(core);
    let mut table = reserved_fees_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(per_core) = table.get_mut(&key) {
        per_core.retain(|cid, _| {
            core.rpc_tracked
                .get(cid)
                .is_some_and(|tr| is_active_rpc_status(&tr.status))
        });
        if per_core.is_empty() {
            table.remove(&key);
        }
    }
}

fn wallet_reserved_fees(
    core: &NodeCore,
    sender: &WalletId,
    exclude_tx_cid: Option<&Hash32>,
) -> Lemma {
    let key = core_table_key(core);
    let table = reserved_fees_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(per_core) = table.get(&key) else {
        return 0;
    };
    let mut total: Lemma = 0;
    for (cid, (w, amt)) in per_core {
        if w != sender || exclude_tx_cid == Some(cid) {
            continue;
        }
        if core
            .rpc_tracked
            .get(cid)
            .is_some_and(|tr| is_active_rpc_status(&tr.status))
        {
            total = total.saturating_add(*amt);
        }
    }
    total
}

impl LiveNodeHandle {
    /// Stateless preflight inspection (`SPEC-05 §3.2 lmr_preflightTx`).
    pub fn preflight_tx(
        &self,
        header: &TxHeader,
        blobs_zstd: &[Vec<u8>],
        allow_unsigned_draft: bool,
    ) -> PreflightResult {
        let mut core = self.inner.core.lock().unwrap();
        prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
        let mut warnings = Vec::new();
        let tx_cid = header.tx_cid();
        let estimated_fee_lemma = estimate_tx_fee(&core, header);

        match validate_rpc_tx_common(
            &core,
            self.inner.network,
            header,
            blobs_zstd,
            allow_unsigned_draft,
            &mut warnings,
        ) {
            Ok(_) => PreflightResult {
                ok: true,
                estimated_fee_lemma,
                tx_cid_opt: Some(tx_cid),
                warnings,
                error_opt: None,
                stderr_preview: None,
            },
            Err(err) => {
                let stderr_preview = match &err {
                    RpcTxError::BadTxOrSource { stderr_preview, .. } => stderr_preview.clone(),
                    _ => None,
                };
                PreflightResult {
                    ok: false,
                    estimated_fee_lemma,
                    tx_cid_opt: Some(tx_cid),
                    warnings,
                    error_opt: Some(err),
                    stderr_preview,
                }
            }
        }
    }

    /// Strict `SPEC-05 §3.2 lmr_sendTx` admission, `N07` sequence lock & live QUIC broadcast!
    pub async fn submit_rpc_tx(
        &self,
        env: TxEnvelope,
    ) -> Result<(Hash32, &'static str), RpcTxError> {
        let tx_cid = env.header.tx_cid();
        let is_compile = env.header.payload_head.is_compile_tx();

        // Phase 1: Atomic N07 idempotency / conflict / W(w) / reserve / full validation under lock
        {
            let mut core = self.inner.core.lock().unwrap();
            prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
            let h = core.store.latest_height();
            let h_next = h + 1;
            let params_next = core.store.params_at(h_next);
            let roster = core.store.roster_at(h).unwrap_or_default();
            if bft_quorum_for_roster(self.inner.network, &params_next, roster.len()).is_none() {
                return Err(RpcTxError::ChainHalted(
                    "chain halted: insufficient independent roster seats".into(),
                ));
            }

            // Idempotent same-tx_cid resubmit -> ALREADY_KNOWN (`SPEC-05 §3.2`)
            if core.rpc_tracked.contains_key(&tx_cid)
                || core.pending_records.contains_key(&tx_cid)
                || core.pending_ledger_txs.iter().any(|t| t.tx_cid() == tx_cid)
                || core.pending_disputes.iter().any(|t| t.tx_cid() == tx_cid)
                || core.store.get_tx_index(&tx_cid).ok().flatten().is_some()
            {
                return Ok((tx_cid, "ALREADY_KNOWN"));
            }

            // Enforce hard cap on tracked RPC transactions (evict 1 inactive entry, else fail closed!)
            if core.rpc_tracked.len() >= MAX_RPC_TRACKED {
                if let Some((&oldest, _)) = core
                    .rpc_tracked
                    .iter()
                    .find(|(_, t)| !is_active_rpc_status(&t.status))
                {
                    if let Some(removed) = core.rpc_tracked.remove(&oldest) {
                        let sk = (removed.sender, removed.seq_num);
                        if core.rpc_seq_locks.get(&sk) == Some(&oldest) {
                            core.rpc_seq_locks.remove(&sk);
                        }
                        remove_reserved_fee(&core, &oldest);
                    }
                } else {
                    return Err(RpcTxError::RateLimited(format!(
                        "RPC transaction tracker full ({MAX_RPC_TRACKED} active in-flight entries)"
                    )));
                }
            }

            let mut warnings = Vec::new();
            let required_fee = validate_rpc_tx_common(
                &core,
                self.inner.network,
                &env.header,
                &env.blobs,
                false,
                &mut warnings,
            )?;

            // Record N07 `(sender, seq_num)` lock until `block_ref + inclusion_window`
            let window_params = if is_compile {
                core.store.params_at(env.header.block_ref)
            } else {
                params_next
            };
            let expires_at_block = env
                .header
                .block_ref
                .saturating_add(window_params.tx_inclusion_window_blocks);
            let init_status = if is_compile {
                "IN_COMMITTEE"
            } else {
                "QUEUED_RPC"
            };
            core.rpc_seq_locks
                .insert((env.header.sender, env.header.seq_num), tx_cid);
            core.rpc_tracked.insert(
                tx_cid,
                RpcTrackedTx {
                    sender: env.header.sender,
                    seq_num: env.header.seq_num,
                    expires_at_block,
                    in_flight_compile: is_compile,
                    status: init_status.to_string(),
                    stderr_preview: None,
                },
            );
            record_reserved_fee(&core, tx_cid, env.header.sender, required_fee);
            let _ = self.inner.event_tx.send(NodeEvent::TxStatus {
                tx_cid,
                status: init_status.to_string(),
                included_block: None,
                da_confirmed: false,
            });
        }

        // Phase 2: Broadcast over live QUIC network (`0x64` / `0x50` + `0x77`)
        if let Err(err_msg) = submit_tx_envelope_inner(self.inner.clone(), env.clone()).await {
            // Roll back local N07 lock & fee reserve if live dispatch rejected
            let mut core = self.inner.core.lock().unwrap();
            core.rpc_tracked.remove(&tx_cid);
            let sk = (env.header.sender, env.header.seq_num);
            if core.rpc_seq_locks.get(&sk) == Some(&tx_cid) {
                core.rpc_seq_locks.remove(&sk);
            }
            remove_reserved_fee(&core, &tx_cid);
            return Err(RpcTxError::BadTxOrSource {
                message: err_msg,
                stderr_preview: None,
            });
        }

        Ok((tx_cid, "QUEUED_RPC"))
    }
}

/// Immediately release any `rpc_seq_locks`, `W(w)` slots & fee reservations whose inclusion window
/// has passed (`SPEC-05 §3.2 N07`, `P3C-06`), including `PRECONFIRMED` / `REJECTED_UNINCLUDED`!
pub(in crate::p2p) fn prune_expired_rpc_tracked(
    core: &mut NodeCore,
    event_tx: &broadcast::Sender<NodeEvent>,
) {
    let h_next = core.store.latest_height() + 1;
    let mut expired_cids = Vec::new();
    for (&cid, tr) in &mut core.rpc_tracked {
        if is_active_rpc_status(&tr.status) && h_next > tr.expires_at_block {
            tr.in_flight_compile = false;
            tr.status = "EXPIRED".to_string();
            expired_cids.push((cid, tr.sender, tr.seq_num));
        }
    }
    for (cid, sender, seq) in expired_cids {
        if core.rpc_seq_locks.get(&(sender, seq)) == Some(&cid) {
            core.rpc_seq_locks.remove(&(sender, seq));
        }
        let _ = event_tx.send(NodeEvent::TxStatus {
            tx_cid: cid,
            status: "EXPIRED".to_string(),
            included_block: None,
            da_confirmed: false,
        });
    }
    // Bound historical tracker map size AND always clean matching seq locks on eviction
    while core.rpc_tracked.len() > MAX_RPC_TRACKED {
        if let Some((&oldest, _)) = core
            .rpc_tracked
            .iter()
            .find(|(_, t)| !is_active_rpc_status(&t.status))
        {
            if let Some(removed) = core.rpc_tracked.remove(&oldest) {
                let sk = (removed.sender, removed.seq_num);
                if core.rpc_seq_locks.get(&sk) == Some(&oldest) {
                    core.rpc_seq_locks.remove(&sk);
                }
            }
        } else {
            break;
        }
    }
    // Sweep any orphaned sequence locks whose tracked tx is absent or no longer active
    core.rpc_seq_locks.retain(|_, cid| {
        core.rpc_tracked
            .get(cid)
            .is_some_and(|tr| is_active_rpc_status(&tr.status))
    });
    reconcile_reserved_fees(core);
}

fn estimate_tx_fee(core: &NodeCore, header: &TxHeader) -> Lemma {
    let h = core.store.latest_height();
    let is_compile = header.payload_head.is_compile_tx();
    let params = if is_compile {
        core.store.params_at(header.block_ref)
    } else {
        core.store.params_at(h + 1)
    };
    let meta = core.store.block_meta(h);
    let ref_meta = if is_compile {
        core.store.block_meta(header.block_ref).or(meta.clone())
    } else {
        meta.clone()
    };
    let base_rate = ref_meta
        .as_ref()
        .map(|m| m.next_base_rate)
        .unwrap_or(MIN_BASE_RATE_LEMMA);
    let ema = ref_meta
        .as_ref()
        .map(|m| m.next_ema_base_rate)
        .unwrap_or(MIN_BASE_RATE_LEMMA);
    let transfer_fee = core
        .store
        .get_leaf(StateTreeId::Gas, &key_gas_singleton())
        .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
        .map(|g| calc_transfer_fee_lemma(params.transfer_base_fee_lemma, g.transfer_mult_bps))
        .unwrap_or(params.transfer_base_fee_lemma);

    let storage_fee = |manifest: &[lemmarium_protocol::types::ContentBlobRef]| -> Lemma {
        let total_raw: u64 = manifest.iter().map(|b| b.raw_bytes as u64).sum();
        if total_raw == 0 {
            return 0;
        }
        let kib = total_raw.div_ceil(1024);
        kib.saturating_mul(calc_storage_rate_per_kib(ema, &params))
    };

    match &header.payload_head {
        TxPayloadHead::ProofSubmit {
            compute_units,
            priority_tip_lemma,
            content_manifest,
            ..
        }
        | TxPayloadHead::ProofPatch {
            compute_units,
            priority_tip_lemma,
            content_manifest,
            ..
        } => {
            let cu = *compute_units as u64;
            cu.saturating_mul(base_rate.saturating_add(*priority_tip_lemma))
                .saturating_add(storage_fee(content_manifest))
        }
        TxPayloadHead::GoalCreate {
            compute_units,
            priority_tip_lemma,
            initial_escrow_lemma,
            content_manifest,
            ..
        } => {
            let cu = *compute_units as u64;
            cu.saturating_mul(base_rate.saturating_add(*priority_tip_lemma))
                .saturating_add(storage_fee(content_manifest))
                .saturating_add(*initial_escrow_lemma)
        }
        TxPayloadHead::GoalDecompose {
            compute_units,
            priority_tip_lemma,
            sincerity_deposit_lemma,
            content_manifest,
            ..
        } => {
            let cu = *compute_units as u64;
            cu.saturating_mul(base_rate.saturating_add(*priority_tip_lemma))
                .saturating_add(storage_fee(content_manifest))
                .saturating_add(*sincerity_deposit_lemma)
        }
        TxPayloadHead::QedTransfer { amount_lemma, .. } => {
            amount_lemma.saturating_add(transfer_fee)
        }
        TxPayloadHead::NodeBond { amount_lemma, .. } => amount_lemma.saturating_add(transfer_fee),
        TxPayloadHead::GoalSponsor { amount_lemma, .. } => {
            amount_lemma.saturating_add(transfer_fee)
        }
        TxPayloadHead::GoalCommit {
            goal_id,
            window_blocks,
            ..
        } => {
            let escrow = core
                .store
                .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                .and_then(|raw| GoalLeaf::decode_canonical(&raw).ok())
                .map(|g| g.escrow_lemma)
                .unwrap_or(0);
            let dep = calc_required_commit_deposit(escrow, ema, *window_blocks, &params)
                .map(|(_, _, req)| req)
                .unwrap_or(params.commit_base_deposit_lemma);
            dep.saturating_add(transfer_fee)
        }
        TxPayloadHead::ProofChallenge { target_tx_cid, .. } => {
            let cu = core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
                .and_then(|r| StubLeaf::decode_canonical(&r).ok())
                .map(|l| l.cu_declared)
                .or_else(|| {
                    core.store
                        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, target_tx_cid))
                        .and_then(|r| RejectLeaf::decode_canonical(&r).ok())
                        .map(|l| l.cu_declared)
                })
                .unwrap_or(1);
            calc_required_challenge_bond(cu, ema, &params).saturating_add(transfer_fee)
        }
        TxPayloadHead::DevnetAirdrop { .. } => 0,
    }
}

fn compute_goal_depth(store: &dyn StateView, parent_goal: &GoalLeaf) -> u8 {
    let mut depth = 0u8;
    let mut cur_parent = parent_goal.parent_id_opt.clone();
    while let Some(pid) = cur_parent {
        depth = depth.saturating_add(1);
        if depth >= MAX_GOAL_DEPTH {
            break;
        }
        cur_parent = store
            .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, &pid))
            .and_then(|r| GoalLeaf::decode_canonical(&r).ok())
            .and_then(|g| g.parent_id_opt);
    }
    depth
}

fn map_pool_block_error(err: BlockError) -> RpcTxError {
    match err {
        BlockError::ProductionDevnetAirdropForbidden => {
            RpcTxError::ForbiddenNamespace(err.to_string())
        }
        BlockError::ProtocolRule(msg)
            if msg.contains("already")
                || msg.contains("duplicate")
                || msg.contains("not open")
                || msg.contains("closed")
                || msg.contains("revoked")
                || msg.contains("active dispute")
                || msg.contains("not active")
                || msg.contains("full") =>
        {
            RpcTxError::StateConflict(msg.to_string())
        }
        other => RpcTxError::BadTxOrSource {
            message: other.to_string(),
            stderr_preview: None,
        },
    }
}

/// Complete role-tiered size, canonicalization, static escape, namespace, lock, consensus
/// precondition, N07 seq, reserved balance, W(w) concurrency & signature check (`SPEC-05 §3.2`, `P3C-02`, `P3C-06`).
fn validate_rpc_tx_common(
    core: &NodeCore,
    expected_network: Network,
    header: &TxHeader,
    blobs_zstd: &[Vec<u8>],
    allow_unsigned_draft: bool,
    warnings: &mut Vec<String>,
) -> Result<Lemma, RpcTxError> {
    let h = core.store.latest_height();
    let h_next = h + 1;
    let is_compile = header.payload_head.is_compile_tx();

    // 1. Network / version / 0xF0 production prohibition / block_ref anchoring (`-32003`, `-32001`)
    if matches!(header.payload_head, TxPayloadHead::DevnetAirdrop { .. })
        && expected_network.is_production()
    {
        return Err(RpcTxError::ForbiddenNamespace(
            "0xF0 DEVNET_AIRDROP is forbidden on Mainnet/Testnet".into(),
        ));
    }
    if header.version != 1 {
        return Err(RpcTxError::BadTxOrSource {
            message: "TxHeader version must be 1".into(),
            stderr_preview: None,
        });
    }
    if header.network != expected_network {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "TxHeader network {:?} does not match node network {:?}",
                header.network, expected_network
            ),
            stderr_preview: None,
        });
    }
    if header.block_ref > h {
        return Err(RpcTxError::BadTxOrSource {
            message: format!("block_ref {} is in the future (tip {h})", header.block_ref),
            stderr_preview: None,
        });
    }

    // Anchor compile txs' params & chain_context_hash to `header.block_ref`,
    // and ensure `active_chain_hash(block_ref) == active_chain_hash(h_next)` across all tx types.
    let params_eff = if is_compile {
        core.store.params_at(header.block_ref)
    } else {
        core.store.params_at(h_next)
    };
    let chain_ctx_ref = core.store.active_chain_hash(header.block_ref);
    let chain_ctx_next = core.store.active_chain_hash(h_next);
    if chain_ctx_ref != chain_ctx_next {
        return Err(RpcTxError::BadTxOrSource {
            message: "TxHeader block_ref crosses social recovery boundary".into(),
            stderr_preview: None,
        });
    }
    let expected_ctx = if is_compile {
        chain_ctx_ref
    } else {
        chain_ctx_next
    };
    if header.chain_context_hash != expected_ctx {
        return Err(RpcTxError::BadTxOrSource {
            message: "TxHeader chain_context_hash mismatch".into(),
            stderr_preview: None,
        });
    }

    // Inclusion window check (`block_ref`)
    if h_next > header.block_ref.saturating_add(params_eff.tx_inclusion_window_blocks) {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "block_ref {} outside inclusion window for next block {} (window {})",
                header.block_ref, h_next, params_eff.tx_inclusion_window_blocks
            ),
            stderr_preview: None,
        });
    }

    // 2. Role-tiered size gating (`SPEC-05 §3.2 #2`, `-32013 PAYLOAD_TOO_LARGE`)
    let hdr_bytes = header.encode_canonical().len();
    if hdr_bytes > params_eff.max_tx_header_bytes {
        return Err(RpcTxError::PayloadTooLarge(format!(
            "TxHeader {} B exceeds {} B limit",
            hdr_bytes, params_eff.max_tx_header_bytes
        )));
    }
    let env_est = TxEnvelope {
        header: header.clone(),
        blobs: blobs_zstd.to_vec(),
    }
    .encode_canonical()
    .len();
    if env_est > params_eff.max_tx_envelope_bytes {
        return Err(RpcTxError::PayloadTooLarge(format!(
            "TxEnvelope {} B exceeds {} B limit",
            env_est, params_eff.max_tx_envelope_bytes
        )));
    }

    let manifest = header.payload_head.content_manifest();
    if manifest.len() != blobs_zstd.len() {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "blob count {} does not match content_manifest len {}",
                blobs_zstd.len(),
                manifest.len()
            ),
            stderr_preview: None,
        });
    }

    // Exact `(tx_kind -> blob count, per-index role, raw/compressed caps)` enforcement (`P3C-02`):
    // prevents smuggling `role = 5` into compile txs to bypass canonicalization & static escape scans!
    match &header.payload_head {
        TxPayloadHead::ProofSubmit { .. } => {
            if manifest.len() != 1 || manifest[0].role != 1 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x01 ProofSubmit requires exactly 1 blob with role=1".into(),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::ProofPatch { .. } => {
            if manifest.len() != 1 || manifest[0].role != 6 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x03 ProofPatch requires exactly 1 blob with role=6".into(),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::GoalCreate { .. } => {
            if manifest.len() != 1 || manifest[0].role != 2 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x20 GoalCreate requires exactly 1 blob with role=2".into(),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::GoalDecompose { subgoals, .. } => {
            if !(2..=32).contains(&subgoals.len()) {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x22 GoalDecompose requires 2..=32 subgoals".into(),
                    stderr_preview: None,
                });
            }
            if manifest.len() != 1 + subgoals.len() {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!(
                        "0x22 GoalDecompose requires {} blobs (1 bridge + {} subgoals), got {}",
                        1 + subgoals.len(),
                        subgoals.len(),
                        manifest.len()
                    ),
                    stderr_preview: None,
                });
            }
            if manifest[0].role != 3 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x22 GoalDecompose blob[0] must have role=3".into(),
                    stderr_preview: None,
                });
            }
            for (idx, b) in manifest[1..].iter().enumerate() {
                if b.role != 4 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: format!(
                            "0x22 GoalDecompose blob[{}] must have role=4",
                            idx + 1
                        ),
                        stderr_preview: None,
                    });
                }
            }
        }
        TxPayloadHead::ProofChallenge { challenge_kind, .. } => match *challenge_kind {
            1 | 2 => {
                if !manifest.is_empty() {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x02 challenge_kind 1/2 must have 0 evidence blobs".into(),
                        stderr_preview: None,
                    });
                }
            }
            3 | 4 => {
                if manifest.len() != 1 || manifest[0].role != 5 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x02 challenge_kind 3/4 requires exactly 1 blob with role=5"
                            .into(),
                        stderr_preview: None,
                    });
                }
            }
            5 => {
                if manifest.is_empty() || manifest.len() > 33 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x02 challenge_kind 5 requires 1..=33 blobs with role=5".into(),
                        stderr_preview: None,
                    });
                }
                for (idx, b) in manifest.iter().enumerate() {
                    if b.role != 5 {
                        return Err(RpcTxError::BadTxOrSource {
                            message: format!(
                                "0x02 challenge_kind 5 blob[{idx}] must have role=5"
                            ),
                            stderr_preview: None,
                        });
                    }
                }
            }
            other => {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("invalid 0x02 challenge_kind {other}"),
                    stderr_preview: None,
                });
            }
        },
        _ => {
            if !manifest.is_empty() || !blobs_zstd.is_empty() {
                return Err(RpcTxError::BadTxOrSource {
                    message: "direct ledger transaction must not carry content blobs".into(),
                    stderr_preview: None,
                });
            }
        }
    }

    // Per-blob & aggregate decompression, hash, canonicalization & static-escape verification
    let mut subgoal_comp_total = 0usize;
    let mut subgoal_raw_total = 0usize;
    let mut aggregate_raw_total = 0usize;
    for (idx, (bref, zstd_bytes)) in manifest.iter().zip(blobs_zstd.iter()).enumerate() {
        let (max_comp, max_raw): (usize, usize) = match bref.role {
            1 | 3 | 5 | 6 => (65_536, MAX_BLOB_RAW_BYTES as usize),
            2 => (8_192, 32_768),
            4 => (32_768, 32_768),
            other => {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("invalid ContentBlobRef role {other} at blob {idx}"),
                    stderr_preview: None,
                });
            }
        };
        if bref.raw_bytes == 0 {
            return Err(RpcTxError::BadTxOrSource {
                message: format!("blob[{idx}] raw_bytes must be >= 1"),
                stderr_preview: None,
            });
        }
        if zstd_bytes.len() > max_comp {
            return Err(RpcTxError::PayloadTooLarge(format!(
                "blob[{idx}] (role {}) compressed {} B > {} B",
                bref.role,
                zstd_bytes.len(),
                max_comp
            )));
        }
        if (bref.raw_bytes as usize) > max_raw {
            return Err(RpcTxError::PayloadTooLarge(format!(
                "blob[{idx}] (role {}) declared raw_bytes {} B > {} B",
                bref.role, bref.raw_bytes, max_raw
            )));
        }
        let raw = decode_wire_zstd(zstd_bytes, max_raw).map_err(|e| RpcTxError::BadTxOrSource {
            message: format!("blob[{idx}] invalid wire zstd: {e}"),
            stderr_preview: None,
        })?;
        if raw.len() != bref.raw_bytes as usize {
            return Err(RpcTxError::BadTxOrSource {
                message: format!(
                    "blob[{idx}] raw length {} != declared {}",
                    raw.len(),
                    bref.raw_bytes
                ),
                stderr_preview: None,
            });
        }
        if sha256(&raw) != bref.cid {
            return Err(RpcTxError::BadTxOrSource {
                message: format!("blob[{idx}] SHA256 != content_manifest.cid"),
                stderr_preview: None,
            });
        }
        if chunk_root(&raw).ok() != Some(bref.chunk_root) {
            return Err(RpcTxError::BadTxOrSource {
                message: format!("blob[{idx}] chunk_root mismatch"),
                stderr_preview: None,
            });
        }
        aggregate_raw_total = aggregate_raw_total.saturating_add(raw.len());
        if manifest.len() > 1 && aggregate_raw_total > MAX_AGGREGATE_MULTI_BLOB_RAW_BYTES {
            return Err(RpcTxError::PayloadTooLarge(format!(
                "aggregate blob raw size {aggregate_raw_total} B exceeds 384 KiB cap"
            )));
        }
        if bref.role == 4 {
            subgoal_comp_total = subgoal_comp_total.saturating_add(zstd_bytes.len());
            subgoal_raw_total = subgoal_raw_total.saturating_add(raw.len());
            if subgoal_comp_total > 32_768 || subgoal_raw_total > 131_072 {
                return Err(RpcTxError::PayloadTooLarge(format!(
                    "0x22 subgoal blobs total ({subgoal_comp_total} B comp / {subgoal_raw_total} B raw) exceeds 32 KiB / 128 KiB cap"
                )));
            }
        }
        // ALL compile tx blobs MUST pass canonicalization + static escape scan (never bypassed by role!)
        if is_compile {
            if let Err(ce) = verify_canonical_source(&raw) {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("blob[{idx}] is not SPEC-02 §1 canonical: {ce}"),
                    stderr_preview: Some(format!("canonicalization error: {ce}")),
                });
            }
            let txt = String::from_utf8(raw).map_err(|_| RpcTxError::BadTxOrSource {
                message: format!("blob[{idx}] invalid UTF-8"),
                stderr_preview: None,
            })?;
            if let Err(se) = scan_static_escapes(&txt) {
                let msg = match se {
                    PreflightStaticError::StaticEscape(m)
                    | PreflightStaticError::ForbiddenNamespace(m)
                    | PreflightStaticError::BadNamespaceFormat(m) => m,
                };
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("blob[{idx}] static escape violation: {msg}"),
                    stderr_preview: Some(msg),
                });
            }
        }
    }

    // 3. Shared compile tx consensus preconditions (`cu`, `foundation`, `deps_lock`) + per-action checks
    if is_compile {
        let meta_ref = core
            .store
            .block_meta(header.block_ref)
            .ok_or_else(|| RpcTxError::BadTxOrSource {
                message: format!("missing historical block_meta for block_ref {}", header.block_ref),
                stderr_preview: None,
            })?;
        let (foundation, cu_declared, deps_lock) = match &header.payload_head {
            TxPayloadHead::ProofSubmit {
                foundation,
                compute_units,
                deps_lock,
                ..
            }
            | TxPayloadHead::ProofPatch {
                foundation,
                compute_units,
                deps_lock,
                ..
            }
            | TxPayloadHead::GoalCreate {
                foundation,
                compute_units,
                deps_lock,
                ..
            }
            | TxPayloadHead::GoalDecompose {
                foundation,
                compute_units,
                deps_lock,
                ..
            } => (foundation.as_str(), *compute_units, deps_lock),
            _ => unreachable!(),
        };

        if cu_declared == 0 || cu_declared > params_eff.max_tx_cu {
            return Err(RpcTxError::BadTxOrSource {
                message: format!(
                    "compute_units {cu_declared} out of bounds (1..={})",
                    params_eff.max_tx_cu
                ),
                stderr_preview: None,
            });
        }
        if !core
            .store
            .active_foundations_at(header.block_ref)
            .iter()
            .any(|f| f == foundation)
        {
            return Err(RpcTxError::BadTxOrSource {
                message: format!(
                    "foundation '{foundation}' is not active at block_ref {}",
                    header.block_ref
                ),
                stderr_preview: None,
            });
        }
        validate_compile_deps_lock(&core.store, deps_lock)?;

        match &header.payload_head {
            TxPayloadHead::ProofSubmit {
                module_name,
                tags,
                goal_close,
                ..
            } => {
                validate_proof_submit_module_name(module_name, &header.sender)?;
                if tags.len() > 8 || tags.iter().any(|t| t.len() > 32) {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x01 tags exceed limits (<= 8 tags, <= 32 B each)".into(),
                        stderr_preview: None,
                    });
                }
                if core.store.resolve_module_lock(module_name).is_some() {
                    return Err(RpcTxError::StateConflict(format!(
                        "module_name '{module_name}' is already locked in 0x12"
                    )));
                }
                if let Some(gc) = goal_close {
                    if gc.goal_id.is_empty() || gc.goal_id.len() > 256 {
                        return Err(RpcTxError::BadTxOrSource {
                            message: "0x01 goal_close goal_id must be 1..=256 B".into(),
                            stderr_preview: None,
                        });
                    }
                    if !is_valid_lean_ident(&gc.target_decl) {
                        return Err(RpcTxError::BadTxOrSource {
                            message: format!(
                                "0x01 goal_close target_decl '{}' is not a valid Lean identifier",
                                gc.target_decl
                            ),
                            stderr_preview: None,
                        });
                    }
                    let goal = core
                        .store
                        .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, &gc.goal_id))
                        .and_then(|r| GoalLeaf::decode_canonical(&r).ok())
                        .ok_or_else(|| {
                            RpcTxError::StateConflict(format!(
                                "goal_close target goal '{}' not found",
                                gc.goal_id
                            ))
                        })?;
                    if !goal.is_open() || goal.reopen_epoch != gc.reopen_epoch {
                        return Err(RpcTxError::StateConflict(format!(
                            "goal_close target '{}' is not open or reopen_epoch mismatch (expected {})",
                            gc.goal_id, goal.reopen_epoch
                        )));
                    }
                }
            }
            TxPayloadHead::ProofPatch {
                target_tx_cid,
                deps_lock,
                ..
            } => {
                let target_leaf = core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
                    .and_then(|r| StubLeaf::decode_canonical(&r).ok())
                    .ok_or_else(|| {
                        RpcTxError::StateConflict(format!(
                            "0x03 patch target {} not found in 0x11",
                            hex::encode(&target_tx_cid[..4])
                        ))
                    })?;
                if target_leaf.tx_kind != TAG_TX_PROOF_SUBMIT {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x03 patch target must be a 0x01 ProofSubmit stub".into(),
                        stderr_preview: None,
                    });
                }
                if !matches!(
                    target_leaf.status,
                    StubLeaf::STATUS_REVOKED_UNSOUND | StubLeaf::STATUS_TAINTED
                ) {
                    return Err(RpcTxError::StateConflict(
                        "0x03 patch target is already healthy (must be REVOKED_UNSOUND or TAINTED)"
                            .into(),
                    ));
                }
                if deps_lock.values().any(|cid| cid == target_tx_cid) {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x03 ProofPatch cannot list target_tx_cid in deps_lock".into(),
                        stderr_preview: None,
                    });
                }
            }
            TxPayloadHead::GoalCreate {
                goal_id,
                title,
                compute_units,
                initial_escrow_lemma,
                ..
            } => {
                if !(1..=10).contains(compute_units) {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x20 GoalCreate compute_units must be 1..=10".into(),
                        stderr_preview: None,
                    });
                }
                if goal_id.is_empty() || goal_id.len() > 256 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x20 goal_id must be 1..=256 B".into(),
                        stderr_preview: None,
                    });
                }
                if title.is_empty() || title.len() > 512 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x20 title must be 1..=512 B".into(),
                        stderr_preview: None,
                    });
                }
                if core
                    .store
                    .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                    .is_some()
                {
                    return Err(RpcTxError::StateConflict(format!(
                        "goal_id '{goal_id}' already exists"
                    )));
                }
                let min_esc = calc_min_goal_escrow(meta_ref.next_ema_base_rate);
                if *initial_escrow_lemma < min_esc {
                    return Err(RpcTxError::BadTxOrSource {
                        message: format!(
                            "initial_escrow_lemma {initial_escrow_lemma} < min {min_esc}"
                        ),
                        stderr_preview: None,
                    });
                }
            }
            TxPayloadHead::GoalDecompose {
                parent_goal_id,
                bridge_weight_bps,
                sincerity_deposit_lemma,
                subgoals,
                ..
            } => {
                if parent_goal_id.is_empty() || parent_goal_id.len() > 256 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x22 parent_goal_id must be 1..=256 B".into(),
                        stderr_preview: None,
                    });
                }
                let total_w: u32 = (*bridge_weight_bps as u32)
                    + subgoals.iter().map(|s| s.weight_bps as u32).sum::<u32>();
                if total_w != 10_000 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: format!(
                            "0x22 bridge_weight_bps + subgoal weights ({total_w}) must equal 10000"
                        ),
                        stderr_preview: None,
                    });
                }
                let parent = core
                    .store
                    .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, parent_goal_id))
                    .and_then(|r| GoalLeaf::decode_canonical(&r).ok())
                    .ok_or_else(|| {
                        RpcTxError::StateConflict(format!(
                            "parent goal '{parent_goal_id}' not found"
                        ))
                    })?;
                if !parent.is_open() {
                    return Err(RpcTxError::StateConflict(format!(
                        "parent goal '{parent_goal_id}' is not open"
                    )));
                }
                if compute_goal_depth(&core.store, &parent) >= MAX_GOAL_DEPTH {
                    return Err(RpcTxError::BadTxOrSource {
                        message: format!(
                            "0x22 parent goal '{parent_goal_id}' already at max depth {MAX_GOAL_DEPTH}"
                        ),
                        stderr_preview: None,
                    });
                }
                let mut seen_subgoals = BTreeSet::new();
                for sub in subgoals {
                    if sub.goal_id.is_empty() || sub.goal_id.len() > 256 || sub.weight_bps > 10_000
                    {
                        return Err(RpcTxError::BadTxOrSource {
                            message: "0x22 subgoal has invalid goal_id length or weight_bps".into(),
                            stderr_preview: None,
                        });
                    }
                    if sub.goal_id == *parent_goal_id || !seen_subgoals.insert(sub.goal_id.as_str())
                    {
                        return Err(RpcTxError::BadTxOrSource {
                            message: format!(
                                "0x22 duplicate or self-referential subgoal '{}'",
                                sub.goal_id
                            ),
                            stderr_preview: None,
                        });
                    }
                    if core
                        .store
                        .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, &sub.goal_id))
                        .is_some()
                    {
                        return Err(RpcTxError::StateConflict(format!(
                            "subgoal '{}' already exists",
                            sub.goal_id
                        )));
                    }
                }
                let expected_sin = calc_decompose_sincerity(meta_ref.next_ema_base_rate);
                if *sincerity_deposit_lemma != expected_sin {
                    return Err(RpcTxError::BadTxOrSource {
                        message: format!(
                            "sincerity_deposit_lemma {sincerity_deposit_lemma} != expected {expected_sin}"
                        ),
                        stderr_preview: None,
                    });
                }
            }
            _ => unreachable!(),
        }
    }

    // 4. Wallet lookup, pubkey/signature check, 64-slot window, N07 seq lock & W(w) cap
    let wallet = core
        .store
        .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &header.sender))
        .and_then(|r| WalletLeaf::decode_canonical(&r).ok())
        .unwrap_or_default();

    let tx_cid = header.tx_cid();
    let mut sig_verified = false;
    match resolve_wallet_pubkey(
        &header.sender,
        wallet.auth_pubkey_opt.as_ref(),
        header.sender_pubkey_opt.as_ref(),
    ) {
        Ok(pk) => {
            if let Err(e) = verify_auth_sig(&pk, &tx_cid, &header.sig, &params_eff.enabled_sig_algs)
            {
                if allow_unsigned_draft {
                    warnings.push("unsigned_or_draft_signature_skipped".to_string());
                } else {
                    return Err(RpcTxError::BadTxOrSource {
                        message: format!("invalid TxHeader signature: {e}"),
                        stderr_preview: None,
                    });
                }
            } else {
                sig_verified = true;
            }
        }
        Err(e) => {
            if allow_unsigned_draft {
                warnings.push(format!("draft_pubkey_warning: {e}"));
            } else {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("wallet pubkey resolution failed: {e}"),
                    stderr_preview: None,
                });
            }
        }
    }

    // 64-slot sliding sequence window check
    if let Err(e) = consume_window64(wallet.base_seq, wallet.bitmap, header.seq_num) {
        return Err(RpcTxError::SequenceConflict {
            message: format!("sequence {} rejected by 64-slot window: {e}", header.seq_num),
            expected_seq: wallet.base_seq + 1,
            expires_at_block: None,
        });
    }

    // N07 in-flight `(sender, seq_num)` conflict check (already pruned for expired entries!)
    if let Some(&other_cid) = core.rpc_seq_locks.get(&(header.sender, header.seq_num))
        && other_cid != tx_cid
    {
        let exp = core
            .rpc_tracked
            .get(&other_cid)
            .map(|t| t.expires_at_block);
        return Err(RpcTxError::SequenceConflict {
            message: format!(
                "seq_num {} is occupied by pending tx {} until block {}",
                header.seq_num,
                hex::encode(&other_cid[..4]),
                exp.unwrap_or(h_next)
            ),
            expected_seq: header.seq_num + 1,
            expires_at_block: exp,
        });
    }

    // Wallet balance + in-flight reserved balance check (`P3C-06`)
    let required_fee = estimate_tx_fee(core, header);
    let reserved = wallet_reserved_fees(core, &header.sender, Some(&tx_cid));
    let total_needed = required_fee.saturating_add(reserved);
    if required_fee > 0 && total_needed > wallet.balance {
        return Err(RpcTxError::InsufficientFunds {
            required_lemma: total_needed,
            balance_lemma: wallet.balance,
            message: format!(
                "insufficient funds: need {required_fee} lemma (+ {reserved} reserved in-flight), balance {}",
                wallet.balance
            ),
        });
    }

    // 5. Delegate non-compile ledger & dispute txs (`0x02/0x10/0x11/0x21/0x23/0xF0`)
    //    to the hardened consensus pool verifier (`P3C-02`)!
    if !is_compile {
        if !allow_unsigned_draft || sig_verified {
            verify_ledger_tx_header_for_pool(&core.store, &core.store, header, h_next)
                .map_err(map_pool_block_error)?;
        } else {
            validate_unsigned_ledger_draft_preconditions(core, header, h_next)?;
        }
    }

    if is_compile {
        let base_rate = core
            .store
            .block_meta(h)
            .map(|m| m.next_base_rate)
            .unwrap_or(MIN_BASE_RATE_LEMMA);
        let w_cap = wallet_concurrency_window(wallet.balance, base_rate) as usize;
        let active_compile_count = core
            .rpc_tracked
            .iter()
            .filter(|(cid, t)| t.sender == header.sender && t.in_flight_compile && **cid != tx_cid)
            .count();
        if active_compile_count >= w_cap {
            return Err(RpcTxError::RateLimited(format!(
                "wallet concurrency window W(w) = {w_cap} saturated ({active_compile_count} in-flight compile txs)"
            )));
        }
    }

    Ok(required_fee)
}

/// Non-signature economic & state precondition checks used ONLY for unsigned `lmr_preflightTx`
/// drafts of direct ledger / dispute transactions (`0x02/0x10/0x11/0x21/0x23`).
fn validate_unsigned_ledger_draft_preconditions(
    core: &NodeCore,
    header: &TxHeader,
    h_next: u64,
) -> Result<(), RpcTxError> {
    let params_h = core.store.params_at(h_next);
    let gas_prev = core
        .store
        .get_leaf(StateTreeId::Gas, &key_gas_singleton())
        .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok());
    let current_transfer_fee = gas_prev
        .as_ref()
        .map(|g| calc_transfer_fee_lemma(params_h.transfer_base_fee_lemma, g.transfer_mult_bps))
        .unwrap_or(params_h.transfer_base_fee_lemma);
    let ema_prev = gas_prev
        .as_ref()
        .map(|g| g.ema_base_rate)
        .unwrap_or(MIN_BASE_RATE_LEMMA);

    match &header.payload_head {
        TxPayloadHead::QedTransfer {
            to_wallet,
            amount_lemma,
            max_fee_lemma,
            ..
        } => {
            if *to_wallet == header.sender || *amount_lemma == 0 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "invalid 0x10 transfer target or zero amount".into(),
                    stderr_preview: None,
                });
            }
            if *max_fee_lemma < current_transfer_fee {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!(
                        "0x10 max_fee_lemma {max_fee_lemma} < current_transfer_fee {current_transfer_fee}"
                    ),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::NodeBond {
            amount_lemma,
            max_fee_lemma,
            register_opt,
            ..
        } => {
            if *max_fee_lemma < current_transfer_fee {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x11 max_fee_lemma < current_transfer_fee".into(),
                    stderr_preview: None,
                });
            }
            if register_opt.is_some() && *amount_lemma != params_h.earned_bond_floor_lemma {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x11 register amount must equal earned_bond_floor_lemma".into(),
                    stderr_preview: None,
                });
            }
            if register_opt.is_none() && *amount_lemma == 0 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x11 top-up amount must be > 0".into(),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::GoalSponsor {
            goal_id,
            amount_lemma,
            max_fee_lemma,
        } => {
            if *max_fee_lemma < current_transfer_fee {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x21 max_fee_lemma < current_transfer_fee".into(),
                    stderr_preview: None,
                });
            }
            if *amount_lemma < calc_min_goal_escrow(ema_prev) {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x21 sponsor amount below minimum".into(),
                    stderr_preview: None,
                });
            }
            let g = core
                .store
                .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                .and_then(|r| GoalLeaf::decode_canonical(&r).ok())
                .ok_or_else(|| RpcTxError::StateConflict("0x21 target goal missing".into()))?;
            if !g.is_open() {
                return Err(RpcTxError::StateConflict(
                    "0x21 target goal not open".into(),
                ));
            }
        }
        TxPayloadHead::GoalCommit {
            goal_id,
            reopen_epoch,
            window_blocks,
            max_deposit_lemma,
            max_fee_lemma,
            ..
        } => {
            if *max_fee_lemma < current_transfer_fee {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x23 max_fee_lemma < current_transfer_fee".into(),
                    stderr_preview: None,
                });
            }
            let g = core
                .store
                .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                .and_then(|r| GoalLeaf::decode_canonical(&r).ok())
                .ok_or_else(|| RpcTxError::StateConflict("0x23 target goal missing".into()))?;
            if !g.is_open() || g.reopen_epoch != *reopen_epoch {
                return Err(RpcTxError::StateConflict(
                    "0x23 target goal closed or reopen_epoch mismatch".into(),
                ));
            }
            let (_, _, req) =
                calc_required_commit_deposit(g.escrow_lemma, ema_prev, *window_blocks, &params_h)
                    .map_err(|_| RpcTxError::BadTxOrSource {
                        message: "0x23 window_blocks out of range".into(),
                        stderr_preview: None,
                    })?;
            if *max_deposit_lemma < req {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("0x23 max_deposit_lemma {max_deposit_lemma} < required {req}"),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::ProofChallenge {
            target_tx_cid,
            challenge_kind,
            max_bond_lemma,
            ..
        } => {
            let cu = match *challenge_kind {
                1..=4 => {
                    let stub = core
                        .store
                        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
                        .and_then(|r| StubLeaf::decode_canonical(&r).ok())
                        .ok_or_else(|| {
                            RpcTxError::StateConflict("0x02 target stub missing in 0x11".into())
                        })?;
                    stub.cu_declared
                }
                5 => {
                    let rej = core
                        .store
                        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, target_tx_cid))
                        .and_then(|r| RejectLeaf::decode_canonical(&r).ok())
                        .ok_or_else(|| {
                            RpcTxError::StateConflict("0x02 kind=5 target missing in 0x15".into())
                        })?;
                    rej.cu_declared
                }
                _ => {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "invalid 0x02 challenge_kind".into(),
                        stderr_preview: None,
                    });
                }
            };
            let req_bond = calc_required_challenge_bond(cu, ema_prev, &params_h);
            if *max_bond_lemma < req_bond {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("0x02 max_bond_lemma {max_bond_lemma} < required {req_bond}"),
                    stderr_preview: None,
                });
            }
        }
        _ => {}
    }
    Ok(())
}

/// Reject reserved Lean 4 / Lemmarium root namespaces case-insensitively on `deps_lock` keys
/// (`R2C-13`) and enforce syntactic validity before admitting any compile tx.
fn validate_deps_lock_key(dep_mod: &str) -> Result<(), RpcTxError> {
    let first_seg = dep_mod.split('.').next().unwrap_or("");
    if is_reserved_lean_root(first_seg) {
        return Err(RpcTxError::ForbiddenNamespace(format!(
            "deps_lock key '{dep_mod}' uses reserved Lean namespace '{first_seg}'"
        )));
    }
    if !is_valid_lean_module_name(dep_mod) {
        return Err(RpcTxError::BadTxOrSource {
            message: format!("deps_lock contains invalid Lean module name '{dep_mod}'"),
            stderr_preview: None,
        });
    }
    Ok(())
}

fn validate_compile_deps_lock(
    store: &dyn StateView,
    deps_lock: &BTreeMap<String, Hash32>,
) -> Result<(), RpcTxError> {
    if deps_lock.len() > 128 {
        return Err(RpcTxError::BadTxOrSource {
            message: "deps_lock exceeds 128 entries".into(),
            stderr_preview: None,
        });
    }
    if encode_cbor(&CborValue::from_deps_lock(deps_lock)).len() > 8_192 {
        return Err(RpcTxError::PayloadTooLarge(
            "deps_lock CBOR exceeds 8192 bytes".into(),
        ));
    }
    for (dep_mod, dep_cid) in deps_lock {
        validate_deps_lock_key(dep_mod)?;
        let dep_leaf = store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, dep_cid))
            .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
            .ok_or_else(|| RpcTxError::BadTxOrSource {
                message: format!(
                    "missing dependency '{dep_mod}' ({})",
                    hex::encode(&dep_cid[..4])
                ),
                stderr_preview: None,
            })?;
        if dep_leaf.tx_kind != TAG_TX_PROOF_SUBMIT || !dep_leaf.is_healthy() {
            return Err(RpcTxError::StateConflict(format!(
                "dependency '{dep_mod}' ({}) is not a healthy 0x01 stub",
                hex::encode(&dep_cid[..4])
            )));
        }
    }
    Ok(())
}

fn validate_proof_submit_module_name(
    module_name: &str,
    sender: &WalletId,
) -> Result<(), RpcTxError> {
    match validate_module_namespace(module_name, sender) {
        Ok(()) => {}
        Err(PreflightStaticError::ForbiddenNamespace(m)) => {
            return Err(RpcTxError::ForbiddenNamespace(m));
        }
        Err(PreflightStaticError::BadNamespaceFormat(m))
        | Err(PreflightStaticError::StaticEscape(m)) => {
            return Err(RpcTxError::BadTxOrSource {
                message: m,
                stderr_preview: None,
            });
        }
    }
    if !is_valid_lean_module_name(module_name) {
        return Err(RpcTxError::BadTxOrSource {
            message: format!("invalid Lean module_name '{module_name}'"),
            stderr_preview: None,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockStateView {
        leaves: BTreeMap<(StateTreeId, Vec<u8>), Vec<u8>>,
    }

    impl StateView for MockStateView {
        fn get_leaf(&self, tree: StateTreeId, key_bytes: &[u8]) -> Option<Vec<u8>> {
            self.leaves.get(&(tree, key_bytes.to_vec())).cloned()
        }

        fn scan_prefix(&self, tree: StateTreeId, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.leaves
                .iter()
                .filter(|((t, k), _)| *t == tree && k.starts_with(prefix))
                .map(|((_, k), v)| (k.clone(), v.clone()))
                .collect()
        }
    }

    fn healthy_stub_leaf(sender: WalletId) -> StubLeaf {
        StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".to_string(),
            stub_cid_opt: Some([0x22; 32]),
            exported_decls_hash: [0x33; 32],
            used_dep_cids_sorted: Vec::new(),
            taint_reasons_sorted: Vec::new(),
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender,
            cu_declared: 1,
            signers_sorted: vec![[0x44; 32]],
        }
    }

    #[test]
    fn r2c_13_deps_lock_and_module_name_reject_reserved_lean_roots_case_insensitively() {
        let sender = [0xAB; 32];
        let dep_cid = [0x11; 32];
        let mut store = MockStateView::default();
        store.leaves.insert(
            (StateTreeId::Stubs, key_hash32(PREFIX_STUB, &dep_cid)),
            healthy_stub_leaf(sender).encode_canonical(),
        );

        // Even when dep_cid resolves to a valid healthy 0x01 stub, reserved Lean roots in
        // `deps_lock` MUST be rejected case-insensitively with `ForbiddenNamespace` (`-32003`)!
        for bad_dep in [
            "Mathlib.Fake",
            "mathlib.Foo",
            "Lean.Bar",
            "lean.Core",
            "IO.Evil",
            "io.Fs",
            "Init.Prelude",
            "System.Env",
            "_LmrWrap.Injected",
            "Lemmarium.Spoof",
        ] {
            let mut deps = BTreeMap::new();
            deps.insert(bad_dep.to_string(), dep_cid);
            let Err(err) = validate_compile_deps_lock(&store, &deps) else {
                panic!("deps_lock key '{bad_dep}' must be rejected");
            };
            assert!(
                matches!(err, RpcTxError::ForbiddenNamespace(_)),
                "expected ForbiddenNamespace for '{bad_dep}', got {err:?}"
            );
        }

        // Non-reserved valid dependency pointing to a healthy stub is accepted
        let mut good_deps = BTreeMap::new();
        good_deps.insert("ValidLib.Helper".to_string(), dep_cid);
        assert!(validate_compile_deps_lock(&store, &good_deps).is_ok());

        // Case-insensitive reserved root on `module_name` (e.g. `"mathlib.Foo"`) is rejected
        for bad_mod in ["mathlib.Foo", "Mathlib.Fake", "Lean.Bar", "IO.Evil"] {
            let Err(err) = validate_proof_submit_module_name(bad_mod, &sender) else {
                panic!("module_name '{bad_mod}' must be rejected");
            };
            assert!(
                matches!(err, RpcTxError::ForbiddenNamespace(_)),
                "expected ForbiddenNamespace for module '{bad_mod}', got {err:?}"
            );
        }

        // Owned personal namespace succeeds
        let own_mod = format!("U_{}.ValidProof", hex::encode(&sender[..8]));
        assert!(validate_proof_submit_module_name(&own_mod, &sender).is_ok());
    }
}
