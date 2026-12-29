//! RPC transaction preflight, admission, fee estimation, and N07 sequence lock tracking (`SPEC-05 §3.2`).

use lemmarium_crypto::{Hash32, sha256, verify_auth_sig};
use lemmarium_protocol::bundles::{
    PreflightStaticError, scan_static_escapes, validate_module_namespace, wallet_concurrency_window,
};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::consensus::{consume_window64, resolve_wallet_pubkey};
use lemmarium_protocol::economics::{
    calc_decompose_sincerity, calc_min_goal_escrow, calc_required_challenge_bond,
    calc_required_commit_deposit, calc_storage_rate_per_kib, calc_transfer_fee_lemma,
};
use lemmarium_protocol::executor::{BlockHistoryView, bft_quorum_for_roster};
use lemmarium_protocol::lean_canon::verify_canonical_source;
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, GoalLeaf, PREFIX_REJECT, PREFIX_STUB, PREFIX_WALLET, RejectLeaf, StubLeaf,
    WalletLeaf, key_gas_singleton, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{Lemma, Network, TxEnvelope, TxHeader, TxPayloadHead};
use tokio::sync::broadcast;

use crate::archive::decode_wire_zstd;
use crate::p2p::node::{NodeCore, RpcTrackedTx, submit_tx_envelope_inner};

use super::{LiveNodeHandle, NodeEvent, PreflightResult, RpcTxError};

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

        // Phase 1: Atomic N07 idempotency / conflict / W(w) / full validation under lock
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

            let mut warnings = Vec::new();
            validate_rpc_tx_common(
                &core,
                self.inner.network,
                &env.header,
                &env.blobs,
                false,
                &mut warnings,
            )?;

            // Record N07 `(sender, seq_num)` lock until `block_ref + inclusion_window`
            let ref_params = core.store.params_at(env.header.block_ref.max(1));
            let expires_at_block = env
                .header
                .block_ref
                .saturating_add(ref_params.tx_inclusion_window_blocks);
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
            let _ = self.inner.event_tx.send(NodeEvent::TxStatus {
                tx_cid,
                status: init_status.to_string(),
                included_block: None,
                da_confirmed: false,
            });
        }

        // Phase 2: Broadcast over live QUIC network (`0x64` / `0x50` + `0x77`)
        if let Err(err_msg) = submit_tx_envelope_inner(self.inner.clone(), env.clone()).await {
            // Roll back local N07 lock if live dispatch rejected
            let mut core = self.inner.core.lock().unwrap();
            core.rpc_tracked.remove(&tx_cid);
            let sk = (env.header.sender, env.header.seq_num);
            if core.rpc_seq_locks.get(&sk) == Some(&tx_cid) {
                core.rpc_seq_locks.remove(&sk);
            }
            return Err(RpcTxError::BadTxOrSource {
                message: err_msg,
                stderr_preview: None,
            });
        }

        Ok((tx_cid, "QUEUED_RPC"))
    }
}

/// Immediately release any `rpc_seq_locks` & `W(w)` slots whose inclusion window has passed (`SPEC-05 §3.2 N07`).
pub(in crate::p2p) fn prune_expired_rpc_tracked(
    core: &mut NodeCore,
    event_tx: &broadcast::Sender<NodeEvent>,
) {
    let h_next = core.store.latest_height() + 1;
    let mut expired_cids = Vec::new();
    for (&cid, tr) in &mut core.rpc_tracked {
        if matches!(tr.status.as_str(), "QUEUED_RPC" | "IN_COMMITTEE")
            && h_next > tr.expires_at_block
        {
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
    // Bound historical tracker map size
    while core.rpc_tracked.len() > 8192 {
        if let Some((&oldest, _)) = core
            .rpc_tracked
            .iter()
            .find(|(_, t)| !matches!(t.status.as_str(), "QUEUED_RPC" | "IN_COMMITTEE"))
        {
            core.rpc_tracked.remove(&oldest);
        } else {
            break;
        }
    }
}

fn estimate_tx_fee(core: &NodeCore, header: &TxHeader) -> Lemma {
    let h = core.store.latest_height();
    let params = core.store.params_at(h + 1);
    let meta = core.store.block_meta(h);
    let ref_meta = core.store.block_meta(header.block_ref).or(meta.clone());
    let base_rate = ref_meta
        .as_ref()
        .map(|m| m.next_base_rate)
        .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
    let ema = ref_meta
        .as_ref()
        .map(|m| m.next_ema_base_rate)
        .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
    let transfer_fee = core
        .store
        .get_leaf(StateTreeId::Gas, &key_gas_singleton())
        .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
        .map(|g| calc_transfer_fee_lemma(params.transfer_base_fee_lemma, g.transfer_mult_bps))
        .unwrap_or(params.transfer_base_fee_lemma);

    let storage_fee = |manifest: &[lemmarium_protocol::types::ContentBlobRef]| -> Lemma {
        let total_raw: u64 = manifest.iter().map(|b| b.raw_bytes as u64).sum();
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
                .get_leaf(
                    StateTreeId::Goals,
                    &lemmarium_protocol::state_leaves::key_str(
                        lemmarium_protocol::state_leaves::PREFIX_GOAL,
                        goal_id,
                    ),
                )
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

/// Complete role-tiered size, canonicalization, static escape, namespace, lock, N07 seq,
/// W(w) concurrency, signature & balance check (`SPEC-05 §3.2`).
fn validate_rpc_tx_common(
    core: &NodeCore,
    expected_network: Network,
    header: &TxHeader,
    blobs_zstd: &[Vec<u8>],
    allow_unsigned_draft: bool,
    warnings: &mut Vec<String>,
) -> Result<(), RpcTxError> {
    let h = core.store.latest_height();
    let h_next = h + 1;
    let params = core.store.params_at(h_next);

    // 1. Network / version / chain_context / 0xF0 production prohibition (`-32003`)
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
    let expected_ctx = core.store.active_chain_hash(h_next);
    if header.chain_context_hash != expected_ctx {
        return Err(RpcTxError::BadTxOrSource {
            message: "TxHeader chain_context_hash mismatch".into(),
            stderr_preview: None,
        });
    }

    // 2. Role-tiered size gating (`SPEC-05 §3.2 #2`, `-32013 PAYLOAD_TOO_LARGE`)
    let hdr_bytes = header.encode_canonical().len();
    if hdr_bytes > params.max_tx_header_bytes {
        return Err(RpcTxError::PayloadTooLarge(format!(
            "TxHeader {} B exceeds {} B limit",
            hdr_bytes, params.max_tx_header_bytes
        )));
    }
    let env_est = TxEnvelope {
        header: header.clone(),
        blobs: blobs_zstd.to_vec(),
    }
    .encode_canonical()
    .len();
    if env_est > params.max_tx_envelope_bytes {
        return Err(RpcTxError::PayloadTooLarge(format!(
            "TxEnvelope {} B exceeds {} B limit",
            env_est, params.max_tx_envelope_bytes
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

    // Role-tiered per-blob and aggregate limits (explicitly preserving 0x22 96 KiB / 384 KiB ceiling!)
    let mut subgoal_comp_total = 0usize;
    let mut subgoal_raw_total = 0usize;
    for (idx, (bref, zstd_bytes)) in manifest.iter().zip(blobs_zstd.iter()).enumerate() {
        let (max_comp, max_raw): (usize, usize) = match bref.role {
            1 | 3 | 5 | 6 => (65_536, 262_144),
            2 => (8_192, 32_768),
            4 => (32_768, 131_072),
            other => {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("invalid ContentBlobRef role {other} at blob {idx}"),
                    stderr_preview: None,
                });
            }
        };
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
        if bref.role == 4 {
            subgoal_comp_total += zstd_bytes.len();
            subgoal_raw_total += raw.len();
            if subgoal_comp_total > 32_768 || subgoal_raw_total > 131_072 {
                return Err(RpcTxError::PayloadTooLarge(format!(
                    "0x22 subgoal blobs total ({subgoal_comp_total} B comp / {subgoal_raw_total} B raw) exceeds 32 KiB / 128 KiB cap"
                )));
            }
        }
        // Canonicalization + static escape scan for Lean source roles (1, 2, 3, 4, 6)
        if matches!(bref.role, 1 | 2 | 3 | 4 | 6) {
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

    // 3. Inclusion window check (`block_ref`)
    let ref_params = core.store.params_at(header.block_ref.max(1));
    if header.block_ref > h
        || h_next > header.block_ref.saturating_add(ref_params.tx_inclusion_window_blocks)
    {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "block_ref {} outside inclusion window for next block {} (window {})",
                header.block_ref, h_next, ref_params.tx_inclusion_window_blocks
            ),
            stderr_preview: None,
        });
    }

    // 4. Namespace & `0x12 / 0x13` global lock conflict checks (`-32003` & `-32010`)
    if let TxPayloadHead::ProofSubmit {
        module_name,
        deps_lock,
        ..
    } = &header.payload_head
    {
        match validate_module_namespace(module_name, &header.sender) {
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
        if core.store.resolve_module_lock(module_name).is_some() {
            return Err(RpcTxError::StateConflict(format!(
                "module_name '{module_name}' is already locked in 0x12"
            )));
        }
        // Check missing deps in `deps_lock`
        for (dep_mod, dep_cid) in deps_lock {
            if core
                .store
                .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, dep_cid))
                .is_none()
                && !core.pending_records.contains_key(dep_cid)
            {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!(
                        "missing dependency '{dep_mod}' ({})",
                        hex::encode(&dep_cid[..4])
                    ),
                    stderr_preview: None,
                });
            }
        }
    }
    if let TxPayloadHead::GoalCreate {
        goal_id,
        initial_escrow_lemma,
        ..
    } = &header.payload_head
    {
        if core
            .store
            .get_leaf(
                StateTreeId::Goals,
                &lemmarium_protocol::state_leaves::key_str(
                    lemmarium_protocol::state_leaves::PREFIX_GOAL,
                    goal_id,
                ),
            )
            .is_some()
        {
            return Err(RpcTxError::StateConflict(format!(
                "goal_id '{goal_id}' already exists"
            )));
        }
        let ema = core
            .store
            .block_meta(header.block_ref)
            .map(|m| m.next_ema_base_rate)
            .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
        let min_esc = calc_min_goal_escrow(ema);
        if *initial_escrow_lemma < min_esc {
            return Err(RpcTxError::BadTxOrSource {
                message: format!("initial_escrow_lemma {initial_escrow_lemma} < min {min_esc}"),
                stderr_preview: None,
            });
        }
    }
    if let TxPayloadHead::GoalDecompose {
        parent_goal_id,
        sincerity_deposit_lemma,
        subgoals,
        ..
    } = &header.payload_head
    {
        let parent = core
            .store
            .get_leaf(
                StateTreeId::Goals,
                &lemmarium_protocol::state_leaves::key_str(
                    lemmarium_protocol::state_leaves::PREFIX_GOAL,
                    parent_goal_id,
                ),
            )
            .and_then(|r| GoalLeaf::decode_canonical(&r).ok())
            .ok_or_else(|| {
                RpcTxError::StateConflict(format!("parent goal '{parent_goal_id}' not found"))
            })?;
        if !parent.is_open() {
            return Err(RpcTxError::StateConflict(format!(
                "parent goal '{parent_goal_id}' is not open"
            )));
        }
        for sub in subgoals {
            if core
                .store
                .get_leaf(
                    StateTreeId::Goals,
                    &lemmarium_protocol::state_leaves::key_str(
                        lemmarium_protocol::state_leaves::PREFIX_GOAL,
                        &sub.goal_id,
                    ),
                )
                .is_some()
            {
                return Err(RpcTxError::StateConflict(format!(
                    "subgoal '{}' already exists",
                    sub.goal_id
                )));
            }
        }
        let ema = core
            .store
            .block_meta(header.block_ref)
            .map(|m| m.next_ema_base_rate)
            .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
        let min_sin = calc_decompose_sincerity(ema);
        if *sincerity_deposit_lemma < min_sin {
            return Err(RpcTxError::BadTxOrSource {
                message: format!(
                    "sincerity_deposit_lemma {sincerity_deposit_lemma} < min {min_sin}"
                ),
                stderr_preview: None,
            });
        }
    }

    // 5. Wallet lookup, pubkey/signature check, 64-slot window, N07 seq lock & W(w) cap
    let wallet = core
        .store
        .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &header.sender))
        .and_then(|r| WalletLeaf::decode_canonical(&r).ok())
        .unwrap_or_default();

    let tx_cid = header.tx_cid();
    match resolve_wallet_pubkey(
        &header.sender,
        wallet.auth_pubkey_opt.as_ref(),
        header.sender_pubkey_opt.as_ref(),
    ) {
        Ok(pk) => {
            if let Err(e) = verify_auth_sig(&pk, &tx_cid, &header.sig, &params.enabled_sig_algs) {
                if allow_unsigned_draft {
                    warnings.push("unsigned_or_draft_signature_skipped".to_string());
                } else {
                    return Err(RpcTxError::BadTxOrSource {
                        message: format!("invalid TxHeader signature: {e}"),
                        stderr_preview: None,
                    });
                }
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

    // Wallet balance & concurrency window W(w) check
    let required_fee = estimate_tx_fee(core, header);
    if required_fee > wallet.balance {
        return Err(RpcTxError::InsufficientFunds {
            required_lemma: required_fee,
            balance_lemma: wallet.balance,
            message: format!(
                "insufficient funds: need {required_fee} lemma, balance {}",
                wallet.balance
            ),
        });
    }

    if header.payload_head.is_compile_tx() {
        let base_rate = core
            .store
            .block_meta(h)
            .map(|m| m.next_base_rate)
            .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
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

    Ok(())
}
