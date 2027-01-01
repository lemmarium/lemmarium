//! RPC transaction preflight, admission, fee estimation, and N07 sequence lock tracking (`SPEC-05 §3.2`).

mod blob_and_compile;
mod fee_estimate;
mod validate;

use lemmarium_crypto::Hash32;
use lemmarium_protocol::executor::{BlockHistoryView, bft_quorum_for_roster};
use lemmarium_protocol::types::{TxEnvelope, TxHeader};
use tokio::sync::broadcast;

use crate::p2p::node::{NodeCore, RpcTrackedTx, submit_tx_envelope_inner};

use self::fee_estimate::{
    estimate_tx_fee, is_active_rpc_status, reconcile_reserved_fees, record_reserved_fee,
    remove_reserved_fee,
};
use self::validate::{
    prevalidate_rpc_tx_stateless, snapshot_wallet_pk_and_sig_algs, validate_rpc_tx_stateful,
    verify_rpc_tx_signature_off_lock,
};
use super::{LiveNodeHandle, NodeEvent, PreflightResult, RpcTxError};

const MAX_RPC_TRACKED: usize = 8192;

fn preflight_err_result(
    tx_cid: Hash32,
    estimated_fee_lemma: u64,
    warnings: Vec<String>,
    err: RpcTxError,
) -> PreflightResult {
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

impl LiveNodeHandle {
    /// Stateless preflight inspection (`SPEC-05 §3.2 lmr_preflightTx`).
    /// Runs Zstd decompression, Lean canonicalization, static escape scans, and wallet signature
    /// verification strictly OUTSIDE `node.core.lock()` (`C1`).
    pub fn preflight_tx(
        &self,
        header: &TxHeader,
        blobs_zstd: &[Vec<u8>],
        allow_unsigned_draft: bool,
    ) -> PreflightResult {
        let tx_cid = header.tx_cid();
        let mut warnings = Vec::new();

        // Phase 0 (strictly off-lock): header structural checks, Zstd decode, canonicalize, static escapes
        let preval = match prevalidate_rpc_tx_stateless(self.inner.network, header, blobs_zstd) {
            Ok(p) => p,
            Err(err) => return preflight_err_result(tx_cid, 0, warnings, err),
        };

        // Brief read lock: snapshot cached wallet pubkey, enabled sig algs & fee estimate
        let (cached_pk, enabled_sig_algs, initial_fee_est) = {
            let core = self.inner.core.lock().unwrap();
            let (pk, algs) = snapshot_wallet_pk_and_sig_algs(&core, header);
            let fee = estimate_tx_fee(&core, header);
            (pk, algs, fee)
        };

        // Off-lock wallet pubkey resolution & cryptographic signature verification
        let sig_verified = match verify_rpc_tx_signature_off_lock(
            header,
            &preval.tx_cid,
            cached_pk.as_ref(),
            &enabled_sig_algs,
            allow_unsigned_draft,
            &mut warnings,
        ) {
            Ok(v) => v,
            Err(err) => return preflight_err_result(tx_cid, initial_fee_est, warnings, err),
        };

        // Brief stateful lock: fast in-memory/SQLite balance, seq, N07, W(w) & precondition checks
        let mut core = self.inner.core.lock().unwrap();
        prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
        let estimated_fee_lemma = estimate_tx_fee(&core, header);

        match validate_rpc_tx_stateful(
            &core,
            header,
            &preval,
            allow_unsigned_draft,
            sig_verified,
        ) {
            Ok(_) => PreflightResult {
                ok: true,
                estimated_fee_lemma,
                tx_cid_opt: Some(tx_cid),
                warnings,
                error_opt: None,
                stderr_preview: None,
            },
            Err(err) => preflight_err_result(tx_cid, estimated_fee_lemma, warnings, err),
        }
    }

    /// Offload `lmr_preflightTx` Zstd/canonicalization/static-escape/signature work onto a Tokio
    /// blocking thread (`C1`).
    pub async fn preflight_tx_async(
        &self,
        header: TxHeader,
        blobs_zstd: Vec<Vec<u8>>,
        allow_unsigned_draft: bool,
    ) -> PreflightResult {
        let this = self.clone();
        let tx_cid = header.tx_cid();
        match tokio::task::spawn_blocking(move || {
            this.preflight_tx(&header, &blobs_zstd, allow_unsigned_draft)
        })
        .await
        {
            Ok(res) => res,
            Err(e) => preflight_err_result(
                tx_cid,
                0,
                Vec::new(),
                RpcTxError::BadTxOrSource {
                    message: format!("preflight_tx blocking task failed: {e}"),
                    stderr_preview: None,
                },
            ),
        }
    }

    /// Strict `SPEC-05 §3.2 lmr_sendTx` admission, `N07` sequence lock & live QUIC broadcast!
    /// Decompresses Zstd blobs, canonicalizes Lean source, scans static escapes, and verifies the
    /// wallet signature strictly OUTSIDE `node.core.lock()` (`C1`).
    pub async fn submit_rpc_tx(
        &self,
        env: TxEnvelope,
    ) -> Result<(Hash32, &'static str), RpcTxError> {
        let network = self.inner.network;
        let is_compile = env.header.payload_head.is_compile_tx();

        // Phase 0A (strictly off-lock on blocking thread): structural checks, Zstd decode,
        // SHA-256/chunk_root, Lean canonicalization, and static escape scan!
        let (env, preval) = tokio::task::spawn_blocking(move || {
            let p = prevalidate_rpc_tx_stateless(network, &env.header, &env.blobs)?;
            Ok::<_, RpcTxError>((env, p))
        })
        .await
        .map_err(|e| RpcTxError::BadTxOrSource {
            message: format!("tx prevalidation blocking task failed: {e}"),
            stderr_preview: None,
        })??;
        let tx_cid = preval.tx_cid;

        // Phase 0B (microsecond lock): check halt/idempotency and snapshot wallet pubkey + sig algs
        let (cached_pk, enabled_sig_algs) = {
            let core = self.inner.core.lock().unwrap();
            let h = core.store.latest_height();
            let params_next = core.store.params_at(h + 1);
            let roster = core.store.roster_at(h).unwrap_or_default();
            if bft_quorum_for_roster(network, &params_next, roster.len()).is_none() {
                return Err(RpcTxError::ChainHalted(
                    "chain halted: insufficient independent roster seats".into(),
                ));
            }
            if core.rpc_tracked.contains_key(&tx_cid)
                || core.pending_records.contains_key(&tx_cid)
                || core.pending_ledger_txs.iter().any(|t| t.tx_cid() == tx_cid)
                || core.pending_disputes.iter().any(|t| t.tx_cid() == tx_cid)
                || core.store.get_tx_index(&tx_cid).ok().flatten().is_some()
            {
                return Ok((tx_cid, "ALREADY_KNOWN"));
            }
            snapshot_wallet_pk_and_sig_algs(&core, &env.header)
        };

        // Phase 0C (strictly off-lock on blocking thread): verify wallet signature!
        let env = tokio::task::spawn_blocking(move || {
            let mut warnings = Vec::new();
            verify_rpc_tx_signature_off_lock(
                &env.header,
                &tx_cid,
                cached_pk.as_ref(),
                &enabled_sig_algs,
                false,
                &mut warnings,
            )?;
            Ok::<_, RpcTxError>(env)
        })
        .await
        .map_err(|e| RpcTxError::BadTxOrSource {
            message: format!("tx signature verification blocking task failed: {e}"),
            stderr_preview: None,
        })??;

        // Phase 1: Brief atomic N07 idempotency / conflict / W(w) / reserve / state admission under lock
        {
            let mut core = self.inner.core.lock().unwrap();
            prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
            let h = core.store.latest_height();
            let h_next = h + 1;
            let params_next = core.store.params_at(h_next);
            let roster = core.store.roster_at(h).unwrap_or_default();
            if bft_quorum_for_roster(network, &params_next, roster.len()).is_none() {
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

            let required_fee =
                validate_rpc_tx_stateful(&core, &env.header, &preval, false, true)?;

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
