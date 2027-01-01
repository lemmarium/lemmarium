//! Account, goal, stub (with optional SMT proofs), and transaction status queries (`SPEC-05 §3.2, §3.3`).

use std::collections::BTreeMap;
use std::time::Instant;

use lemmarium_crypto::{Hash32, WalletId};
use lemmarium_protocol::bundles::{StubStateStatus, wallet_concurrency_window};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::state_leaves::{
    CaseLeaf, CommitLeaf, GoalLeaf, PREFIX_CASE, PREFIX_COMMIT, PREFIX_DA_CONFIRMED, PREFIX_GOAL,
    PREFIX_PAYOUT_PLAN, PREFIX_REJECT, PREFIX_ROUTE, PREFIX_STUB, PREFIX_WALLET, PayoutPlanLeaf,
    RejectLeaf, RouteLeaf, StubLeaf, U64Leaf, WalletLeaf, key_hash32, key_str,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{CommitteeOutcome, TxEnvelope, TxExecutionRecord, TxHeader};

use crate::archive::decode_wire_zstd;
use crate::p2p::node::RpcTrackedTx;

use super::super::{
    AccountInfoSnapshot, GoalInfoSnapshot, LiveNodeHandle, StubInfoSnapshot, StubLookupKey,
    TxInfoSnapshot, prune_expired_rpc_tracked,
};

impl LiveNodeHandle {
    pub fn account_info(&self, wallet: &WalletId) -> AccountInfoSnapshot {
        let mut core = self.inner.core.lock().unwrap();
        prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
        let h = core.store.latest_height();
        let base_rate = core
            .store
            .block_meta(h)
            .map(|m| m.next_base_rate)
            .unwrap_or(lemmarium_protocol::params::MIN_BASE_RATE_LEMMA);
        let leaf = core
            .store
            .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, wallet))
            .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
            .unwrap_or_default();
        let mut pending_seqs: Vec<u64> = core
            .rpc_seq_locks
            .keys()
            .filter(|(w, _)| w == wallet)
            .map(|(_, seq)| *seq)
            .collect();
        pending_seqs.sort_unstable();
        pending_seqs.dedup();
        let recommended_window_w = wallet_concurrency_window(leaf.balance, base_rate);
        AccountInfoSnapshot {
            wallet: *wallet,
            balance_lemma: leaf.balance,
            base_seq: leaf.base_seq,
            seq_bitmap_u64: leaf.bitmap,
            pubkey_cached: leaf.auth_pubkey_opt.is_some(),
            auth_pubkey_opt: leaf.auth_pubkey_opt,
            recommended_window_w,
            pending_seqs,
        }
    }

    pub fn goal_info(&self, goal_id: &str) -> Result<Option<GoalInfoSnapshot>, String> {
        // C1: Snapshot raw goal/prefix leaves under a brief lock, then drop `node.core` BEFORE
        // bulk CBOR decoding of routes/commits/cases/payout plans and UTF-8 validation.
        let (goal_leaf, stmt_raw_opt, raw_routes, raw_commits, raw_cases, raw_payouts) = {
            let core = self.inner.core.lock().unwrap();
            let Some(raw_goal) = core
                .store
                .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
            else {
                return Ok(None);
            };
            let cv = decode_strict_cbor(&raw_goal).map_err(|e| e.to_string())?;
            let goal_leaf = GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?;
            let stmt_raw_opt = core
                .store
                .get_goal_statement_raw(goal_id)
                .map_err(|e| e.to_string())?;
            let raw_routes = core.store.scan_prefix(StateTreeId::Goals, &[PREFIX_ROUTE]);
            let raw_commits = core.store.scan_prefix(StateTreeId::Goals, &[PREFIX_COMMIT]);
            let mut raw_cases = Vec::with_capacity(goal_leaf.blocking_case_ids_sorted.len());
            for cid in &goal_leaf.blocking_case_ids_sorted {
                if let Some(v) = core
                    .store
                    .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_CASE, cid))
                {
                    raw_cases.push((*cid, v));
                }
            }
            let raw_payouts = core
                .store
                .scan_prefix(StateTreeId::Goals, &[PREFIX_PAYOUT_PLAN]);
            (
                goal_leaf,
                stmt_raw_opt,
                raw_routes,
                raw_commits,
                raw_cases,
                raw_payouts,
            )
        };

        let statement_utf8_opt = stmt_raw_opt.and_then(|b| String::from_utf8(b).ok());
        let mut routes = Vec::new();
        for (k, v) in raw_routes {
            if k.len() == 33
                && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(r) = RouteLeaf::from_cbor(&cv)
                && r.parent_id == goal_id
            {
                let mut rid = [0u8; 32];
                rid.copy_from_slice(&k[1..33]);
                routes.push((rid, r));
            }
        }
        let mut active_commits = Vec::new();
        for (k, v) in raw_commits {
            if k.len() == 33
                && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(c) = CommitLeaf::from_cbor(&cv)
                && c.goal_id == goal_id
            {
                let mut cid = [0u8; 32];
                cid.copy_from_slice(&k[1..33]);
                active_commits.push((cid, c));
            }
        }
        let mut blocking_cases = Vec::new();
        for (cid, v) in raw_cases {
            if let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(c) = CaseLeaf::from_cbor(&cv)
            {
                blocking_cases.push((cid, c));
            }
        }
        let mut payout_plans = Vec::new();
        for (k, v) in raw_payouts {
            if k.len() == 33
                && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(p) = PayoutPlanLeaf::from_cbor(&cv)
                && p.goal_id == goal_id
            {
                let mut pid = [0u8; 32];
                pid.copy_from_slice(&k[1..33]);
                payout_plans.push((pid, p));
            }
        }
        Ok(Some(GoalInfoSnapshot {
            goal_id: goal_id.to_string(),
            goal_leaf,
            statement_utf8_opt,
            routes,
            active_commits,
            blocking_cases,
            payout_plans,
        }))
    }

    /// Offload `lmr_getGoal` state snapshot + off-lock CBOR/UTF-8 decoding onto a Tokio blocking
    /// thread (`C1`).
    pub async fn goal_info_async(
        &self,
        goal_id: String,
    ) -> Result<Option<GoalInfoSnapshot>, String> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.goal_info(&goal_id))
            .await
            .map_err(|e| format!("goal_info blocking task failed: {e}"))?
    }

    pub fn stub_info(
        &self,
        key: StubLookupKey,
        include_stub: bool,
        include_proof: bool,
    ) -> Result<StubInfoSnapshot, String> {
        let core = self.inner.core.lock().unwrap();
        let at_height = core.store.latest_height();

        let resolved_cid_opt = match &key {
            StubLookupKey::TxCid(cid) => Some(*cid),
            StubLookupKey::ModuleName(name) => core.store.resolve_module_lock(name),
            StubLookupKey::DeclFqn(fqn) => core.store.resolve_decl_lock(fqn),
        };

        let lock_smt_proof_opt = if include_proof {
            match &key {
                StubLookupKey::ModuleName(name) => Some(core.store.prove_leaf(
                    StateTreeId::Stubs,
                    &lemmarium_protocol::state_leaves::key_str(
                        lemmarium_protocol::state_leaves::PREFIX_MODULE_LOCK,
                        name,
                    ),
                )),
                StubLookupKey::DeclFqn(fqn) => Some(core.store.prove_leaf(
                    StateTreeId::Stubs,
                    &lemmarium_protocol::state_leaves::key_str(
                        lemmarium_protocol::state_leaves::PREFIX_DECL_LOCK,
                        fqn,
                    ),
                )),
                StubLookupKey::TxCid(_) => None,
            }
        } else {
            None
        };

        let Some(tx_cid) = resolved_cid_opt else {
            // Module / decl lock not present on-chain
            return Ok(StubInfoSnapshot {
                found: false,
                tx_cid_opt: None,
                at_height,
                state_status: StubStateStatus::Unknown,
                stub_leaf_opt: None,
                stub_lean_utf8_opt: None,
                active_patch_cid_opt: None,
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: None,
                smt_proof_opt: lock_smt_proof_opt.clone(),
                patch_smt_proof_opt: None,
                da_smt_proof_opt: None,
                reject_smt_proof_opt: None,
                lock_smt_proof_opt,
                preconfirm_record_opt: None,
            });
        };

        let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
        let stub_leaf_opt = core
            .store
            .get_leaf(StateTreeId::Stubs, &stub_key)
            .and_then(|raw| decode_strict_cbor(&raw).ok())
            .and_then(|cv| StubLeaf::from_cbor(&cv).ok());

        let smt_proof_opt = if include_proof {
            Some(core.store.prove_leaf(StateTreeId::Stubs, &stub_key))
        } else {
            None
        };

        let Some(orig_leaf) = stub_leaf_opt else {
            // Not in `0x11` yet: produce `0x15 || tx_cid` proof & check preconfirmed `0x80` records!
            let rej_key = key_hash32(PREFIX_REJECT, &tx_cid);
            let reject_smt_proof_opt = if include_proof {
                Some(core.store.prove_leaf(StateTreeId::Stubs, &rej_key))
            } else {
                None
            };
            let is_rejected_on_chain = core.store.get_leaf(StateTreeId::Stubs, &rej_key).is_some();
            let preconfirm_rec_opt = if is_rejected_on_chain {
                None
            } else {
                core.pending_records
                    .get(&tx_cid)
                    .filter(|r| {
                        r.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
                    })
                    .or_else(|| {
                        core.records_by_cert
                            .iter()
                            .find(|((cid, _), r)| {
                                *cid == tx_cid
                                    && r.outcome_cert.outcome.verdict_kind
                                        == CommitteeOutcome::VERDICT_PASS
                            })
                            .map(|(_, r)| r)
                    })
            };
            if let Some(rec) = preconfirm_rec_opt.cloned() {
                drop(core);
                let stub_utf8 = if include_stub {
                    rec.stub_lean_zstd
                        .as_deref()
                        .and_then(|z| decode_wire_zstd(z, 65_536).ok())
                        .and_then(|b| String::from_utf8(b).ok())
                } else {
                    None
                };
                return Ok(StubInfoSnapshot {
                    found: true,
                    tx_cid_opt: Some(tx_cid),
                    at_height,
                    state_status: StubStateStatus::Preconfirmed,
                    stub_leaf_opt: None,
                    stub_lean_utf8_opt: stub_utf8,
                    active_patch_cid_opt: None,
                    patch_stub_leaf_opt: None,
                    da_confirmed_block_opt: None,
                    smt_proof_opt,
                    patch_smt_proof_opt: None,
                    da_smt_proof_opt: None,
                    reject_smt_proof_opt,
                    lock_smt_proof_opt,
                    preconfirm_record_opt: Some(rec),
                });
            }
            return Ok(StubInfoSnapshot {
                found: false,
                tx_cid_opt: Some(tx_cid),
                at_height,
                state_status: StubStateStatus::Unknown,
                stub_leaf_opt: None,
                stub_lean_utf8_opt: None,
                active_patch_cid_opt: None,
                patch_stub_leaf_opt: None,
                da_confirmed_block_opt: None,
                smt_proof_opt,
                patch_smt_proof_opt: None,
                da_smt_proof_opt: None,
                reject_smt_proof_opt,
                lock_smt_proof_opt,
                preconfirm_record_opt: None,
            });
        };

        let state_status = StubStateStatus::from_stub_leaf(&orig_leaf);
        let active_patch_cid_opt = orig_leaf.active_patch_cid_opt;
        let effective_cid = active_patch_cid_opt.unwrap_or(tx_cid);

        let (patch_stub_leaf_opt, patch_smt_proof_opt) =
            if let Some(patch_cid) = active_patch_cid_opt {
                let pk = key_hash32(PREFIX_STUB, &patch_cid);
                let pleaf = core
                    .store
                    .get_leaf(StateTreeId::Stubs, &pk)
                    .and_then(|raw| decode_strict_cbor(&raw).ok())
                    .and_then(|cv| StubLeaf::from_cbor(&cv).ok());
                let pproof = if include_proof {
                    Some(core.store.prove_leaf(StateTreeId::Stubs, &pk))
                } else {
                    None
                };
                (pleaf, pproof)
            } else {
                (None, None)
            };

        let stub_zstd_opt = if include_stub
            && matches!(
                state_status,
                StubStateStatus::Finalized | StubStateStatus::Healed
            ) {
            core.store
                .get_active_stub_zstd(&effective_cid)
                .map_err(|e| e.to_string())?
        } else {
            None
        };

        let da_key = key_hash32(PREFIX_DA_CONFIRMED, &effective_cid);
        let da_confirmed_block_opt = core
            .store
            .get_leaf(StateTreeId::Stubs, &da_key)
            .and_then(|raw| decode_strict_cbor(&raw).ok())
            .and_then(|cv| U64Leaf::from_cbor(&cv).ok())
            .map(|u| u.0);
        let da_smt_proof_opt = if include_proof && da_confirmed_block_opt.is_some() {
            Some(core.store.prove_leaf(StateTreeId::Stubs, &da_key))
        } else {
            None
        };
        drop(core);

        let stub_lean_utf8_opt = match stub_zstd_opt {
            Some(z) => {
                let raw = decode_wire_zstd(&z, 65_536)
                    .map_err(|e| format!("stub zstd decode failed: {e}"))?;
                String::from_utf8(raw).ok()
            }
            None => None,
        };

        Ok(StubInfoSnapshot {
            found: true,
            tx_cid_opt: Some(tx_cid),
            at_height,
            state_status,
            stub_leaf_opt: Some(orig_leaf),
            stub_lean_utf8_opt,
            active_patch_cid_opt,
            patch_stub_leaf_opt,
            da_confirmed_block_opt,
            smt_proof_opt,
            patch_smt_proof_opt,
            da_smt_proof_opt,
            reject_smt_proof_opt: None,
            lock_smt_proof_opt,
            preconfirm_record_opt: None,
        })
    }

    pub fn tx_info(&self, tx_cid: &Hash32) -> Result<Option<TxInfoSnapshot>, String> {
        let mut core = self.inner.core.lock().unwrap();
        prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
        let stderr_preview = core
            .rpc_tracked
            .get(tx_cid)
            .and_then(|t| t.stderr_preview.clone())
            .or_else(|| core.committee_stderr_previews.get(tx_cid).cloned());

        // 1. Check committed `0x11` StubLeaf (covers finalized compile txs + revoked/tainted/healed)
        if let Some(raw) = core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, tx_cid))
            && let Ok(cv) = decode_strict_cbor(&raw)
            && let Ok(leaf) = StubLeaf::from_cbor(&cv)
        {
            let rec_with_h = core
                .store
                .get_tx_record_with_height(tx_cid)
                .map_err(|e| e.to_string())?;
            let (included_block, execution_record_opt) = match rec_with_h {
                Some((h, rec)) => (Some(h), Some(rec)),
                None => (
                    core.store
                        .get_tx_index(tx_cid)
                        .map_err(|e| e.to_string())?
                        .map(|(h, _)| h),
                    None,
                ),
            };
            let effective_cid = leaf.active_patch_cid_opt.unwrap_or(*tx_cid);
            let da_confirmed_block = core
                .store
                .get_leaf(
                    StateTreeId::Stubs,
                    &key_hash32(PREFIX_DA_CONFIRMED, &effective_cid),
                )
                .and_then(|r| decode_strict_cbor(&r).ok())
                .and_then(|c| U64Leaf::from_cbor(&c).ok())
                .map(|u| u.0);
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: StubStateStatus::from_stub_leaf(&leaf).as_str().to_string(),
                included_block,
                da_confirmed: da_confirmed_block.is_some(),
                da_confirmed_block,
                execution_record_opt,
                stderr_preview,
            }));
        }

        // 2. Check committed `0x15` RejectLeaf (`REJECTED` vs `REJECTED_REVOKED` when `reject_kind == 0`)
        if let Some(raw) = core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, tx_cid))
            && let Ok(cv) = decode_strict_cbor(&raw)
            && let Ok(rleaf) = RejectLeaf::from_cbor(&cv)
        {
            let status = if rleaf.reject_kind == 0 {
                "REJECTED_REVOKED"
            } else {
                "REJECTED"
            };
            let execution_record_opt = core
                .store
                .get_tx_record(tx_cid)
                .map_err(|e| e.to_string())?;
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: status.to_string(),
                included_block: Some(rleaf.included_block),
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt,
                stderr_preview,
            }));
        }

        // 3. Check O(1) `tx_index` (committed direct ledger txs & filed disputes)
        if let Some((inc_h, _)) = core
            .store
            .get_tx_index(tx_cid)
            .map_err(|e| e.to_string())?
        {
            let execution_record_opt = core
                .store
                .get_tx_record(tx_cid)
                .map_err(|e| e.to_string())?;
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: "FINALIZED".to_string(),
                included_block: Some(inc_h),
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt,
                stderr_preview,
            }));
        }

        // 4-5. Check terminal RPC tracker states (`SUPERSEDED` / `EXPIRED`, `R2C-11`),
        //      preconfirmed records, in-committee escalations & queued mempools.
        Ok(lookup_uncommitted_tx_info(
            tx_cid,
            &core.rpc_tracked,
            &core.committee_stderr_previews,
            &core.pending_records,
            &core.records_by_cert,
            &core.committee_escalations,
            &core.pending_ledger_txs,
            &core.pending_disputes,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lookup_uncommitted_tx_info(
    tx_cid: &Hash32,
    rpc_tracked: &BTreeMap<Hash32, RpcTrackedTx>,
    committee_stderr_previews: &crate::p2p::node::CommitteeStderrCache,
    pending_records: &BTreeMap<Hash32, TxExecutionRecord>,
    records_by_cert: &BTreeMap<(Hash32, Hash32), TxExecutionRecord>,
    committee_escalations: &BTreeMap<Hash32, (TxEnvelope, u8, Instant)>,
    pending_ledger_txs: &[TxHeader],
    pending_disputes: &[TxHeader],
) -> Option<TxInfoSnapshot> {
    let tracked_opt = rpc_tracked.get(tx_cid);
    let stderr_preview = tracked_opt
        .and_then(|t| t.stderr_preview.clone())
        .or_else(|| committee_stderr_previews.get(tx_cid).cloned());

    // Terminal tracker statuses (`SUPERSEDED` / `EXPIRED`, `R2C-11`) take precedence over any
    // stale escalation, preconfirm, or mempool entries once committed on-chain lookups miss.
    if let Some(tr) = tracked_opt
        && matches!(tr.status.as_str(), "SUPERSEDED" | "EXPIRED")
    {
        return Some(TxInfoSnapshot {
            tx_cid: *tx_cid,
            status: tr.status.clone(),
            included_block: None,
            da_confirmed: false,
            da_confirmed_block: None,
            execution_record_opt: None,
            stderr_preview,
        });
    }

    // 4. Check preconfirmed `0x80` / `0x81` in `pending_records` or `records_by_cert`
    if let Some(rec) = pending_records.get(tx_cid).or_else(|| {
        records_by_cert
            .iter()
            .find(|((cid, _), _)| cid == tx_cid)
            .map(|(_, r)| r)
    }) {
        let status = if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
            "PRECONFIRMED"
        } else {
            "REJECTED_UNINCLUDED"
        };
        return Some(TxInfoSnapshot {
            tx_cid: *tx_cid,
            status: status.to_string(),
            included_block: None,
            da_confirmed: false,
            da_confirmed_block: None,
            execution_record_opt: Some(rec.clone()),
            stderr_preview,
        });
    }

    // 5. Check in-committee / queued / tracked mempools
    if committee_escalations.contains_key(tx_cid) {
        return Some(TxInfoSnapshot {
            tx_cid: *tx_cid,
            status: "IN_COMMITTEE".to_string(),
            included_block: None,
            da_confirmed: false,
            da_confirmed_block: None,
            execution_record_opt: None,
            stderr_preview,
        });
    }
    if pending_ledger_txs.iter().any(|t| &t.tx_cid() == tx_cid)
        || pending_disputes.iter().any(|t| &t.tx_cid() == tx_cid)
    {
        return Some(TxInfoSnapshot {
            tx_cid: *tx_cid,
            status: "QUEUED_RPC".to_string(),
            included_block: None,
            da_confirmed: false,
            da_confirmed_block: None,
            execution_record_opt: None,
            stderr_preview,
        });
    }
    if let Some(tr) = tracked_opt {
        return Some(TxInfoSnapshot {
            tx_cid: *tx_cid,
            status: tr.status.clone(),
            included_block: None,
            da_confirmed: false,
            da_confirmed_block: None,
            execution_record_opt: None,
            stderr_preview,
        });
    }

    None
}
