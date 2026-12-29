//! Read & admin query methods on `LiveNodeHandle` (`SPEC-05 §3.1, §3.3, §3.4, §6`).

use std::collections::BTreeMap;

use lemmarium_crypto::{Hash32, NodeId, WalletId};
use lemmarium_protocol::bundles::{StubStateStatus, wallet_concurrency_window};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::{BlockHistoryView, bft_quorum_for_roster};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, LipStateLeaf, PREFIX_DA_CONFIRMED, PREFIX_LIP_STATE, PREFIX_REJECT,
    PREFIX_STUB, PREFIX_WALLET, RejectLeaf, StubLeaf, U64Leaf, WalletLeaf, key_gas_singleton,
    key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchiveSealCommitment, Block, BlockHeader, CommitteeOutcome, FinalityCert,
};

use crate::archive::{SourceLookupOutcome, decode_wire_zstd};
use crate::bundles::{BundleKind, BundleLookupError, BundleManifest};
use crate::p2p::node::{
    NodeCore, maybe_seal_new_sectors_and_heartbeat, seal_pending_sectors_inner,
};

use super::{
    AccountInfoSnapshot, AdminNodeInfo, AdminPeerInfo, BlockDetailMode, BlockPageItem,
    BlocksRangeSnapshot, GoalInfoSnapshot, LiveNodeHandle, NodeStatusSnapshot, SourceInfoOutcome,
    StubInfoSnapshot, StubLookupKey, TxInfoSnapshot, UnknownLipAlert, prune_expired_rpc_tracked,
};

impl LiveNodeHandle {
    pub fn latest_height(&self) -> u64 {
        self.inner.core.lock().unwrap().store.latest_height()
    }

    pub fn get_header_and_cert(&self, height: u64) -> Option<(BlockHeader, FinalityCert)> {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .get_header_and_cert(height)
            .ok()
            .flatten()
    }

    pub async fn status_snapshot(&self) -> NodeStatusSnapshot {
        let connected_peers = self.inner.peers.read().await.len();
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        let h_next = h + 1;
        let params = core.store.params_at(h_next);
        let meta = core.store.block_meta(h).expect("tip block_meta");
        let roster = core.store.roster_at(h).unwrap_or_default();
        let active_foundations = core.store.active_foundations_at(h_next);
        let supported_foundations = roster
            .get(&self.inner.node_id)
            .map(|l| l.supported_foundations_sorted.clone())
            .unwrap_or_else(|| active_foundations.clone());
        let gas = core
            .store
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok());
        let active_archive_count = gas
            .as_ref()
            .map(|g| g.active_archives_sorted.len())
            .unwrap_or_else(|| roster.values().filter(|l| l.is_archive).count());
        let chain_halted = bft_quorum_for_roster(self.inner.network, &params, roster.len())
            .is_none()
            || active_foundations.is_empty();
        let unknown_lip_alerts = compute_unknown_lip_alerts(&core, h, &roster, &params);
        let bundle_cfg = core.bundles.config();

        NodeStatusSnapshot {
            ok: !chain_halted,
            chain_halted,
            is_archive: self.inner.is_archive,
            serve_snapshots: bundle_cfg.serve_snapshots,
            serve_catalog: bundle_cfg.serve_catalog || bundle_cfg.serve_snapshots,
            connected_peers,
            supported_foundations,
            network: self.inner.network,
            genesis_hash: self.inner.genesis_hash,
            chain_context_hash: core.store.active_chain_hash(h_next),
            latest_height: h,
            latest_header_hash: meta.header_hash,
            recommended_block_ref: h,
            tx_inclusion_window_blocks: params.tx_inclusion_window_blocks,
            active_roster_count: roster.len(),
            active_archive_count,
            enabled_sig_algs: params.enabled_sig_algs,
            active_foundations,
            base_rate: meta.next_base_rate,
            ema_base_rate: meta.next_ema_base_rate,
            transfer_fee: meta.next_transfer_fee_lemma,
            unknown_lip_alerts,
        }
    }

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
        let core = self.inner.core.lock().unwrap();
        let Some((goal_leaf, stmt_raw_opt, routes, active_commits, blocking_cases, payout_plans)) =
            core.store
                .get_goal_details(goal_id)
                .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        let statement_utf8_opt = stmt_raw_opt.and_then(|b| String::from_utf8(b).ok());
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
            if let Some(rec) = preconfirm_rec_opt {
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
                    preconfirm_record_opt: Some(rec.clone()),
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

        let stub_lean_utf8_opt = if include_stub
            && matches!(
                state_status,
                StubStateStatus::Finalized | StubStateStatus::Healed
            ) {
            core.store
                .get_active_stub_utf8(&effective_cid)
                .map_err(|e| e.to_string())?
                .and_then(|b| String::from_utf8(b).ok())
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

    pub fn source_info(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Result<SourceInfoOutcome, String> {
        let core = self.inner.core.lock().unwrap();
        let item_opt = core
            .store
            .get_archivable_item_by_key(tx_cid, blob_index)
            .map_err(|e| e.to_string())?;
        let known_in_index = item_opt.is_some();

        match core
            .archive
            .serve_want_source(tx_cid, blob_index, known_in_index)
            .map_err(|e| e.to_string())?
        {
            SourceLookupOutcome::Hit(resp) => {
                let raw = match resp.blob_zstd {
                    Some(z) => {
                        let cap = item_opt
                            .as_ref()
                            .map(|i| i.raw_bytes as usize)
                            .unwrap_or(262_144);
                        decode_wire_zstd(&z, cap).map_err(|e| e.to_string())?
                    }
                    None => return Ok(SourceInfoOutcome::NotFound),
                };
                let (content_role, raw_bytes, croot) = if let Some(it) = item_opt {
                    (it.content_role, it.raw_bytes, it.chunk_root)
                } else {
                    (
                        1,
                        raw.len() as u32,
                        chunk_root(&raw).map_err(|e| e.to_string())?,
                    )
                };
                let source_utf8 = String::from_utf8(raw)
                    .map_err(|_| "archived source blob is not valid UTF-8".to_string())?;
                Ok(SourceInfoOutcome::Hit {
                    tx_cid: *tx_cid,
                    blob_index,
                    content_role,
                    raw_bytes,
                    chunk_root: croot,
                    source_utf8,
                })
            }
            SourceLookupOutcome::Evicted(_) => {
                let Some(it) = item_opt else {
                    return Ok(SourceInfoOutcome::NotFound);
                };
                Ok(SourceInfoOutcome::Evicted {
                    tx_cid: *tx_cid,
                    blob_index,
                    content_role: it.content_role,
                    raw_bytes: it.raw_bytes,
                    chunk_root: it.chunk_root,
                })
            }
            SourceLookupOutcome::NotFound => Ok(SourceInfoOutcome::NotFound),
        }
    }

    pub fn tx_info(&self, tx_cid: &Hash32) -> Result<Option<TxInfoSnapshot>, String> {
        let mut core = self.inner.core.lock().unwrap();
        prune_expired_rpc_tracked(&mut core, &self.inner.event_tx);
        let stderr_preview = core
            .rpc_tracked
            .get(tx_cid)
            .and_then(|t| t.stderr_preview.clone());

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

        // 4. Check preconfirmed `0x80` / `0x81` in `pending_records` or `records_by_cert`
        if let Some(rec) = core.pending_records.get(tx_cid).or_else(|| {
            core.records_by_cert
                .iter()
                .find(|((cid, _), _)| cid == tx_cid)
                .map(|(_, r)| r)
        }) {
            let status = if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
                "PRECONFIRMED"
            } else {
                "REJECTED_UNINCLUDED"
            };
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: status.to_string(),
                included_block: None,
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt: Some(rec.clone()),
                stderr_preview,
            }));
        }

        // 5. Check in-committee / queued / expired mempools & RPC tracker
        if core.committee_escalations.contains_key(tx_cid) {
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: "IN_COMMITTEE".to_string(),
                included_block: None,
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt: None,
                stderr_preview,
            }));
        }
        if core.pending_ledger_txs.iter().any(|t| &t.tx_cid() == tx_cid)
            || core.pending_disputes.iter().any(|t| &t.tx_cid() == tx_cid)
        {
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: "QUEUED_RPC".to_string(),
                included_block: None,
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt: None,
                stderr_preview,
            }));
        }
        if let Some(tr) = core.rpc_tracked.get(tx_cid) {
            return Ok(Some(TxInfoSnapshot {
                tx_cid: *tx_cid,
                status: tr.status.clone(),
                included_block: None,
                da_confirmed: false,
                da_confirmed_block: None,
                execution_record_opt: None,
                stderr_preview: tr.stderr_preview.clone(),
            }));
        }

        Ok(None)
    }

    pub fn blocks_range(
        &self,
        from_height_opt: Option<u64>,
        count: usize,
        detail: BlockDetailMode,
    ) -> Result<BlocksRangeSnapshot, String> {
        if count == 0 {
            return Err("count must be >= 1".into());
        }
        let effective_count = match detail {
            BlockDetailMode::Headers => count.min(128),
            BlockDetailMode::Body => count.min(64),
            BlockDetailMode::Results | BlockDetailMode::Full => count.min(32),
        };
        let core = self.inner.core.lock().unwrap();
        let latest = core.store.latest_height();
        let start = match from_height_opt {
            Some(h) => h,
            None => latest,
        };
        if start == 0 || start > latest {
            return Ok(BlocksRangeSnapshot {
                blocks: Vec::new(),
                next_height_opt: None,
            });
        }
        let soft_cap_bytes: usize = 4 * 1024 * 1024;
        let first_block_floor_bytes: usize = 8 * 1024 * 1024;
        let mut approx_bytes = 0usize;
        let mut blocks = Vec::new();
        let mut cur = start;

        while blocks.len() < effective_count && cur <= latest {
            let item = match detail {
                BlockDetailMode::Headers => {
                    let Some((header, finality_cert)) = core
                        .store
                        .get_header_and_cert(cur)
                        .map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let est = header
                        .encode_canonical()
                        .len()
                        .saturating_add(finality_cert.encode_canonical().len());
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_floor_bytes {
                        return Err("single block header exceeds 8 MiB response ceiling".into());
                    }
                    approx_bytes = approx_bytes.saturating_add(est);
                    BlockPageItem {
                        height: cur,
                        header_hash: header.header_hash(),
                        header,
                        finality_cert,
                        body_opt: None,
                        executed_records_opt: None,
                        state_deltas_opt: None,
                    }
                }
                BlockDetailMode::Body => {
                    let Some(Block {
                        header,
                        body,
                        finality_cert,
                    }) = core.store.get_block(cur).map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let est = header
                        .encode_canonical()
                        .len()
                        .saturating_add(body.encode_canonical().len())
                        .saturating_add(finality_cert.encode_canonical().len());
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_floor_bytes {
                        return Err("single block exceeds 8 MiB response ceiling".into());
                    }
                    approx_bytes = approx_bytes.saturating_add(est);
                    BlockPageItem {
                        height: cur,
                        header_hash: header.header_hash(),
                        header,
                        finality_cert,
                        body_opt: Some(body),
                        executed_records_opt: None,
                        state_deltas_opt: None,
                    }
                }
                BlockDetailMode::Results => {
                    let Some((header, finality_cert)) = core
                        .store
                        .get_header_and_cert(cur)
                        .map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let records = core
                        .store
                        .get_block_tx_records(cur)
                        .map_err(|e| e.to_string())?;
                    let deltas = core
                        .store
                        .get_block_state_deltas(cur)
                        .map_err(|e| e.to_string())?;
                    let est: usize = header
                        .encode_canonical()
                        .len()
                        .saturating_add(finality_cert.encode_canonical().len())
                        .saturating_add(
                            records
                                .iter()
                                .map(|r| r.encode_canonical().len())
                                .fold(0usize, usize::saturating_add),
                        )
                        .saturating_add(
                            deltas
                                .iter()
                                .map(|(_, k, v)| k.len().saturating_add(v.as_ref().map_or(0, Vec::len)))
                                .fold(0usize, usize::saturating_add),
                        );
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_floor_bytes {
                        return Err("single block results exceeds 8 MiB response ceiling".into());
                    }
                    approx_bytes = approx_bytes.saturating_add(est);
                    BlockPageItem {
                        height: cur,
                        header_hash: header.header_hash(),
                        header,
                        finality_cert,
                        body_opt: None,
                        executed_records_opt: Some(records),
                        state_deltas_opt: Some(deltas),
                    }
                }
                BlockDetailMode::Full => {
                    let Some(Block {
                        header,
                        body,
                        finality_cert,
                    }) = core.store.get_block(cur).map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let records = core
                        .store
                        .get_block_tx_records(cur)
                        .map_err(|e| e.to_string())?;
                    let deltas = core
                        .store
                        .get_block_state_deltas(cur)
                        .map_err(|e| e.to_string())?;
                    let est: usize = header
                        .encode_canonical()
                        .len()
                        .saturating_add(body.encode_canonical().len())
                        .saturating_add(finality_cert.encode_canonical().len())
                        .saturating_add(
                            records
                                .iter()
                                .map(|r| r.encode_canonical().len())
                                .fold(0usize, usize::saturating_add),
                        )
                        .saturating_add(
                            deltas
                                .iter()
                                .map(|(_, k, v)| k.len().saturating_add(v.as_ref().map_or(0, Vec::len)))
                                .fold(0usize, usize::saturating_add),
                        );
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_floor_bytes {
                        return Err("single full block exceeds 8 MiB response ceiling".into());
                    }
                    approx_bytes = approx_bytes.saturating_add(est);
                    BlockPageItem {
                        height: cur,
                        header_hash: header.header_hash(),
                        header,
                        finality_cert,
                        body_opt: Some(body),
                        executed_records_opt: Some(records),
                        state_deltas_opt: Some(deltas),
                    }
                }
            };
            blocks.push(item);
            cur += 1;
        }

        let next_height_opt = if from_height_opt.is_some() && cur <= latest && !blocks.is_empty() {
            Some(cur)
        } else {
            None
        };
        Ok(BlocksRangeSnapshot {
            blocks,
            next_height_opt,
        })
    }

    pub fn get_bundle_manifest(
        &self,
        kind: BundleKind,
        height_opt: Option<u64>,
    ) -> Result<BundleManifest, BundleLookupError> {
        let core = self.inner.core.lock().unwrap();
        core.bundles.get_manifest(kind, height_opt)
    }

    pub fn get_bundle_chunk(
        &self,
        kind: BundleKind,
        height: u64,
        index: usize,
    ) -> Result<Vec<u8>, BundleLookupError> {
        let core = self.inner.core.lock().unwrap();
        core.bundles.get_chunk(kind, height, index)
    }

    pub fn export_bundle_now(&self, kind: BundleKind) -> Result<BundleManifest, String> {
        let mut core = self.inner.core.lock().unwrap();
        let NodeCore {
            bundles,
            store,
            archive,
            ..
        } = &mut *core;
        bundles
            .export_bundle(kind, store, Some(archive))
            .map_err(|e| e.to_string())
    }

    pub async fn seal_pending_sectors_now(
        &self,
    ) -> Result<(u64, Option<ArchiveSealCommitment>), String> {
        if !self.inner.is_archive {
            return Err("node is not an archive node".into());
        }
        let res = seal_pending_sectors_inner(&self.inner)?;
        maybe_seal_new_sectors_and_heartbeat(self.inner.clone()).await;
        Ok(res)
    }

    pub async fn admin_node_info(&self) -> AdminNodeInfo {
        let connected_peers = self.inner.peers.read().await.len();
        let core = self.inner.core.lock().unwrap();
        let cfg = core.bundles.config();
        AdminNodeInfo {
            node_id: self.inner.node_id,
            endpoint_id: self.inner.endpoint_id,
            network: self.inner.network,
            latest_height: core.store.latest_height(),
            is_archive: self.inner.is_archive,
            serve_snapshots: cfg.serve_snapshots,
            serve_catalog: cfg.serve_catalog || cfg.serve_snapshots,
            bundle_interval: cfg.bundle_interval,
            connected_peers,
            sealed_sectors: core.archive.sealed_sector_count(),
            pack_files: core.archive.pack_file_count(),
            tail_zst_bytes: core.archive.tail_zst_bytes(),
            hot_cache_bytes: core.archive.hot_cache_bytes(),
            staging_bytes: core.archive.staging_bytes(),
            retained_bundles: core.bundles.retained_summary(),
        }
    }

    pub async fn admin_peers_info(&self) -> Vec<AdminPeerInfo> {
        let peer_ids: Vec<NodeId> = self.inner.peers.read().await.keys().copied().collect();
        let endpoints = self.inner.known_endpoints.read().await;
        let core = self.inner.core.lock().unwrap();
        let mut out = Vec::with_capacity(peer_ids.len());
        for nid in peer_ids {
            out.push(AdminPeerInfo {
                node_id: nid,
                endpoint_id_opt: endpoints.get(&nid).copied(),
                rtt_ms: core.geo.rtt_ms(&nid),
                is_archive: core.archive_peers.contains(&nid),
            });
        }
        out.sort_by_key(|p| p.node_id);
        out
    }
}

fn compute_unknown_lip_alerts(
    core: &NodeCore,
    h: u64,
    roster: &BTreeMap<NodeId, lemmarium_protocol::state_leaves::RosterNodeLeaf>,
    params: &lemmarium_protocol::params::ProtocolParams,
) -> Vec<UnknownLipAlert> {
    let mut alerts = Vec::new();
    let mut on_chain_lips: BTreeMap<u32, LipStateLeaf> = BTreeMap::new();
    for (k, v) in core
        .store
        .scan_prefix(StateTreeId::Roster, &[PREFIX_LIP_STATE])
    {
        if k.len() == 5
            && let Ok(cv) = decode_strict_cbor(&v)
            && let Ok(lip) = LipStateLeaf::from_cbor(&cv)
        {
            let lid = u32::from_be_bytes(k[1..5].try_into().unwrap());
            on_chain_lips.insert(lid, lip);
        }
    }

    // Count warmed eligible voters (`SPEC-04 §2.2`)
    let mut eligible = 0u128;
    let mut votes: BTreeMap<u32, u128> = BTreeMap::new();
    for leaf in roster.values() {
        if !leaf.leave_deferred
            && (h + 1).saturating_sub(leaf.joined_block) >= params.blocks_per_epoch
        {
            eligible += 1;
            for &lid in &leaf.supported_features_sorted {
                if lid >= 1 {
                    *votes.entry(lid).or_insert(0) += 1;
                }
            }
        }
    }

    // 1. Check on-chain `0x04` LOCKED_IN / ACTIVE unknown LIPs
    for (&lid, state) in &on_chain_lips {
        if core.lips.known.contains_key(&lid) {
            continue;
        }
        let y = *votes.get(&lid).unwrap_or(&0);
        let support_bps = (y * 10_000)
            .checked_div(eligible)
            .map(|v| v.min(10_000) as u16)
            .unwrap_or(0);
        if state.status == LipStateLeaf::STATUS_ACTIVE {
            alerts.push(UnknownLipAlert {
                lip_id: lid,
                stage: "UPGRADE_REQUIRED",
                support_bps,
                activate_at_epoch_opt: Some(state.activate_at_epoch),
                blocks_remaining_opt: Some(0),
            });
        } else if state.status == LipStateLeaf::STATUS_LOCKED_IN {
            let act_h = state
                .activate_at_epoch
                .saturating_mul(params.blocks_per_epoch);
            alerts.push(UnknownLipAlert {
                lip_id: lid,
                stage: "LOCKED_IN",
                support_bps,
                activate_at_epoch_opt: Some(state.activate_at_epoch),
                blocks_remaining_opt: Some(act_h.saturating_sub(h)),
            });
        }
    }

    // 2. Check signaling unknown LIPs reaching >= 25% (`ADVISORY`)
    for (lid, yes) in votes {
        if core.lips.known.contains_key(&lid) || on_chain_lips.contains_key(&lid) {
            continue;
        }
        if let Some(raw_bps) = (yes * 10_000).checked_div(eligible) {
            let bps = raw_bps.min(10_000) as u16;
            if bps >= 2_500 {
                alerts.push(UnknownLipAlert {
                    lip_id: lid,
                    stage: "ADVISORY",
                    support_bps: bps,
                    activate_at_epoch_opt: None,
                    blocks_remaining_opt: None,
                });
            }
        }
    }

    alerts.sort_by_key(|a| a.lip_id);
    alerts
}
