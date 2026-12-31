//! Read & admin query methods on `LiveNodeHandle` (`SPEC-05 §3.1, §3.3, §3.4, §6`).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::Instant;

use lemmarium_crypto::{AuthSig, Hash32, NodeId, WalletId};
use lemmarium_protocol::bundles::{StubStateStatus, wallet_concurrency_window};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::{BlockHistoryView, bft_quorum_for_roster};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, LipStateLeaf, PREFIX_DA_CONFIRMED, PREFIX_EARNED_BOND, PREFIX_GAS_SINGLETON,
    PREFIX_LIP_STATE, PREFIX_REJECT, PREFIX_STUB, PREFIX_UNBOND, PREFIX_WALLET, RejectLeaf,
    StubLeaf, U64Leaf, UnbondLeaf, WalletLeaf, key_gas_singleton, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchiveSealCommitment, Block, BlockBody, BlockHeader, CommitteeOutcome, DOMAIN_BLS_POP_V1,
    DOMAIN_NODE_REG_V1, FinalityCert, Lemma, NodeRegisterSpec, TxEnvelope, TxExecutionRecord,
    TxHeader, sign_digest,
};

use crate::archive::{SourceLookupOutcome, decode_wire_zstd};
use crate::bundles::{BundleKind, BundleLookupError, BundleManifest};
use crate::p2p::node::{
    NodeCore, RpcTrackedTx, emit_node_control_now, maybe_seal_new_sectors_and_heartbeat,
    seal_pending_sectors_inner,
};
use crate::storage::StateLeafMutation;

use super::{
    AccountInfoSnapshot, AdminNodeInfo, AdminPeerInfo, BlockDetailMode, BlockPageItem,
    BlocksRangeSnapshot, GoalInfoSnapshot, LiveNodeHandle, NodeStatusSnapshot,
    PrometheusMetricsSnapshot, SourceInfoOutcome, StubInfoSnapshot, StubLookupKey, TxInfoSnapshot,
    UnknownLipAlert, prune_expired_rpc_tracked,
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

    /// Collect point-in-time node telemetry for the Prometheus `/metrics` exporter.
    pub async fn prometheus_snapshot(&self) -> PrometheusMetricsSnapshot {
        let connected_peers = self.inner.peers.read().await.len();
        let in_flight_verifies = self.inner.in_flight_verifications.lock().unwrap().len();
        let m = &self.inner.metrics;
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        let h_next = h + 1;
        let params = core.store.params_at(h_next);
        let current_epoch = h.checked_div(params.blocks_per_epoch).unwrap_or(0);
        let meta = core.store.block_meta(h);
        let roster = core.store.roster_at(h).unwrap_or_default();
        let active_foundations = core.store.active_foundations_at(h_next);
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
        let unknown_lip_alerts_count = compute_unknown_lip_alerts(&core, h, &roster, &params).len();
        let safety_halted = core.bft.safety_halt_reason().is_some();
        let bft_round = core.bft.round;
        let roster_ids: std::collections::BTreeSet<NodeId> = roster.keys().copied().collect();
        let roster_peer_versions = core.peer_dir.roster_version_distribution(&roster_ids);
        let peer_scores = core.peer_scores.summary(Instant::now());
        let pending_ledger_txs = core.pending_ledger_txs.len();
        let pending_records = core.pending_records.len();
        let pending_disputes = core.pending_disputes.len();
        let sealed_sectors = core.archive.sealed_sector_count();
        let pack_files = core.archive.pack_file_count();
        let tail_zst_bytes = core.archive.tail_zst_bytes();
        let hot_cache_bytes = core.archive.hot_cache_bytes();
        let staging_bytes = core.archive.staging_bytes();
        let (base_rate_lemma, ema_base_rate_lemma, transfer_fee_lemma) = meta
            .map(|bm| {
                (
                    bm.next_base_rate,
                    bm.next_ema_base_rate,
                    bm.next_transfer_fee_lemma,
                )
            })
            .unwrap_or((
                lemmarium_protocol::params::MIN_BASE_RATE_LEMMA,
                lemmarium_protocol::params::MIN_BASE_RATE_LEMMA,
                0,
            ));

        PrometheusMetricsSnapshot {
            network: self.inner.network,
            is_archive: self.inner.is_archive,
            latest_height: h,
            current_epoch,
            chain_halted,
            safety_halted,
            bft_round,
            active_roster_count: roster.len(),
            active_archive_count,
            unknown_lip_alerts_count,
            base_rate_lemma,
            ema_base_rate_lemma,
            transfer_fee_lemma,
            connected_peers,
            roster_peer_versions,
            peer_scores,
            pending_ledger_txs,
            pending_records,
            pending_disputes,
            in_flight_verifies,
            sealed_sectors,
            pack_files,
            tail_zst_bytes,
            hot_cache_bytes,
            staging_bytes,
            blocks_committed: m.blocks_committed.load(Ordering::Relaxed),
            handshakes_ok: m.handshakes_ok.load(Ordering::Relaxed),
            handshakes_rejected: m.handshakes_rejected.load(Ordering::Relaxed),
            relay_only_rejected: m.relay_only_rejected.load(Ordering::Relaxed),
            shards_pushed_ok: m.shards_pushed_ok.load(Ordering::Relaxed),
            shards_rejected_invalid: m.shards_rejected_invalid.load(Ordering::Relaxed),
            shard_pulls_sent: m.shard_pulls_sent.load(Ordering::Relaxed),
            shard_pulls_timeout: m.shard_pulls_timeout.load(Ordering::Relaxed),
            block_fallbacks_0x74: m.block_fallbacks_0x74.load(Ordering::Relaxed),
            gossip_blk_received: m.gossip_blk_received.load(Ordering::Relaxed),
            gossip_blk_lagged: m.gossip_blk_lagged.load(Ordering::Relaxed),
            gossip_tx_received: m.gossip_tx_received.load(Ordering::Relaxed),
            gossip_tx_lagged: m.gossip_tx_lagged.load(Ordering::Relaxed),
            committee_proposes_handled: m.committee_proposes_handled.load(Ordering::Relaxed),
            committee_records_sealed: m.committee_records_sealed.load(Ordering::Relaxed),
            committee_attempt_escalations: m.committee_attempt_escalations.load(Ordering::Relaxed),
            da_pushes_received: m.da_pushes_received.load(Ordering::Relaxed),
            da_receipts_signed: m.da_receipts_signed.load(Ordering::Relaxed),
            archive_audits_sent: m.archive_audits_sent.load(Ordering::Relaxed),
            archive_audits_verified: m.archive_audits_verified.load(Ordering::Relaxed),
            source_pulls_0x72: m.source_pulls_0x72.load(Ordering::Relaxed),
            double_signs_detected: m.double_signs_detected.load(Ordering::Relaxed),
            heartbeats_sent: m.heartbeats_sent.load(Ordering::Relaxed),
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
            BlockDetailMode::Body | BlockDetailMode::Results | BlockDetailMode::Full => {
                count.min(64)
            }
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
        let first_block_ceiling_bytes: usize = 16 * 1024 * 1024;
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
                    let est = estimate_header_and_cert_json_bytes(&header, &finality_cert);
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_ceiling_bytes {
                        return Err("single block header exceeds 16 MiB response ceiling".into());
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
                    let est = estimate_header_and_cert_json_bytes(&header, &finality_cert)
                        .saturating_add(estimate_body_json_bytes(&body));
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_ceiling_bytes {
                        return Err("single block exceeds 16 MiB response ceiling".into());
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
                    let est: usize = estimate_header_and_cert_json_bytes(&header, &finality_cert)
                        .saturating_add(
                            records
                                .iter()
                                .map(estimate_tx_record_json_bytes)
                                .fold(0usize, usize::saturating_add),
                        )
                        .saturating_add(estimate_state_deltas_json_bytes(&deltas));
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_ceiling_bytes {
                        return Err("single block results exceeds 16 MiB response ceiling".into());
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
                    let est: usize = estimate_header_and_cert_json_bytes(&header, &finality_cert)
                        .saturating_add(estimate_body_json_bytes(&body))
                        .saturating_add(
                            records
                                .iter()
                                .map(estimate_tx_record_json_bytes)
                                .fold(0usize, usize::saturating_add),
                        )
                        .saturating_add(estimate_state_deltas_json_bytes(&deltas));
                    if !blocks.is_empty() && approx_bytes.saturating_add(est) > soft_cap_bytes {
                        break;
                    }
                    if blocks.is_empty() && est > first_block_ceiling_bytes {
                        return Err("single full block exceeds 16 MiB response ceiling".into());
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

    /// Offload SQLite/decompression `blocks_range` work onto a Tokio blocking thread (`R2C-08`)
    /// so async RPC workers and `tokio::time::timeout` never stall under global `core` mutex load.
    pub async fn blocks_range_async(
        &self,
        from_height_opt: Option<u64>,
        count: usize,
        detail: BlockDetailMode,
    ) -> Result<BlocksRangeSnapshot, String> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.blocks_range(from_height_opt, count, detail))
            .await
            .map_err(|e| format!("blocks_range blocking task failed: {e}"))?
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

    /// Offload disk-backed rolling bundle chunk reads onto a Tokio blocking thread (`R2C-08`).
    pub async fn get_bundle_chunk_async(
        &self,
        kind: BundleKind,
        height: u64,
        index: usize,
    ) -> Result<Vec<u8>, BundleLookupError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.get_bundle_chunk(kind, height, index))
            .await
            .map_err(|e| {
                BundleLookupError::Io(format!("get_bundle_chunk blocking task failed: {e}"))
            })?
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
        let h = core.store.latest_height();
        let roster_leaf_opt = core
            .store
            .roster_at(h)
            .and_then(|r| r.get(&self.inner.node_id).cloned());
        let earned_bond_lemma = core
            .store
            .get_leaf(
                StateTreeId::Gas,
                &key_hash32(PREFIX_EARNED_BOND, &self.inner.node_id),
            )
            .and_then(|raw| U64Leaf::decode_canonical(&raw).ok())
            .map_or(0, |u| u.0);
        let unbond_opt = core
            .store
            .get_leaf(
                StateTreeId::Roster,
                &key_hash32(PREFIX_UNBOND, &self.inner.node_id),
            )
            .and_then(|raw| UnbondLeaf::decode_canonical(&raw).ok());
        AdminNodeInfo {
            node_id: self.inner.node_id,
            endpoint_id: self.inner.endpoint_id,
            network: self.inner.network,
            latest_height: h,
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
            in_roster: roster_leaf_opt.is_some(),
            leave_deferred: roster_leaf_opt.as_ref().is_some_and(|l| l.leave_deferred),
            lease_until_block: roster_leaf_opt.as_ref().map(|l| l.lease_until_block),
            earned_bond_lemma,
            unbond_unlock_block: unbond_opt.as_ref().map(|u| u.unlock_block),
            unbond_amount_lemma: unbond_opt.as_ref().map(|u| u.bond_lemma),
        }
    }

    /// Broadcast a local node-signed `0x31 NODE_LEAVE` graceful exit request (`SPEC-01 §2.1`).
    pub async fn admin_node_leave(&self) -> Result<(NodeId, u64), String> {
        let h = self.latest_height();
        emit_node_control_now(self.inner.clone(), true).await?;
        Ok((self.inner.node_id, h))
    }

    /// Broadcast a local node-signed `0x32 NODE_HEARTBEAT` (`SPEC-01 §2.2`), optionally updating
    /// local archive intent and clearing any prior `local_leave_intended` / `leave_deferred`.
    pub async fn admin_node_heartbeat(
        &self,
        is_archive_opt: Option<bool>,
    ) -> Result<(NodeId, u64, bool), String> {
        let desired_archive = {
            let mut core = self.inner.core.lock().unwrap();
            if let Some(a) = is_archive_opt {
                if a && !self.inner.is_archive {
                    return Err(
                        "cannot advertise is_archive=true on a node started without --archive"
                            .into(),
                    );
                }
                core.local_heartbeat_target.is_archive = a;
            }
            core.local_heartbeat_target.is_archive
        };
        let h = self.latest_height();
        emit_node_control_now(self.inner.clone(), false).await?;
        Ok((self.inner.node_id, h, desired_archive))
    }

    /// Produce a locally signed `NodeRegisterSpec` (`LMR_BLS_POP_V1` + `LMR_NODE_REG_V1`)
    /// bound to `funder_wallet` for hot-cold `0x11 NODE_BOND` onboarding (`SPEC-01 §1.4b`, `L04`).
    /// Private node keys never leave the local node process!
    pub fn admin_sign_node_register(
        &self,
        funder_wallet: WalletId,
        reward_wallet: WalletId,
        is_archive_opt: Option<bool>,
        kernel_stack_opt: Option<String>,
        foundations_opt: Option<Vec<String>>,
        features_opt: Option<Vec<u32>>,
    ) -> Result<(NodeId, NodeRegisterSpec, Lemma), String> {
        let (chain_ctx, required_bond, default_foundations, default_archive) = {
            let core = self.inner.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            let params = core.store.params_at(h_next);
            let ctx = core.store.active_chain_hash(h_next);
            let active_f = core.store.active_foundations_at(h_next);
            let desired_f = core
                .local_heartbeat_target
                .normalized_foundations(&active_f);
            (
                ctx,
                params.earned_bond_floor_lemma,
                desired_f,
                core.local_heartbeat_target.is_archive,
            )
        };
        let is_archive = is_archive_opt.unwrap_or(default_archive);
        if is_archive && !self.inner.is_archive {
            return Err(
                "cannot register is_archive=true for a node started without --archive".into(),
            );
        }
        let kernel_stack = kernel_stack_opt.unwrap_or_else(|| "lean-cpp-4.36.0".to_string());
        if kernel_stack.is_empty() || kernel_stack.len() > 64 {
            return Err("kernel_stack must be 1..=64 bytes".into());
        }
        let mut supported_foundations_sorted = foundations_opt.unwrap_or(default_foundations);
        supported_foundations_sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        supported_foundations_sorted.dedup();
        if supported_foundations_sorted.is_empty() || supported_foundations_sorted.len() > 4 {
            return Err("supported_foundations must contain 1..=4 entries".into());
        }
        let mut supported_features_sorted = features_opt.unwrap_or_default();
        supported_features_sorted.sort_unstable();
        supported_features_sorted.dedup();
        if supported_features_sorted.len() > 32 || supported_features_sorted.contains(&0) {
            return Err("supported_features must have <= 32 positive LIP IDs".into());
        }

        let node_id = self.inner.node_id;
        let auth_pubkey = self.inner.auth_keypair.public_key();
        let seed_pubkey = self.inner.bls_secret.public_key();
        let mut spec = NodeRegisterSpec {
            auth_pubkey,
            seed_pubkey,
            seed_pop_sig: self.inner.bls_secret.sign_pop(&[0u8; 32]),
            reward_wallet,
            is_archive,
            kernel_stack,
            supported_foundations_sorted,
            supported_features_sorted,
            node_sig: AuthSig {
                alg_id: self.inner.auth_keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let pop_digest = sign_digest(
            DOMAIN_BLS_POP_V1,
            self.inner.network,
            &chain_ctx,
            spec.bls_pop_unsigned_body(&node_id),
        );
        spec.seed_pop_sig = self.inner.bls_secret.sign_pop(&pop_digest);
        let reg_digest = sign_digest(
            DOMAIN_NODE_REG_V1,
            self.inner.network,
            &chain_ctx,
            spec.node_reg_unsigned_body(&funder_wallet, &node_id),
        );
        spec.node_sig = self
            .inner
            .auth_keypair
            .sign_deterministic(&reg_digest)
            .map_err(|e| e.to_string())?;
        Ok((node_id, spec, required_bond))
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
                software_version_opt: core.peer_dir.get(&nid).map(|r| r.software_version.clone()),
            });
        }
        out.sort_by_key(|p| p.node_id);
        out
    }

    pub fn roster_peer_versions(&self) -> BTreeMap<String, usize> {
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        let roster = core.store.roster_at(h).unwrap_or_default();
        let roster_ids: std::collections::BTreeSet<NodeId> = roster.keys().copied().collect();
        core.peer_dir.roster_version_distribution(&roster_ids)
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

#[allow(clippy::too_many_arguments)]
fn lookup_uncommitted_tx_info(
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

fn json_escaped_str_len(bytes: &[u8]) -> usize {
    let mut len = 2usize; // enclosing quotes
    for &b in bytes {
        len = len.saturating_add(match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
            0x00..=0x1f => 6,
            _ => 1,
        });
    }
    len
}

fn estimate_header_and_cert_json_bytes(header: &BlockHeader, fc: &FinalityCert) -> usize {
    header
        .encode_canonical()
        .len()
        .saturating_mul(2)
        .saturating_add(512)
        .saturating_add(
            fc.encode_canonical()
                .len()
                .saturating_mul(2)
                .saturating_add(fc.precommits.len().saturating_mul(64))
                .saturating_add(64),
        )
}

fn estimate_body_json_bytes(body: &BlockBody) -> usize {
    body.encode_canonical()
        .len()
        .saturating_mul(2)
        .saturating_add(256)
        .saturating_add(body.ledger_txs.len().saturating_mul(256))
        .saturating_add(body.filed_disputes.len().saturating_mul(256))
        .saturating_add(body.executed_tx_refs.len().saturating_mul(48))
        .saturating_add(body.resolved_disputes.len().saturating_mul(160))
        .saturating_add(body.double_sign_slashes.len().saturating_mul(256))
        .saturating_add(body.node_updates.len().saturating_mul(128))
        .saturating_add(body.dropped_nodes.len().saturating_mul(48))
}

/// Estimate JSON size of a `TxExecutionRecord` (`R2C-08`), accounting for `2×` hex expansion on
/// binary hashes/signatures AND actual Zstd-decompressed UTF-8 sizes of `stub_lean_zstd` and
/// `goal_statements_zstd` (mirroring `rpc::codec::tx_execution_record_to_json`).
fn estimate_tx_record_json_bytes(rec: &TxExecutionRecord) -> usize {
    let header_and_cert = rec
        .tx_header
        .encode_canonical()
        .len()
        .saturating_mul(2)
        .saturating_add(rec.outcome_cert.encode_canonical().len().saturating_mul(2))
        .saturating_add(512)
        .saturating_add(rec.outcome_cert.attestations.len().saturating_mul(96));

    let stub_json = rec
        .stub_lean_zstd
        .as_deref()
        .and_then(|z| decode_wire_zstd(z, 65_536).ok())
        .map_or(4, |b| json_escaped_str_len(&b));

    let goals_json: usize = rec
        .goal_statements_zstd
        .iter()
        .filter_map(|z| decode_wire_zstd(z, 131_072).ok())
        .map(|b| json_escaped_str_len(&b).saturating_add(1))
        .fold(0usize, usize::saturating_add);

    header_and_cert
        .saturating_add(stub_json)
        .saturating_add(goals_json)
}

/// Estimate JSON size of 4-tree state leaf deltas (`R2C-08`), accounting for `2×` hex encoding
/// of binary keys and CBOR leaf values plus JSON object overhead.
fn estimate_state_deltas_json_bytes(deltas: &[StateLeafMutation]) -> usize {
    let mut total = 160usize;
    for (_, k, v_opt) in deltas {
        let key_hex = k.len().saturating_mul(2);
        let val_hex = v_opt.as_ref().map_or(4, |v| v.len().saturating_mul(2));
        total = total
            .saturating_add(key_hex)
            .saturating_add(val_hex)
            .saturating_add(64);
        if k.as_slice() == [PREFIX_GAS_SINGLETON]
            && let Some(raw) = v_opt
        {
            total = total
                .saturating_add(raw.len().saturating_mul(2))
                .saturating_add(256);
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{AuthSig, SIG_ALG_ED25519};
    use lemmarium_protocol::types::{
        CommitteeOutcomeCert, Network, TxPayloadHead,
    };

    use crate::archive::encode_wire_zstd;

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
            assert_eq!(fifo.get(&cid).map(String::as_str), Some(format!("err #{i}").as_str()));
        }
    }
}
