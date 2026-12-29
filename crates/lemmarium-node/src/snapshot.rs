//! Trusted Checkpoint State Snapshot Exporter & Verifying Importer (`SPEC-03 §4.1`).

use std::collections::BTreeSet;

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::snapshot::{
    MAX_SNAPSHOT_CHUNK_BYTES, SNAPSHOT_VERSION_V1, SnapshotAnchorHeader, SnapshotAuxiliaryPayloads,
    SnapshotLookbackWindow, SnapshotStateTrees, StateSnapshotManifest, StateSnapshotPayload,
    split_snapshot_chunks, verify_snapshot_payload,
};
use lemmarium_protocol::state_leaves::{CaseLeaf, GoalLeaf, PREFIX_CASE, PREFIX_GOAL};
use lemmarium_protocol::state_view::{StateTreeId, StateView};

use crate::archive::ArchiveDaStore;
use crate::storage::{SqliteChainStore, StorageError};

pub const DEFAULT_LOOKBACK_BLOCKS: u64 = 30; // covers [max(1, H_cp - 30) ..= H_cp] = 31 headers

/// Export a complete `SPEC-03 §4.1` checkpoint snapshot at the store's current tip `H_cp`.
///
/// Returns `(manifest, chunks)` where `chunks.len() == manifest.chunk_hashes.len()` and every
/// `chunks[i]` is bounded by `chunk_size_bytes` (`<= 1 MiB`) and matches `manifest.chunk_hashes[i]`.
pub fn export_checkpoint_snapshot(
    store: &SqliteChainStore,
    archive_store: Option<&ArchiveDaStore>,
    chunk_size_bytes: u32,
) -> Result<(StateSnapshotManifest, Vec<Vec<u8>>), StorageError> {
    let h_cp = store.latest_height();
    let chunk_size = chunk_size_bytes.clamp(1, MAX_SNAPSHOT_CHUNK_BYTES);
    let state_roots = store.current_roots();

    // 1. Anchor header (`H_cp == 0` Genesis vs `H_cp > 0` [BlockHeader, FinalityCert] + recoveries)
    let (block_header_hash, anchor_header) = if h_cp == 0 {
        let meta0 = store
            .block_meta(0)
            .ok_or_else(|| StorageError::Protocol("missing genesis meta".into()))?;
        (
            meta0.header_hash,
            SnapshotAnchorHeader::Genesis {
                genesis_hash: store.genesis_hash(),
                genesis_state_hash: meta0.header_hash,
            },
        )
    } else {
        let (hdr, fc) = store
            .get_header_and_cert(h_cp)?
            .ok_or_else(|| StorageError::Protocol("missing anchor header/cert".into()))?;
        let hh = hdr.header_hash();
        (
            hh,
            SnapshotAnchorHeader::Block {
                header: hdr,
                finality_cert: fc,
                recovery_bundle: store.get_recoveries_sorted(),
            },
        )
    };

    // 2. All 4 state trees (strictly ascending deduplicated by `key_bytes`)
    let state_trees = SnapshotStateTrees {
        trees: [
            store.get_all_tree_leaves(StateTreeId::Roster)?,
            store.get_all_tree_leaves(StateTreeId::Stubs)?,
            store.get_all_tree_leaves(StateTreeId::Goals)?,
            store.get_all_tree_leaves(StateTreeId::Gas)?,
        ],
    };

    // 3. `certified_lookback_window`: strictly contiguous headers ending at `H_cp` + ONLY anchored
    //    roster heights (`0` iff block 1 is included or `H_cp == 0`, every `hdr.block_height` in
    //    `headers_sorted`, and always `H_cp` — NEVER unanchored out-of-window heights, `P3D-19`)!
    let mut headers_sorted = Vec::new();
    let mut needed_roster_heights: BTreeSet<u64> = BTreeSet::new();
    let params_cp = store.params_at(h_cp.max(1));
    let lookback_span = DEFAULT_LOOKBACK_BLOCKS.max(params_cp.tx_inclusion_window_blocks);

    if h_cp > 0 {
        let mut from_h = h_cp.saturating_sub(lookback_span).max(1);
        // Extend contiguous header lookback back to any active `0x24` case `panel_height` ONLY if
        // local header history covers it (so every emitted roster height remains strictly anchored!).
        for (_, raw) in store.scan_prefix(StateTreeId::Goals, &[PREFIX_CASE]) {
            if let Ok(cv) = decode_strict_cbor(&raw)
                && let Ok(case) = CaseLeaf::from_cbor(&cv)
                && case.status == CaseLeaf::STATUS_IN_REVIEW
                && case.panel_height > 0
                && case.panel_height < from_h
                && store.get_header_and_cert(case.panel_height)?.is_some()
            {
                from_h = case.panel_height;
            }
        }
        // Walk backwards from `h_cp` down to `from_h`, stopping at any gap so `headers_sorted` is
        // guaranteed contiguous ending at `h_cp`.
        let mut h = h_cp;
        while let Some(pair) = store.get_header_and_cert(h)? {
            headers_sorted.push(pair);
            if h <= from_h {
                break;
            }
            h -= 1;
        }
        headers_sorted.reverse();

        needed_roster_heights.insert(h_cp);
        for (hdr, _) in &headers_sorted {
            needed_roster_heights.insert(hdr.block_height);
            if hdr.block_height == 1 {
                needed_roster_heights.insert(0);
            }
        }
    } else {
        needed_roster_heights.insert(0);
    }

    let mut rosters_sorted = Vec::new();
    for rh in needed_roster_heights {
        if rh == h_cp {
            rosters_sorted.push((rh, state_trees.trees[0].clone()));
        } else if let Some(leaves) = store.get_raw_tree0_snapshot(rh)? {
            rosters_sorted.push((rh, leaves));
        }
    }

    // 4. `active_auxiliary_payloads`: MUST cover EVERY `OPEN | REOPENED | PENDING_SUPERSEDE` goal
    //    in Tree 2 (`P3D-19`), checking `open_goal_statements` first and falling back per-goal to
    //    `ArchiveDaStore` if needed!
    let mut open_goal_statements: Vec<(String, Vec<u8>)> = Vec::new();
    let mut archivable_cache: Option<Vec<lemmarium_protocol::types::ArchivableItem>> = None;
    for (k, raw) in &state_trees.trees[2] {
        if k.len() <= 1 || k[0] != PREFIX_GOAL {
            continue;
        }
        let cv = decode_strict_cbor(raw).map_err(|e| StorageError::Protocol(e.to_string()))?;
        let gl = GoalLeaf::from_cbor(&cv).map_err(|e| StorageError::Protocol(e.to_string()))?;
        if !matches!(
            gl.status,
            GoalLeaf::STATUS_OPEN | GoalLeaf::STATUS_REOPENED | GoalLeaf::STATUS_PENDING_SUPERSEDE
        ) {
            continue;
        }
        let gid = String::from_utf8_lossy(&k[1..]).into_owned();
        let mut found_stmt: Option<Vec<u8>> = store
            .get_goal_statement_raw(&gid)?
            .filter(|raw_stmt| sha256(raw_stmt) == gl.statement_cid);
        if found_stmt.is_none()
            && let Some(arch) = archive_store
        {
            if archivable_cache.is_none() {
                archivable_cache = Some(store.get_archivable_items_through(h_cp)?);
            }
            if let Some(ref archivable) = archivable_cache {
                for item in archivable
                    .iter()
                    .filter(|it| it.content_role == 2 || it.content_role == 4)
                {
                    if let Ok(Some(stmt_raw)) =
                        arch.read_raw_blob_any_tier(&item.tx_cid, item.blob_index)
                        && sha256(&stmt_raw) == gl.statement_cid
                    {
                        found_stmt = Some(stmt_raw);
                        break;
                    }
                }
            }
        }
        let stmt_bytes = found_stmt.ok_or_else(|| {
            StorageError::Protocol(format!("missing statement bytes for open goal '{gid}'"))
        })?;
        open_goal_statements.push((gid, stmt_bytes));
    }
    open_goal_statements.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    open_goal_statements.dedup_by(|a, b| a.0 == b.0);

    // 5. Full `ArchivableList[H_cp]` metadata index with exact `included_height` (`SPEC-03 §4.1 rc17`:
    //    hot witnesses MUST receive exact heights so `S_required(H_cp + 1 .. H_cp + seal_grace_blocks)` matches!)
    let archivable_metadata_index = store.get_archivable_items_with_height_through(h_cp)?;

    let payload = StateSnapshotPayload {
        anchor_header,
        state_trees,
        certified_lookback_window: SnapshotLookbackWindow {
            headers_sorted,
            rosters_sorted,
        },
        active_auxiliary_payloads: SnapshotAuxiliaryPayloads {
            open_goal_statements,
            active_case_evidence: Vec::new(),
        },
        archivable_metadata_index,
    };

    let payload_cbor = payload.encode_canonical();
    let (chunks, chunk_hashes) = split_snapshot_chunks(&payload_cbor, chunk_size);
    let manifest = StateSnapshotManifest {
        version: SNAPSHOT_VERSION_V1,
        network: store.network(),
        genesis_hash: store.genesis_hash(),
        height: h_cp,
        block_header_hash,
        state_roots,
        chunk_size_bytes: chunk_size,
        total_payload_bytes: payload_cbor.len() as u64,
        chunk_hashes,
    };
    Ok((manifest, chunks))
}

/// Strictly verify and atomically import a checkpoint snapshot into `store` (`SPEC-03 §4.1`).
///
/// Rejects ANY 1-bit mismatch in the manifest, chunks, 4 JMT roots, lookback header chain,
/// `FinalityCert` Q(W) signatures, or roster roots BEFORE modifying SQLite!
pub fn import_checkpoint_snapshot(
    store: &mut SqliteChainStore,
    manifest: &StateSnapshotManifest,
    expected_manifest_sha256: &Hash32,
    chunks: &[Vec<u8>],
) -> Result<(), StorageError> {
    let payload = verify_snapshot_payload(
        manifest,
        expected_manifest_sha256,
        store.network(),
        &store.genesis_hash(),
        &store.genesis_seed(),
        &store.genesis_roster_root(),
        chunks,
        store.base_params(),
        store.lips(),
    )
    .map_err(|e| StorageError::Protocol(format!("snapshot verification failed: {e}")))?;

    store.import_verified_snapshot(manifest, &payload)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519};
    use lemmarium_protocol::cbor::CanonicalCbor;
    use lemmarium_protocol::executor::{
        BlockHistoryView, LipRegistry, apply_block, bls_seed_reveal_digest, build_candidate_block,
        compute_archive_audit_slice,
    };
    use lemmarium_protocol::merkle::merkle_root;
    use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
    use lemmarium_protocol::types::{
        Block, BlockBody, FinalityCert, Network, TAG_TX_DEVNET_AIRDROP, TxHeader, TxPayloadHead,
        Vote,
    };

    use crate::snapshot::{export_checkpoint_snapshot, import_checkpoint_snapshot};
    use crate::storage::SqliteChainStore;

    fn produce_single_node_block(
        store: &mut SqliteChainStore,
        kp: &AuthKeypair,
        bls: &BlsSecretKey,
        lips: &LipRegistry,
        mut body: BlockBody,
    ) {
        let h = store.latest_height() + 1;
        let params_h = store.params_at(h);
        if h.is_multiple_of(params_h.archive_audit_interval_blocks)
            && store.archivable_list_len(h - 1) == 0
            && body.passed_archive_nodes.is_empty()
        {
            body.passed_archive_nodes =
                compute_archive_audit_slice(store, store, h, &BTreeSet::new());
        }
        let nid = kp.public_key().derive_node_id();
        let prev_meta = store.block_meta(h - 1).unwrap();
        let ctx = store.active_chain_hash(h);
        let reveal = bls.sign_pop(&bls_seed_reveal_digest(
            Network::Devnet,
            &ctx,
            h,
            &prev_meta.next_block_seed,
        ));
        let empty_recs = BTreeMap::new();
        let ts = 1_700_000_000 + h * 60;
        let (hdr, built_body, _) = build_candidate_block(
            store,
            store,
            lips,
            h,
            nid,
            0,
            ts,
            reveal,
            body,
            &empty_recs,
            false,
        )
        .unwrap();
        let apply_res =
            apply_block(store, store, lips, &hdr, &built_body, &empty_recs).unwrap();
        let hh = hdr.header_hash();
        let vote = Vote {
            block_height: h,
            round: 0,
            header_hash_opt: Some(hh),
            witness_id: nid,
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let sig = kp
            .sign_deterministic(&vote.precommit_digest(Network::Devnet, &ctx))
            .unwrap();
        let block = Block {
            header: hdr,
            body: built_body,
            finality_cert: FinalityCert {
                round: 0,
                precommits: vec![(nid, sig)],
            },
        };
        store
            .commit_block_atomic(&block, &empty_recs, &apply_res)
            .unwrap();
    }

    #[test]
    fn snapshot_export_import_cleans_stale_tables_anchors_rosters_and_handles_header_only_blocks() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x61; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x62; 32], b"snap-p3d18").unwrap();
        let sender_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x63; 32]).unwrap();
        let sender_wallet = sender_kp.public_key().derive_wallet_id();

        let mut params = ProtocolParams::devnet_v1();
        params.allow_single_node_bootstrap = true;
        params.lease_expiry_blocks = 200;
        let lips = LipRegistry::new();

        let g_entry = GenesisGoalEntry {
            goal_id: "g-snap-0".into(),
            title: "Snapshot Goal 0".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 1_000_000_000,
            statement_raw_bytes: b"def SnapGoal0 : Prop := True\n".to_vec(),
        };
        let enc = g_entry.encode_canonical();
        let groot = merkle_root(&[(b"g-snap-0".as_slice(), enc.as_slice())]);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x17; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x27; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x37; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: groot,
        };

        let mut src = SqliteChainStore::open_in_memory(
            &genesis,
            std::slice::from_ref(&g_entry),
            params.clone(),
            lips.clone(),
        )
        .unwrap();

        // 1. Genesis H_cp = 0 roundtrip verifies with `genesis_roster_root`
        let (man0, chunks0) = export_checkpoint_snapshot(&src, None, 65_536).unwrap();
        let msha0 = man0.manifest_sha256();
        let mut dst0 = SqliteChainStore::open_in_memory(
            &genesis,
            std::slice::from_ref(&g_entry),
            params.clone(),
            lips.clone(),
        )
        .unwrap();
        import_checkpoint_snapshot(&mut dst0, &man0, &msha0, &chunks0).unwrap();
        assert_eq!(dst0.latest_height(), 0);

        // 2. Advance `src` to H_cp = 35 (> DEFAULT_LOOKBACK_BLOCKS = 30 so `from_h = 5 >= 2`),
        //    proving `export_checkpoint_snapshot` emits ONLY anchored heights in `rosters_sorted`!
        for _ in 1..=35 {
            produce_single_node_block(&mut src, &kp, &bls, &lips, BlockBody::default());
        }
        let (man35, chunks35) = export_checkpoint_snapshot(&src, None, 65_536).unwrap();
        let msha35 = man35.manifest_sha256();

        // 3. Seed `dst` with prior local block 1 containing a ledger tx (`tx_index` + `block_state_deltas`!)
        let mut dst =
            SqliteChainStore::open_in_memory(&genesis, &[g_entry], params, lips.clone()).unwrap();
        let mut airdrop_tx = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: dst.genesis_hash(),
            sender: sender_wallet,
            sender_pubkey_opt: Some(sender_kp.public_key()),
            seq_num: 1,
            block_ref: 0,
            payload_head: TxPayloadHead::DevnetAirdrop {
                recipient: sender_wallet,
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: Vec::new(),
            },
        };
        let airdrop_cid = airdrop_tx.tx_cid();
        airdrop_tx.sig = sender_kp.sign_deterministic(&airdrop_cid).unwrap();
        let mut b1 = BlockBody::default();
        b1.ledger_txs.push(airdrop_tx);
        produce_single_node_block(&mut dst, &kp, &bls, &lips, b1);
        assert_eq!(
            dst.get_tx_index(&airdrop_cid).unwrap(),
            Some((1, TAG_TX_DEVNET_AIRDROP))
        );
        assert!(!dst.get_block_state_deltas(1).unwrap().is_empty());

        // 4. Import H_cp = 35 snapshot into `dst` -> MUST succeed, clear stale tables, and return
        //    `Ok(None)` cleanly from `get_block(h)` on lookback header-only rows!
        import_checkpoint_snapshot(&mut dst, &man35, &msha35, &chunks35).unwrap();
        assert_eq!(dst.latest_height(), 35);
        assert_eq!(dst.current_roots(), src.current_roots());
        assert_eq!(dst.genesis_roster_root(), src.genesis_roster_root());
        assert_eq!(
            dst.get_tx_index(&airdrop_cid).unwrap(),
            None,
            "stale tx_index rows MUST be cleared on snapshot import!"
        );
        assert!(
            dst.get_block_state_deltas(1).unwrap().is_empty(),
            "stale block_state_deltas MUST be cleared on snapshot import!"
        );
        assert_eq!(
            dst.get_block(35).unwrap(),
            None,
            "header-only lookback row MUST return Ok(None) from get_block(h), NOT a CBOR decode Err!"
        );
        assert!(
            dst.get_header_and_cert(35).unwrap().is_some(),
            "header-only lookback row MUST still be readable via get_header_and_cert(h)!"
        );
    }
}
