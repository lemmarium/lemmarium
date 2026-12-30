//! Unified Rolling Checkpoint Bundle Engine (`SPEC-05 §2.1 & §4.2`).
//!
//! Exports and retains the latest `1..=2` checkpoints per enabled bundle kind:
//! - `"state"`: `StateSnapshotManifest` + raw CBOR chunks (gated by `--serve-snapshots`)
//! - `"goals"`: `GoalBundleManifest` + Zstd-compressed `GoalBundlePayload` chunks (gated by `--serve-catalog || --serve-snapshots`)
//! - `"stubs"`: `StubBundleManifest` + Zstd-compressed `StubBundlePayload` chunks (gated by `--serve-catalog || --serve-snapshots`)
//!
//! Serving chunks by exact `{height}` from the manifest prevents mid-download tearing when
//! a new rolling checkpoint rotates in!

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use lemmarium_crypto::Hash32;
use lemmarium_protocol::bundles::{
    GoalBundleManifest, GoalBundlePayload, StubBundleManifest, StubBundlePayload,
};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::snapshot::{
    MAX_SNAPSHOT_CHUNK_BYTES, SNAPSHOT_VERSION_V1, StateSnapshotManifest, split_snapshot_chunks,
};
use lemmarium_protocol::state_leaves::{GoalLeaf, PREFIX_GOAL};
use lemmarium_protocol::state_view::StateTreeId;

use crate::archive::{
    ArchiveDaStore, OFFLINE_BUNDLE_ZSTD_LEVEL, zstd_compress_bounded_with_level,
    zstd_decompress_bounded,
};
use crate::snapshot::export_checkpoint_snapshot;
use crate::storage::{SqliteChainStore, StorageError};

pub const DEFAULT_BUNDLE_INTERVAL_BLOCKS: u64 = 360;
pub const DEFAULT_RETAINED_CHECKPOINTS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BundleKind {
    State,
    Goals,
    Stubs,
}

impl BundleKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "state" => Some(Self::State),
            "goals" => Some(Self::Goals),
            "stubs" => Some(Self::Stubs),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Goals => "goals",
            Self::Stubs => "stubs",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleManifest {
    State(StateSnapshotManifest),
    Goals(GoalBundleManifest),
    Stubs(StubBundleManifest),
}

impl BundleManifest {
    pub fn height(&self) -> u64 {
        match self {
            Self::State(m) => m.height,
            Self::Goals(m) => m.height,
            Self::Stubs(m) => m.height,
        }
    }

    pub fn manifest_sha256(&self) -> Hash32 {
        match self {
            Self::State(m) => m.manifest_sha256(),
            Self::Goals(m) => m.manifest_sha256(),
            Self::Stubs(m) => m.manifest_sha256(),
        }
    }

    pub fn chunk_count(&self) -> usize {
        match self {
            Self::State(m) => m.chunk_hashes.len(),
            Self::Goals(m) => m.chunk_hashes.len(),
            Self::Stubs(m) => m.chunk_hashes.len(),
        }
    }
}

#[derive(Clone, Debug)]
struct RetainedBundle {
    manifest: BundleManifest,
    /// Populated when `bundles_dir == None`; on disk, chunks live under
    /// `<bundles_dir>/<kind>/<height>/chunk_<index>.bin`.
    mem_chunks: Option<Vec<Vec<u8>>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleLookupError {
    FeatureDisabled,
    NotFound,
    Io(String),
}

#[derive(Clone, Debug)]
pub struct BundleConfig {
    pub serve_snapshots: bool,
    pub serve_catalog: bool,
    pub bundle_interval: u64,
    pub chunk_size_bytes: u32,
    pub max_retained_checkpoints: usize,
}

impl Default for BundleConfig {
    fn default() -> Self {
        Self {
            serve_snapshots: false,
            serve_catalog: false,
            bundle_interval: DEFAULT_BUNDLE_INTERVAL_BLOCKS,
            chunk_size_bytes: MAX_SNAPSHOT_CHUNK_BYTES,
            max_retained_checkpoints: DEFAULT_RETAINED_CHECKPOINTS,
        }
    }
}

/// Manages rolling `1..=2` checkpoint bundles for `"state"`, `"goals"`, and `"stubs"`.
pub struct BundleStore {
    cfg: BundleConfig,
    bundles_dir: Option<PathBuf>,
    retained: BTreeMap<BundleKind, BTreeMap<u64, RetainedBundle>>,
}

impl BundleStore {
    pub fn new(data_dir: Option<PathBuf>, cfg: BundleConfig) -> Self {
        let bundles_dir = data_dir.map(|d| d.join("bundles"));
        Self {
            cfg,
            bundles_dir,
            retained: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &BundleConfig {
        &self.cfg
    }

    pub fn is_enabled(&self, kind: BundleKind) -> bool {
        match kind {
            BundleKind::State => self.cfg.serve_snapshots,
            BundleKind::Goals | BundleKind::Stubs => {
                self.cfg.serve_catalog || self.cfg.serve_snapshots
            }
        }
    }

    /// Export a bundle at `store.latest_height()`, store chunks, and prune older checkpoints (> 2).
    pub fn export_bundle(
        &mut self,
        kind: BundleKind,
        store: &SqliteChainStore,
        archive: Option<&ArchiveDaStore>,
    ) -> Result<BundleManifest, StorageError> {
        let cs = self.cfg.chunk_size_bytes.clamp(1, MAX_SNAPSHOT_CHUNK_BYTES);
        let (manifest, chunks) = match kind {
            BundleKind::State => {
                let (m, ch) = export_checkpoint_snapshot(store, archive, cs)?;
                (BundleManifest::State(m), ch)
            }
            BundleKind::Goals => {
                let (m, ch) = build_goal_bundle(store, cs)?;
                (BundleManifest::Goals(m), ch)
            }
            BundleKind::Stubs => {
                let (m, ch) = build_stub_bundle(store, cs)?;
                (BundleManifest::Stubs(m), ch)
            }
        };
        let height = manifest.height();
        let entry = if let Some(base) = &self.bundles_dir {
            let dir = base.join(kind.as_str()).join(height.to_string());
            fs::create_dir_all(&dir).map_err(|e| StorageError::Protocol(e.to_string()))?;
            for (idx, bytes) in chunks.iter().enumerate() {
                let path = dir.join(format!("chunk_{idx}.bin"));
                fs::write(&path, bytes).map_err(|e| StorageError::Protocol(e.to_string()))?;
            }
            RetainedBundle {
                manifest: manifest.clone(),
                mem_chunks: None,
            }
        } else {
            RetainedBundle {
                manifest: manifest.clone(),
                mem_chunks: Some(chunks),
            }
        };

        let map = self.retained.entry(kind).or_default();
        map.insert(height, entry);
        let keep = self.cfg.max_retained_checkpoints.clamp(1, 2);
        while map.len() > keep {
            if let Some((&oldest_h, _)) = map.iter().next() {
                map.remove(&oldest_h);
                if let Some(base) = &self.bundles_dir {
                    let old_dir = base.join(kind.as_str()).join(oldest_h.to_string());
                    let _ = fs::remove_dir_all(old_dir);
                }
            } else {
                break;
            }
        }
        Ok(manifest)
    }

    /// Automatically export all enabled bundle kinds whenever `height % bundle_interval == 0`.
    pub fn maybe_auto_export(
        &mut self,
        height: u64,
        store: &SqliteChainStore,
        archive: Option<&ArchiveDaStore>,
    ) {
        if self.cfg.bundle_interval == 0
            || height == 0
            || !height.is_multiple_of(self.cfg.bundle_interval)
        {
            return;
        }
        for kind in [BundleKind::State, BundleKind::Goals, BundleKind::Stubs] {
            if self.is_enabled(kind) {
                let _ = self.export_bundle(kind, store, archive);
            }
        }
    }

    /// Retrieve manifest for `kind` at `height_opt` (`None` = latest retained).
    pub fn get_manifest(
        &self,
        kind: BundleKind,
        height_opt: Option<u64>,
    ) -> Result<BundleManifest, BundleLookupError> {
        if !self.is_enabled(kind) {
            return Err(BundleLookupError::FeatureDisabled);
        }
        let Some(map) = self.retained.get(&kind) else {
            return Err(BundleLookupError::NotFound);
        };
        let entry = match height_opt {
            Some(h) => map.get(&h),
            None => map.values().next_back(),
        }
        .ok_or(BundleLookupError::NotFound)?;
        Ok(entry.manifest.clone())
    }

    /// Retrieve a single static chunk (`<= 1 MiB`) for `GET /bundles/{kind}/{height}/chunk/{index}`.
    pub fn get_chunk(
        &self,
        kind: BundleKind,
        height: u64,
        index: usize,
    ) -> Result<Vec<u8>, BundleLookupError> {
        if !self.is_enabled(kind) {
            return Err(BundleLookupError::FeatureDisabled);
        }
        let entry = self
            .retained
            .get(&kind)
            .and_then(|m| m.get(&height))
            .ok_or(BundleLookupError::NotFound)?;
        if index >= entry.manifest.chunk_count() {
            return Err(BundleLookupError::NotFound);
        }
        if let Some(mem) = &entry.mem_chunks {
            return mem
                .get(index)
                .cloned()
                .ok_or(BundleLookupError::NotFound);
        }
        let base = self
            .bundles_dir
            .as_ref()
            .ok_or(BundleLookupError::NotFound)?;
        let path = base
            .join(kind.as_str())
            .join(height.to_string())
            .join(format!("chunk_{index}.bin"));
        fs::read(path).map_err(|e| BundleLookupError::Io(e.to_string()))
    }

    /// Summary of retained checkpoint heights per kind (for `admin_getNodeInfo`).
    pub fn retained_summary(&self) -> BTreeMap<&'static str, Vec<u64>> {
        let mut out = BTreeMap::new();
        for kind in [BundleKind::State, BundleKind::Goals, BundleKind::Stubs] {
            let heights = self
                .retained
                .get(&kind)
                .map(|m| m.keys().copied().collect())
                .unwrap_or_default();
            out.insert(kind.as_str(), heights);
        }
        out
    }
}

/// Compress an offline Epoch bundle CBOR payload with streaming Zstd (`level = 12`,
/// `OFFLINE_BUNDLE_ZSTD_LEVEL`, single-frame, no-dict, `window_log = 19`, `TODO §6`).
pub fn compress_bundle_zstd(raw_cbor: &[u8]) -> Result<Vec<u8>, StorageError> {
    zstd_compress_bounded_with_level(raw_cbor, OFFLINE_BUNDLE_ZSTD_LEVEL)
        .map_err(|e| StorageError::Protocol(format!("bundle zstd compress: {e}")))
}

/// Decompress a bundle payload with bounded `window_log` and explicit max byte cap.
pub fn decompress_bundle_zstd(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    match zstd_decompress_bounded(compressed, max_bytes).map_err(|e| e.to_string())? {
        Some(out) => Ok(out),
        None => Err(format!("decompressed bundle exceeds {max_bytes} B cap")),
    }
}

fn build_goal_bundle(
    store: &SqliteChainStore,
    chunk_size_bytes: u32,
) -> Result<(GoalBundleManifest, Vec<Vec<u8>>), StorageError> {
    let height = store.latest_height();
    let roots = store.current_roots();
    let block_header_hash = store
        .block_meta(height)
        .ok_or_else(|| StorageError::Protocol("missing block_meta at tip".into()))?
        .header_hash;
    let tree2_leaves_sorted = store.get_all_tree_leaves(StateTreeId::Goals)?;
    let mut goal_count = 0u64;
    let mut open_goal_count = 0u64;
    for (k, v) in &tree2_leaves_sorted {
        if k.len() > 1 && k[0] == PREFIX_GOAL {
            goal_count += 1;
            if let Ok(cv) = decode_strict_cbor(v)
                && let Ok(gl) = GoalLeaf::from_cbor(&cv)
                && matches!(
                    gl.status,
                    GoalLeaf::STATUS_OPEN
                        | GoalLeaf::STATUS_REOPENED
                        | GoalLeaf::STATUS_PENDING_SUPERSEDE
                )
            {
                open_goal_count += 1;
            }
        }
    }
    let open_goal_statements_sorted = store.get_all_open_goal_statements_sorted()?;
    let payload = GoalBundlePayload {
        tree2_leaves_sorted,
        open_goal_statements_sorted,
    };
    let compressed = compress_bundle_zstd(&payload.encode_canonical())?;
    let (chunks, chunk_hashes) = split_snapshot_chunks(&compressed, chunk_size_bytes);
    let manifest = GoalBundleManifest {
        version: SNAPSHOT_VERSION_V1,
        network: store.network(),
        genesis_hash: store.genesis_hash(),
        height,
        block_header_hash,
        goals_state_merkle_root: roots[2],
        goal_count,
        open_goal_count,
        chunk_size_bytes,
        total_payload_bytes: compressed.len() as u64,
        chunk_hashes,
    };
    Ok((manifest, chunks))
}

fn build_stub_bundle(
    store: &SqliteChainStore,
    chunk_size_bytes: u32,
) -> Result<(StubBundleManifest, Vec<Vec<u8>>), StorageError> {
    let height = store.latest_height();
    let roots = store.current_roots();
    let block_header_hash = store
        .block_meta(height)
        .ok_or_else(|| StorageError::Protocol("missing block_meta at tip".into()))?
        .header_hash;
    let tree1_leaves_sorted = store.get_all_tree_leaves(StateTreeId::Stubs)?;
    let active_stubs_sorted = store.get_all_active_stubs_raw_sorted()?;
    let mut active_stub_axioms_sorted: Vec<(Hash32, Vec<String>)> =
        Vec::with_capacity(active_stubs_sorted.len());
    for (active_cid, _) in &active_stubs_sorted {
        let mut axioms = store
            .get_active_stub_axioms(active_cid)
            .or_else(|| {
                store
                    .get_tx_record(active_cid)
                    .ok()
                    .flatten()
                    .map(|rec| rec.outcome_cert.outcome.transitive_axioms)
            })
            .unwrap_or_default();
        axioms.retain(|a| !a.is_empty() && a.len() <= 128);
        axioms.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        axioms.dedup();
        if axioms.len() > 16 {
            return Err(StorageError::Protocol(format!(
                "active stub {} exceeds 16 transitive_axioms",
                hex::encode(&active_cid[..4])
            )));
        }
        active_stub_axioms_sorted.push((*active_cid, axioms));
    }
    let active_stub_count = active_stubs_sorted.len() as u64;
    let payload = StubBundlePayload {
        tree1_leaves_sorted,
        active_stubs_sorted,
        active_stub_axioms_sorted,
    };
    let compressed = compress_bundle_zstd(&payload.encode_canonical())?;
    let (chunks, chunk_hashes) = split_snapshot_chunks(&compressed, chunk_size_bytes);
    let manifest = StubBundleManifest {
        version: SNAPSHOT_VERSION_V1,
        network: store.network(),
        genesis_hash: store.genesis_hash(),
        height,
        block_header_hash,
        stubs_merkle_root: roots[1],
        active_stub_count,
        chunk_size_bytes,
        total_payload_bytes: compressed.len() as u64,
        chunk_hashes,
    };
    Ok((manifest, chunks))
}

/// Import a verified `StubBundlePayload` into `store.active_stubs`, persisting both compressed
/// `Stub.lean` bodies and `transitive_axioms_json` (`R2D-08`).
pub fn import_stub_bundle(
    store: &mut SqliteChainStore,
    payload: &StubBundlePayload,
) -> Result<usize, StorageError> {
    store.import_verified_stub_bundle(payload)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, sha256};
    use lemmarium_protocol::bundles::verify_stub_bundle;
    use lemmarium_protocol::cbor::CanonicalCbor;
    use lemmarium_protocol::executor::{
        BlockApplyResult, BlockHistoryView, LipRegistry, apply_block, bls_seed_reveal_digest,
        build_candidate_block, compute_archive_audit_slice,
    };
    use lemmarium_protocol::merkle::merkle_root;
    use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
    use lemmarium_protocol::state_leaves::{PREFIX_STUB, StubLeaf, key_hash32};
    use lemmarium_protocol::state_view::StateTreeId;
    use lemmarium_protocol::types::{
        Block, BlockBody, FinalityCert, Network, TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, Vote,
    };

    use crate::bundles::{
        BundleConfig, BundleKind, BundleManifest, BundleStore, decompress_bundle_zstd,
        import_stub_bundle,
    };
    use crate::storage::SqliteChainStore;

    struct TestStoreFixture {
        kp: AuthKeypair,
        bls: BlsSecretKey,
        genesis: GenesisConfig,
        g_entry: GenesisGoalEntry,
        params: ProtocolParams,
        lips: LipRegistry,
        store: SqliteChainStore,
    }

    fn make_test_store() -> TestStoreFixture {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x41; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x42; 32], b"bundle-r2d08").unwrap();
        let mut params = ProtocolParams::devnet_v1();
        params.allow_single_node_bootstrap = true;
        params.lease_expiry_blocks = 200;
        let lips = LipRegistry::new();
        let g_entry = GenesisGoalEntry {
            goal_id: "g-bnd-0".into(),
            title: "Bundle Goal 0".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 1_000_000_000,
            statement_raw_bytes: b"def BndGoal0 : Prop := True\n".to_vec(),
        };
        let enc = g_entry.encode_canonical();
        let groot = merkle_root(&[(b"g-bnd-0".as_slice(), enc.as_slice())]);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x15; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x25; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x35; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: groot,
            devnet_overrides: None,
        };
        let store = SqliteChainStore::open_in_memory(
            &genesis,
            std::slice::from_ref(&g_entry),
            params.clone(),
            lips.clone(),
        )
        .unwrap();
        TestStoreFixture {
            kp,
            bls,
            genesis,
            g_entry,
            params,
            lips,
            store,
        }
    }

    fn commit_custom_stub_mutations(
        store: &mut SqliteChainStore,
        kp: &AuthKeypair,
        bls: &BlsSecretKey,
        lips: &LipRegistry,
        extra_stub_leaves: Vec<(lemmarium_crypto::Hash32, StubLeaf)>,
    ) {
        let h = store.latest_height() + 1;
        let params_h = store.params_at(h);
        let mut body = BlockBody::default();
        if h.is_multiple_of(params_h.archive_audit_interval_blocks)
            && store.archivable_list_len(h - 1) == 0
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
        let (mut hdr, built_body, _) = build_candidate_block(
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
        let mut apply_res: BlockApplyResult =
            apply_block(store, store, lips, &hdr, &built_body, &empty_recs).unwrap();
        for (cid, leaf) in extra_stub_leaves {
            apply_res.delta.mutations.insert(
                (StateTreeId::Stubs, key_hash32(PREFIX_STUB, &cid)),
                Some(leaf.encode_canonical()),
            );
        }
        // Recompute Tree 1 root so `debug_assert_eq!(self.current_roots(), apply_res.delta.new_roots)` passes
        let mut mut_refs: Vec<(&[u8], Option<&[u8]>)> = Vec::new();
        for ((t, k), v) in &apply_res.delta.mutations {
            if *t == StateTreeId::Stubs {
                mut_refs.push((k.as_slice(), v.as_deref()));
            }
        }
        let new_stubs_root =
            lemmarium_protocol::state_view::StateView::compute_updated_root(
                store,
                StateTreeId::Stubs,
                &mut_refs,
            )
            .unwrap();
        apply_res.delta.new_roots[1] = new_stubs_root;
        hdr.stubs_merkle_root = new_stubs_root;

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
    fn stub_bundle_exports_axioms_filters_superseded_and_revoked_and_imports_cleanly() {
        let TestStoreFixture {
            kp,
            bls,
            genesis,
            g_entry,
            params,
            lips,
            mut store,
        } = make_test_store();

        let cid_healthy = sha256(b"stub-healthy-0x01");
        let cid_root_patched = sha256(b"stub-root-patched-0x01");
        let cid_patch1_old = sha256(b"stub-patch1-superseded-0x03");
        let cid_patch2_active = sha256(b"stub-patch2-active-0x03");
        let cid_root_revoked = sha256(b"stub-root-revoked-0x01");

        let stub_healthy = b"theorem healthy : True := trivial\n".to_vec();
        let stub_root_patched = b"theorem patched_root : True := trivial\n".to_vec();
        let stub_patch1 = b"theorem patched_root_v1 : True := trivial\n".to_vec();
        let stub_patch2 = b"theorem patched_root_v2 : True := trivial\n".to_vec();
        let stub_revoked = b"theorem revoked_root : True := trivial\n".to_vec();

        // Pre-seed all 5 rows into `active_stubs` (as if committed across earlier blocks)
        let seed_payload = lemmarium_protocol::bundles::StubBundlePayload {
            tree1_leaves_sorted: vec![],
            active_stubs_sorted: vec![
                (cid_healthy, stub_healthy.clone()),
                (cid_root_patched, stub_root_patched.clone()),
                (cid_patch1_old, stub_patch1.clone()),
                (cid_patch2_active, stub_patch2.clone()),
                (cid_root_revoked, stub_revoked.clone()),
            ],
            active_stub_axioms_sorted: vec![
                (
                    cid_healthy,
                    vec!["Classical.choice".into(), "propext".into()],
                ),
                (cid_root_patched, vec!["propext".into()]),
                (cid_patch1_old, vec!["Quot.sound".into()]),
                (cid_patch2_active, vec!["propext".into()]),
                (cid_root_revoked, vec!["Classical.choice".into()]),
            ],
        };
        import_stub_bundle(&mut store, &seed_payload).unwrap();

        let make_leaf = |tx_kind: u8,
                         status: u8,
                         stub_bytes: &[u8],
                         active_patch_cid_opt: Option<[u8; 32]>| StubLeaf {
            tx_kind,
            status,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(stub_bytes)),
            exported_decls_hash: sha256(b"decls"),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt,
            orig_revoked: status == StubLeaf::STATUS_REVOKED_UNSOUND,
            sender: [0x11; 32],
            cu_declared: 1,
            signers_sorted: vec![kp.public_key().derive_node_id()],
        };

        // Commit Tree 1 mutations marking `cid_root_patched` as patched by `cid_patch2_active`
        // and `cid_root_revoked` as `STATUS_REVOKED_UNSOUND`!
        commit_custom_stub_mutations(
            &mut store,
            &kp,
            &bls,
            &lips,
            vec![
                (
                    cid_healthy,
                    make_leaf(TAG_TX_PROOF_SUBMIT, StubLeaf::STATUS_CONFIRMED, &stub_healthy, None),
                ),
                (
                    cid_root_patched,
                    make_leaf(
                        TAG_TX_PROOF_SUBMIT,
                        StubLeaf::STATUS_HEALED,
                        &stub_root_patched,
                        Some(cid_patch2_active),
                    ),
                ),
                (
                    cid_patch1_old,
                    make_leaf(TAG_TX_PROOF_PATCH, StubLeaf::STATUS_CONFIRMED, &stub_patch1, None),
                ),
                (
                    cid_patch2_active,
                    make_leaf(TAG_TX_PROOF_PATCH, StubLeaf::STATUS_CONFIRMED, &stub_patch2, None),
                ),
                (
                    cid_root_revoked,
                    make_leaf(
                        TAG_TX_PROOF_SUBMIT,
                        StubLeaf::STATUS_REVOKED_UNSOUND,
                        &stub_revoked,
                        None,
                    ),
                ),
            ],
        );

        // R2D-03c: Immutable 0x01 root stubs MUST remain readable in `active_stubs` even after patch/revoke!
        assert_eq!(
            store.get_active_stub_utf8(&cid_root_patched).unwrap(),
            Some(stub_root_patched.clone()),
            "patched 0x01 root MUST stay retained in active_stubs for chained 0x03 patching"
        );
        assert_eq!(
            store.get_active_stub_utf8(&cid_root_revoked).unwrap(),
            Some(stub_revoked.clone()),
            "revoked 0x01 root MUST stay retained in active_stubs"
        );

        // R2D-08: Export StubBundle and verify strictly with `lemmarium_protocol::bundles::verify_stub_bundle`!
        let mut bstore = BundleStore::new(
            None,
            BundleConfig {
                serve_snapshots: false,
                serve_catalog: true,
                bundle_interval: 1,
                chunk_size_bytes: 65_536,
                max_retained_checkpoints: 2,
            },
        );
        let BundleManifest::Stubs(man) = bstore
            .export_bundle(BundleKind::Stubs, &store, None)
            .unwrap()
        else {
            panic!("expected StubBundleManifest");
        };
        let mut chunks = Vec::new();
        for idx in 0..man.chunk_hashes.len() {
            chunks.push(bstore.get_chunk(BundleKind::Stubs, man.height, idx).unwrap());
        }
        let tip_meta = store.block_meta(store.latest_height()).unwrap();
        let verified = verify_stub_bundle(
            &man,
            store.network(),
            &store.genesis_hash(),
            store.latest_height(),
            &tip_meta.header_hash,
            &store.current_roots()[1],
            &chunks,
            |comp| decompress_bundle_zstd(comp, 16 * 1024 * 1024),
        )
        .expect("exported StubBundle MUST pass zero-trust verify_stub_bundle!");

        // ONLY `cid_healthy` and `cid_patch2_active` are active bundle stubs (NOT patched root, NOT old patch1, NOT revoked root!)
        let exported_cids: Vec<[u8; 32]> = verified.active_stubs_sorted.iter().map(|(c, _)| *c).collect();
        let mut expected_cids = vec![cid_healthy, cid_patch2_active];
        expected_cids.sort();
        assert_eq!(exported_cids, expected_cids);
        assert_eq!(
            verified.active_stub_axioms_sorted.len(),
            verified.active_stubs_sorted.len()
        );

        // Import verified StubBundle into a fresh store and check both stubs AND axioms roundtrip!
        let mut dst = SqliteChainStore::open_in_memory(
            &genesis,
            std::slice::from_ref(&g_entry),
            params,
            lips,
        )
        .unwrap();
        let imported = import_stub_bundle(&mut dst, &verified).unwrap();
        assert_eq!(imported, 2);
        assert_eq!(dst.get_active_stub_utf8(&cid_healthy).unwrap(), Some(stub_healthy));
        assert_eq!(
            dst.get_active_stub_axioms(&cid_healthy),
            Some(vec!["Classical.choice".to_string(), "propext".to_string()])
        );
        assert_eq!(
            dst.get_active_stub_utf8(&cid_patch2_active).unwrap(),
            Some(stub_patch2)
        );
        assert_eq!(
            dst.get_active_stub_axioms(&cid_patch2_active),
            Some(vec!["propext".to_string()])
        );
    }
}
