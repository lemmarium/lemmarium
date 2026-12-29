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
use std::io::Write;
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

use crate::archive::{ArchiveDaStore, WIRE_ZSTD_LEVEL, WIRE_ZSTD_WINDOW_LOG};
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
    pub fn kind(&self) -> BundleKind {
        match self {
            Self::State(_) => BundleKind::State,
            Self::Goals(_) => BundleKind::Goals,
            Self::Stubs(_) => BundleKind::Stubs,
        }
    }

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

/// Compress a bundle CBOR payload with streaming Zstd (`level = 3`, `window_log = 19`).
pub fn compress_bundle_zstd(raw_cbor: &[u8]) -> Result<Vec<u8>, StorageError> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), WIRE_ZSTD_LEVEL)
        .map_err(|e| StorageError::Protocol(format!("bundle zstd init: {e}")))?;
    enc.window_log(WIRE_ZSTD_WINDOW_LOG)
        .map_err(|e| StorageError::Protocol(format!("bundle zstd window_log: {e}")))?;
    enc.write_all(raw_cbor)
        .map_err(|e| StorageError::Protocol(format!("bundle zstd write: {e}")))?;
    enc.finish()
        .map_err(|e| StorageError::Protocol(format!("bundle zstd finish: {e}")))
}

/// Decompress a bundle payload with bounded `window_log` and explicit max byte cap.
pub fn decompress_bundle_zstd(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut dec = zstd::stream::read::Decoder::new(compressed).map_err(|e| e.to_string())?;
    dec.window_log_max(WIRE_ZSTD_WINDOW_LOG)
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    dec.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() > max_bytes {
        return Err(format!("decompressed bundle exceeds {max_bytes} B cap"));
    }
    Ok(out)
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
    let active_stub_count = active_stubs_sorted.len() as u64;
    let payload = StubBundlePayload {
        tree1_leaves_sorted,
        active_stubs_sorted,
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
