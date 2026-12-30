//! Transaction envelope signature/blob validation and transitive dependency stub resolution for
//! committee verification (`SPEC-01`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use lemmarium_crypto::{Hash32, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::consensus::resolve_wallet_pubkey;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::state_leaves::{
    Hash32Leaf, PREFIX_MODULE_LOCK, PREFIX_STUB, PREFIX_WALLET, StubLeaf, WalletLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{MAX_BLOB_RAW_BYTES, TxEnvelope, TxHeader, TxPayloadHead};
use lemmarium_verifier::DepStubInput;

use crate::archive::decode_wire_zstd;
use crate::storage::SqliteChainStore;

use super::super::NodeInner;
use super::{
    MAX_AGGREGATE_ENVELOPE_RAW_BYTES, MAX_DECOMPOSE_SUBGOALS_RAW_BYTES,
    MAX_STATEMENT_BLOB_RAW_BYTES, MAX_STUB_LEAN_RAW_BYTES, MAX_TRANSITIVE_DEPS,
};

// ---------------------------------------------------------------------------
// TxEnvelope Verification & Fast-Path Committee (`0x50 -> ProofVerifier -> 0x51 -> 0x53 -> 0x80/0x81`)
// ---------------------------------------------------------------------------

pub(in crate::p2p::node) fn verify_tx_header_signature_only(
    node: &NodeInner,
    hdr: &TxHeader,
) -> Result<(), String> {
    let core = node.core.lock().unwrap();
    let h_next = core.store.latest_height() + 1;
    let params = core.store.params_at(h_next);
    if hdr.network != node.network {
        return Err("TxHeader network mismatch".into());
    }
    let wallet_leaf = core
        .store
        .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &hdr.sender))
        .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
        .unwrap_or_default();
    let pk = resolve_wallet_pubkey(
        &hdr.sender,
        wallet_leaf.auth_pubkey_opt.as_ref(),
        hdr.sender_pubkey_opt.as_ref(),
    )
    .map_err(|_| "wallet pubkey resolution failed".to_string())?;
    let cid = hdr.tx_cid();
    verify_auth_sig(&pk, &cid, &hdr.sig, &params.enabled_sig_algs)
        .map_err(|_| "invalid TxHeader signature".to_string())
}

/// F-07 + P3D-03: Enforce exact `(tx_kind -> blob count & per-index role)`, per-role raw caps
/// (`<= 262_144 B`, `role ∈ {2, 4} <= 32_768 B`, `0x22` subgoal sum `<= 128 KiB`, aggregate
/// `<= 384 KiB`), defensively clamp `max_raw_bytes` BEFORE calling `decode_wire_zstd`, verify
/// `raw_bytes`/`sha256`/`chunk_root`, and return ALL decoded UTF-8 blobs for compile txs!
pub(super) fn verify_tx_envelope_blobs(env: &TxEnvelope) -> Result<Vec<String>, String> {
    let manifest = env.header.payload_head.content_manifest();
    if env.blobs.len() != manifest.len() {
        return Err("TxEnvelope blobs count != content_manifest len".into());
    }

    // 1. Validate exact `(tx_kind -> blob count & per-index role & per-role raw_bytes cap)`
    let mut aggregate_raw: u64 = 0;
    match &env.header.payload_head {
        TxPayloadHead::ProofSubmit { .. } => {
            if manifest.len() != 1
                || manifest[0].role != 1
                || manifest[0].raw_bytes == 0
                || manifest[0].raw_bytes > MAX_BLOB_RAW_BYTES
            {
                return Err("0x01 requires exactly 1 blob with role=1 and raw_bytes in 1..=262_144".into());
            }
            aggregate_raw = manifest[0].raw_bytes as u64;
        }
        TxPayloadHead::ProofPatch { .. } => {
            if manifest.len() != 1
                || manifest[0].role != 6
                || manifest[0].raw_bytes == 0
                || manifest[0].raw_bytes > MAX_BLOB_RAW_BYTES
            {
                return Err("0x03 requires exactly 1 blob with role=6 and raw_bytes in 1..=262_144".into());
            }
            aggregate_raw = manifest[0].raw_bytes as u64;
        }
        TxPayloadHead::GoalCreate { .. } => {
            if manifest.len() != 1
                || manifest[0].role != 2
                || manifest[0].raw_bytes == 0
                || manifest[0].raw_bytes > MAX_STATEMENT_BLOB_RAW_BYTES
            {
                return Err("0x20 requires exactly 1 blob with role=2 and raw_bytes in 1..=32_768".into());
            }
            aggregate_raw = manifest[0].raw_bytes as u64;
        }
        TxPayloadHead::GoalDecompose { subgoals, .. } => {
            if !(2..=32).contains(&subgoals.len()) {
                return Err("0x22 subgoals count must be in 2..=32".into());
            }
            if manifest.len() != 1 + subgoals.len() {
                return Err("0x22 content_manifest len != 1 + subgoals.len()".into());
            }
            if manifest[0].role != 3
                || manifest[0].raw_bytes == 0
                || manifest[0].raw_bytes > MAX_BLOB_RAW_BYTES
            {
                return Err("0x22 blob[0] requires role=3 and raw_bytes in 1..=262_144".into());
            }
            let mut sub_sum: u64 = 0;
            for b in &manifest[1..] {
                if b.role != 4
                    || b.raw_bytes == 0
                    || b.raw_bytes > MAX_STATEMENT_BLOB_RAW_BYTES
                {
                    return Err("0x22 subgoal blob requires role=4 and raw_bytes in 1..=32_768".into());
                }
                sub_sum = sub_sum.saturating_add(b.raw_bytes as u64);
            }
            if sub_sum > MAX_DECOMPOSE_SUBGOALS_RAW_BYTES {
                return Err("0x22 subgoal blobs exceed 128 KiB raw cap".into());
            }
            aggregate_raw = (manifest[0].raw_bytes as u64).saturating_add(sub_sum);
        }
        TxPayloadHead::ProofChallenge { challenge_kind, .. } => match *challenge_kind {
            1 | 2 => {
                if !manifest.is_empty() {
                    return Err("0x02 challenge_kind 1/2 must have 0 blobs".into());
                }
            }
            3 | 4 => {
                if manifest.len() != 1
                    || manifest[0].role != 5
                    || manifest[0].raw_bytes == 0
                    || manifest[0].raw_bytes > MAX_BLOB_RAW_BYTES
                {
                    return Err("0x02 challenge_kind 3/4 requires 1 blob with role=5 in 1..=262_144".into());
                }
                aggregate_raw = manifest[0].raw_bytes as u64;
            }
            5 => {
                if manifest.is_empty() || manifest.len() > 33 {
                    return Err("0x02 challenge_kind 5 requires 1..=33 evidence blobs".into());
                }
                for b in manifest {
                    if b.role != 5 || b.raw_bytes == 0 || b.raw_bytes > MAX_BLOB_RAW_BYTES {
                        return Err("0x02 challenge_kind 5 blob requires role=5 in 1..=262_144".into());
                    }
                    aggregate_raw = aggregate_raw.saturating_add(b.raw_bytes as u64);
                }
            }
            _ => return Err("0x02 invalid challenge_kind".into()),
        },
        _ => {
            if !manifest.is_empty() {
                return Err("non-blob tx must have empty content_manifest".into());
            }
        }
    }
    if aggregate_raw > MAX_AGGREGATE_ENVELOPE_RAW_BYTES {
        return Err("TxEnvelope aggregate raw_bytes exceeds 384 KiB cap".into());
    }

    // 2. Defensively clamp `max_raw_bytes` per role BEFORE calling `decode_wire_zstd`!
    let is_compile = env.header.payload_head.is_compile_tx();
    let mut decoded_utf8 = Vec::with_capacity(if is_compile { manifest.len() } else { 0 });
    for (idx, (bref, blob_zstd)) in manifest.iter().zip(env.blobs.iter()).enumerate() {
        let role_cap = if matches!(bref.role, 2 | 4) {
            MAX_STATEMENT_BLOB_RAW_BYTES as usize
        } else {
            MAX_BLOB_RAW_BYTES as usize
        };
        let clamped_max = (bref.raw_bytes as usize).min(role_cap);
        let raw = decode_wire_zstd(blob_zstd, clamped_max)
            .map_err(|e| format!("blob {idx} wire Zstd decode failed: {e}"))?;
        if raw.len() != bref.raw_bytes as usize {
            return Err(format!("blob {idx} raw_bytes mismatch"));
        }
        if sha256(&raw) != bref.cid {
            return Err(format!("blob {idx} sha256 cid mismatch"));
        }
        if chunk_root(&raw).ok() != Some(bref.chunk_root) {
            return Err(format!("blob {idx} chunk_root mismatch"));
        }
        if is_compile {
            let text = String::from_utf8(raw)
                .map_err(|_| format!("compile tx blob {idx} is not valid UTF-8"))?;
            decoded_utf8.push(text);
        }
    }
    Ok(decoded_utf8)
}

pub(super) fn verify_tx_envelope_basic(node: &NodeInner, env: &TxEnvelope) -> Result<Vec<String>, String> {
    verify_tx_header_signature_only(node, &env.header)?;
    verify_tx_envelope_blobs(env)
}

/// Resolve the Lean module name for an on-chain root `0x01` stub `tx_cid` (checks `tx_records`
/// first, then falls back to Tree 1 `PREFIX_MODULE_LOCK` which persists across snapshots!).
pub(super) fn resolve_stub_module_name(store: &SqliteChainStore, root_cid: &Hash32) -> Option<String> {
    if let Ok(Some(rec)) = store.get_tx_record(root_cid)
        && let TxPayloadHead::ProofSubmit { module_name, .. } = rec.tx_header.payload_head
    {
        return Some(module_name);
    }
    for (k, v) in store.scan_prefix(StateTreeId::Stubs, &[PREFIX_MODULE_LOCK]) {
        if k.len() > 1
            && let Ok(cv) = decode_strict_cbor(&v)
            && let Ok(h) = Hash32Leaf::from_cbor(&cv)
            && h.0 == *root_cid
            && let Ok(name) = String::from_utf8(k[1..].to_vec())
        {
            return Some(name);
        }
    }
    None
}

/// Fetch UTF-8 `Stub.lean` for `cid` from `active_stubs` or `tx_records` (`P3D-02/05/12`).
pub(super) fn load_stub_lean_utf8(store: &SqliteChainStore, cid: &Hash32) -> Option<String> {
    if let Ok(Some(raw)) = store.get_active_stub_utf8(cid)
        && let Ok(s) = String::from_utf8(raw)
    {
        return Some(s);
    }
    if let Ok(Some(rec)) = store.get_tx_record(cid)
        && let Some(ref z) = rec.stub_lean_zstd
        && let Ok(raw) = decode_wire_zstd(z, MAX_STUB_LEAN_RAW_BYTES)
        && let Ok(s) = String::from_utf8(raw)
    {
        return Some(s);
    }
    None
}

/// Fetch `transitive_axioms` for `active_cid` from `tx_records` OR fallback
/// `SqliteChainStore::get_active_stub_axioms` (Contract #4, `P3D-09/18`).
/// Returns `None` if unavailable locally -> caller MUST abort as Priority-0 `DepsUnavailable`!
pub(super) fn load_stub_transitive_axioms(store: &SqliteChainStore, active_cid: &Hash32) -> Option<Vec<String>> {
    if let Ok(Some(rec)) = store.get_tx_record(active_cid) {
        return Some(rec.outcome_cert.outcome.transitive_axioms);
    }
    store.get_active_stub_axioms(active_cid)
}

/// Abstract read-only lookup for transitive `DepStubInput` closure collection (`R3D-03`).
pub(super) trait DepStubSource {
    fn get_stub_leaf(&self, cid: &Hash32) -> Option<StubLeaf>;
    fn resolve_module_name(&self, root_cid: &Hash32) -> Option<String>;
    fn load_stub_lean(&self, cid: &Hash32) -> Option<String>;
    fn load_stub_axioms(&self, cid: &Hash32) -> Option<Vec<String>>;
    fn load_patch_used_dep_cids(&self, patch_cid: &Hash32) -> Vec<Hash32>;
}

impl DepStubSource for SqliteChainStore {
    fn get_stub_leaf(&self, cid: &Hash32) -> Option<StubLeaf> {
        self.get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, cid))
            .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
    }

    fn resolve_module_name(&self, root_cid: &Hash32) -> Option<String> {
        resolve_stub_module_name(self, root_cid)
    }

    fn load_stub_lean(&self, cid: &Hash32) -> Option<String> {
        load_stub_lean_utf8(self, cid)
    }

    fn load_stub_axioms(&self, cid: &Hash32) -> Option<Vec<String>> {
        load_stub_transitive_axioms(self, cid)
    }

    fn load_patch_used_dep_cids(&self, patch_cid: &Hash32) -> Vec<Hash32> {
        if let Some(patch_leaf) = self.get_stub_leaf(patch_cid) {
            patch_leaf.used_dep_cids_sorted
        } else if let Ok(Some(patch_rec)) = self.get_tx_record(patch_cid) {
            patch_rec.outcome_cert.outcome.used_dep_cids
        } else {
            Vec::new()
        }
    }
}

/// Collect the bounded (`<= MAX_TRANSITIVE_DEPS`) transitive dependency stub closure starting
/// from `queue` (`P3D-05/09/18`, `R2D-03b`, `R3D-03`).
pub(super) fn collect_transitive_dep_stubs_from_queue<S: DepStubSource>(
    store: &S,
    mut queue: VecDeque<(Option<String>, Hash32)>,
    require_healthy: bool,
    allow_root_fallback: bool,
    context_label: &str,
) -> Result<Vec<DepStubInput>, String> {
    let mut out = Vec::new();
    let mut visited: BTreeSet<Hash32> = BTreeSet::new();
    while let Some((mod_opt, root_cid)) = queue.pop_front() {
        if !visited.insert(root_cid) {
            continue;
        }
        if visited.len() > MAX_TRANSITIVE_DEPS {
            return Err(format!(
                "DepsUnavailable: {context_label} transitive dependency closure exceeds cap"
            ));
        }
        let Some(leaf) = store.get_stub_leaf(&root_cid) else {
            return Err(format!(
                "DepsUnavailable: {context_label} upstream StubLeaf missing locally"
            ));
        };
        if require_healthy && !leaf.is_healthy() {
            return Err("0x03 deps_lock references tainted or revoked upstream stub".into());
        }
        let active_cid = leaf.active_patch_cid_opt.unwrap_or(root_cid);
        let module_name = match mod_opt {
            Some(m) => m,
            None => store.resolve_module_name(&root_cid).ok_or_else(|| {
                format!("DepsUnavailable: {context_label} transitive dep module_name missing")
            })?,
        };
        let (resolved_active_cid, stub_lean_utf8) =
            if let Some(s) = store.load_stub_lean(&active_cid) {
                (active_cid, s)
            } else if allow_root_fallback
                && active_cid != root_cid
                && let Some(s) = store.load_stub_lean(&root_cid)
            {
                (root_cid, s)
            } else {
                return Err(format!(
                    "DepsUnavailable: {context_label} upstream Stub.lean missing locally"
                ));
            };
        let transitive_axioms = if allow_root_fallback {
            store
                .load_stub_axioms(&resolved_active_cid)
                .or_else(|| {
                    (resolved_active_cid != root_cid)
                        .then(|| store.load_stub_axioms(&root_cid))
                        .flatten()
                })
                .unwrap_or_default()
        } else {
            store.load_stub_axioms(&resolved_active_cid).ok_or_else(|| {
                format!(
                    "DepsUnavailable: {context_label} upstream transitive_axioms missing locally"
                )
            })?
        };

        // Queue transitive dependencies from root leaf (and active patch if patched)
        for &t_cid in &leaf.used_dep_cids_sorted {
            if !visited.contains(&t_cid) {
                queue.push_back((None, t_cid));
            }
        }
        if resolved_active_cid != root_cid {
            for t_cid in store.load_patch_used_dep_cids(&resolved_active_cid) {
                if !visited.contains(&t_cid) {
                    queue.push_back((None, t_cid));
                }
            }
        }

        out.push(DepStubInput {
            module_name,
            tx_cid: root_cid,
            active_cid: resolved_active_cid,
            stub_lean_utf8,
            transitive_axioms,
        });
    }
    Ok(out)
}

/// Collect the bounded transitive `DepStubInput` closure for a `deps_lock` map (`R3D-03`).
pub(super) fn collect_transitive_dep_stubs<S: DepStubSource>(
    store: &S,
    seed_deps: &BTreeMap<String, Hash32>,
    require_healthy: bool,
    allow_root_fallback: bool,
) -> Result<Vec<DepStubInput>, String> {
    if seed_deps.is_empty() {
        return Ok(Vec::new());
    }
    let queue: VecDeque<(Option<String>, Hash32)> = seed_deps
        .iter()
        .map(|(dep_mod, &dep_cid)| (Some(dep_mod.clone()), dep_cid))
        .collect();
    let label = if allow_root_fallback {
        "goal dep"
    } else {
        "deps_lock"
    };
    collect_transitive_dep_stubs_from_queue(
        store,
        queue,
        require_healthy,
        allow_root_fallback,
        label,
    )
}

pub(super) struct ResolvedVerifyInputs {
    pub(super) dep_stubs: Vec<DepStubInput>,
    pub(super) goal_close_stmt: Option<String>,
    pub(super) parent_goal_stmt: Option<String>,
    pub(super) patch_target_opt: Option<Hash32>,
    pub(super) root_stub_opt: Option<String>,
    pub(super) root_dep_stubs: Vec<DepStubInput>,
    pub(super) goal_dep_stubs: Vec<DepStubInput>,
}
