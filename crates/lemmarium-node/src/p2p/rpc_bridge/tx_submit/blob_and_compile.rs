//! Blob Zstd decoding, `chunk_root`/SHA-256 & static-escape verification,
//! and compile transaction (`0x01/0x03/0x20/0x22`) consensus precondition checks.

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{Hash32, WalletId, sha256};
use lemmarium_protocol::bundles::{
    PreflightStaticError, is_reserved_lean_root, scan_static_escapes, validate_module_namespace,
};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::economics::{calc_decompose_sincerity, calc_min_goal_escrow};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::lean_canon::verify_canonical_source;
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::params::{MAX_GOAL_DEPTH, ProtocolParams};
use lemmarium_protocol::state_leaves::{
    GoalLeaf, PREFIX_GOAL, PREFIX_STUB, StubLeaf, key_hash32, key_str,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ContentBlobRef, MAX_BLOB_RAW_BYTES, TAG_TX_PROOF_SUBMIT, TxHeader, TxPayloadHead,
    is_valid_lean_ident, is_valid_lean_module_name,
};

use crate::archive::decode_wire_zstd;
use crate::p2p::node::NodeCore;

use super::super::RpcTxError;

const MAX_AGGREGATE_MULTI_BLOB_RAW_BYTES: usize = 384 * 1024;

/// Per-blob & aggregate decompression, hash, canonicalization & static-escape verification.
pub(super) fn validate_blobs_zstd_and_escapes(
    manifest: &[ContentBlobRef],
    blobs_zstd: &[Vec<u8>],
    is_compile: bool,
) -> Result<(), RpcTxError> {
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
    Ok(())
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

/// Shared compile tx consensus preconditions (`cu`, `foundation`, `deps_lock`) + per-action checks.
pub(super) fn validate_compile_tx_preconditions(
    core: &NodeCore,
    header: &TxHeader,
    params_eff: &ProtocolParams,
) -> Result<(), RpcTxError> {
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
                if sub.goal_id.is_empty() || sub.goal_id.len() > 256 || sub.weight_bps > 10_000 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x22 subgoal has invalid goal_id length or weight_bps".into(),
                        stderr_preview: None,
                    });
                }
                if sub.goal_id == *parent_goal_id || !seen_subgoals.insert(sub.goal_id.as_str()) {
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
