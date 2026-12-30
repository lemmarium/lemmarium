//! Block result verification, Tree 0/1/2 JMT delta application, and completeness/revocation
//! pruning for local catalog catch-up (`SPEC-05 §4.3`).

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_node::rpc::codec::{parse_block_header, parse_tx_header};
use lemmarium_node::rpc::strict_json::{parse_hash32_hex, parse_u64_dec_str};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::merkle::JmtTree;
use lemmarium_protocol::state_leaves::{
    GoalLeaf, PREFIX_GOAL, PREFIX_STUB, StubLeaf, key_hash32, key_str,
};
use lemmarium_protocol::types::{
    RecoveryTuple, TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxPayloadHead,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::Value;

use crate::verify_helpers::{
    parse_finality_cert, parse_roster_map_from_leaves, verify_finality_cert_quorum,
    verify_finality_cert_structure,
};

use super::db::{goal_requires_open_statement, persist_roster_history_entry, persist_tip_meta};
use super::{
    ArchivedStubPayload, ArchivedStubRow, CatalogTipState, Tree1DeltaPlan, Tree2DeltaPlan,
    VerifiedRecordPayloads, VerifiedStubRecord,
};

pub(super) type LeafChange = (Vec<u8>, Option<Vec<u8>>);

pub(super) fn parse_leaf_changes(items: &[Value]) -> Result<Vec<LeafChange>, String> {
    let mut out = Vec::with_capacity(items.len());
    let mut seen_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
    for (idx, item) in items.iter().enumerate() {
        let kh = item
            .get("leaf_key_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("state_deltas[{idx}] missing leaf_key_hex"))?;
        let k = hex::decode(kh).map_err(|e| format!("state_deltas[{idx}] invalid key hex: {e}"))?;
        if !seen_keys.insert(k.clone()) {
            return Err(format!(
                "SECURITY VIOLATION: duplicate leaf_key_hex in state_deltas[{idx}] ({})",
                hex::encode(&k)
            ));
        }
        let v_opt = match item.get("leaf_value_cbor_hex") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let vh = v
                    .as_str()
                    .ok_or_else(|| format!("state_deltas[{idx}] leaf_value_cbor_hex not string"))?;
                Some(
                    hex::decode(vh)
                        .map_err(|e| format!("state_deltas[{idx}] invalid value hex: {e}"))?,
                )
            }
        };
        out.push((k, v_opt));
    }
    Ok(out)
}

pub(super) fn apply_tree_leaf_changes_sql(
    tx: &Transaction<'_>,
    table: &str,
    changes: &[LeafChange],
) -> Result<(), String> {
    let upsert_sql =
        format!("INSERT OR REPLACE INTO {table} (key_hex, val_cbor_hex) VALUES (?1, ?2)");
    let delete_sql = format!("DELETE FROM {table} WHERE key_hex = ?1");
    for (k, v_opt) in changes {
        let kh = hex::encode(k);
        match v_opt {
            Some(v) => {
                tx.execute(&upsert_sql, params![kh, hex::encode(v)])
                    .map_err(|e| e.to_string())?;
            }
            None => {
                tx.execute(&delete_sql, params![kh])
                    .map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

pub(super) fn parse_transitive_axioms_from_record(rec: &Value, idx: usize) -> Result<Vec<String>, String> {
    let ax_arr = rec
        .get("outcome_cert")
        .and_then(|c| c.get("outcome"))
        .and_then(|o| o.get("transitive_axioms"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            format!("executed_records[{idx}] missing outcome_cert.outcome.transitive_axioms array")
        })?;
    if ax_arr.len() > 16 {
        return Err(format!(
            "executed_records[{idx}] transitive_axioms exceeds 16 entries"
        ));
    }
    let mut axioms: Vec<String> = Vec::with_capacity(ax_arr.len());
    for ax_v in ax_arr {
        let ax = ax_v.as_str().ok_or_else(|| {
            format!("executed_records[{idx}] transitive_axioms entry must be string")
        })?;
        if ax.is_empty() || ax.len() > 128 {
            return Err(format!(
                "executed_records[{idx}] transitive_axioms name must be 1..=128 B"
            ));
        }
        if let Some(prev) = axioms.last()
            && prev.as_bytes() >= ax.as_bytes()
        {
            return Err(format!(
                "executed_records[{idx}] transitive_axioms not strictly ascending deduplicated"
            ));
        }
        axioms.push(ax.to_string());
    }
    Ok(axioms)
}

/// Strictly verify `executed_records` stubs & goal statements against committed Tree 1 / Tree 2
/// leaves, rejecting tampered payloads, revoked/tainted/superseded stubs, unreferenced `0x03`
/// patches, and pre-existing non-open goals while cleanly archiving same-block created+closed
/// goals (`R2C-03`, `R2D-08`, `R3C-02`).
pub(super) fn verify_and_extract_block_records<FStub, FGoal, FPrevGoal>(
    recs: &[Value],
    verify_stubs: bool,
    verify_goals: bool,
    lookup_stub_leaf: FStub,
    lookup_goal_leaf: FGoal,
    lookup_prev_goal_leaf: FPrevGoal,
) -> Result<VerifiedRecordPayloads, String>
where
    FStub: Fn(&Hash32) -> Result<Option<StubLeaf>, String>,
    FGoal: Fn(&str) -> Result<Option<GoalLeaf>, String>,
    FPrevGoal: Fn(&str) -> Result<Option<GoalLeaf>, String>,
{
    let mut verified_stubs = Vec::new();
    let mut open_goals = Vec::new();
    let mut archived_goals = Vec::new();

    for (idx, rec) in recs.iter().enumerate() {
        let tx_cid = parse_hash32_hex(
            rec.get("tx_cid")
                .ok_or_else(|| format!("executed_records[{idx}] missing tx_cid"))?,
            "tx_cid",
        )
        .map_err(|e| e.message)?;

        let stub_utf8_opt = match rec.get("stub_lean_utf8_opt") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| format!("executed_records[{idx}] stub_lean_utf8_opt not string"))?,
            ),
        };
        let stmts_arr = rec
            .get("goal_statements_utf8")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let needs_header = (verify_stubs && stub_utf8_opt.is_some())
            || (verify_goals && !stmts_arr.is_empty());
        let tx_hdr_opt = if needs_header || rec.get("tx_header").is_some_and(|v| !v.is_null()) {
            let hdr_val = rec
                .get("tx_header")
                .ok_or_else(|| format!("executed_records[{idx}] missing tx_header"))?;
            let tx_hdr = parse_tx_header(hdr_val, false).map_err(|e| e.message)?;
            if tx_hdr.tx_cid() != tx_cid {
                return Err(format!(
                    "executed_records[{idx}] tx_header.tx_cid() != tx_cid {}",
                    hex::encode(tx_cid)
                ));
            }
            Some(tx_hdr)
        } else {
            None
        };

        if verify_stubs && let Some(stub_utf8) = stub_utf8_opt {
            let outcome_scid_val = rec
                .get("outcome_cert")
                .and_then(|c| c.get("outcome"))
                .and_then(|o| o.get("stub_cid"))
                .filter(|v| !v.is_null())
                .ok_or_else(|| {
                    format!(
                        "executed_records[{idx}] carries stub_lean_utf8_opt without outcome.stub_cid"
                    )
                })?;
            let expected_scid =
                parse_hash32_hex(outcome_scid_val, "outcome.stub_cid").map_err(|e| e.message)?;
            let actual_scid = sha256(stub_utf8.as_bytes());
            if actual_scid != expected_scid {
                return Err(format!(
                    "SECURITY VIOLATION: SHA256(stub_lean_utf8) {} != outcome.stub_cid {} for tx {}",
                    hex::encode(actual_scid),
                    hex::encode(expected_scid),
                    hex::encode(tx_cid)
                ));
            }
            let transitive_axioms = parse_transitive_axioms_from_record(rec, idx)?;
            let stub_leaf = lookup_stub_leaf(&tx_cid)?.ok_or_else(|| {
                format!(
                    "SECURITY VIOLATION: stub_lean_utf8_opt for tx {} has no committed 0x11 StubLeaf",
                    hex::encode(tx_cid)
                )
            })?;
            if stub_leaf.stub_cid_opt != Some(expected_scid) {
                return Err(format!(
                    "SECURITY VIOLATION: 0x11 StubLeaf.stub_cid_opt mismatch for tx {}",
                    hex::encode(tx_cid)
                ));
            }
            // R2C-03: Strictly reject unhealthy (REVOKED/TAINTED) or patch-superseded stubs!
            if !stub_leaf.is_healthy() || stub_leaf.active_patch_cid_opt.is_some() {
                return Err(format!(
                    "SECURITY VIOLATION: executed_records[{idx}] attempts to inject unhealthy or patch-superseded stub {} (status={}, patched={})",
                    hex::encode(tx_cid),
                    stub_leaf.status,
                    stub_leaf.active_patch_cid_opt.is_some()
                ));
            }
            let tx_hdr = tx_hdr_opt
                .as_ref()
                .ok_or_else(|| format!("executed_records[{idx}] missing tx_header for stub"))?;
            match stub_leaf.tx_kind {
                TAG_TX_PROOF_SUBMIT => {
                    if !matches!(tx_hdr.payload_head, TxPayloadHead::ProofSubmit { .. }) {
                        return Err(format!(
                            "SECURITY VIOLATION: executed_records[{idx}] tx_header kind mismatch with 0x01 StubLeaf {}",
                            hex::encode(tx_cid)
                        ));
                    }
                }
                TAG_TX_PROOF_PATCH => {
                    let TxPayloadHead::ProofPatch { target_tx_cid, .. } = &tx_hdr.payload_head
                    else {
                        return Err(format!(
                            "SECURITY VIOLATION: executed_records[{idx}] tx_header kind mismatch with 0x03 StubLeaf {}",
                            hex::encode(tx_cid)
                        ));
                    };
                    let root_leaf = lookup_stub_leaf(target_tx_cid)?.ok_or_else(|| {
                        format!(
                            "SECURITY VIOLATION: executed_records[{idx}] 0x03 patch {} targets missing 0x01 root {}",
                            hex::encode(tx_cid),
                            hex::encode(target_tx_cid)
                        )
                    })?;
                    if root_leaf.tx_kind != TAG_TX_PROOF_SUBMIT
                        || !root_leaf.is_healthy()
                        || root_leaf.active_patch_cid_opt != Some(tx_cid)
                    {
                        return Err(format!(
                            "SECURITY VIOLATION: executed_records[{idx}] 0x03 patch {} is not actively referenced by healthy 0x01 root {}",
                            hex::encode(tx_cid),
                            hex::encode(target_tx_cid)
                        ));
                    }
                }
                other => {
                    return Err(format!(
                        "SECURITY VIOLATION: executed_records[{idx}] stub payload has non-proof tx_kind {other}"
                    ));
                }
            }
            verified_stubs.push(VerifiedStubRecord {
                tx_cid,
                tx_cid_hex: hex::encode(tx_cid),
                stub_utf8: stub_utf8.to_string(),
                transitive_axioms,
            });
        }

        if verify_goals && !stmts_arr.is_empty() {
            let tx_hdr = tx_hdr_opt
                .as_ref()
                .ok_or_else(|| format!("executed_records[{idx}] missing tx_header for goals"))?;
            match &tx_hdr.payload_head {
                TxPayloadHead::GoalCreate {
                    goal_id,
                    content_manifest,
                    ..
                } => {
                    if stmts_arr.len() != 1 || content_manifest.len() != 1 {
                        return Err(format!(
                            "executed_records[{idx}] goal_create goal_statements_utf8 len mismatch"
                        ));
                    }
                    let stmt = stmts_arr[0].as_str().ok_or_else(|| {
                        format!("executed_records[{idx}] goal_create statement not string")
                    })?;
                    let actual_cid = sha256(stmt.as_bytes());
                    if actual_cid != content_manifest[0].cid {
                        return Err(format!(
                            "SECURITY VIOLATION: SHA256(goal_statement) {} != content_manifest[0].cid {} for goal '{goal_id}'",
                            hex::encode(actual_cid),
                            hex::encode(content_manifest[0].cid)
                        ));
                    }
                    let gl = lookup_goal_leaf(goal_id)?.ok_or_else(|| {
                        format!(
                            "SECURITY VIOLATION: goal_create statement for '{goal_id}' has no committed 0x21 GoalLeaf"
                        )
                    })?;
                    if gl.statement_cid != actual_cid {
                        return Err(format!(
                            "SECURITY VIOLATION: SHA256(goal_statement) != 0x21 GoalLeaf.statement_cid for goal '{goal_id}'"
                        ));
                    }
                    if gl.is_open() {
                        open_goals.push((goal_id.clone(), stmt.to_string()));
                    } else if lookup_prev_goal_leaf(goal_id)?.is_none() {
                        // R3C-02: Goal genuinely created AND transitioned in the SAME block:
                        // keep `STATUS_PENDING_SUPERSEDE` open (matching `StateSnapshot`) and
                        // archive same-block closed/superseded goals without inserting into
                        // `open_goal_statements`.
                        if goal_requires_open_statement(&gl) {
                            open_goals.push((goal_id.clone(), stmt.to_string()));
                        } else {
                            archived_goals.push((goal_id.clone(), stmt.to_string()));
                        }
                    } else {
                        return Err(format!(
                            "SECURITY VIOLATION: executed_records[{idx}] attempts to inject statement for non-open goal '{goal_id}' (status={})",
                            gl.status
                        ));
                    }
                }
                TxPayloadHead::GoalDecompose {
                    subgoals,
                    content_manifest,
                    ..
                } => {
                    if stmts_arr.len() != subgoals.len()
                        || content_manifest.len() != 1 + subgoals.len()
                    {
                        return Err(format!(
                            "executed_records[{idx}] goal_decompose goal_statements_utf8 len mismatch"
                        ));
                    }
                    for (sub_idx, (sg, s_val)) in subgoals.iter().zip(stmts_arr.iter()).enumerate() {
                        let stmt = s_val.as_str().ok_or_else(|| {
                            format!(
                                "executed_records[{idx}] goal_decompose statement[{sub_idx}] not string"
                            )
                        })?;
                        let actual_cid = sha256(stmt.as_bytes());
                        if actual_cid != content_manifest[1 + sub_idx].cid {
                            return Err(format!(
                                "SECURITY VIOLATION: SHA256(subgoal_statement) {} != content_manifest[{}].cid for goal '{}'",
                                hex::encode(actual_cid),
                                1 + sub_idx,
                                sg.goal_id
                            ));
                        }
                        let gl = lookup_goal_leaf(&sg.goal_id)?.ok_or_else(|| {
                            format!(
                                "SECURITY VIOLATION: subgoal statement for '{}' has no committed 0x21 GoalLeaf",
                                sg.goal_id
                            )
                        })?;
                        if gl.statement_cid != actual_cid {
                            return Err(format!(
                                "SECURITY VIOLATION: SHA256(subgoal_statement) != 0x21 GoalLeaf.statement_cid for goal '{}'",
                                sg.goal_id
                            ));
                        }
                        if gl.is_open() {
                            open_goals.push((sg.goal_id.clone(), stmt.to_string()));
                        } else if lookup_prev_goal_leaf(&sg.goal_id)?.is_none() {
                            // R3C-02: Subgoal genuinely created AND closed/rolled-up in the SAME block
                            if goal_requires_open_statement(&gl) {
                                open_goals.push((sg.goal_id.clone(), stmt.to_string()));
                            } else {
                                archived_goals.push((sg.goal_id.clone(), stmt.to_string()));
                            }
                        } else {
                            return Err(format!(
                                "SECURITY VIOLATION: executed_records[{idx}] attempts to inject statement for non-open subgoal '{}' (status={})",
                                sg.goal_id, gl.status
                            ));
                        }
                    }
                }
                _ => {
                    return Err(format!(
                        "executed_records[{idx}] non-goal tx carries unexpected goal_statements_utf8"
                    ));
                }
            }
        }
    }

    Ok(VerifiedRecordPayloads {
        stubs: verified_stubs,
        open_goals,
        archived_goals,
    })
}

/// Enforce Tree 1 active stub completeness (blocking RPC censorship/omission), auto-restore
/// SHA-256-verified archived stubs on un-taint / patch-revocation revert, and collect every
/// unhealthy, deleted, or patch-superseded stub CID to archive & prune AFTER inserts (`R2C-03`, `R3C-02`).
pub(super) fn verify_tree1_completeness_and_compute_prunes<
    FCurLeaf,
    FPrevLeaf,
    FActiveStub,
    FArchivedStub,
>(
    tree1_changes: &[LeafChange],
    verified_stubs: &[VerifiedStubRecord],
    lookup_current_stub_leaf: FCurLeaf,
    lookup_prev_stub_leaf: FPrevLeaf,
    lookup_existing_active_stub: FActiveStub,
    lookup_archived_stub: FArchivedStub,
) -> Result<Tree1DeltaPlan, String>
where
    FCurLeaf: Fn(&Hash32) -> Result<Option<StubLeaf>, String>,
    FPrevLeaf: Fn(&Hash32) -> Result<Option<StubLeaf>, String>,
    FActiveStub: Fn(&str) -> Result<Option<String>, String>,
    FArchivedStub: Fn(&str) -> Result<Option<ArchivedStubRow>, String>,
{
    let delivered: BTreeMap<Hash32, Hash32> = verified_stubs
        .iter()
        .map(|rec| (rec.tx_cid, sha256(rec.stub_utf8.as_bytes())))
        .collect();

    let mut restored_map: BTreeMap<String, ArchivedStubPayload> = BTreeMap::new();
    let mut ensure_stub_present =
        |target_cid: &Hash32, expected_scid: &Hash32, label: &str| -> Result<(), String> {
            if delivered.get(target_cid) == Some(expected_scid) {
                return Ok(());
            }
            let cid_hex = hex::encode(target_cid);
            if lookup_existing_active_stub(&cid_hex)?
                .is_some_and(|existing| sha256(existing.as_bytes()) == *expected_scid)
            {
                return Ok(());
            }
            if let Some((archived_utf8, archived_axioms_json)) = lookup_archived_stub(&cid_hex)?
                && sha256(archived_utf8.as_bytes()) == *expected_scid
            {
                restored_map.insert(
                    cid_hex.clone(),
                    ArchivedStubPayload {
                        tx_cid_hex: cid_hex,
                        stub_utf8: archived_utf8,
                        transitive_axioms_json: archived_axioms_json,
                    },
                );
                return Ok(());
            }
            Err(format!(
                "SECURITY VIOLATION: RPC omitted active Stub.lean payload for {label} {cid_hex} (expected stub_cid {})",
                hex::encode(expected_scid)
            ))
        };

    let mut pruned_cids: BTreeSet<String> = BTreeSet::new();
    for (k, v_opt) in tree1_changes {
        if k.len() != 33 || k[0] != PREFIX_STUB {
            continue;
        }
        let mut cid = [0u8; 32];
        cid.copy_from_slice(&k[1..33]);
        let cid_hex = hex::encode(cid);

        let prev_patch_opt = lookup_prev_stub_leaf(&cid)?.and_then(|l| l.active_patch_cid_opt);

        match v_opt {
            None => {
                pruned_cids.insert(cid_hex);
                if let Some(old_patch) = prev_patch_opt {
                    pruned_cids.insert(hex::encode(old_patch));
                }
            }
            Some(raw) => {
                let cv = decode_strict_cbor(raw)
                    .map_err(|e| format!("corrupt CBOR in 0x11 StubLeaf {cid_hex}: {e}"))?;
                let leaf = StubLeaf::from_cbor(&cv)
                    .map_err(|e| format!("invalid 0x11 StubLeaf {cid_hex}: {e}"))?;

                // If a 0x01 root switched patches or became unhealthy, prune any previously active patch
                if let Some(old_patch) = prev_patch_opt
                    && (!leaf.is_healthy() || leaf.active_patch_cid_opt != Some(old_patch))
                {
                    pruned_cids.insert(hex::encode(old_patch));
                }

                if !leaf.is_healthy() || leaf.active_patch_cid_opt.is_some() {
                    pruned_cids.insert(cid_hex.clone());
                }

                // Completeness check for healthy un-superseded 0x01 root
                if leaf.tx_kind == TAG_TX_PROOF_SUBMIT
                    && leaf.is_healthy()
                    && leaf.active_patch_cid_opt.is_none()
                    && let Some(scid) = leaf.stub_cid_opt
                {
                    ensure_stub_present(&cid, &scid, "healthy 0x01 stub")?;
                }

                // Completeness check for healthy 0x01 root with active 0x03 patch
                if leaf.tx_kind == TAG_TX_PROOF_SUBMIT
                    && leaf.is_healthy()
                    && let Some(patch_cid) = leaf.active_patch_cid_opt
                {
                    let patch_leaf = lookup_current_stub_leaf(&patch_cid)?.ok_or_else(|| {
                        format!(
                            "SECURITY VIOLATION: healthy 0x01 root {cid_hex} references missing 0x03 patch {}",
                            hex::encode(patch_cid)
                        )
                    })?;
                    if !patch_leaf.is_healthy() {
                        return Err(format!(
                            "SECURITY VIOLATION: healthy 0x01 root {cid_hex} references unhealthy 0x03 patch {}",
                            hex::encode(patch_cid)
                        ));
                    }
                    if let Some(patch_scid) = patch_leaf.stub_cid_opt {
                        ensure_stub_present(&patch_cid, &patch_scid, "active 0x03 patch")?;
                    }
                }
            }
        }
    }

    Ok(Tree1DeltaPlan {
        pruned_cids: pruned_cids.into_iter().collect(),
        restored_stubs: restored_map.into_values().collect(),
    })
}

/// Enforce Tree 2 open (`OPEN | REOPENED | PENDING_SUPERSEDE`) goal completeness (blocking RPC
/// censorship/omission), auto-restore SHA-256-verified archived goal statements on reopen, and
/// collect every closed/superseded/deleted goal ID to archive & prune AFTER inserts (`R2C-03`, `R3C-02`).
pub(super) fn verify_tree2_completeness_and_compute_prunes<FOpenGoal, FArchivedGoal>(
    tree2_changes: &[LeafChange],
    verified_goals: &[(String, String)],
    lookup_existing_open_goal: FOpenGoal,
    lookup_archived_goal: FArchivedGoal,
) -> Result<Tree2DeltaPlan, String>
where
    FOpenGoal: Fn(&str) -> Result<Option<String>, String>,
    FArchivedGoal: Fn(&str) -> Result<Option<String>, String>,
{
    let delivered: BTreeMap<&str, Hash32> = verified_goals
        .iter()
        .map(|(gid, stmt)| (gid.as_str(), sha256(stmt.as_bytes())))
        .collect();

    let mut pruned_gids: BTreeSet<String> = BTreeSet::new();
    let mut restored_goals: BTreeMap<String, String> = BTreeMap::new();
    for (k, v_opt) in tree2_changes {
        if k.len() <= 1 || k[0] != PREFIX_GOAL {
            continue;
        }
        let gid = String::from_utf8(k[1..].to_vec())
            .map_err(|e| format!("corrupt non-UTF8 0x21 goal key: {e}"))?;
        match v_opt {
            None => {
                pruned_gids.insert(gid);
            }
            Some(raw) => {
                let cv = decode_strict_cbor(raw)
                    .map_err(|e| format!("corrupt CBOR in 0x21 GoalLeaf '{gid}': {e}"))?;
                let gl = GoalLeaf::from_cbor(&cv)
                    .map_err(|e| format!("invalid 0x21 GoalLeaf '{gid}': {e}"))?;
                if goal_requires_open_statement(&gl) {
                    let has_delivered = delivered.get(gid.as_str()) == Some(&gl.statement_cid);
                    let has_existing = !has_delivered
                        && lookup_existing_open_goal(&gid)?
                            .is_some_and(|existing| sha256(existing.as_bytes()) == gl.statement_cid);
                    if !has_delivered && !has_existing {
                        if let Some(archived_stmt) = lookup_archived_goal(&gid)?
                            && sha256(archived_stmt.as_bytes()) == gl.statement_cid
                        {
                            restored_goals.insert(gid, archived_stmt);
                        } else {
                            return Err(format!(
                                "SECURITY VIOLATION: RPC omitted open goal statement for goal '{gid}' (expected statement_cid {})",
                                hex::encode(gl.statement_cid)
                            ));
                        }
                    }
                } else {
                    pruned_gids.insert(gid);
                }
            }
        }
    }

    Ok(Tree2DeltaPlan {
        pruned_gids: pruned_gids.into_iter().collect(),
        restored_goals: restored_goals.into_iter().collect(),
    })
}

pub(super) fn count_required_active_stubs(tree1_map: &BTreeMap<Vec<u8>, Vec<u8>>) -> Result<usize, String> {
    let mut stubs: BTreeMap<Hash32, StubLeaf> = BTreeMap::new();
    let mut referenced_patches: BTreeSet<Hash32> = BTreeSet::new();
    for (k, v) in tree1_map {
        if k.len() == 33 && k[0] == PREFIX_STUB {
            let mut cid = [0u8; 32];
            cid.copy_from_slice(&k[1..33]);
            let cv = decode_strict_cbor(v).map_err(|e| e.to_string())?;
            let leaf = StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?;
            if leaf.tx_kind == TAG_TX_PROOF_SUBMIT
                && leaf.is_healthy()
                && let Some(patch_cid) = leaf.active_patch_cid_opt
            {
                referenced_patches.insert(patch_cid);
            }
            stubs.insert(cid, leaf);
        }
    }
    let mut count = 0usize;
    for (cid, leaf) in &stubs {
        if !leaf.is_healthy() || leaf.active_patch_cid_opt.is_some() || leaf.stub_cid_opt.is_none()
        {
            continue;
        }
        match leaf.tx_kind {
            TAG_TX_PROOF_SUBMIT => count += 1,
            TAG_TX_PROOF_PATCH if referenced_patches.contains(cid) => count += 1,
            _ => {}
        }
    }
    Ok(count)
}

pub(super) fn active_chain_hash_at(genesis_hash: &Hash32, recoveries: &[RecoveryTuple], height: u64) -> Hash32 {
    let mut cur = *genesis_hash;
    for rec in recoveries {
        if height > rec.halt_block {
            cur = rec.recovery_hash();
        }
    }
    cur
}

pub(super) fn apply_result_block_to_db(
    conn: &mut Connection,
    state: &mut CatalogTipState,
    blk: &Value,
) -> Result<u64, String> {
    // R2C-01 & R2C-02: FAIL CLOSED if Tree 0 Roster or Tree 1/2 JMT state is uninitialized!
    let Some(ref prev_leaves) = state.roster_leaves else {
        return Err(
            "SECURITY VIOLATION: cannot verify FinalityCert quorum without anchored Tree 0 Roster; initialize catalog with --genesis or --trusted-checkpoint"
                .into(),
        );
    };
    let (Some(prev_tree1), Some(prev_tree2)) = (&state.tree1_jmt, &state.tree2_jmt) else {
        return Err(
            "SECURITY VIOLATION: Tree 1/2 JMT state not initialized; refusing unverified incremental sync"
                .into(),
        );
    };
    if state.header_hash == [0u8; 32] {
        return Err(format!(
            "SECURITY VIOLATION: cannot verify hash chain without anchored prev_block_hash at height {}",
            state.height
        ));
    }
    if state.next_block_seed == [0u8; 32] {
        return Err(format!(
            "SECURITY VIOLATION: cannot verify FinalityCert quorum without anchored next_block_seed at height {}",
            state.height
        ));
    }

    let height = parse_u64_dec_str(blk.get("height").ok_or("missing height")?, "height")
        .map_err(|e| e.message)?;
    let expected_height = state
        .height
        .checked_add(1)
        .ok_or_else(|| "catalog height overflow".to_string())?;
    if height != expected_height {
        return Err(format!(
            "SECURITY VIOLATION: non-contiguous block height {height} (expected {expected_height})"
        ));
    }

    let hdr_json = blk.get("header").ok_or("missing header")?;
    let hdr = parse_block_header(hdr_json).map_err(|e| e.message)?;
    if hdr.block_height != height {
        return Err(format!(
            "SECURITY VIOLATION: block.height {height} != header.block_height {}",
            hdr.block_height
        ));
    }
    if hdr.genesis_hash != state.genesis_hash {
        return Err(format!(
            "SECURITY VIOLATION: Block #{height} genesis_hash {} != pinned {}",
            hex::encode(hdr.genesis_hash),
            hex::encode(state.genesis_hash)
        ));
    }
    if hdr.prev_block_hash != state.header_hash {
        return Err(format!(
            "SECURITY VIOLATION: broken hash chain at Block #{height}: prev_block_hash {} != trusted tip {}",
            hex::encode(hdr.prev_block_hash),
            hex::encode(state.header_hash)
        ));
    }
    let hh = hdr.header_hash();
    if let Some(claimed_hh_val) = blk.get("header_hash") {
        let claimed_hh = parse_hash32_hex(claimed_hh_val, "header_hash").map_err(|e| e.message)?;
        if claimed_hh != hh {
            return Err(format!(
                "SECURITY VIOLATION: Block #{height} header_hash mismatch"
            ));
        }
    }

    // R2C-01: ALWAYS verify full cryptographic `FinalityCert` Q(W) quorum against anchored Roster!
    let fc_val = blk
        .get("finality_cert")
        .ok_or_else(|| format!("Block #{height} missing finality_cert"))?;
    let fc = parse_finality_cert(fc_val)?;
    verify_finality_cert_structure(&hdr, &fc)?;

    let prev_roster = parse_roster_map_from_leaves(prev_leaves)?;
    let params = state.effective_params(prev_roster.len());
    verify_finality_cert_quorum(
        state.network,
        &state.chain_context_hash,
        &hdr,
        &fc,
        &prev_roster,
        &state.next_block_seed,
        &params,
    )?;

    // Parse 4-tree state deltas strictly
    let deltas_obj = blk.get("state_deltas").and_then(Value::as_object);
    let tree0_changes = match deltas_obj
        .and_then(|d| d.get("tree0_roster_changes"))
        .and_then(Value::as_array)
    {
        Some(arr) => parse_leaf_changes(arr)?,
        None => Vec::new(),
    };
    let tree1_changes = match deltas_obj
        .and_then(|d| d.get("tree1_stub_and_name_changes"))
        .and_then(Value::as_array)
    {
        Some(arr) => parse_leaf_changes(arr)?,
        None => Vec::new(),
    };
    let tree2_changes = match deltas_obj
        .and_then(|d| d.get("tree2_goal_changes"))
        .and_then(Value::as_array)
    {
        Some(arr) => parse_leaf_changes(arr)?,
        None => Vec::new(),
    };

    // R2C-01: ALWAYS apply Tree 0 deltas and verify exact `header.roster_merkle_root`!
    let mut next_roster_leaves = prev_leaves.clone();
    for (k, v_opt) in &tree0_changes {
        match v_opt {
            Some(v) => {
                next_roster_leaves.insert(k.clone(), v.clone());
            }
            None => {
                next_roster_leaves.remove(k);
            }
        }
    }
    let mut r_jmt = JmtTree::new();
    for (k, v) in &next_roster_leaves {
        r_jmt.insert_raw(k, v);
    }
    if r_jmt.root() != hdr.roster_merkle_root {
        return Err(format!(
            "SECURITY VIOLATION: Block #{height} Tree 0 JMT root mismatch with header.roster_merkle_root"
        ));
    }

    // R2C-02: ALWAYS verify incremental Tree 1 & Tree 2 256-bit JMT roots BEFORE touching SQLite!
    let mut next_tree1_jmt = prev_tree1.clone();
    for (k, v_opt) in &tree1_changes {
        match v_opt {
            Some(v) => next_tree1_jmt.insert_raw(k, v),
            None => next_tree1_jmt.remove_raw(k),
        }
    }
    if next_tree1_jmt.root() != hdr.stubs_merkle_root {
        return Err(format!(
            "SECURITY VIOLATION: Block #{height} Tree 1 JMT root mismatch with header.stubs_merkle_root"
        ));
    }

    let mut next_tree2_jmt = prev_tree2.clone();
    for (k, v_opt) in &tree2_changes {
        match v_opt {
            Some(v) => next_tree2_jmt.insert_raw(k, v),
            None => next_tree2_jmt.remove_raw(k),
        }
    }
    if next_tree2_jmt.root() != hdr.goals_state_merkle_root {
        return Err(format!(
            "SECURITY VIOLATION: Block #{height} Tree 2 JMT root mismatch with header.goals_state_merkle_root"
        ));
    }

    // Build lookup maps combining this block's delta with existing SQLite leaves
    let tree1_overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>> = tree1_changes.iter().cloned().collect();
    let tree2_overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>> = tree2_changes.iter().cloned().collect();

    let lookup_prev_stub_leaf = |tx_cid: &Hash32| -> Result<Option<StubLeaf>, String> {
        let key = key_hash32(PREFIX_STUB, tx_cid);
        let raw_opt = conn
            .query_row(
                "SELECT val_cbor_hex FROM tree1_leaves WHERE key_hex = ?1",
                params![hex::encode(&key)],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .map(|vh| hex::decode(&vh).map_err(|e| e.to_string()))
            .transpose()?;
        match raw_opt {
            None => Ok(None),
            Some(raw) => {
                let cv = decode_strict_cbor(&raw).map_err(|e| e.to_string())?;
                Ok(Some(StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
            }
        }
    };

    let lookup_cur_stub_leaf = |tx_cid: &Hash32| -> Result<Option<StubLeaf>, String> {
        let key = key_hash32(PREFIX_STUB, tx_cid);
        let raw_opt = if let Some(ov) = tree1_overlay.get(&key) {
            ov.clone()
        } else {
            conn.query_row(
                "SELECT val_cbor_hex FROM tree1_leaves WHERE key_hex = ?1",
                params![hex::encode(&key)],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .map(|vh| hex::decode(&vh).map_err(|e| e.to_string()))
            .transpose()?
        };
        match raw_opt {
            None => Ok(None),
            Some(raw) => {
                let cv = decode_strict_cbor(&raw).map_err(|e| e.to_string())?;
                Ok(Some(StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
            }
        }
    };

    let lookup_prev_goal_leaf = |goal_id: &str| -> Result<Option<GoalLeaf>, String> {
        let key = key_str(PREFIX_GOAL, goal_id);
        let raw_opt = conn
            .query_row(
                "SELECT val_cbor_hex FROM tree2_leaves WHERE key_hex = ?1",
                params![hex::encode(&key)],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .map(|vh| hex::decode(&vh).map_err(|e| e.to_string()))
            .transpose()?;
        match raw_opt {
            None => Ok(None),
            Some(raw) => {
                let cv = decode_strict_cbor(&raw).map_err(|e| e.to_string())?;
                Ok(Some(GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
            }
        }
    };

    let lookup_cur_goal_leaf = |goal_id: &str| -> Result<Option<GoalLeaf>, String> {
        let key = key_str(PREFIX_GOAL, goal_id);
        let raw_opt = if let Some(ov) = tree2_overlay.get(&key) {
            ov.clone()
        } else {
            conn.query_row(
                "SELECT val_cbor_hex FROM tree2_leaves WHERE key_hex = ?1",
                params![hex::encode(&key)],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .map(|vh| hex::decode(&vh).map_err(|e| e.to_string()))
            .transpose()?
        };
        match raw_opt {
            None => Ok(None),
            Some(raw) => {
                let cv = decode_strict_cbor(&raw).map_err(|e| e.to_string())?;
                Ok(Some(GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
            }
        }
    };

    let recs = blk
        .get("executed_records")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    // R2C-03 & R3C-02: Strictly verify extracted records (blocking unhealthy/superseded stubs &
    // pre-existing non-open goals while cleanly archiving same-block created+closed goals)
    let extracted = verify_and_extract_block_records(
        recs,
        true,
        true,
        lookup_cur_stub_leaf,
        lookup_cur_goal_leaf,
        lookup_prev_goal_leaf,
    )?;

    // R2C-03 & R3C-02: Enforce completeness (blocking RPC censorship/omission), restore
    // SHA-256-verified archived payloads on un-taint / patch-revert / reopen, and compute
    // post-insert archive+prunes!
    let t1_plan = verify_tree1_completeness_and_compute_prunes(
        &tree1_changes,
        &extracted.stubs,
        lookup_cur_stub_leaf,
        lookup_prev_stub_leaf,
        |cid_hex| {
            conn.query_row(
                "SELECT stub_lean_utf8 FROM active_stubs WHERE tx_cid = ?1",
                params![cid_hex],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())
        },
        |cid_hex| {
            conn.query_row(
                "SELECT stub_lean_utf8, transitive_axioms_json FROM archived_stubs WHERE tx_cid = ?1",
                params![cid_hex],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())
        },
    )?;

    let t2_plan = verify_tree2_completeness_and_compute_prunes(
        &tree2_changes,
        &extracted.open_goals,
        |gid| {
            conn.query_row(
                "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = ?1",
                params![gid],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())
        },
        |gid| {
            conn.query_row(
                "SELECT statement_utf8 FROM archived_goal_statements WHERE goal_id = ?1",
                params![gid],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())
        },
    )?;

    let hh_hex = hex::encode(hh);
    let seed_hex = hex::encode(hdr.next_block_seed);

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT OR REPLACE INTO headers (height, header_hash, header_json) VALUES (?1, ?2, ?3)",
        params![height as i64, &hh_hex, hdr_json.to_string()],
    )
    .map_err(|e| e.to_string())?;

    apply_tree_leaf_changes_sql(&tx, "tree1_leaves", &tree1_changes)?;
    apply_tree_leaf_changes_sql(&tx, "tree2_leaves", &tree2_changes)?;

    // R2C-03, R2D-08 & R3C-02: Run INSERTs/restores FIRST, then archive BEFORE DELETE so
    // `active_stubs` and `open_goal_statements` stay strictly clean while verified payloads
    // remain available for future un-taint / patch-revert / reopen!
    for rec in &extracted.stubs {
        let axioms_json =
            serde_json::to_string(&rec.transitive_axioms).map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT OR REPLACE INTO active_stubs (tx_cid, stub_lean_utf8, transitive_axioms_json) VALUES (?1, ?2, ?3)",
            params![&rec.tx_cid_hex, &rec.stub_utf8, &axioms_json],
        )
        .map_err(|e| e.to_string())?;
    }
    for restored in &t1_plan.restored_stubs {
        tx.execute(
            "INSERT OR REPLACE INTO active_stubs (tx_cid, stub_lean_utf8, transitive_axioms_json) VALUES (?1, ?2, ?3)",
            params![
                &restored.tx_cid_hex,
                &restored.stub_utf8,
                restored.transitive_axioms_json.as_deref()
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    for (gid, stmt_utf8) in &extracted.open_goals {
        tx.execute(
            "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
            params![gid, stmt_utf8],
        )
        .map_err(|e| e.to_string())?;
    }
    for (gid, stmt_utf8) in &t2_plan.restored_goals {
        tx.execute(
            "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
            params![gid, stmt_utf8],
        )
        .map_err(|e| e.to_string())?;
    }
    for (gid, stmt_utf8) in &extracted.archived_goals {
        tx.execute(
            "INSERT OR REPLACE INTO archived_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
            params![gid, stmt_utf8],
        )
        .map_err(|e| e.to_string())?;
    }
    for cid_hex in &t1_plan.pruned_cids {
        tx.execute(
            "INSERT OR REPLACE INTO archived_stubs (tx_cid, stub_lean_utf8, transitive_axioms_json)
             SELECT tx_cid, stub_lean_utf8, transitive_axioms_json FROM active_stubs WHERE tx_cid = ?1",
            params![cid_hex],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM active_stubs WHERE tx_cid = ?1", params![cid_hex])
            .map_err(|e| e.to_string())?;
    }
    for gid in &t2_plan.pruned_gids {
        tx.execute(
            "INSERT OR REPLACE INTO archived_goal_statements (goal_id, statement_utf8)
             SELECT goal_id, statement_utf8 FROM open_goal_statements WHERE goal_id = ?1",
            params![gid],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM open_goal_statements WHERE goal_id = ?1",
            params![gid],
        )
        .map_err(|e| e.to_string())?;
    }

    // R2C-01: Maintain rolling 64-block + tip `roster_history`!
    persist_roster_history_entry(
        &tx,
        height,
        &next_roster_leaves,
        &seed_hex,
        &hh_hex,
        Some(height),
    )?;

    persist_tip_meta(
        &tx,
        state.network,
        &state.genesis_hash,
        height,
        &hh_hex,
        &seed_hex,
        true,
        Some(&next_roster_leaves),
    )?;
    tx.commit().map_err(|e| e.to_string())?;

    state.height = height;
    state.header_hash = hh;
    state.next_block_seed = hdr.next_block_seed;
    state.tree1_jmt = Some(next_tree1_jmt);
    state.tree2_jmt = Some(next_tree2_jmt);
    state.roster_leaves = Some(next_roster_leaves);
    Ok(height)
}
