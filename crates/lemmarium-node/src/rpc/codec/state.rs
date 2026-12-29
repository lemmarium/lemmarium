//! State leaves, `SmtProof`, 4-tree state deltas, and rolling checkpoint bundle manifest JSON codecs.

use lemmarium_crypto::Hash32;
use lemmarium_protocol::bundles::{GoalBundleManifest, StubBundleManifest};
use lemmarium_protocol::merkle::SmtProof;
use lemmarium_protocol::snapshot::{
    MAX_SNAPSHOT_CHUNK_BYTES, SNAPSHOT_VERSION_V1, StateSnapshotManifest,
};
use lemmarium_protocol::state_leaves::{
    CaseLeaf, CommitLeaf, DirectCloseRef, GasSingletonLeaf, GoalLeaf, PayoutPlanLeaf, RouteLeaf,
    StubLeaf,
};
use lemmarium_protocol::state_view::StateTreeId;
use lemmarium_protocol::types::Network;
use serde_json::{Map, Value, json};

use crate::bundles::BundleManifest;
use crate::rpc::error::RpcError;
use crate::rpc::strict_json::{
    deny_unknown_keys, parse_hash32_hex, parse_hash32_str, parse_u8_int, parse_u16_int,
    parse_u32_int, parse_u64_dec_str, req_bool, req_field, req_str,
};

use super::{deps_lock_to_json, hex32, network_to_str, parse_network, u64_str};

pub fn stub_leaf_to_json(l: &StubLeaf) -> Value {
    json!({
        "tx_kind": l.tx_kind,
        "status": l.status,
        "foundation": l.foundation,
        "stub_cid_opt": l.stub_cid_opt.as_ref().map(hex32),
        "exported_decls_hash": hex32(&l.exported_decls_hash),
        "used_dep_cids_sorted": l.used_dep_cids_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "taint_reasons_sorted": l.taint_reasons_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "active_patch_cid_opt": l.active_patch_cid_opt.as_ref().map(hex32),
        "orig_revoked": l.orig_revoked,
        "sender": hex32(&l.sender),
        "cu_declared": l.cu_declared,
        "signers_sorted": l.signers_sorted.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn parse_stub_leaf(val: &Value) -> Result<StubLeaf, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("StubLeaf must be a JSON object"))?;
    deny_unknown_keys(
        obj,
        &[
            "tx_kind",
            "status",
            "foundation",
            "stub_cid_opt",
            "exported_decls_hash",
            "used_dep_cids_sorted",
            "taint_reasons_sorted",
            "active_patch_cid_opt",
            "orig_revoked",
            "sender",
            "cu_declared",
            "signers_sorted",
        ],
    )?;
    let parse_h32_arr = |k: &str| -> Result<Vec<Hash32>, RpcError> {
        let arr = req_field(obj, k)?
            .as_array()
            .ok_or_else(|| RpcError::invalid_params(format!("'{k}' must be an array")))?;
        arr.iter().map(|v| parse_hash32_hex(v, k)).collect()
    };
    let stub_cid_opt = match req_field(obj, "stub_cid_opt")? {
        Value::Null => None,
        v => Some(parse_hash32_hex(v, "stub_cid_opt")?),
    };
    let active_patch_cid_opt = match req_field(obj, "active_patch_cid_opt")? {
        Value::Null => None,
        v => Some(parse_hash32_hex(v, "active_patch_cid_opt")?),
    };
    Ok(StubLeaf {
        tx_kind: parse_u8_int(req_field(obj, "tx_kind")?, "tx_kind")?,
        status: parse_u8_int(req_field(obj, "status")?, "status")?,
        foundation: req_str(obj, "foundation")?.to_string(),
        stub_cid_opt,
        exported_decls_hash: parse_hash32_hex(
            req_field(obj, "exported_decls_hash")?,
            "exported_decls_hash",
        )?,
        used_dep_cids_sorted: parse_h32_arr("used_dep_cids_sorted")?,
        taint_reasons_sorted: parse_h32_arr("taint_reasons_sorted")?,
        active_patch_cid_opt,
        orig_revoked: req_bool(obj, "orig_revoked")?,
        sender: parse_hash32_hex(req_field(obj, "sender")?, "sender")?,
        cu_declared: parse_u16_int(req_field(obj, "cu_declared")?, "cu_declared")?,
        signers_sorted: parse_h32_arr("signers_sorted")?,
    })
}

pub fn direct_close_ref_to_json(d: &DirectCloseRef) -> Value {
    json!({
        "included_block": u64_str(d.included_block),
        "exec_idx": d.exec_idx,
        "tx_cid": hex32(&d.tx_cid),
        "goal_match": d.goal_match,
    })
}

pub fn goal_leaf_to_json(g: &GoalLeaf) -> Value {
    json!({
        "parent_id_opt": g.parent_id_opt,
        "foundation": g.foundation,
        "statement_cid": hex32(&g.statement_cid),
        "deps_lock": deps_lock_to_json(&g.deps_lock),
        "status": g.status,
        "reopen_epoch": g.reopen_epoch,
        "escrow_lemma": u64_str(g.escrow_lemma),
        "winning_route_opt": g.winning_route_opt.as_ref().map(hex32),
        "closed_by_tx_opt": g.closed_by_tx_opt.as_ref().map(hex32),
        "blocking_case_ids_sorted": g.blocking_case_ids_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "deferred_direct_closes_sorted": g.deferred_direct_closes_sorted.iter().map(direct_close_ref_to_json).collect::<Vec<_>>(),
    })
}

pub fn route_leaf_to_json(route_id: &Hash32, r: &RouteLeaf) -> Value {
    json!({
        "route_id": hex32(route_id),
        "parent_id": r.parent_id,
        "bridge_tx_cid": hex32(&r.bridge_tx_cid),
        "bridge_author": hex32(&r.bridge_author),
        "bridge_weight_bps": r.bridge_weight_bps,
        "subgoals": r.subgoals.iter().map(|(gid, w)| json!({
            "goal_id": gid,
            "weight_bps": w,
        })).collect::<Vec<_>>(),
        "status": r.status,
        "first_ready_block_opt": r.first_ready_block_opt.map(u64_str),
    })
}

pub fn commit_leaf_to_json(commit_tx_cid: &Hash32, c: &CommitLeaf) -> Value {
    json!({
        "commit_tx_cid": hex32(commit_tx_cid),
        "goal_id": c.goal_id,
        "reopen_epoch": c.reopen_epoch,
        "sender": hex32(&c.sender),
        "commit_hash": hex32(&c.commit_hash),
        "deposit_lemma": u64_str(c.deposit_lemma),
        "committed_block": u64_str(c.committed_block),
        "block_ledger_index": c.block_ledger_index,
        "expires_block": u64_str(c.expires_block),
        "revealed_by_opt": c.revealed_by_opt.as_ref().map(direct_close_ref_to_json),
    })
}

pub fn case_leaf_to_json(case_id: &Hash32, c: &CaseLeaf) -> Value {
    json!({
        "case_id": hex32(case_id),
        "target_tx_cid": hex32(&c.target_tx_cid),
        "case_nonce": c.case_nonce,
        "filed_block": u64_str(c.filed_block),
        "panel_height": u64_str(c.panel_height),
        "panel_epoch": c.panel_epoch,
        "review_foundation": c.review_foundation,
        "challenger": hex32(&c.challenger),
        "payout_wallet": hex32(&c.payout_wallet),
        "at_risk_nodes_sorted": c.at_risk_nodes_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "excluded_nodes_sorted": c.excluded_nodes_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "excluded_wallets_sorted": c.excluded_wallets_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "bond_lemma": u64_str(c.bond_lemma),
        "status": c.status,
    })
}

pub fn payout_plan_leaf_to_json(plan_id: &Hash32, p: &PayoutPlanLeaf) -> Value {
    json!({
        "plan_id": hex32(plan_id),
        "goal_id": p.goal_id,
        "reopen_epoch": p.reopen_epoch,
        "close_event_id": hex32(&p.close_event_id),
        "closed_block": u64_str(p.closed_block),
        "delay_blocks": u64_str(p.delay_blocks),
        "unlock_block_opt": p.unlock_block_opt.map(u64_str),
        "combined_escrow_lemma": u64_str(p.combined_escrow_lemma),
        "core_tx_cids_sorted": p.core_tx_cids_sorted.iter().map(hex32).collect::<Vec<_>>(),
        "roll_up_subgoals_sorted": p.roll_up_subgoals_sorted,
        "payout_tier": p.payout_tier,
    })
}

pub fn gas_singleton_to_json(g: &GasSingletonLeaf) -> Value {
    json!({
        "base_rate": u64_str(g.base_rate),
        "ema_base_rate": u64_str(g.ema_base_rate),
        "epoch_rate_sum": u64_str(g.epoch_rate_sum),
        "epoch_rate_blocks": g.epoch_rate_blocks,
        "transfer_mult_bps": g.transfer_mult_bps,
        "total_supply": u64_str(g.total_supply),
        "total_minted": u64_str(g.total_minted),
        "total_burned": u64_str(g.total_burned),
        "audit_cursor": g.audit_cursor,
        "active_archives_sorted": g.active_archives_sorted.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn smt_proof_to_json(p: &SmtProof) -> Value {
    json!({
        "leaf_opt": p.leaf_opt.map(|(kh, vh)| json!({
            "key_hash": hex32(&kh),
            "value_hash": hex32(&vh),
        })),
        "siblings_top_down": p.siblings_top_down.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn parse_smt_proof(val: &Value) -> Result<SmtProof, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("SmtProof must be a JSON object"))?;
    deny_unknown_keys(obj, &["leaf_opt", "siblings_top_down"])?;
    let leaf_opt = match req_field(obj, "leaf_opt")? {
        Value::Null => None,
        v => {
            let lo = v
                .as_object()
                .ok_or_else(|| RpcError::invalid_params("leaf_opt must be object|null"))?;
            deny_unknown_keys(lo, &["key_hash", "value_hash"])?;
            Some((
                parse_hash32_hex(req_field(lo, "key_hash")?, "key_hash")?,
                parse_hash32_hex(req_field(lo, "value_hash")?, "value_hash")?,
            ))
        }
    };
    let sibs_arr = req_field(obj, "siblings_top_down")?
        .as_array()
        .ok_or_else(|| RpcError::invalid_params("siblings_top_down must be an array"))?;
    if sibs_arr.len() > 256 {
        return Err(RpcError::invalid_params(
            "siblings_top_down exceeds 256-bit JMT max depth",
        ));
    }
    let mut siblings_top_down = Vec::with_capacity(sibs_arr.len());
    for s in sibs_arr {
        siblings_top_down.push(parse_hash32_hex(s, "siblings_top_down")?);
    }
    Ok(SmtProof {
        leaf_opt,
        siblings_top_down,
    })
}

/// Format 4-tree state leaf deltas (`SPEC-05 §3.4 detail = "results" | "full"`).
pub fn state_deltas_to_json(deltas: &[crate::storage::StateLeafMutation]) -> Value {
    let mut tree0 = Vec::new();
    let mut tree1 = Vec::new();
    let mut tree2 = Vec::new();
    let mut tree3_gas_singleton_opt: Option<Value> = None;
    let mut tree3_other = Vec::new();

    for (tree, k, v_opt) in deltas {
        let entry = json!({
            "leaf_key_hex": hex::encode(k),
            "leaf_value_cbor_hex": v_opt.as_ref().map(hex::encode),
        });
        match tree {
            StateTreeId::Roster => tree0.push(entry),
            StateTreeId::Stubs => tree1.push(entry),
            StateTreeId::Goals => tree2.push(entry),
            StateTreeId::Gas => {
                if k.as_slice() == [lemmarium_protocol::state_leaves::PREFIX_GAS_SINGLETON]
                    && let Some(raw) = v_opt
                    && let Ok(g) =
                        lemmarium_protocol::cbor::CanonicalCbor::decode_canonical(raw)
                {
                    tree3_gas_singleton_opt = Some(gas_singleton_to_json(&g));
                }
                tree3_other.push(entry);
            }
        }
    }

    json!({
        "tree0_roster_changes": tree0,
        "tree1_stub_and_name_changes": tree1,
        "tree2_goal_changes": tree2,
        "tree3_gas_singleton_opt": tree3_gas_singleton_opt,
        "tree3_account_changes": tree3_other,
    })
}

pub fn bundle_manifest_to_json(m: &BundleManifest) -> Value {
    let sha = hex32(&m.manifest_sha256());
    match m {
        BundleManifest::State(s) => state_snapshot_manifest_to_json(s, &sha),
        BundleManifest::Goals(g) => goal_bundle_manifest_to_json(g, &sha),
        BundleManifest::Stubs(s) => stub_bundle_manifest_to_json(s, &sha),
    }
}

pub fn state_snapshot_manifest_to_json(s: &StateSnapshotManifest, manifest_sha256: &str) -> Value {
    json!({
        "kind": "state",
        "manifest_sha256": manifest_sha256,
        "version": s.version,
        "network": network_to_str(s.network),
        "genesis_hash": hex32(&s.genesis_hash),
        "height": u64_str(s.height),
        "block_header_hash": hex32(&s.block_header_hash),
        "state_roots": s.state_roots.iter().map(hex32).collect::<Vec<_>>(),
        "chunk_size_bytes": s.chunk_size_bytes,
        "total_payload_bytes": u64_str(s.total_payload_bytes),
        "chunk_hashes": s.chunk_hashes.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn goal_bundle_manifest_to_json(g: &GoalBundleManifest, manifest_sha256: &str) -> Value {
    json!({
        "kind": "goals",
        "manifest_sha256": manifest_sha256,
        "version": g.version,
        "network": network_to_str(g.network),
        "genesis_hash": hex32(&g.genesis_hash),
        "height": u64_str(g.height),
        "block_header_hash": hex32(&g.block_header_hash),
        "goals_state_merkle_root": hex32(&g.goals_state_merkle_root),
        "goal_count": u64_str(g.goal_count),
        "open_goal_count": u64_str(g.open_goal_count),
        "chunk_size_bytes": g.chunk_size_bytes,
        "total_payload_bytes": u64_str(g.total_payload_bytes),
        "chunk_hashes": g.chunk_hashes.iter().map(hex32).collect::<Vec<_>>(),
    })
}

pub fn stub_bundle_manifest_to_json(s: &StubBundleManifest, manifest_sha256: &str) -> Value {
    json!({
        "kind": "stubs",
        "manifest_sha256": manifest_sha256,
        "version": s.version,
        "network": network_to_str(s.network),
        "genesis_hash": hex32(&s.genesis_hash),
        "height": u64_str(s.height),
        "block_header_hash": hex32(&s.block_header_hash),
        "stubs_merkle_root": hex32(&s.stubs_merkle_root),
        "active_stub_count": u64_str(s.active_stub_count),
        "chunk_size_bytes": s.chunk_size_bytes,
        "total_payload_bytes": u64_str(s.total_payload_bytes),
        "chunk_hashes": s.chunk_hashes.iter().map(hex32).collect::<Vec<_>>(),
    })
}

const MAX_MANIFEST_CHUNKS: usize = 65_536;

struct ManifestCommon {
    version: u8,
    network: Network,
    genesis_hash: Hash32,
    height: u64,
    block_header_hash: Hash32,
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
    chunk_hashes: Vec<Hash32>,
    claimed_manifest_sha256: Option<Hash32>,
}

fn parse_manifest_common(
    obj: &Map<String, Value>,
    expected_kind: &str,
) -> Result<ManifestCommon, String> {
    let map_err = |e: RpcError| e.message;
    let kind = req_str(obj, "kind").map_err(map_err)?;
    if kind != expected_kind {
        return Err(format!(
            "manifest 'kind' mismatch: expected '{expected_kind}', got '{kind}'"
        ));
    }
    let version =
        parse_u8_int(req_field(obj, "version").map_err(map_err)?, "version").map_err(map_err)?;
    if version != SNAPSHOT_VERSION_V1 {
        return Err(format!(
            "unsupported manifest version {version} (expected {SNAPSHOT_VERSION_V1})"
        ));
    }
    let chunk_size_bytes = parse_u32_int(
        req_field(obj, "chunk_size_bytes").map_err(map_err)?,
        "chunk_size_bytes",
    )
    .map_err(map_err)?;
    if chunk_size_bytes == 0 || chunk_size_bytes > MAX_SNAPSHOT_CHUNK_BYTES {
        return Err(format!(
            "field 'chunk_size_bytes' must be within 1..={MAX_SNAPSHOT_CHUNK_BYTES}"
        ));
    }
    let total_payload_bytes = parse_u64_dec_str(
        req_field(obj, "total_payload_bytes").map_err(map_err)?,
        "total_payload_bytes",
    )
    .map_err(map_err)?;
    if total_payload_bytes == 0 {
        return Err("field 'total_payload_bytes' must be >= 1".to_string());
    }
    let hashes_arr = req_field(obj, "chunk_hashes")
        .map_err(map_err)?
        .as_array()
        .ok_or_else(|| "field 'chunk_hashes' must be an array".to_string())?;
    if hashes_arr.is_empty() || hashes_arr.len() > MAX_MANIFEST_CHUNKS {
        return Err(format!(
            "field 'chunk_hashes' length {} outside 1..={MAX_MANIFEST_CHUNKS}",
            hashes_arr.len()
        ));
    }
    let expected_chunks = total_payload_bytes.div_ceil(chunk_size_bytes as u64);
    if usize::try_from(expected_chunks).ok() != Some(hashes_arr.len()) {
        return Err(format!(
            "field 'chunk_hashes' length {} != expected ceil({total_payload_bytes} / {chunk_size_bytes}) = {expected_chunks}",
            hashes_arr.len()
        ));
    }
    let mut chunk_hashes = Vec::with_capacity(hashes_arr.len());
    for h in hashes_arr {
        let s = h
            .as_str()
            .ok_or_else(|| "field 'chunk_hashes' entries must be lowercase hex strings".to_string())?;
        chunk_hashes.push(parse_hash32_str(s, "chunk_hashes")?);
    }
    let claimed_manifest_sha256 = match obj.get("manifest_sha256") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "field 'manifest_sha256' must be a lowercase hex string".to_string())?;
            Some(parse_hash32_str(s, "manifest_sha256")?)
        }
    };
    Ok(ManifestCommon {
        version,
        network: parse_network(req_field(obj, "network").map_err(map_err)?, "network")
            .map_err(map_err)?,
        genesis_hash: parse_hash32_str(
            req_str(obj, "genesis_hash").map_err(map_err)?,
            "genesis_hash",
        )?,
        height: parse_u64_dec_str(req_field(obj, "height").map_err(map_err)?, "height")
            .map_err(map_err)?,
        block_header_hash: parse_hash32_str(
            req_str(obj, "block_header_hash").map_err(map_err)?,
            "block_header_hash",
        )?,
        chunk_size_bytes,
        total_payload_bytes,
        chunk_hashes,
        claimed_manifest_sha256,
    })
}

/// Parse a `StateSnapshotManifest` from the JSON format produced by `state_snapshot_manifest_to_json`.
pub fn parse_state_snapshot_manifest(v: &Value) -> Result<StateSnapshotManifest, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "StateSnapshotManifest must be a JSON object".to_string())?;
    deny_unknown_keys(
        obj,
        &[
            "kind",
            "manifest_sha256",
            "version",
            "network",
            "genesis_hash",
            "height",
            "block_header_hash",
            "state_roots",
            "chunk_size_bytes",
            "total_payload_bytes",
            "chunk_hashes",
        ],
    )
    .map_err(|e| e.message)?;
    let c = parse_manifest_common(obj, "state")?;
    let roots_arr = req_field(obj, "state_roots")
        .map_err(|e| e.message)?
        .as_array()
        .ok_or_else(|| "field 'state_roots' must be an array".to_string())?;
    if roots_arr.len() != 4 {
        return Err(format!(
            "field 'state_roots' must have exactly 4 entries, got {}",
            roots_arr.len()
        ));
    }
    let mut state_roots = [[0u8; 32]; 4];
    for (i, rv) in roots_arr.iter().enumerate() {
        let s = rv
            .as_str()
            .ok_or_else(|| format!("field 'state_roots[{i}]' must be a lowercase hex string"))?;
        state_roots[i] = parse_hash32_str(s, "state_roots")?;
    }
    let manifest = StateSnapshotManifest {
        version: c.version,
        network: c.network,
        genesis_hash: c.genesis_hash,
        height: c.height,
        block_header_hash: c.block_header_hash,
        state_roots,
        chunk_size_bytes: c.chunk_size_bytes,
        total_payload_bytes: c.total_payload_bytes,
        chunk_hashes: c.chunk_hashes,
    };
    if let Some(claimed) = c.claimed_manifest_sha256
        && claimed != manifest.manifest_sha256()
    {
        return Err("StateSnapshotManifest manifest_sha256 mismatch".to_string());
    }
    Ok(manifest)
}

/// Parse a `GoalBundleManifest` from the JSON format produced by `goal_bundle_manifest_to_json`.
pub fn parse_goal_bundle_manifest(v: &Value) -> Result<GoalBundleManifest, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "GoalBundleManifest must be a JSON object".to_string())?;
    deny_unknown_keys(
        obj,
        &[
            "kind",
            "manifest_sha256",
            "version",
            "network",
            "genesis_hash",
            "height",
            "block_header_hash",
            "goals_state_merkle_root",
            "goal_count",
            "open_goal_count",
            "chunk_size_bytes",
            "total_payload_bytes",
            "chunk_hashes",
        ],
    )
    .map_err(|e| e.message)?;
    let c = parse_manifest_common(obj, "goals")?;
    let map_err = |e: RpcError| e.message;
    let goal_count = parse_u64_dec_str(
        req_field(obj, "goal_count").map_err(map_err)?,
        "goal_count",
    )
    .map_err(map_err)?;
    let open_goal_count = parse_u64_dec_str(
        req_field(obj, "open_goal_count").map_err(map_err)?,
        "open_goal_count",
    )
    .map_err(map_err)?;
    if open_goal_count > goal_count {
        return Err("GoalBundleManifest open_goal_count exceeds goal_count".to_string());
    }
    let manifest = GoalBundleManifest {
        version: c.version,
        network: c.network,
        genesis_hash: c.genesis_hash,
        height: c.height,
        block_header_hash: c.block_header_hash,
        goals_state_merkle_root: parse_hash32_str(
            req_str(obj, "goals_state_merkle_root").map_err(map_err)?,
            "goals_state_merkle_root",
        )?,
        goal_count,
        open_goal_count,
        chunk_size_bytes: c.chunk_size_bytes,
        total_payload_bytes: c.total_payload_bytes,
        chunk_hashes: c.chunk_hashes,
    };
    if let Some(claimed) = c.claimed_manifest_sha256
        && claimed != manifest.manifest_sha256()
    {
        return Err("GoalBundleManifest manifest_sha256 mismatch".to_string());
    }
    Ok(manifest)
}

/// Parse a `StubBundleManifest` from the JSON format produced by `stub_bundle_manifest_to_json`.
pub fn parse_stub_bundle_manifest(v: &Value) -> Result<StubBundleManifest, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "StubBundleManifest must be a JSON object".to_string())?;
    deny_unknown_keys(
        obj,
        &[
            "kind",
            "manifest_sha256",
            "version",
            "network",
            "genesis_hash",
            "height",
            "block_header_hash",
            "stubs_merkle_root",
            "active_stub_count",
            "chunk_size_bytes",
            "total_payload_bytes",
            "chunk_hashes",
        ],
    )
    .map_err(|e| e.message)?;
    let c = parse_manifest_common(obj, "stubs")?;
    let map_err = |e: RpcError| e.message;
    let manifest = StubBundleManifest {
        version: c.version,
        network: c.network,
        genesis_hash: c.genesis_hash,
        height: c.height,
        block_header_hash: c.block_header_hash,
        stubs_merkle_root: parse_hash32_str(
            req_str(obj, "stubs_merkle_root").map_err(map_err)?,
            "stubs_merkle_root",
        )?,
        active_stub_count: parse_u64_dec_str(
            req_field(obj, "active_stub_count").map_err(map_err)?,
            "active_stub_count",
        )
        .map_err(map_err)?,
        chunk_size_bytes: c.chunk_size_bytes,
        total_payload_bytes: c.total_payload_bytes,
        chunk_hashes: c.chunk_hashes,
    };
    if let Some(claimed) = c.claimed_manifest_sha256
        && claimed != manifest.manifest_sha256()
    {
        return Err("StubBundleManifest manifest_sha256 mismatch".to_string());
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_decoders_enforce_strict_schema_version_kind_and_chunk_bounds() {
        let gm = GoalBundleManifest {
            version: SNAPSHOT_VERSION_V1,
            network: Network::Devnet,
            genesis_hash: [0x11; 32],
            height: 7,
            block_header_hash: [0x22; 32],
            goals_state_merkle_root: [0x33; 32],
            goal_count: 2,
            open_goal_count: 1,
            chunk_size_bytes: 1024,
            total_payload_bytes: 2000,
            chunk_hashes: vec![[0x44; 32], [0x55; 32]],
        };
        let sha = hex32(&gm.manifest_sha256());
        let valid_json = goal_bundle_manifest_to_json(&gm, &sha);
        assert_eq!(parse_goal_bundle_manifest(&valid_json).unwrap(), gm);

        // Unknown key rejected
        let mut bad_extra = valid_json.clone();
        bad_extra["extra_field"] = json!(1);
        assert!(parse_goal_bundle_manifest(&bad_extra).is_err());

        // Wrong kind rejected
        let mut bad_kind = valid_json.clone();
        bad_kind["kind"] = json!("stubs");
        assert!(parse_goal_bundle_manifest(&bad_kind).is_err());

        // Version != 1 rejected
        let mut bad_ver = valid_json.clone();
        bad_ver["version"] = json!(2);
        assert!(parse_goal_bundle_manifest(&bad_ver).is_err());

        // Chunk count mismatch rejected
        let mut bad_chunks = valid_json.clone();
        bad_chunks["total_payload_bytes"] = json!("5000");
        assert!(parse_goal_bundle_manifest(&bad_chunks).is_err());

        // Chunk size out of bounds rejected
        let mut bad_cs = valid_json.clone();
        bad_cs["chunk_size_bytes"] = json!(0);
        assert!(parse_goal_bundle_manifest(&bad_cs).is_err());
    }
}
