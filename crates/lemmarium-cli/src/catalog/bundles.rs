//! Epoch `StateSnapshot` / `StubBundle` chunk verification, streaming download, and lagging-tree
//! bridge verification (`SPEC-05 §4.3`).

use std::collections::BTreeMap;

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_node::rpc::codec::parse_block_header;
use lemmarium_node::rpc::strict_json::parse_u64_dec_str;
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::merkle::JmtTree;
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::snapshot::MAX_SNAPSHOT_CHUNK_BYTES;
use lemmarium_protocol::state_leaves::{
    GoalLeaf, PREFIX_GOAL, PREFIX_STUB, StubLeaf, key_hash32, key_str,
};
use lemmarium_protocol::types::Network;
use serde_json::{Value, json};

use crate::rpc_client::RpcClient;
use crate::verify_helpers::{
    effective_params_for_roster, params_for_network_and_roster, parse_finality_cert,
    parse_roster_map_from_leaves, verify_finality_cert_quorum, verify_finality_cert_structure,
};

use super::delta::{
    parse_leaf_changes, verify_and_extract_block_records,
    verify_tree1_completeness_and_compute_prunes, verify_tree2_completeness_and_compute_prunes,
};
use super::{ArchivedStubMap, MAX_BUNDLE_BRIDGE_GAP, MAX_BUNDLE_TOTAL_PAYLOAD_BYTES};

/// Validate bundle manifest size & chunk bounds BEFORE downloading ANY chunk (`P3C-07`).
pub(crate) fn validate_bundle_manifest_limits(
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
    chunk_hashes_len: usize,
) -> Result<(), String> {
    if chunk_size_bytes == 0 || chunk_size_bytes > MAX_SNAPSHOT_CHUNK_BYTES {
        return Err(format!(
            "bundle manifest chunk_size_bytes {chunk_size_bytes} outside 1..={MAX_SNAPSHOT_CHUNK_BYTES}"
        ));
    }
    if total_payload_bytes == 0 || total_payload_bytes > MAX_BUNDLE_TOTAL_PAYLOAD_BYTES {
        return Err(format!(
            "bundle manifest total_payload_bytes {total_payload_bytes} outside 1..={MAX_BUNDLE_TOTAL_PAYLOAD_BYTES}"
        ));
    }
    let expected_chunks = total_payload_bytes.div_ceil(chunk_size_bytes as u64);
    if expected_chunks != chunk_hashes_len as u64 {
        return Err(format!(
            "bundle manifest chunk_hashes len {chunk_hashes_len} != expected {expected_chunks}"
        ));
    }
    Ok(())
}

/// Compute exact expected byte length of bundle chunk `idx`.
pub(crate) fn expected_bundle_chunk_len(
    idx: usize,
    total_chunks: usize,
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
) -> Result<usize, String> {
    if total_chunks == 0 || idx >= total_chunks {
        return Err(format!("chunk index {idx} out of bounds ({total_chunks})"));
    }
    let cs = chunk_size_bytes as u64;
    let last_idx = total_chunks - 1;
    let expected_u64 = if idx < last_idx {
        cs
    } else {
        total_payload_bytes
            .checked_sub((idx as u64).saturating_mul(cs))
            .ok_or_else(|| format!("chunk {idx} offset underflow"))?
    };
    if expected_u64 == 0 || expected_u64 > cs {
        return Err(format!(
            "chunk {idx} expected length {expected_u64} outside 1..={cs}"
        ));
    }
    Ok(expected_u64 as usize)
}

/// Stream-verify a single downloaded bundle chunk's exact length and SHA-256 immediately upon receipt (`P3C-07`).
pub(crate) fn verify_single_bundle_chunk(
    chunk: &[u8],
    idx: usize,
    expected_len: usize,
    expected_hash: &Hash32,
) -> Result<(), String> {
    if chunk.len() != expected_len {
        return Err(format!(
            "bundle chunk {idx} size mismatch: expected {expected_len} B, got {} B",
            chunk.len()
        ));
    }
    let actual_hash = sha256(chunk);
    if &actual_hash != expected_hash {
        return Err(format!(
            "bundle chunk {idx} SHA-256 mismatch: expected {}, got {}",
            hex::encode(expected_hash),
            hex::encode(actual_hash)
        ));
    }
    Ok(())
}

pub(super) async fn download_and_verify_bundle_chunks(
    client: &RpcClient,
    kind: &str,
    height: u64,
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
    chunk_hashes: &[Hash32],
) -> Result<Vec<Vec<u8>>, String> {
    validate_bundle_manifest_limits(chunk_size_bytes, total_payload_bytes, chunk_hashes.len())?;
    let mut chunks = Vec::with_capacity(chunk_hashes.len());
    let mut received_total = 0u64;
    for (idx, exp_hash) in chunk_hashes.iter().enumerate() {
        let exp_len =
            expected_bundle_chunk_len(idx, chunk_hashes.len(), chunk_size_bytes, total_payload_bytes)?;
        let chunk = client
            .get_bundle_chunk(kind, height, idx, exp_len)
            .await?;
        verify_single_bundle_chunk(&chunk, idx, exp_len, exp_hash)?;
        received_total = received_total
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| "bundle total payload overflow".to_string())?;
        if received_total > total_payload_bytes {
            return Err(format!(
                "bundle '{kind}' received bytes {received_total} exceeds manifest total_payload_bytes {total_payload_bytes}"
            ));
        }
        chunks.push(chunk);
    }
    if received_total != total_payload_bytes {
        return Err(format!(
            "bundle '{kind}' received bytes {received_total} != manifest total_payload_bytes {total_payload_bytes}"
        ));
    }
    Ok(chunks)
}

/// Bridge ONLY the lagging tree (`Tree 1` when `stubs` lags, or `Tree 2` when `goals` lags)
/// from `from_h + 1 ..= target_h` with full contiguous `prev_block_hash` chain, `FinalityCert`
/// Q(W) quorum against anchored `Tree 0` roster, `stub_cid`/`statement_cid`, completeness,
/// archive-backed post-insert pruning/restore, `transitive_axioms`, and 256-bit JMT root
/// verification (`R2C-01`, `R2C-03`, `R2D-08`, `R3C-01`, `R3C-02`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn bridge_lagging_bundle_tree(
    client: &RpcClient,
    network: Network,
    genesis_hash: &Hash32,
    chain_context_hash: &Hash32,
    base_params_opt: Option<&ProtocolParams>,
    from_h: u64,
    from_hh: Hash32,
    from_seed: Hash32,
    from_roster_leaves: BTreeMap<Vec<u8>, Vec<u8>>,
    target_h: u64,
    target_hh: Hash32,
    bridge_tree1: bool,
    tree1_map: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    tree1_jmt: &mut JmtTree,
    stubs_map: &mut BTreeMap<String, String>,
    stub_axioms_map: &mut BTreeMap<String, Vec<String>>,
    archived_stubs_map: &mut ArchivedStubMap,
    tree2_map: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    tree2_jmt: &mut JmtTree,
    goals_map: &mut BTreeMap<String, String>,
    archived_goals_map: &mut BTreeMap<String, String>,
    bridged_headers: &mut Vec<(u64, Hash32, Value)>,
) -> Result<(), String> {
    if target_h <= from_h {
        return Ok(());
    }
    let gap = target_h - from_h;
    if gap > MAX_BUNDLE_BRIDGE_GAP {
        return Err(format!(
            "bundle height mismatch gap {gap} exceeds maximum bridge cap {MAX_BUNDLE_BRIDGE_GAP}"
        ));
    }
    if from_seed == [0u8; 32] {
        return Err(
            "SECURITY VIOLATION: cannot bridge bundle without anchored prev next_block_seed".into(),
        );
    }
    let mut cur_h = from_h;
    let mut cur_hh = from_hh;
    let mut cur_seed = from_seed;
    let mut cur_roster_leaves = from_roster_leaves;

    while cur_h < target_h {
        let remaining = (target_h - cur_h).min(32);
        let page = client
            .call(
                "lmr_getBlocks",
                json!({
                    "from_height": (cur_h + 1).to_string(),
                    "count": remaining,
                    "detail": "results"
                }),
            )
            .await?;
        let blocks = page
            .get("blocks")
            .and_then(Value::as_array)
            .ok_or("bridge lmr_getBlocks missing blocks array")?;
        if blocks.is_empty() {
            return Err(format!(
                "bridge lmr_getBlocks returned empty before reaching common target height {target_h} (stuck at {cur_h})"
            ));
        }

        for blk in blocks {
            if cur_h >= target_h {
                break;
            }
            let h = parse_u64_dec_str(blk.get("height").ok_or("missing height")?, "height")
                .map_err(|e| e.message)?;
            if h != cur_h + 1 {
                return Err(format!(
                    "SECURITY VIOLATION: non-contiguous bridge block height {h} (expected {})",
                    cur_h + 1
                ));
            }
            let hdr_json = blk.get("header").ok_or("missing header")?;
            let hdr = parse_block_header(hdr_json).map_err(|e| e.message)?;
            if hdr.block_height != h
                || &hdr.genesis_hash != genesis_hash
                || hdr.prev_block_hash != cur_hh
            {
                return Err(format!(
                    "SECURITY VIOLATION: broken hash chain while bridging bundles at Block #{h}"
                ));
            }
            let hh = hdr.header_hash();
            let fc = parse_finality_cert(
                blk.get("finality_cert")
                    .ok_or_else(|| format!("bridge Block #{h} missing finality_cert"))?,
            )?;
            verify_finality_cert_structure(&hdr, &fc)?;

            // R2C-01: Verify full cryptographic FinalityCert Q(W) quorum & Tree 0 roster root!
            let prev_roster = parse_roster_map_from_leaves(&cur_roster_leaves)?;
            let params = match base_params_opt {
                Some(bp) => effective_params_for_roster(network, bp, prev_roster.len()),
                None => params_for_network_and_roster(network, prev_roster.len()),
            };
            verify_finality_cert_quorum(
                network,
                chain_context_hash,
                &hdr,
                &fc,
                &prev_roster,
                &cur_seed,
                &params,
            )?;

            let deltas = blk.get("state_deltas").and_then(Value::as_object);
            let tree0_changes = match deltas
                .and_then(|d| d.get("tree0_roster_changes"))
                .and_then(Value::as_array)
            {
                Some(arr) => parse_leaf_changes(arr)?,
                None => Vec::new(),
            };
            for (k, v_opt) in &tree0_changes {
                match v_opt {
                    Some(v) => {
                        cur_roster_leaves.insert(k.clone(), v.clone());
                    }
                    None => {
                        cur_roster_leaves.remove(k);
                    }
                }
            }
            let mut r_jmt = JmtTree::new();
            for (k, v) in &cur_roster_leaves {
                r_jmt.insert_raw(k, v);
            }
            if r_jmt.root() != hdr.roster_merkle_root {
                return Err(format!(
                    "SECURITY VIOLATION: bridged Tree 0 roster JMT root mismatch at Block #{h}"
                ));
            }

            let recs = blk
                .get("executed_records")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            if bridge_tree1 {
                let changes = match deltas
                    .and_then(|d| d.get("tree1_stub_and_name_changes"))
                    .and_then(Value::as_array)
                {
                    Some(arr) => parse_leaf_changes(arr)?,
                    None => Vec::new(),
                };
                let prev_tree1_snapshot = tree1_map.clone();
                for (k, v_opt) in &changes {
                    match v_opt {
                        Some(v) => {
                            tree1_map.insert(k.clone(), v.clone());
                            tree1_jmt.insert_raw(k, v);
                        }
                        None => {
                            tree1_map.remove(k);
                            tree1_jmt.remove_raw(k);
                        }
                    }
                }
                if tree1_jmt.root() != hdr.stubs_merkle_root {
                    return Err(format!(
                        "SECURITY VIOLATION: bridged Tree 1 JMT root mismatch at Block #{h}"
                    ));
                }
                let lookup_cur = |tx_cid: &Hash32| -> Result<Option<StubLeaf>, String> {
                    match tree1_map.get(&key_hash32(PREFIX_STUB, tx_cid)) {
                        None => Ok(None),
                        Some(raw) => {
                            let cv = decode_strict_cbor(raw).map_err(|e| e.to_string())?;
                            Ok(Some(StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
                        }
                    }
                };
                let lookup_prev = |tx_cid: &Hash32| -> Result<Option<StubLeaf>, String> {
                    match prev_tree1_snapshot.get(&key_hash32(PREFIX_STUB, tx_cid)) {
                        None => Ok(None),
                        Some(raw) => {
                            let cv = decode_strict_cbor(raw).map_err(|e| e.to_string())?;
                            Ok(Some(StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
                        }
                    }
                };
                let extracted = verify_and_extract_block_records(
                    recs,
                    true,
                    false,
                    lookup_cur,
                    |_| Ok(None),
                    |_| Ok(None),
                )?;
                let t1_plan = verify_tree1_completeness_and_compute_prunes(
                    &changes,
                    &extracted.stubs,
                    lookup_cur,
                    lookup_prev,
                    |cid_hex| Ok(stubs_map.get(cid_hex).cloned()),
                    |cid_hex| Ok(archived_stubs_map.get(cid_hex).cloned()),
                )?;
                // INSERTs/restores first, then archive BEFORE DELETE (`R2C-03`, `R2D-08`, `R3C-02`)
                for rec in extracted.stubs {
                    stubs_map.insert(rec.tx_cid_hex.clone(), rec.stub_utf8);
                    stub_axioms_map.insert(rec.tx_cid_hex, rec.transitive_axioms);
                }
                for restored in t1_plan.restored_stubs {
                    stubs_map.insert(restored.tx_cid_hex.clone(), restored.stub_utf8);
                    if let Some(ax_json) = restored.transitive_axioms_json {
                        let axioms: Vec<String> = serde_json::from_str(&ax_json)
                            .map_err(|e| format!("corrupt archived transitive_axioms_json: {e}"))?;
                        stub_axioms_map.insert(restored.tx_cid_hex, axioms);
                    }
                }
                for cid_hex in &t1_plan.pruned_cids {
                    if let Some(stub_utf8) = stubs_map.remove(cid_hex) {
                        let axioms_json = stub_axioms_map
                            .remove(cid_hex)
                            .map(|ax| serde_json::to_string(&ax))
                            .transpose()
                            .map_err(|e| e.to_string())?;
                        archived_stubs_map.insert(cid_hex.clone(), (stub_utf8, axioms_json));
                    } else {
                        stub_axioms_map.remove(cid_hex);
                    }
                }
            } else {
                let changes = match deltas
                    .and_then(|d| d.get("tree2_goal_changes"))
                    .and_then(Value::as_array)
                {
                    Some(arr) => parse_leaf_changes(arr)?,
                    None => Vec::new(),
                };
                let prev_tree2_snapshot = tree2_map.clone();
                for (k, v_opt) in &changes {
                    match v_opt {
                        Some(v) => {
                            tree2_map.insert(k.clone(), v.clone());
                            tree2_jmt.insert_raw(k, v);
                        }
                        None => {
                            tree2_map.remove(k);
                            tree2_jmt.remove_raw(k);
                        }
                    }
                }
                if tree2_jmt.root() != hdr.goals_state_merkle_root {
                    return Err(format!(
                        "SECURITY VIOLATION: bridged Tree 2 JMT root mismatch at Block #{h}"
                    ));
                }
                let lookup_cur_goal = |gid: &str| -> Result<Option<GoalLeaf>, String> {
                    match tree2_map.get(&key_str(PREFIX_GOAL, gid)) {
                        None => Ok(None),
                        Some(raw) => {
                            let cv = decode_strict_cbor(raw).map_err(|e| e.to_string())?;
                            Ok(Some(GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
                        }
                    }
                };
                let lookup_prev_goal = |gid: &str| -> Result<Option<GoalLeaf>, String> {
                    match prev_tree2_snapshot.get(&key_str(PREFIX_GOAL, gid)) {
                        None => Ok(None),
                        Some(raw) => {
                            let cv = decode_strict_cbor(raw).map_err(|e| e.to_string())?;
                            Ok(Some(GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
                        }
                    }
                };
                let extracted = verify_and_extract_block_records(
                    recs,
                    false,
                    true,
                    |_| Ok(None),
                    lookup_cur_goal,
                    lookup_prev_goal,
                )?;
                let t2_plan = verify_tree2_completeness_and_compute_prunes(
                    &changes,
                    &extracted.open_goals,
                    |gid| Ok(goals_map.get(gid).cloned()),
                    |gid| Ok(archived_goals_map.get(gid).cloned()),
                )?;
                // INSERTs/restores first, then archive BEFORE DELETE (`R2C-03`, `R3C-02`)
                for (gid, stmt) in extracted.open_goals {
                    goals_map.insert(gid, stmt);
                }
                for (gid, stmt) in t2_plan.restored_goals {
                    goals_map.insert(gid, stmt);
                }
                for (gid, stmt) in extracted.archived_goals {
                    archived_goals_map.insert(gid, stmt);
                }
                for gid in &t2_plan.pruned_gids {
                    if let Some(stmt) = goals_map.remove(gid) {
                        archived_goals_map.insert(gid.clone(), stmt);
                    }
                }
            }

            bridged_headers.push((h, hh, hdr_json.clone()));
            cur_h = h;
            cur_hh = hh;
            cur_seed = hdr.next_block_seed;
        }
    }

    if cur_h != target_h || cur_hh != target_hh {
        return Err(format!(
            "SECURITY VIOLATION: bridged header at #{cur_h} ({}) did not link to target bundle header #{target_h} ({})",
            hex::encode(cur_hh),
            hex::encode(target_hh)
        ));
    }
    Ok(())
}
