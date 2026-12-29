//! `TxHeader`, `TxPayloadHead` (all 10 variants), `CommitteeOutcome*`, and `TxExecutionRecord` JSON codecs.

use std::collections::BTreeMap;

use lemmarium_crypto::{AuthSig, Hash32};
use lemmarium_protocol::types::{
    CommitteeAttestation, CommitteeOutcome, CommitteeOutcomeCert, ContentBlobRef, ExportedDecl,
    GoalCloseSpec, MAX_BLOB_RAW_BYTES, NodeRegisterSpec, SubgoalHeadSpec, TxExecutionRecord,
    TxHeader, TxPayloadHead,
};
use serde_json::{Value, json};

use crate::archive::decode_wire_zstd;
use crate::rpc::error::RpcError;
use crate::rpc::strict_json::{
    deny_unknown_keys, parse_hash32_hex, parse_u8_int, parse_u16_int, parse_u32_int,
    parse_u64_dec_str, req_bool, req_field, req_str,
};

use super::{
    auth_pubkey_to_json, auth_sig_to_json, deps_lock_to_json, hex32, network_to_str,
    parse_auth_pubkey, parse_auth_sig, parse_network, parse_seed_pubkey, parse_seed_reveal,
    seed_pubkey_to_json, seed_reveal_to_json, u64_str,
};

// ---------------------------------------------------------------------------
// TxHeader & TxPayloadHead (all 10 variants, internally tagged)
// ---------------------------------------------------------------------------

pub fn content_blob_ref_to_json(b: &ContentBlobRef) -> Value {
    json!({
        "role": b.role,
        "cid": hex32(&b.cid),
        "raw_bytes": b.raw_bytes,
        "chunk_root": hex32(&b.chunk_root),
    })
}

pub fn parse_content_blob_ref(val: &Value) -> Result<ContentBlobRef, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("ContentBlobRef must be an object"))?;
    deny_unknown_keys(obj, &["role", "cid", "raw_bytes", "chunk_root"])?;
    let role = parse_u8_int(req_field(obj, "role")?, "role")?;
    if !(1..=6).contains(&role) {
        return Err(RpcError::invalid_params("ContentBlobRef role must be 1..=6"));
    }
    let raw_bytes = parse_u32_int(req_field(obj, "raw_bytes")?, "raw_bytes")?;
    if raw_bytes == 0 {
        return Err(RpcError::invalid_params("ContentBlobRef raw_bytes must be >= 1"));
    }
    if raw_bytes > MAX_BLOB_RAW_BYTES {
        return Err(RpcError::payload_too_large(format!(
            "ContentBlobRef raw_bytes {raw_bytes} exceeds {MAX_BLOB_RAW_BYTES} B cap"
        )));
    }
    Ok(ContentBlobRef {
        role,
        cid: parse_hash32_hex(req_field(obj, "cid")?, "cid")?,
        raw_bytes,
        chunk_root: parse_hash32_hex(req_field(obj, "chunk_root")?, "chunk_root")?,
    })
}

fn parse_deps_lock(val: &Value) -> Result<BTreeMap<String, Hash32>, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("deps_lock must be an object"))?;
    if obj.len() > 128 {
        return Err(RpcError::invalid_params("deps_lock exceeds 128 entries"));
    }
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        map.insert(k.clone(), parse_hash32_hex(v, k)?);
    }
    Ok(map)
}

fn parse_string_array(val: &Value, field: &str, max_len: usize) -> Result<Vec<String>, RpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| RpcError::invalid_params(format!("'{field}' must be an array")))?;
    if arr.len() > max_len {
        return Err(RpcError::invalid_params(format!(
            "'{field}' exceeds maximum length {max_len}"
        )));
    }
    arr.iter()
        .map(|v| {
            v.as_str()
                .map(ToString::to_string)
                .ok_or_else(|| RpcError::invalid_params(format!("'{field}' entries must be strings")))
        })
        .collect()
}

fn parse_u32_array(val: &Value, field: &str, max_len: usize) -> Result<Vec<u32>, RpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| RpcError::invalid_params(format!("'{field}' must be an array")))?;
    if arr.len() > max_len {
        return Err(RpcError::invalid_params(format!(
            "'{field}' exceeds maximum length {max_len}"
        )));
    }
    arr.iter().map(|v| parse_u32_int(v, field)).collect()
}

fn parse_content_manifest(val: &Value) -> Result<Vec<ContentBlobRef>, RpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| RpcError::invalid_params("content_manifest must be an array"))?;
    if arr.len() > 33 {
        return Err(RpcError::invalid_params(
            "content_manifest exceeds maximum 33 entries",
        ));
    }
    arr.iter().map(parse_content_blob_ref).collect()
}

pub fn tx_payload_head_to_json(p: &TxPayloadHead) -> Value {
    match p {
        TxPayloadHead::ProofSubmit {
            module_name,
            foundation,
            compute_units,
            priority_tip_lemma,
            deps_lock,
            tags,
            goal_close,
            content_manifest,
        } => json!({
            "type": "proof_submit",
            "module_name": module_name,
            "foundation": foundation,
            "compute_units": compute_units,
            "priority_tip_lemma": u64_str(*priority_tip_lemma),
            "deps_lock": deps_lock_to_json(deps_lock),
            "tags": tags,
            "goal_close": goal_close.as_ref().map(|gc| json!({
                "goal_id": gc.goal_id,
                "reopen_epoch": gc.reopen_epoch,
                "target_decl": gc.target_decl,
                "commit_salt_opt": gc.commit_salt_opt.as_ref().map(hex32),
            })),
            "content_manifest": content_manifest.iter().map(content_blob_ref_to_json).collect::<Vec<_>>(),
        }),
        TxPayloadHead::ProofChallenge {
            challenge_kind,
            target_tx_cid,
            foundation,
            max_bond_lemma,
            max_fee_lemma,
            content_manifest,
        } => json!({
            "type": "proof_challenge",
            "challenge_kind": challenge_kind,
            "target_tx_cid": hex32(target_tx_cid),
            "foundation": foundation,
            "max_bond_lemma": u64_str(*max_bond_lemma),
            "max_fee_lemma": u64_str(*max_fee_lemma),
            "content_manifest": content_manifest.iter().map(content_blob_ref_to_json).collect::<Vec<_>>(),
        }),
        TxPayloadHead::ProofPatch {
            target_tx_cid,
            foundation,
            compute_units,
            priority_tip_lemma,
            deps_lock,
            content_manifest,
        } => json!({
            "type": "proof_patch",
            "target_tx_cid": hex32(target_tx_cid),
            "foundation": foundation,
            "compute_units": compute_units,
            "priority_tip_lemma": u64_str(*priority_tip_lemma),
            "deps_lock": deps_lock_to_json(deps_lock),
            "content_manifest": content_manifest.iter().map(content_blob_ref_to_json).collect::<Vec<_>>(),
        }),
        TxPayloadHead::QedTransfer {
            to_wallet,
            amount_lemma,
            max_fee_lemma,
            memo_opt,
        } => json!({
            "type": "qed_transfer",
            "to_wallet": hex32(to_wallet),
            "amount_lemma": u64_str(*amount_lemma),
            "max_fee_lemma": u64_str(*max_fee_lemma),
            "memo_opt": memo_opt.map(u64_str),
        }),
        TxPayloadHead::NodeBond {
            node_id,
            amount_lemma,
            max_fee_lemma,
            register_opt,
        } => json!({
            "type": "node_bond",
            "node_id": hex32(node_id),
            "amount_lemma": u64_str(*amount_lemma),
            "max_fee_lemma": u64_str(*max_fee_lemma),
            "register_opt": register_opt.as_ref().map(|r| json!({
                "auth_pubkey": auth_pubkey_to_json(&r.auth_pubkey),
                "seed_pubkey": seed_pubkey_to_json(&r.seed_pubkey),
                "seed_pop_sig": seed_reveal_to_json(&r.seed_pop_sig),
                "reward_wallet": hex32(&r.reward_wallet),
                "is_archive": r.is_archive,
                "kernel_stack": r.kernel_stack,
                "supported_foundations_sorted": r.supported_foundations_sorted,
                "supported_features_sorted": r.supported_features_sorted,
                "node_sig": auth_sig_to_json(&r.node_sig),
            })),
        }),
        TxPayloadHead::GoalCreate {
            goal_id,
            title,
            foundation,
            deps_lock,
            compute_units,
            priority_tip_lemma,
            initial_escrow_lemma,
            content_manifest,
        } => json!({
            "type": "goal_create",
            "goal_id": goal_id,
            "title": title,
            "foundation": foundation,
            "deps_lock": deps_lock_to_json(deps_lock),
            "compute_units": compute_units,
            "priority_tip_lemma": u64_str(*priority_tip_lemma),
            "initial_escrow_lemma": u64_str(*initial_escrow_lemma),
            "content_manifest": content_manifest.iter().map(content_blob_ref_to_json).collect::<Vec<_>>(),
        }),
        TxPayloadHead::GoalSponsor {
            goal_id,
            amount_lemma,
            max_fee_lemma,
        } => json!({
            "type": "goal_sponsor",
            "goal_id": goal_id,
            "amount_lemma": u64_str(*amount_lemma),
            "max_fee_lemma": u64_str(*max_fee_lemma),
        }),
        TxPayloadHead::GoalDecompose {
            parent_goal_id,
            foundation,
            bridge_weight_bps,
            subgoals,
            sincerity_deposit_lemma,
            compute_units,
            priority_tip_lemma,
            deps_lock,
            content_manifest,
        } => json!({
            "type": "goal_decompose",
            "parent_goal_id": parent_goal_id,
            "foundation": foundation,
            "bridge_weight_bps": bridge_weight_bps,
            "subgoals": subgoals.iter().map(|s| json!({
                "goal_id": s.goal_id,
                "weight_bps": s.weight_bps,
            })).collect::<Vec<_>>(),
            "sincerity_deposit_lemma": u64_str(*sincerity_deposit_lemma),
            "compute_units": compute_units,
            "priority_tip_lemma": u64_str(*priority_tip_lemma),
            "deps_lock": deps_lock_to_json(deps_lock),
            "content_manifest": content_manifest.iter().map(content_blob_ref_to_json).collect::<Vec<_>>(),
        }),
        TxPayloadHead::GoalCommit {
            goal_id,
            reopen_epoch,
            commit_hash,
            window_blocks,
            max_deposit_lemma,
            max_fee_lemma,
        } => json!({
            "type": "goal_commit",
            "goal_id": goal_id,
            "reopen_epoch": reopen_epoch,
            "commit_hash": hex32(commit_hash),
            "window_blocks": u64_str(*window_blocks),
            "max_deposit_lemma": u64_str(*max_deposit_lemma),
            "max_fee_lemma": u64_str(*max_fee_lemma),
        }),
        TxPayloadHead::DevnetAirdrop { recipient } => json!({
            "type": "devnet_airdrop",
            "recipient": hex32(recipient),
        }),
    }
}

pub fn parse_tx_payload_head(val: &Value) -> Result<TxPayloadHead, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("payload_head must be a JSON object"))?;
    let ty = req_str(obj, "type")?;
    match ty {
        "proof_submit" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "module_name",
                    "foundation",
                    "compute_units",
                    "priority_tip_lemma",
                    "deps_lock",
                    "tags",
                    "goal_close",
                    "content_manifest",
                ],
            )?;
            let goal_close = match req_field(obj, "goal_close")? {
                Value::Null => None,
                v => {
                    let g = v
                        .as_object()
                        .ok_or_else(|| RpcError::invalid_params("goal_close must be object|null"))?;
                    deny_unknown_keys(
                        g,
                        &["goal_id", "reopen_epoch", "target_decl", "commit_salt_opt"],
                    )?;
                    let commit_salt_opt = match req_field(g, "commit_salt_opt")? {
                        Value::Null => None,
                        sv => Some(parse_hash32_hex(sv, "commit_salt_opt")?),
                    };
                    Some(GoalCloseSpec {
                        goal_id: req_str(g, "goal_id")?.to_string(),
                        reopen_epoch: parse_u32_int(req_field(g, "reopen_epoch")?, "reopen_epoch")?,
                        target_decl: req_str(g, "target_decl")?.to_string(),
                        commit_salt_opt,
                    })
                }
            };
            Ok(TxPayloadHead::ProofSubmit {
                module_name: req_str(obj, "module_name")?.to_string(),
                foundation: req_str(obj, "foundation")?.to_string(),
                compute_units: parse_u16_int(req_field(obj, "compute_units")?, "compute_units")?,
                priority_tip_lemma: parse_u64_dec_str(
                    req_field(obj, "priority_tip_lemma")?,
                    "priority_tip_lemma",
                )?,
                deps_lock: parse_deps_lock(req_field(obj, "deps_lock")?)?,
                tags: parse_string_array(req_field(obj, "tags")?, "tags", 8)?,
                goal_close,
                content_manifest: parse_content_manifest(req_field(obj, "content_manifest")?)?,
            })
        }
        "proof_challenge" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "challenge_kind",
                    "target_tx_cid",
                    "foundation",
                    "max_bond_lemma",
                    "max_fee_lemma",
                    "content_manifest",
                ],
            )?;
            Ok(TxPayloadHead::ProofChallenge {
                challenge_kind: parse_u8_int(req_field(obj, "challenge_kind")?, "challenge_kind")?,
                target_tx_cid: parse_hash32_hex(req_field(obj, "target_tx_cid")?, "target_tx_cid")?,
                foundation: req_str(obj, "foundation")?.to_string(),
                max_bond_lemma: parse_u64_dec_str(
                    req_field(obj, "max_bond_lemma")?,
                    "max_bond_lemma",
                )?,
                max_fee_lemma: parse_u64_dec_str(
                    req_field(obj, "max_fee_lemma")?,
                    "max_fee_lemma",
                )?,
                content_manifest: parse_content_manifest(req_field(obj, "content_manifest")?)?,
            })
        }
        "proof_patch" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "target_tx_cid",
                    "foundation",
                    "compute_units",
                    "priority_tip_lemma",
                    "deps_lock",
                    "content_manifest",
                ],
            )?;
            Ok(TxPayloadHead::ProofPatch {
                target_tx_cid: parse_hash32_hex(req_field(obj, "target_tx_cid")?, "target_tx_cid")?,
                foundation: req_str(obj, "foundation")?.to_string(),
                compute_units: parse_u16_int(req_field(obj, "compute_units")?, "compute_units")?,
                priority_tip_lemma: parse_u64_dec_str(
                    req_field(obj, "priority_tip_lemma")?,
                    "priority_tip_lemma",
                )?,
                deps_lock: parse_deps_lock(req_field(obj, "deps_lock")?)?,
                content_manifest: parse_content_manifest(req_field(obj, "content_manifest")?)?,
            })
        }
        "qed_transfer" => {
            deny_unknown_keys(
                obj,
                &["type", "to_wallet", "amount_lemma", "max_fee_lemma", "memo_opt"],
            )?;
            let memo_opt = match req_field(obj, "memo_opt")? {
                Value::Null => None,
                v => Some(parse_u64_dec_str(v, "memo_opt")?),
            };
            Ok(TxPayloadHead::QedTransfer {
                to_wallet: parse_hash32_hex(req_field(obj, "to_wallet")?, "to_wallet")?,
                amount_lemma: parse_u64_dec_str(req_field(obj, "amount_lemma")?, "amount_lemma")?,
                max_fee_lemma: parse_u64_dec_str(
                    req_field(obj, "max_fee_lemma")?,
                    "max_fee_lemma",
                )?,
                memo_opt,
            })
        }
        "node_bond" => {
            deny_unknown_keys(
                obj,
                &["type", "node_id", "amount_lemma", "max_fee_lemma", "register_opt"],
            )?;
            let register_opt = match req_field(obj, "register_opt")? {
                Value::Null => None,
                v => {
                    let r = v.as_object().ok_or_else(|| {
                        RpcError::invalid_params("register_opt must be object|null")
                    })?;
                    deny_unknown_keys(
                        r,
                        &[
                            "auth_pubkey",
                            "seed_pubkey",
                            "seed_pop_sig",
                            "reward_wallet",
                            "is_archive",
                            "kernel_stack",
                            "supported_foundations_sorted",
                            "supported_features_sorted",
                            "node_sig",
                        ],
                    )?;
                    Some(NodeRegisterSpec {
                        auth_pubkey: parse_auth_pubkey(req_field(r, "auth_pubkey")?, "auth_pubkey")?,
                        seed_pubkey: parse_seed_pubkey(req_field(r, "seed_pubkey")?, "seed_pubkey")?,
                        seed_pop_sig: parse_seed_reveal(
                            req_field(r, "seed_pop_sig")?,
                            "seed_pop_sig",
                        )?,
                        reward_wallet: parse_hash32_hex(
                            req_field(r, "reward_wallet")?,
                            "reward_wallet",
                        )?,
                        is_archive: req_bool(r, "is_archive")?,
                        kernel_stack: req_str(r, "kernel_stack")?.to_string(),
                        supported_foundations_sorted: parse_string_array(
                            req_field(r, "supported_foundations_sorted")?,
                            "supported_foundations_sorted",
                            4,
                        )?,
                        supported_features_sorted: parse_u32_array(
                            req_field(r, "supported_features_sorted")?,
                            "supported_features_sorted",
                            32,
                        )?,
                        node_sig: parse_auth_sig(req_field(r, "node_sig")?, "node_sig")?,
                    })
                }
            };
            Ok(TxPayloadHead::NodeBond {
                node_id: parse_hash32_hex(req_field(obj, "node_id")?, "node_id")?,
                amount_lemma: parse_u64_dec_str(req_field(obj, "amount_lemma")?, "amount_lemma")?,
                max_fee_lemma: parse_u64_dec_str(
                    req_field(obj, "max_fee_lemma")?,
                    "max_fee_lemma",
                )?,
                register_opt,
            })
        }
        "goal_create" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "goal_id",
                    "title",
                    "foundation",
                    "deps_lock",
                    "compute_units",
                    "priority_tip_lemma",
                    "initial_escrow_lemma",
                    "content_manifest",
                ],
            )?;
            Ok(TxPayloadHead::GoalCreate {
                goal_id: req_str(obj, "goal_id")?.to_string(),
                title: req_str(obj, "title")?.to_string(),
                foundation: req_str(obj, "foundation")?.to_string(),
                deps_lock: parse_deps_lock(req_field(obj, "deps_lock")?)?,
                compute_units: parse_u16_int(req_field(obj, "compute_units")?, "compute_units")?,
                priority_tip_lemma: parse_u64_dec_str(
                    req_field(obj, "priority_tip_lemma")?,
                    "priority_tip_lemma",
                )?,
                initial_escrow_lemma: parse_u64_dec_str(
                    req_field(obj, "initial_escrow_lemma")?,
                    "initial_escrow_lemma",
                )?,
                content_manifest: parse_content_manifest(req_field(obj, "content_manifest")?)?,
            })
        }
        "goal_sponsor" => {
            deny_unknown_keys(obj, &["type", "goal_id", "amount_lemma", "max_fee_lemma"])?;
            Ok(TxPayloadHead::GoalSponsor {
                goal_id: req_str(obj, "goal_id")?.to_string(),
                amount_lemma: parse_u64_dec_str(req_field(obj, "amount_lemma")?, "amount_lemma")?,
                max_fee_lemma: parse_u64_dec_str(
                    req_field(obj, "max_fee_lemma")?,
                    "max_fee_lemma",
                )?,
            })
        }
        "goal_decompose" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "parent_goal_id",
                    "foundation",
                    "bridge_weight_bps",
                    "subgoals",
                    "sincerity_deposit_lemma",
                    "compute_units",
                    "priority_tip_lemma",
                    "deps_lock",
                    "content_manifest",
                ],
            )?;
            let subs_arr = req_field(obj, "subgoals")?
                .as_array()
                .ok_or_else(|| RpcError::invalid_params("subgoals must be an array"))?;
            if subs_arr.len() > 32 {
                return Err(RpcError::invalid_params(
                    "subgoals exceeds maximum 32 entries",
                ));
            }
            let mut subgoals = Vec::with_capacity(subs_arr.len());
            for s in subs_arr {
                let so = s
                    .as_object()
                    .ok_or_else(|| RpcError::invalid_params("subgoal entry must be an object"))?;
                deny_unknown_keys(so, &["goal_id", "weight_bps"])?;
                let weight_bps = parse_u16_int(req_field(so, "weight_bps")?, "weight_bps")?;
                if weight_bps > 10_000 {
                    return Err(RpcError::invalid_params("subgoal weight_bps > 10_000"));
                }
                subgoals.push(SubgoalHeadSpec {
                    goal_id: req_str(so, "goal_id")?.to_string(),
                    weight_bps,
                });
            }
            Ok(TxPayloadHead::GoalDecompose {
                parent_goal_id: req_str(obj, "parent_goal_id")?.to_string(),
                foundation: req_str(obj, "foundation")?.to_string(),
                bridge_weight_bps: parse_u16_int(
                    req_field(obj, "bridge_weight_bps")?,
                    "bridge_weight_bps",
                )?,
                subgoals,
                sincerity_deposit_lemma: parse_u64_dec_str(
                    req_field(obj, "sincerity_deposit_lemma")?,
                    "sincerity_deposit_lemma",
                )?,
                compute_units: parse_u16_int(req_field(obj, "compute_units")?, "compute_units")?,
                priority_tip_lemma: parse_u64_dec_str(
                    req_field(obj, "priority_tip_lemma")?,
                    "priority_tip_lemma",
                )?,
                deps_lock: parse_deps_lock(req_field(obj, "deps_lock")?)?,
                content_manifest: parse_content_manifest(req_field(obj, "content_manifest")?)?,
            })
        }
        "goal_commit" => {
            deny_unknown_keys(
                obj,
                &[
                    "type",
                    "goal_id",
                    "reopen_epoch",
                    "commit_hash",
                    "window_blocks",
                    "max_deposit_lemma",
                    "max_fee_lemma",
                ],
            )?;
            Ok(TxPayloadHead::GoalCommit {
                goal_id: req_str(obj, "goal_id")?.to_string(),
                reopen_epoch: parse_u32_int(req_field(obj, "reopen_epoch")?, "reopen_epoch")?,
                commit_hash: parse_hash32_hex(req_field(obj, "commit_hash")?, "commit_hash")?,
                window_blocks: parse_u64_dec_str(
                    req_field(obj, "window_blocks")?,
                    "window_blocks",
                )?,
                max_deposit_lemma: parse_u64_dec_str(
                    req_field(obj, "max_deposit_lemma")?,
                    "max_deposit_lemma",
                )?,
                max_fee_lemma: parse_u64_dec_str(
                    req_field(obj, "max_fee_lemma")?,
                    "max_fee_lemma",
                )?,
            })
        }
        "devnet_airdrop" => {
            deny_unknown_keys(obj, &["type", "recipient"])?;
            Ok(TxPayloadHead::DevnetAirdrop {
                recipient: parse_hash32_hex(req_field(obj, "recipient")?, "recipient")?,
            })
        }
        other => Err(RpcError::invalid_params(format!(
            "unknown TxPayloadHead type '{other}'"
        ))),
    }
}

pub fn tx_header_to_json(h: &TxHeader) -> Value {
    json!({
        "version": h.version,
        "network": network_to_str(h.network),
        "chain_context_hash": hex32(&h.chain_context_hash),
        "sender": hex32(&h.sender),
        "sender_pubkey_opt": h.sender_pubkey_opt.as_ref().map(auth_pubkey_to_json),
        "seq_num": u64_str(h.seq_num),
        "block_ref": u64_str(h.block_ref),
        "payload_head": tx_payload_head_to_json(&h.payload_head),
        "sig": auth_sig_to_json(&h.sig),
    })
}

pub fn parse_tx_header(val: &Value, allow_null_sig: bool) -> Result<TxHeader, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("header must be a JSON object"))?;
    deny_unknown_keys(
        obj,
        &[
            "version",
            "network",
            "chain_context_hash",
            "sender",
            "sender_pubkey_opt",
            "seq_num",
            "block_ref",
            "payload_head",
            "sig",
        ],
    )?;
    let version = parse_u8_int(req_field(obj, "version")?, "version")?;
    let network = parse_network(req_field(obj, "network")?, "network")?;
    let chain_context_hash =
        parse_hash32_hex(req_field(obj, "chain_context_hash")?, "chain_context_hash")?;
    let sender = parse_hash32_hex(req_field(obj, "sender")?, "sender")?;
    let sender_pubkey_opt = match req_field(obj, "sender_pubkey_opt")? {
        Value::Null => None,
        v => Some(parse_auth_pubkey(v, "sender_pubkey_opt")?),
    };
    let seq_num = parse_u64_dec_str(req_field(obj, "seq_num")?, "seq_num")?;
    let block_ref = parse_u64_dec_str(req_field(obj, "block_ref")?, "block_ref")?;
    let payload_head = parse_tx_payload_head(req_field(obj, "payload_head")?)?;
    let sig = match obj.get("sig") {
        Some(Value::Null) | None if allow_null_sig => AuthSig {
            alg_id: lemmarium_crypto::SIG_ALG_ED25519,
            sig_bytes: vec![0u8; lemmarium_crypto::ED25519_SIG_LEN],
        },
        Some(v) => parse_auth_sig(v, "sig")?,
        None => return Err(RpcError::invalid_params("missing required field 'sig'")),
    };
    Ok(TxHeader {
        version,
        network,
        chain_context_hash,
        sender,
        sender_pubkey_opt,
        seq_num,
        block_ref,
        payload_head,
        sig,
    })
}

// ---------------------------------------------------------------------------
// CommitteeOutcome, CommitteeOutcomeCert & TxExecutionRecord
// ---------------------------------------------------------------------------

pub fn exported_decl_to_json(d: &ExportedDecl) -> Value {
    json!({
        "name": d.name,
        "kind": d.kind,
        "type_hash": hex32(&d.type_hash),
    })
}

pub fn committee_outcome_to_json(o: &CommitteeOutcome) -> Value {
    json!({
        "tx_cid": hex32(&o.tx_cid),
        "block_ref": u64_str(o.block_ref),
        "verdict_kind": o.verdict_kind,
        "reject_kind": o.reject_kind,
        "verdict_hash": hex32(&o.verdict_hash),
        "stub_cid": o.stub_cid.as_ref().map(hex32),
        "goal_match": o.goal_match,
        "matched_decl": o.matched_decl,
        "used_dep_cids": o.used_dep_cids.iter().map(hex32).collect::<Vec<_>>(),
        "transitive_axioms": o.transitive_axioms,
        "exported_decls": o.exported_decls.iter().map(exported_decl_to_json).collect::<Vec<_>>(),
    })
}

pub fn committee_attestation_to_json(a: &CommitteeAttestation) -> Value {
    json!({
        "checker_node_id": hex32(&a.checker_node_id),
        "nonce": hex32(&a.nonce),
        "heartbeats_raw": u64_str(a.heartbeats_raw),
        "sig": auth_sig_to_json(&a.sig),
    })
}

pub fn committee_outcome_cert_to_json(c: &CommitteeOutcomeCert) -> Value {
    json!({
        "attempt": c.attempt,
        "outcome": committee_outcome_to_json(&c.outcome),
        "attestations": c.attestations.iter().map(committee_attestation_to_json).collect::<Vec<_>>(),
    })
}

pub fn tx_execution_record_to_json(r: &TxExecutionRecord) -> Value {
    let stub_lean_utf8_opt = r
        .stub_lean_zstd
        .as_deref()
        .and_then(|z| decode_wire_zstd(z, 65_536).ok())
        .and_then(|b| String::from_utf8(b).ok());
    let goal_statements_utf8: Vec<String> = r
        .goal_statements_zstd
        .iter()
        .filter_map(|z| decode_wire_zstd(z, 131_072).ok())
        .filter_map(|b| String::from_utf8(b).ok())
        .collect();
    json!({
        "tx_cid": hex32(&r.tx_header.tx_cid()),
        "tx_header": tx_header_to_json(&r.tx_header),
        "outcome_cert": committee_outcome_cert_to_json(&r.outcome_cert),
        "stub_lean_utf8_opt": stub_lean_utf8_opt,
        "goal_statements_utf8": goal_statements_utf8,
    })
}
