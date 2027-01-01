//! Transaction header, role-tiered manifest shape, signature, 64-slot sequence window,
//! N07 conflict, balance reservation, and `W(w)` admission validation (`SPEC-05 §3.2`).

use lemmarium_crypto::{AuthPubKey, Hash32, verify_auth_sig};
use lemmarium_protocol::bundles::wallet_concurrency_window;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::consensus::{consume_window64, resolve_wallet_pubkey};
use lemmarium_protocol::executor::{BlockHistoryView, verify_ledger_tx_header_for_pool};
use lemmarium_protocol::params::MIN_BASE_RATE_LEMMA;
use lemmarium_protocol::state_leaves::{PREFIX_WALLET, WalletLeaf, key_hash32};
use lemmarium_protocol::state_view::{BlockError, StateTreeId, StateView};
use lemmarium_protocol::types::{Lemma, Network, TxEnvelope, TxHeader, TxPayloadHead};

use crate::p2p::node::NodeCore;

use super::super::RpcTxError;
use super::blob_and_compile::{validate_blobs_zstd_and_escapes, validate_compile_tx_preconditions};
use super::fee_estimate::{
    estimate_tx_fee, validate_unsigned_ledger_draft_preconditions, wallet_reserved_fees,
};

fn map_pool_block_error(err: BlockError) -> RpcTxError {
    match err {
        BlockError::ProductionDevnetAirdropForbidden => {
            RpcTxError::ForbiddenNamespace(err.to_string())
        }
        BlockError::ProtocolRule(msg)
            if msg.contains("already")
                || msg.contains("duplicate")
                || msg.contains("not open")
                || msg.contains("closed")
                || msg.contains("revoked")
                || msg.contains("active dispute")
                || msg.contains("not active")
                || msg.contains("full") =>
        {
            RpcTxError::StateConflict(msg.to_string())
        }
        other => RpcTxError::BadTxOrSource {
            message: other.to_string(),
            stderr_preview: None,
        },
    }
}

/// Exact `(tx_kind -> blob count, per-index role)` enforcement (`P3C-02`):
/// prevents smuggling `role = 5` into compile txs to bypass canonicalization & static escape scans!
fn validate_manifest_shape_and_roles(
    header: &TxHeader,
    blobs_zstd: &[Vec<u8>],
) -> Result<(), RpcTxError> {
    let manifest = header.payload_head.content_manifest();
    if manifest.len() != blobs_zstd.len() {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "blob count {} does not match content_manifest len {}",
                blobs_zstd.len(),
                manifest.len()
            ),
            stderr_preview: None,
        });
    }

    match &header.payload_head {
        TxPayloadHead::ProofSubmit { .. } => {
            if manifest.len() != 1 || manifest[0].role != 1 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x01 ProofSubmit requires exactly 1 blob with role=1".into(),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::ProofPatch { .. } => {
            if manifest.len() != 1 || manifest[0].role != 6 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x03 ProofPatch requires exactly 1 blob with role=6".into(),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::GoalCreate { .. } => {
            if manifest.len() != 1 || manifest[0].role != 2 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x20 GoalCreate requires exactly 1 blob with role=2".into(),
                    stderr_preview: None,
                });
            }
        }
        TxPayloadHead::GoalDecompose { subgoals, .. } => {
            if !(2..=32).contains(&subgoals.len()) {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x22 GoalDecompose requires 2..=32 subgoals".into(),
                    stderr_preview: None,
                });
            }
            if manifest.len() != 1 + subgoals.len() {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!(
                        "0x22 GoalDecompose requires {} blobs (1 bridge + {} subgoals), got {}",
                        1 + subgoals.len(),
                        subgoals.len(),
                        manifest.len()
                    ),
                    stderr_preview: None,
                });
            }
            if manifest[0].role != 3 {
                return Err(RpcTxError::BadTxOrSource {
                    message: "0x22 GoalDecompose blob[0] must have role=3".into(),
                    stderr_preview: None,
                });
            }
            for (idx, b) in manifest[1..].iter().enumerate() {
                if b.role != 4 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: format!(
                            "0x22 GoalDecompose blob[{}] must have role=4",
                            idx + 1
                        ),
                        stderr_preview: None,
                    });
                }
            }
        }
        TxPayloadHead::ProofChallenge { challenge_kind, .. } => match *challenge_kind {
            1 | 2 => {
                if !manifest.is_empty() {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x02 challenge_kind 1/2 must have 0 evidence blobs".into(),
                        stderr_preview: None,
                    });
                }
            }
            3 | 4 => {
                if manifest.len() != 1 || manifest[0].role != 5 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x02 challenge_kind 3/4 requires exactly 1 blob with role=5"
                            .into(),
                        stderr_preview: None,
                    });
                }
            }
            5 => {
                if manifest.is_empty() || manifest.len() > 33 {
                    return Err(RpcTxError::BadTxOrSource {
                        message: "0x02 challenge_kind 5 requires 1..=33 blobs with role=5".into(),
                        stderr_preview: None,
                    });
                }
                for (idx, b) in manifest.iter().enumerate() {
                    if b.role != 5 {
                        return Err(RpcTxError::BadTxOrSource {
                            message: format!(
                                "0x02 challenge_kind 5 blob[{idx}] must have role=5"
                            ),
                            stderr_preview: None,
                        });
                    }
                }
            }
            other => {
                return Err(RpcTxError::BadTxOrSource {
                    message: format!("invalid 0x02 challenge_kind {other}"),
                    stderr_preview: None,
                });
            }
        },
        _ => {
            if !manifest.is_empty() || !blobs_zstd.is_empty() {
                return Err(RpcTxError::BadTxOrSource {
                    message: "direct ledger transaction must not carry content blobs".into(),
                    stderr_preview: None,
                });
            }
        }
    }
    Ok(())
}

/// Pre-computed stateless header/envelope sizes and `tx_cid` produced off-lock (`C1`).
#[derive(Clone, Copy, Debug)]
pub(super) struct PrevalidatedRpcTx {
    pub(super) tx_cid: Hash32,
    pub(super) hdr_bytes: usize,
    pub(super) env_bytes: usize,
}

/// Phase 0 pure CPU/RAM transaction validation executed strictly OUTSIDE `node.core.lock()` (`C1`):
/// checks network/version/0xF0 rules, canonical CBOR header/envelope sizing, role-tiered manifest
/// shape, Zstd decompression, SHA-256/`chunk_root`, Lean canonicalization, and static escape scans.
pub(super) fn prevalidate_rpc_tx_stateless(
    expected_network: Network,
    header: &TxHeader,
    blobs_zstd: &[Vec<u8>],
) -> Result<PrevalidatedRpcTx, RpcTxError> {
    if matches!(header.payload_head, TxPayloadHead::DevnetAirdrop { .. })
        && expected_network.is_production()
    {
        return Err(RpcTxError::ForbiddenNamespace(
            "0xF0 DEVNET_AIRDROP is forbidden on Mainnet/Testnet".into(),
        ));
    }
    if header.version != 1 {
        return Err(RpcTxError::BadTxOrSource {
            message: "TxHeader version must be 1".into(),
            stderr_preview: None,
        });
    }
    if header.network != expected_network {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "TxHeader network {:?} does not match node network {:?}",
                header.network, expected_network
            ),
            stderr_preview: None,
        });
    }

    let tx_cid = header.tx_cid();
    let hdr_bytes = header.encode_canonical().len();
    let env_bytes = TxEnvelope {
        header: header.clone(),
        blobs: blobs_zstd.to_vec(),
    }
    .encode_canonical()
    .len();

    let is_compile = header.payload_head.is_compile_tx();
    validate_manifest_shape_and_roles(header, blobs_zstd)?;
    validate_blobs_zstd_and_escapes(header.payload_head.content_manifest(), blobs_zstd, is_compile)?;

    Ok(PrevalidatedRpcTx {
        tx_cid,
        hdr_bytes,
        env_bytes,
    })
}

/// Snapshot cached on-chain wallet pubkey and active `enabled_sig_algs` under a brief read lock so
/// cryptographic signature verification runs strictly OUTSIDE `node.core.lock()` (`C1`).
pub(super) fn snapshot_wallet_pk_and_sig_algs(
    core: &NodeCore,
    header: &TxHeader,
) -> (Option<AuthPubKey>, Vec<u8>) {
    let h = core.store.latest_height();
    let params_eff = if header.payload_head.is_compile_tx() {
        core.store.params_at(header.block_ref)
    } else {
        core.store.params_at(h + 1)
    };
    let cached_pk = core
        .store
        .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &header.sender))
        .and_then(|r| WalletLeaf::decode_canonical(&r).ok())
        .and_then(|w| w.auth_pubkey_opt);
    (cached_pk, params_eff.enabled_sig_algs)
}

/// Verify wallet pubkey resolution & `TxHeader` signature strictly OUTSIDE `node.core.lock()` (`C1`).
pub(super) fn verify_rpc_tx_signature_off_lock(
    header: &TxHeader,
    tx_cid: &Hash32,
    cached_wallet_pk: Option<&AuthPubKey>,
    enabled_sig_algs: &[u8],
    allow_unsigned_draft: bool,
    warnings: &mut Vec<String>,
) -> Result<bool, RpcTxError> {
    match resolve_wallet_pubkey(
        &header.sender,
        cached_wallet_pk,
        header.sender_pubkey_opt.as_ref(),
    ) {
        Ok(pk) => {
            if let Err(e) = verify_auth_sig(&pk, tx_cid, &header.sig, enabled_sig_algs) {
                if allow_unsigned_draft {
                    warnings.push("unsigned_or_draft_signature_skipped".to_string());
                    Ok(false)
                } else {
                    Err(RpcTxError::BadTxOrSource {
                        message: format!("invalid TxHeader signature: {e}"),
                        stderr_preview: None,
                    })
                }
            } else {
                Ok(true)
            }
        }
        Err(e) => {
            if allow_unsigned_draft {
                warnings.push(format!("draft_pubkey_warning: {e}"));
                Ok(false)
            } else {
                Err(RpcTxError::BadTxOrSource {
                    message: format!("wallet pubkey resolution failed: {e}"),
                    stderr_preview: None,
                })
            }
        }
    }
}

/// Fast stateful in-memory/SQLite admission checks executed under `node.core.lock()` AFTER
/// `prevalidate_rpc_tx_stateless` and `verify_rpc_tx_signature_off_lock` have already completed
/// off-lock (`SPEC-05 §3.2`, `P3C-02`, `P3C-06`, `C1`).
pub(super) fn validate_rpc_tx_stateful(
    core: &NodeCore,
    header: &TxHeader,
    preval: &PrevalidatedRpcTx,
    allow_unsigned_draft: bool,
    sig_verified: bool,
) -> Result<Lemma, RpcTxError> {
    let h = core.store.latest_height();
    let h_next = h + 1;
    let is_compile = header.payload_head.is_compile_tx();

    // 1. Tip anchoring, recovery boundary & inclusion window checks
    if header.block_ref > h {
        return Err(RpcTxError::BadTxOrSource {
            message: format!("block_ref {} is in the future (tip {h})", header.block_ref),
            stderr_preview: None,
        });
    }

    // Anchor compile txs' params & chain_context_hash to `header.block_ref`,
    // and ensure `active_chain_hash(block_ref) == active_chain_hash(h_next)` across all tx types.
    let params_eff = if is_compile {
        core.store.params_at(header.block_ref)
    } else {
        core.store.params_at(h_next)
    };
    let chain_ctx_ref = core.store.active_chain_hash(header.block_ref);
    let chain_ctx_next = core.store.active_chain_hash(h_next);
    if chain_ctx_ref != chain_ctx_next {
        return Err(RpcTxError::BadTxOrSource {
            message: "TxHeader block_ref crosses social recovery boundary".into(),
            stderr_preview: None,
        });
    }
    if header.chain_context_hash != chain_ctx_next {
        return Err(RpcTxError::BadTxOrSource {
            message: "TxHeader chain_context_hash mismatch".into(),
            stderr_preview: None,
        });
    }

    // Inclusion window check (`block_ref`)
    if h_next > header.block_ref.saturating_add(params_eff.tx_inclusion_window_blocks) {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "block_ref {} outside inclusion window for next block {} (window {})",
                header.block_ref, h_next, params_eff.tx_inclusion_window_blocks
            ),
            stderr_preview: None,
        });
    }

    // 2. Role-tiered size gating against active params (`SPEC-05 §3.2 #2`, `-32013 PAYLOAD_TOO_LARGE`)
    if preval.hdr_bytes > params_eff.max_tx_header_bytes {
        return Err(RpcTxError::PayloadTooLarge(format!(
            "TxHeader {} B exceeds {} B limit",
            preval.hdr_bytes, params_eff.max_tx_header_bytes
        )));
    }
    if preval.env_bytes > params_eff.max_tx_envelope_bytes {
        return Err(RpcTxError::PayloadTooLarge(format!(
            "TxEnvelope {} B exceeds {} B limit",
            preval.env_bytes, params_eff.max_tx_envelope_bytes
        )));
    }
    if sig_verified && !params_eff.enabled_sig_algs.contains(&header.sig.alg_id) {
        return Err(RpcTxError::BadTxOrSource {
            message: format!(
                "TxHeader signature algorithm {} is disabled at height {}",
                header.sig.alg_id, h_next
            ),
            stderr_preview: None,
        });
    }

    // 3. Shared compile tx consensus preconditions (`cu`, `foundation`, `deps_lock`) + per-action checks
    if is_compile {
        validate_compile_tx_preconditions(core, header, &params_eff)?;
    }

    // 4. Wallet lookup, 64-slot window, N07 seq lock & W(w) cap
    let wallet = core
        .store
        .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &header.sender))
        .and_then(|r| WalletLeaf::decode_canonical(&r).ok())
        .unwrap_or_default();

    let tx_cid = preval.tx_cid;

    // 64-slot sliding sequence window check
    if let Err(e) = consume_window64(wallet.base_seq, wallet.bitmap, header.seq_num) {
        return Err(RpcTxError::SequenceConflict {
            message: format!("sequence {} rejected by 64-slot window: {e}", header.seq_num),
            expected_seq: wallet.base_seq + 1,
            expires_at_block: None,
        });
    }

    // N07 in-flight `(sender, seq_num)` conflict check (already pruned for expired entries!)
    if let Some(&other_cid) = core.rpc_seq_locks.get(&(header.sender, header.seq_num))
        && other_cid != tx_cid
    {
        let exp = core
            .rpc_tracked
            .get(&other_cid)
            .map(|t| t.expires_at_block);
        return Err(RpcTxError::SequenceConflict {
            message: format!(
                "seq_num {} is occupied by pending tx {} until block {}",
                header.seq_num,
                hex::encode(&other_cid[..4]),
                exp.unwrap_or(h_next)
            ),
            expected_seq: header.seq_num + 1,
            expires_at_block: exp,
        });
    }

    // Wallet balance + in-flight reserved balance check (`P3C-06`)
    let required_fee = estimate_tx_fee(core, header);
    let reserved = wallet_reserved_fees(core, &header.sender, Some(&tx_cid));
    let total_needed = required_fee.saturating_add(reserved);
    if required_fee > 0 && total_needed > wallet.balance {
        return Err(RpcTxError::InsufficientFunds {
            required_lemma: total_needed,
            balance_lemma: wallet.balance,
            message: format!(
                "insufficient funds: need {required_fee} lemma (+ {reserved} reserved in-flight), balance {}",
                wallet.balance
            ),
        });
    }

    // 5. Delegate non-compile ledger & dispute txs (`0x02/0x10/0x11/0x21/0x23/0xF0`)
    //    to the hardened consensus pool verifier (`P3C-02`)!
    if !is_compile {
        if !allow_unsigned_draft || sig_verified {
            verify_ledger_tx_header_for_pool(&core.store, &core.store, header, h_next)
                .map_err(map_pool_block_error)?;
        } else {
            validate_unsigned_ledger_draft_preconditions(core, header, h_next)?;
        }
    }

    if is_compile {
        let base_rate = core
            .store
            .block_meta(h)
            .map(|m| m.next_base_rate)
            .unwrap_or(MIN_BASE_RATE_LEMMA);
        let w_cap = wallet_concurrency_window(wallet.balance, base_rate) as usize;
        let active_compile_count = core
            .rpc_tracked
            .iter()
            .filter(|(cid, t)| t.sender == header.sender && t.in_flight_compile && **cid != tx_cid)
            .count();
        if active_compile_count >= w_cap {
            return Err(RpcTxError::RateLimited(format!(
                "wallet concurrency window W(w) = {w_cap} saturated ({active_compile_count} in-flight compile txs)"
            )));
        }
    }

    Ok(required_fee)
}
