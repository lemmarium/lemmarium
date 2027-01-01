//! Async Lean proof verification execution, `VerifyRequest` assembly, singleflight
//! deduplication, and `0x51 COMMITTEE_COMMIT` / `0x53 COMMITTEE_REVEAL` result packaging.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use lemmarium_crypto::{AuthSig, Hash32, sha256};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::state_leaves::{
    GoalLeaf, PREFIX_GOAL, PREFIX_STUB, StubLeaf, key_hash32, key_str,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    CommitteeCommit, CommitteeOutcome, CommitteePropose, CommitteeReveal, ExportedDecl, Network,
    TAG_COMMITTEE_COMMIT, TAG_TX_PROOF_SUBMIT, TxPayloadHead,
};
use lemmarium_verifier::{HARNESS_SCHEMA_VERSION, VerifyRequest, VerifyResult};
use tokio::sync::watch;

use super::super::super::wire_server::{get_or_connect_peer, send_one_way_typed_timeout};
use super::super::super::NodeInner;
use super::super::tx_inputs::{
    ResolvedVerifyInputs, collect_transitive_dep_stubs, collect_transitive_dep_stubs_from_queue,
    load_stub_lean_utf8, verify_tx_envelope_blobs,
};
use super::admit::AdmittedCommitteeWork;
use super::commit_reveal::{dispatch_committee_reveals, publish_sealed_committee_record};

const TX_ALREADY_SEALED_SENTINEL: &str = "__LMR_TX_ALREADY_SEALED__";

/// RAII cleanup guard ensuring an entry in `NodeInner::in_flight_verifications` is always removed
/// even if the leader verification task is dropped or cancelled.
struct InFlightVerifyGuard {
    node: Arc<NodeInner>,
    tx_cid: Hash32,
}

impl Drop for InFlightVerifyGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.node.in_flight_verifications.lock() {
            map.remove(&self.tx_cid);
        }
    }
}

enum InFlightVerifyRole {
    Leader {
        tx: watch::Sender<Option<Result<VerifyResult, String>>>,
        _guard: InFlightVerifyGuard,
    },
    Follower(watch::Receiver<Option<Result<VerifyResult, String>>>),
}

pub(super) async fn run_committee_propose_work(
    node: Arc<NodeInner>,
    prop: CommitteePropose,
    work: AdmittedCommitteeWork,
) -> Result<(), String> {
    let tx_cid = prop.tx_envelope.header.tx_cid();
    let attempt = prop.attempt;
    let res = run_committee_propose_work_inner(node.clone(), prop, &work).await;
    if res.is_err() {
        // R2A-05: Clean up failed session immediately so bad blobs / DepsUnavailable / infra errors
        // never pin `(sender, seq_num)`, per-sender slots, or reserved balance!
        node.core
            .lock()
            .unwrap()
            .committee
            .remove_session(&tx_cid, attempt);
    }
    res
}

async fn run_committee_propose_work_inner(
    node: Arc<NodeInner>,
    prop: CommitteePropose,
    work: &AdmittedCommitteeWork,
) -> Result<(), String> {
    let tx_cid = prop.tx_envelope.header.tx_cid();
    let attempt = prop.attempt;
    let pool = &work.pool;
    let params_ref = &work.params_ref;
    let ctx_ref = work.ctx_ref;

    // F-07 + P3D-03: Decompress & verify ALL blobs (outside `core` mutex!), returning ALL UTF-8 sources!
    let decoded_blobs = verify_tx_envelope_blobs(&prop.tx_envelope)?;
    let source_utf8 = decoded_blobs
        .first()
        .cloned()
        .ok_or_else(|| "missing primary source blob".to_string())?;
    let subgoal_sources_utf8: Vec<String> = if decoded_blobs.len() > 1 {
        decoded_blobs[1..].to_vec()
    } else {
        Vec::new()
    };

    // Cache decoded source blobs in bounded hot cache so this Checker can serve `0x72`,
    // and check for a cached local `VerifyResult` (`SPEC-01 §3.2`, `R2A-05`) so `attempt = 1 / 2`
    // reuses `attempt = 0`'s verification output without re-running `ProofVerifier`!
    let cached_vres = {
        let mut core = node.core.lock().unwrap();
        if core.committee.is_tx_sealed(&tx_cid) || core.pending_records.contains_key(&tx_cid) {
            return Ok(());
        }
        for (idx, text) in decoded_blobs.iter().enumerate() {
            core.archive
                .insert_hot_cache(tx_cid, idx as u16, text.as_bytes().to_vec());
        }
        core.committee.get_cached_verify_result(&tx_cid)
    };

    node.metrics
        .committee_proposes_handled
        .fetch_add(1, Ordering::Relaxed);

    let vres = if let Some(cached) = cached_vres {
        cached
    } else {
        // Singleflight deduplication by `tx_cid`: if an earlier `attempt` on this node is already
        // verifying the exact same `tx_cid`, await its completion instead of consuming a second
        // `verify_sem` lane and spawning a duplicate 6 GiB Lean sandbox!
        let role = {
            let mut inflight = node.in_flight_verifications.lock().unwrap();
            if let Some(rx) = inflight.get(&tx_cid) {
                InFlightVerifyRole::Follower(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                inflight.insert(tx_cid, rx);
                InFlightVerifyRole::Leader {
                    tx,
                    _guard: InFlightVerifyGuard {
                        node: node.clone(),
                        tx_cid,
                    },
                }
            }
        };

        let verify_outcome: Result<VerifyResult, String> = match role {
            InFlightVerifyRole::Follower(mut rx) => {
                let waited = rx
                    .wait_for(|opt| opt.is_some())
                    .await
                    .map_err(|_| "in-flight verification leader dropped".to_string())?;
                waited.as_ref().expect("wait_for ensured Some").clone()
            }
            InFlightVerifyRole::Leader { tx, _guard } => {
                // Re-check `verify_cache` after claiming leadership to close the narrow race window
                // where a prior leader cached & removed `in_flight_verifications` right before us.
                let raced_cache = node
                    .core
                    .lock()
                    .unwrap()
                    .committee
                    .get_cached_verify_result(&tx_cid);
                let outcome = if let Some(cached) = raced_cache {
                    Ok(cached)
                } else {
                    async {
                        // F-07 + P3D-02/03/05/09/12/18 + R2D-03a/b + R3D-03: Collect transitive
                        // `deps_lock` closure, `0x22` parent goal statement + `goal_dep_stubs`,
                        // `0x03` root Stub.lean + `root_dep_stubs`, and `0x01` goal_close statement
                        // + `goal_dep_stubs`. Abort cleanly as Priority-0 `DepsUnavailable` if any
                        // required dependency artifact is missing!
                        let resolved = {
                            let core = node.core.lock().unwrap();
                            if core.committee.is_tx_sealed(&tx_cid)
                                || core.pending_records.contains_key(&tx_cid)
                            {
                                return Err(TX_ALREADY_SEALED_SENTINEL.to_string());
                            }

                            // 0x03 PROOF_PATCH (`R2D-03a/b` & `R2C-13`): allow patching BOTH
                            // `TAINTED` and `REVOKED_UNSOUND` 0x01 roots, forbid self-reference in
                            // `deps_lock`, and collect transitive `root_dep_stubs` for re-projecting
                            // the root's `Stub.lean`!
                            let (patch_target_opt, root_stub_opt, root_dep_stubs) =
                                if let TxPayloadHead::ProofPatch {
                                    target_tx_cid,
                                    deps_lock,
                                    ..
                                } = &prop.tx_envelope.header.payload_head
                                {
                                    if deps_lock.values().any(|c| c == target_tx_cid) {
                                        return Err(
                                            "0x03 deps_lock must not reference target_tx_cid"
                                                .into(),
                                        );
                                    }
                                    let Some(target_leaf) = core
                                        .store
                                        .get_leaf(
                                            StateTreeId::Stubs,
                                            &key_hash32(PREFIX_STUB, target_tx_cid),
                                        )
                                        .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
                                    else {
                                        return Err(
                                            "DepsUnavailable: 0x03 target StubLeaf missing".into(),
                                        );
                                    };
                                    if target_leaf.tx_kind != TAG_TX_PROOF_SUBMIT {
                                        return Err(
                                            "0x03 target root stub must be a 0x01 ProofSubmit stub"
                                                .into(),
                                        );
                                    }
                                    if !matches!(
                                        target_leaf.status,
                                        StubLeaf::STATUS_TAINTED
                                            | StubLeaf::STATUS_REVOKED_UNSOUND
                                    ) {
                                        return Err(
                                            "0x03 target root stub must be TAINTED or REVOKED_UNSOUND"
                                                .into(),
                                        );
                                    }
                                    let root_stub = load_stub_lean_utf8(&core.store, target_tx_cid)
                                        .ok_or_else(|| {
                                            "DepsUnavailable: 0x03 target root Stub.lean missing"
                                                .to_string()
                                        })?;

                                    let root_deps = if target_leaf.used_dep_cids_sorted.is_empty() {
                                        Vec::new()
                                    } else {
                                        let r_queue: VecDeque<(Option<String>, Hash32)> =
                                            target_leaf
                                                .used_dep_cids_sorted
                                                .iter()
                                                .copied()
                                                .map(|cid| (None, cid))
                                                .collect();
                                        collect_transitive_dep_stubs_from_queue(
                                            &core.store,
                                            r_queue,
                                            false,
                                            true,
                                            "0x03 root dep",
                                        )?
                                    };
                                    (Some(*target_tx_cid), Some(root_stub), root_deps)
                                } else {
                                    (None, None, Vec::new())
                                };

                            // Transitive closure of `deps_lock` via `StubLeaf.used_dep_cids_sorted`
                            // (`P3D-05/09/18`)
                            let is_patch = patch_target_opt.is_some();
                            let dep_stubs = if let Some(deps_lock) =
                                prop.tx_envelope.header.payload_head.deps_lock_opt()
                            {
                                collect_transitive_dep_stubs(&core.store, deps_lock, is_patch, false)?
                            } else {
                                Vec::new()
                            };

                            // R3D-03: For `0x01 ProofSubmit { goal_close: Some(gc) }`, resolve BOTH
                            // the goal's statement AND the transitive closure of `GoalLeaf.deps_lock`
                            // into `goal_dep_stubs` (with `require_healthy = false` + root fallback so
                            // even a refutation of a goal importing a tainted stub can compile
                            // `LmrGoalStmt`!).
                            let (goal_close_stmt, goal_close_deps) =
                                if let TxPayloadHead::ProofSubmit {
                                    goal_close: Some(gc),
                                    ..
                                } = &prop.tx_envelope.header.payload_head
                                {
                                    let raw = core
                                        .store
                                        .get_goal_statement_raw(&gc.goal_id)
                                        .ok()
                                        .flatten()
                                        .ok_or_else(|| {
                                            "DepsUnavailable: goal_close statement missing locally"
                                                .to_string()
                                        })?;
                                    let stmt = String::from_utf8(raw).map_err(|_| {
                                        "DepsUnavailable: goal_close statement invalid UTF-8"
                                            .to_string()
                                    })?;
                                    let goal_leaf = core
                                        .store
                                        .get_leaf(
                                            StateTreeId::Goals,
                                            &key_str(PREFIX_GOAL, &gc.goal_id),
                                        )
                                        .and_then(|raw_leaf| {
                                            GoalLeaf::decode_canonical(&raw_leaf).ok()
                                        })
                                        .ok_or_else(|| {
                                            "DepsUnavailable: goal_close GoalLeaf missing locally"
                                                .to_string()
                                        })?;
                                    let g_deps = collect_transitive_dep_stubs(
                                        &core.store,
                                        &goal_leaf.deps_lock,
                                        false,
                                        true,
                                    )?;
                                    (Some(stmt), g_deps)
                                } else {
                                    (None, Vec::new())
                                };

                            // R3D-03: For `0x22 GoalDecompose { parent_goal_id }`, resolve BOTH the
                            // parent goal's statement AND the transitive closure of parent
                            // `GoalLeaf.deps_lock` into `goal_dep_stubs`!
                            let (parent_goal_stmt, parent_goal_deps) =
                                if let TxPayloadHead::GoalDecompose { parent_goal_id, .. } =
                                    &prop.tx_envelope.header.payload_head
                                {
                                    let raw = core
                                        .store
                                        .get_goal_statement_raw(parent_goal_id)
                                        .ok()
                                        .flatten()
                                        .ok_or_else(|| {
                                            "DepsUnavailable: 0x22 parent goal statement missing locally"
                                                .to_string()
                                        })?;
                                    let stmt = String::from_utf8(raw).map_err(|_| {
                                        "DepsUnavailable: 0x22 parent goal statement invalid UTF-8"
                                            .to_string()
                                    })?;
                                    let parent_leaf = core
                                        .store
                                        .get_leaf(
                                            StateTreeId::Goals,
                                            &key_str(PREFIX_GOAL, parent_goal_id),
                                        )
                                        .and_then(|raw_leaf| {
                                            GoalLeaf::decode_canonical(&raw_leaf).ok()
                                        })
                                        .ok_or_else(|| {
                                            "DepsUnavailable: 0x22 parent GoalLeaf missing locally"
                                                .to_string()
                                        })?;
                                    let g_deps = collect_transitive_dep_stubs(
                                        &core.store,
                                        &parent_leaf.deps_lock,
                                        false,
                                        true,
                                    )?;
                                    (Some(stmt), g_deps)
                                } else {
                                    (None, Vec::new())
                                };

                            let goal_dep_stubs = if !goal_close_deps.is_empty() {
                                goal_close_deps
                            } else {
                                parent_goal_deps
                            };

                            ResolvedVerifyInputs {
                                dep_stubs,
                                goal_close_stmt,
                                parent_goal_stmt,
                                patch_target_opt,
                                root_stub_opt,
                                root_dep_stubs,
                                goal_dep_stubs,
                            }
                        };

                        // Optional Devnet-only fault-injection hook (strictly opt-in, default None,
                        // forbidden on Testnet/Mainnet, NEVER consulted in `review_worker.rs`):
                        // - If source contains `<marker>:<tactic>` and standalone `sorry`, rewrite
                        //   `sorry` -> `<tactic>` ONLY inside our local `VerifyRequest` while keeping
                        //   original raw `sorry` bytes untouched in `ArchiveDaStore` (produces real
                        //   Lean 4.36.0 `Stub.lean` + authentic `ExprHash` `exported_decls`!).
                        // - Otherwise if source contains `<marker>`, synthesize a deterministic PASS
                        //   `VerifyResult` so `MockVerifier` fault tests also converge on `k`-of-`m`.
                        let fault_marker = if node.network == Network::Devnet {
                            node.devnet_fault_pass_marker.lock().unwrap().clone()
                        } else {
                            None
                        };
                        let fault_action = fault_marker.as_deref().and_then(|marker| {
                            if matches!(
                                prop.tx_envelope.header.payload_head,
                                TxPayloadHead::ProofSubmit { .. }
                            ) {
                                resolve_devnet_fault_pass_action(&source_utf8, marker)
                            } else {
                                None
                            }
                        });

                        let res = match fault_action {
                            Some(DevnetFaultAction::SynthesizePass) => {
                                eprintln!(
                                    "[WARN][DEVNET_FAULT_INJECT] node={} tx={} synthesizing fake PASS (marker='{}', raw source preserved in Archive DA)",
                                    hex::encode(&node.node_id[..8]),
                                    hex::encode(&tx_cid[..8]),
                                    fault_marker.as_deref().unwrap_or("")
                                );
                                synthesize_devnet_fault_pass_result(
                                    node.network,
                                    &node.genesis_hash,
                                    &prop.tx_envelope.header,
                                    &source_utf8,
                                    params_ref.export_profile,
                                )?
                            }
                            other => {
                                let effective_source = match other {
                                    Some(DevnetFaultAction::SubstituteSource(rewritten)) => {
                                        eprintln!(
                                            "[WARN][DEVNET_FAULT_INJECT] node={} tx={} applying in-memory tactic substitution for marker='{}' (raw source preserved in Archive DA)",
                                            hex::encode(&node.node_id[..8]),
                                            hex::encode(&tx_cid[..8]),
                                            fault_marker.as_deref().unwrap_or("")
                                        );
                                        rewritten
                                    }
                                    _ => source_utf8,
                                };
                                // Run `ProofVerifier::verify` on blocking threadpool gated by
                                // `node.verify_sem` (`F-09`)!
                                let verify_req = VerifyRequest::from_tx(
                                    node.network,
                                    node.genesis_hash,
                                    prop.tx_envelope.header.clone(),
                                    effective_source,
                                    node.node_id,
                                    params_ref,
                                )
                                .with_context(resolved.dep_stubs, resolved.goal_close_stmt)
                                .with_decompose_context(
                                    resolved.parent_goal_stmt,
                                    subgoal_sources_utf8,
                                )
                                .with_patch_context_opt(
                                    resolved.patch_target_opt,
                                    resolved.root_stub_opt,
                                )
                                .with_patch_root_deps(resolved.root_dep_stubs)
                                .with_goal_deps(resolved.goal_dep_stubs);

                                let verify_permit = node
                                    .verify_sem
                                    .clone()
                                    .acquire_owned()
                                    .await
                                    .map_err(|_| "verifier semaphore closed".to_string())?;
                                let verifier = node.verifier.clone();
                                let verified = tokio::task::spawn_blocking(move || {
                                    verifier.verify(&verify_req)
                                })
                                .await
                                .map_err(|e| format!("verifier join error: {e}"))?
                                .map_err(|e| format!("verifier infra error (Priority 0): {e}"))?;
                                drop(verify_permit);
                                verified
                            }
                        };

                        // R2A-05: Cache local `VerifyResult` per `tx_cid` BEFORE clearing
                        // `in_flight_verifications` so `attempt = 1 / 2` reuses it cleanly!
                        node.core
                            .lock()
                            .unwrap()
                            .committee
                            .cache_verify_result(tx_cid, res.clone());
                        Ok(res)
                    }
                    .await
                };
                let _ = tx.send(Some(outcome.clone()));
                drop(_guard);
                outcome
            }
        };

        match verify_outcome {
            Ok(res) => res,
            Err(e) if e == TX_ALREADY_SEALED_SENTINEL => return Ok(()),
            Err(e) => return Err(e),
        }
    };

    if vres.simulated_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(vres.simulated_delay_ms)).await;
    }

    let outcome_hash = vres.outcome.outcome_hash();
    // F-08: Use OS CSPRNG for 256-bit committee commit-reveal nonces!
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)
        .map_err(|e| format!("OS CSPRNG unavailable for 0x51 commit nonce: {e}"))?;
    let commit_hash = CommitteeCommit::calc_commit_hash(&outcome_hash, &nonce, &node.node_id);

    let mut commit = CommitteeCommit {
        tx_cid,
        attempt,
        checker_node_id: node.node_id,
        commit_hash,
        sig: AuthSig {
            alg_id: node.auth_keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let c_dig = commit.sign_digest(node.network, &ctx_ref);
    commit.sig = node
        .auth_keypair
        .sign_deterministic(&c_dig)
        .map_err(|e| e.to_string())?;

    let mut reveal = CommitteeReveal {
        tx_cid,
        attempt,
        outcome: vres.outcome,
        checker_node_id: node.node_id,
        nonce,
        heartbeats_raw: vres.heartbeats_raw,
        sig: AuthSig {
            alg_id: node.auth_keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let r_dig = reveal.sign_digest(node.network, &ctx_ref);
    reveal.sig = node
        .auth_keypair
        .sign_deterministic(&r_dig)
        .map_err(|e| e.to_string())?;

    let verifier_error = vres.error;
    let (reveal_dispatch, sealed_record) = {
        let mut core = node.core.lock().unwrap();
        if !verifier_error.is_empty() {
            core.record_committee_stderr_preview(tx_cid, &verifier_error);
        }
        let Some(sess) = core.committee.get_mut(&tx_cid, attempt) else {
            return Ok(());
        };
        sess.commits.insert(node.node_id, commit.clone());
        sess.reveals.insert(node.node_id, reveal.clone());
        sess.local_reveal = Some(reveal);
        sess.local_stub_raw = vres.stub_lean_raw;
        let rev_disp = sess.take_new_reveal_targets(node.node_id);
        let sealed = sess.try_seal_record();
        (rev_disp, sealed)
    };

    // Broadcast `0x51 COMMITTEE_COMMIT` to all other committee pool members!
    node.metrics
        .committee_commits_sent
        .fetch_add(1, Ordering::Relaxed);
    for &peer in pool {
        if peer == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let cm = commit.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, peer, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_COMMITTEE_COMMIT,
                    &cm,
                    Duration::from_secs(3),
                )
                .await;
            }
        });
    }

    if let Some((rev, targets)) = reveal_dispatch {
        dispatch_committee_reveals(node.clone(), rev, targets).await;
    }
    if let Some(rec) = sealed_record {
        publish_sealed_committee_record(node, rec).await;
    }
    Ok(())
}

enum DevnetFaultAction {
    /// Rewrite standalone `sorry` tactic tokens to the marker-specified substitute tactic in memory
    /// and pass to the real `ProofVerifier` (yields authentic Lean 4.36.0 `Stub.lean` + `ExprHash`).
    SubstituteSource(String),
    /// Synthesize a deterministic fake `PASS` `VerifyResult` directly (for tests without a Lean substitute).
    SynthesizePass,
}

fn resolve_devnet_fault_pass_action(source_utf8: &str, marker: &str) -> Option<DevnetFaultAction> {
    let pos = source_utf8.find(marker)?;
    let after = &source_utf8[pos + marker.len()..];
    if let Some(rest) = after.strip_prefix(':') {
        let raw_sub = rest
            .split(['"', '\n', '\r'])
            .next()
            .map(str::trim)
            .unwrap_or("");
        if let Some((from_tok, to_tok)) = raw_sub.split_once("=>") {
            let from_tok = from_tok.trim();
            let to_tok = to_tok.trim();
            if !from_tok.is_empty()
                && !to_tok.is_empty()
                && let Some(rewritten) = replace_outside_strings(source_utf8, from_tok, to_tok)
            {
                return Some(DevnetFaultAction::SubstituteSource(rewritten));
            }
        } else if !raw_sub.is_empty()
            && let Some(rewritten) = replace_outside_strings(source_utf8, "sorry", raw_sub)
        {
            return Some(DevnetFaultAction::SubstituteSource(rewritten));
        }
    }
    Some(DevnetFaultAction::SynthesizePass)
}

fn is_lean_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\'')
}

/// Replace occurrences of `needle` outside double-quoted string literals with `replacement`,
/// requiring non-identifier word boundaries when `needle` starts/ends with an identifier char.
/// Returns `Some(rewritten)` if at least one replacement occurred.
fn replace_outside_strings(source: &str, needle: &str, replacement: &str) -> Option<String> {
    let bytes = source.as_bytes();
    let needle_b = needle.as_bytes();
    if needle_b.is_empty() {
        return None;
    }
    let check_start_word = is_lean_word_char(needle_b[0]);
    let check_end_word = is_lean_word_char(needle_b[needle_b.len() - 1]);
    let mut out = String::with_capacity(source.len() + replacement.len());
    let mut i = 0usize;
    let mut last_emit = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut replaced = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if i + needle_b.len() <= bytes.len() && &bytes[i..i + needle_b.len()] == needle_b {
            let prev_ok = !check_start_word || i == 0 || !is_lean_word_char(bytes[i - 1]);
            let next_ok = !check_end_word
                || i + needle_b.len() == bytes.len()
                || !is_lean_word_char(bytes[i + needle_b.len()]);
            if prev_ok && next_ok {
                out.push_str(&source[last_emit..i]);
                out.push_str(replacement);
                i += needle_b.len();
                last_emit = i;
                replaced = true;
                continue;
            }
        }
        i += 1;
    }

    if replaced {
        out.push_str(&source[last_emit..]);
        Some(out)
    } else {
        None
    }
}

fn synthesize_devnet_fault_pass_result(
    network: Network,
    genesis_hash: &Hash32,
    hdr: &lemmarium_protocol::types::TxHeader,
    source_utf8: &str,
    export_profile: u8,
) -> Result<VerifyResult, String> {
    let TxPayloadHead::ProofSubmit {
        foundation,
        compute_units,
        deps_lock,
        goal_close,
        ..
    } = &hdr.payload_head
    else {
        return Err("Devnet fault-pass synthesis only supports 0x01 ProofSubmit".into());
    };
    let tx_cid = hdr.tx_cid();
    let mut used_dep_cids: Vec<Hash32> = deps_lock.values().copied().collect();
    used_dep_cids.sort();
    used_dep_cids.dedup();

    let mut decls: Vec<ExportedDecl> = Vec::new();
    for line in source_utf8.lines() {
        let t = line.trim();
        let rest = t.strip_prefix("public ").map(str::trim).unwrap_or(t);
        let after = rest
            .strip_prefix("theorem ")
            .or_else(|| rest.strip_prefix("lemma "));
        if let Some(after) = after
            && let Some(name) = after
                .split(|c: char| c.is_whitespace() || c == ':' || c == '(' || c == '{' || c == '[')
                .find(|s| !s.is_empty())
        {
            decls.push(ExportedDecl {
                type_hash: sha256(format!("mock-type:{name}").as_bytes()),
                name: name.to_string(),
                kind: 1,
            });
        }
    }
    decls.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    decls.dedup_by(|a, b| a.name == b.name);
    if decls.is_empty() {
        let fallback = format!("thm_{}", &hex::encode(tx_cid)[..8]);
        decls.push(ExportedDecl {
            type_hash: sha256(format!("mock-type:{fallback}").as_bytes()),
            name: fallback,
            kind: 1,
        });
    }
    decls.truncate(128);

    let mut stub_text = String::from("-- Lemmarium Devnet Fault-Injected Stub v1\n");
    for d in &decls {
        stub_text.push_str(&format!("axiom {} : Prop\n", d.name));
    }
    let stub_bytes = stub_text.into_bytes();
    let stub_cid = sha256(&stub_bytes);

    let (goal_match, matched_decl) = if let Some(gc) = goal_close
        && decls.iter().any(|d| d.name == gc.target_decl && d.kind == 1)
    {
        (CommitteeOutcome::GOAL_MATCH_PROVED, Some(gc.target_decl.clone()))
    } else {
        (CommitteeOutcome::GOAL_MATCH_NONE, None)
    };

    let mut outcome = CommitteeOutcome {
        tx_cid,
        block_ref: hdr.block_ref,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: CommitteeOutcome::REJECT_NONE,
        verdict_hash: [0u8; 32],
        stub_cid: Some(stub_cid),
        goal_match,
        matched_decl,
        used_dep_cids,
        transitive_axioms: Vec::new(),
        exported_decls: decls,
    };
    outcome.verdict_hash = outcome.calc_verdict_hash(network, genesis_hash, foundation);

    Ok(VerifyResult {
        schema_version: HARNESS_SCHEMA_VERSION,
        export_profile,
        outcome,
        heartbeats_raw: (*compute_units as u64).saturating_mul(1_000),
        stub_lean_raw: Some(stub_bytes),
        simulated_delay_ms: 0,
        error: String::new(),
    })
}
