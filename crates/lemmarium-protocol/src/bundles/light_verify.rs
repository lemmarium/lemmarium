//! Light-client stub freshness & 256-bit JMT verification (`SPEC-05 §5`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::fmt;

use lemmarium_crypto::{Hash32, NodeId, sha256, verify_auth_sig};

use crate::cbor::CanonicalCbor;
use crate::executor::select_committee;
use crate::merkle::{SmtProof, jmt_verify_inclusion, jmt_verify_non_existence};
use crate::params::ProtocolParams;
use crate::state_leaves::{
    PREFIX_DA_CONFIRMED, PREFIX_REJECT, PREFIX_STUB, RosterNodeLeaf, StubLeaf, U64Leaf, key_hash32,
};
use crate::types::{
    BlockHeader, CommitteeOutcome, Network, TAG_TX_GOAL_CREATE, TAG_TX_GOAL_DECOMPOSE,
    TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxExecutionRecord,
};

// ---------------------------------------------------------------------------
// 3. Light-Client Stub Freshness & 256-bit JMT Verification (`SPEC-05 §5`)
// ---------------------------------------------------------------------------

/// Strict priority state classification (`SPEC-05 §5`, `N02`):
/// `REVOKED > TAINTED > HEALED > FINALIZED > PRECONFIRMED > UNKNOWN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StubStateStatus {
    Revoked,
    Tainted,
    Healed,
    Finalized,
    Preconfirmed,
    Unknown,
}

impl StubStateStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "REVOKED",
            Self::Tainted => "TAINTED",
            Self::Healed => "HEALED",
            Self::Finalized => "FINALIZED",
            Self::Preconfirmed => "PRECONFIRMED",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn from_stub_leaf(leaf: &StubLeaf) -> Self {
        if leaf.status == StubLeaf::STATUS_REVOKED_UNSOUND {
            Self::Revoked
        } else if leaf.status == StubLeaf::STATUS_TAINTED || !leaf.taint_reasons_sorted.is_empty() {
            Self::Tainted
        } else if leaf.status == StubLeaf::STATUS_HEALED {
            Self::Healed
        } else {
            Self::Finalized
        }
    }
}

/// Freshness indicator mandated by `SPEC-05 §5 (N02)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FreshnessStatus {
    Fresh,
    StaleHeader { reason: String },
    UnconfirmedFreshness { at_height: u64 },
}

/// Evaluate `SPEC-05 §5` freshness rule against local clock and optional independent peer tip.
pub fn check_header_freshness(
    header: &BlockHeader,
    now_utc: u64,
    block_duration_sec: u64,
    independent_peer_tip_opt: Option<u64>,
) -> FreshnessStatus {
    if let Some(peer_tip) = independent_peer_tip_opt
        && peer_tip > header.block_height.saturating_add(10)
    {
        return FreshnessStatus::StaleHeader {
            reason: alloc::format!(
                "STALE_HEADER: local H_tip {} lags independent peer tip {} by > 10 blocks",
                header.block_height,
                peer_tip
            ),
        };
    }
    let max_age = 10u64.saturating_mul(block_duration_sec.max(1));
    if header.timestamp_utc > 0 && now_utc > header.timestamp_utc.saturating_add(max_age) {
        return FreshnessStatus::StaleHeader {
            reason: alloc::format!(
                "STALE_HEADER: Block #{} timestamp {} lags local wall clock {} by > {}s",
                header.block_height,
                header.timestamp_utc,
                now_utc,
                max_age
            ),
        };
    }
    if independent_peer_tip_opt.is_none() {
        return FreshnessStatus::UnconfirmedFreshness {
            at_height: header.block_height,
        };
    }
    FreshnessStatus::Fresh
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LightStubVerifyError {
    MissingSmtProof,
    InvalidInclusionProof(&'static str),
    InvalidNonExistenceProof,
    StatusMismatch {
        claimed: StubStateStatus,
        derived: StubStateStatus,
    },
    UnexpectedNonNullStubForGoalTx,
    MissingStubBody,
    StubHashMismatch,
    MissingPatchProofOrLeaf,
    InvalidPatchLeaf(&'static str),
    InvalidDaProof,
    InvalidPreconfirmCert(&'static str),
}

impl fmt::Display for LightStubVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for LightStubVerifyError {}

/// Complete untrusted RPC payload passed into `verify_light_stub_response`.
pub struct LightStubResponse<'a> {
    pub tx_cid: Hash32,
    pub claimed_status: StubStateStatus,
    pub stub_leaf_opt: Option<&'a StubLeaf>,
    pub stub_lean_utf8_opt: Option<&'a [u8]>,
    pub active_patch_cid_opt: Option<Hash32>,
    pub patch_stub_leaf_opt: Option<&'a StubLeaf>,
    pub da_confirmed_block_opt: Option<u64>,
    pub smt_proof_opt: Option<&'a SmtProof>,
    pub patch_smt_proof_opt: Option<&'a SmtProof>,
    pub da_smt_proof_opt: Option<&'a SmtProof>,
    /// Mandatory `0x15 || tx_cid` non-existence proof when verifying a `PRECONFIRMED` (`0x80`) stub.
    pub reject_smt_proof_opt: Option<&'a SmtProof>,
    pub preconfirm_record_opt: Option<&'a TxExecutionRecord>,
}

/// Optional anchor context required ONLY when verifying a `PRECONFIRMED` (`0x80`) stub.
pub struct PreconfirmAnchor<'a> {
    pub network: Network,
    pub genesis_hash: Hash32,
    pub chain_context_hash: Hash32,
    pub block_ref: u64,
    pub roster_at_ref: &'a BTreeMap<NodeId, RosterNodeLeaf>,
    pub seed_at_ref: Hash32,
    pub params_at_ref: &'a ProtocolParams,
}

/// Zero-trust verified light-client outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLightStub {
    pub tx_cid: Hash32,
    pub effective_cid: Hash32,
    pub status: StubStateStatus,
    pub at_height: u64,
    pub da_confirmed_block_opt: Option<u64>,
}

/// Execute complete `SPEC-05 §5` light-client JMT + patch-chain + DA + `0x80` preconfirm verification!
pub fn verify_light_stub_response(
    trusted_header: &BlockHeader,
    resp: &LightStubResponse<'_>,
    verify_stub_body: bool,
    preconfirm_anchor: Option<&PreconfirmAnchor<'_>>,
) -> Result<VerifiedLightStub, LightStubVerifyError> {
    let stubs_root = &trusted_header.stubs_merkle_root;
    let orig_key = key_hash32(PREFIX_STUB, &resp.tx_cid);

    match resp.stub_leaf_opt {
        None => {
            // Must verify non-existence in `stubs_merkle_root` via 2-branch `SmtProof`!
            let smt = resp
                .smt_proof_opt
                .ok_or(LightStubVerifyError::MissingSmtProof)?;
            if !jmt_verify_non_existence(stubs_root, &orig_key, smt) {
                return Err(LightStubVerifyError::InvalidNonExistenceProof);
            }
            if let Some(rec) = resp.preconfirm_record_opt {
                if resp.claimed_status != StubStateStatus::Preconfirmed {
                    return Err(LightStubVerifyError::StatusMismatch {
                        claimed: resp.claimed_status,
                        derived: StubStateStatus::Preconfirmed,
                    });
                }
                // Must also prove non-existence of `0x15 || tx_cid` (cannot preconfirm an already-rejected tx!)
                let rej_smt = resp
                    .reject_smt_proof_opt
                    .ok_or(LightStubVerifyError::MissingSmtProof)?;
                let rej_key = key_hash32(PREFIX_REJECT, &resp.tx_cid);
                if !jmt_verify_non_existence(stubs_root, &rej_key, rej_smt) {
                    return Err(LightStubVerifyError::InvalidNonExistenceProof);
                }
                let anchor = preconfirm_anchor.ok_or(
                    LightStubVerifyError::InvalidPreconfirmCert("missing Roster[H_ref] anchor"),
                )?;
                verify_preconfirm_0x80_record(trusted_header, rec, &resp.tx_cid, anchor)?;
                if verify_stub_body
                    && let Some(expected_scid) = rec.outcome_cert.outcome.stub_cid
                {
                    let body = resp
                        .stub_lean_utf8_opt
                        .ok_or(LightStubVerifyError::MissingStubBody)?;
                    if sha256(body) != expected_scid {
                        return Err(LightStubVerifyError::StubHashMismatch);
                    }
                }
                Ok(VerifiedLightStub {
                    tx_cid: resp.tx_cid,
                    effective_cid: resp.tx_cid,
                    status: StubStateStatus::Preconfirmed,
                    at_height: trusted_header.block_height,
                    da_confirmed_block_opt: None,
                })
            } else {
                if resp.claimed_status != StubStateStatus::Unknown {
                    return Err(LightStubVerifyError::StatusMismatch {
                        claimed: resp.claimed_status,
                        derived: StubStateStatus::Unknown,
                    });
                }
                Ok(VerifiedLightStub {
                    tx_cid: resp.tx_cid,
                    effective_cid: resp.tx_cid,
                    status: StubStateStatus::Unknown,
                    at_height: trusted_header.block_height,
                    da_confirmed_block_opt: None,
                })
            }
        }
        Some(orig_leaf) => {
            // 1. Verify inclusion of `0x11 || orig_cid` in `trusted_header.stubs_merkle_root`
            let smt = resp
                .smt_proof_opt
                .ok_or(LightStubVerifyError::MissingSmtProof)?;
            let orig_cbor = orig_leaf.encode_canonical();
            if !jmt_verify_inclusion(stubs_root, &orig_key, &orig_cbor, smt) {
                return Err(LightStubVerifyError::InvalidInclusionProof(
                    "0x11 orig stub proof failed",
                ));
            }
            if !matches!(
                orig_leaf.status,
                StubLeaf::STATUS_CONFIRMED
                    | StubLeaf::STATUS_TAINTED
                    | StubLeaf::STATUS_REVOKED_UNSOUND
                    | StubLeaf::STATUS_HEALED
            ) {
                return Err(LightStubVerifyError::InvalidInclusionProof(
                    "0x11 orig leaf has invalid status discriminant",
                ));
            }
            if !matches!(
                orig_leaf.tx_kind,
                TAG_TX_PROOF_SUBMIT
                    | TAG_TX_PROOF_PATCH
                    | TAG_TX_GOAL_CREATE
                    | TAG_TX_GOAL_DECOMPOSE
            ) {
                return Err(LightStubVerifyError::InvalidInclusionProof(
                    "0x11 orig leaf has unknown tx_kind",
                ));
            }
            let derived = StubStateStatus::from_stub_leaf(orig_leaf);
            if resp.claimed_status != derived {
                return Err(LightStubVerifyError::StatusMismatch {
                    claimed: resp.claimed_status,
                    derived,
                });
            }
            if derived == StubStateStatus::Revoked && orig_leaf.active_patch_cid_opt.is_some() {
                return Err(LightStubVerifyError::InvalidPatchLeaf(
                    "REVOKED leaf cannot carry active_patch_cid_opt",
                ));
            }
            if matches!(derived, StubStateStatus::Revoked | StubStateStatus::Tainted)
                && resp.stub_lean_utf8_opt.is_some()
            {
                return Err(LightStubVerifyError::InvalidPatchLeaf(
                    "REVOKED or TAINTED response must not carry stub_lean_utf8_opt",
                ));
            }
            if derived == StubStateStatus::Revoked && resp.active_patch_cid_opt.is_some() {
                return Err(LightStubVerifyError::InvalidPatchLeaf(
                    "REVOKED response carries unexpected active_patch_cid_opt",
                ));
            }

            let mut effective_cid = resp.tx_cid;
            if derived == StubStateStatus::Tainted {
                if let Some(patch_cid) = orig_leaf.active_patch_cid_opt {
                    if orig_leaf.tx_kind != TAG_TX_PROOF_SUBMIT {
                        return Err(LightStubVerifyError::InvalidPatchLeaf(
                            "non-0x01 TAINTED leaf has active_patch_cid_opt",
                        ));
                    }
                    if resp.active_patch_cid_opt.is_some()
                        && resp.active_patch_cid_opt != Some(patch_cid)
                    {
                        return Err(LightStubVerifyError::InvalidPatchLeaf(
                            "TAINTED response active_patch_cid_opt mismatch",
                        ));
                    }
                    effective_cid = patch_cid;
                } else if resp.active_patch_cid_opt.is_some() {
                    return Err(LightStubVerifyError::InvalidPatchLeaf(
                        "unpatched TAINTED response carries unexpected active_patch_cid_opt",
                    ));
                }
            }

            // 2. Branch by tx_kind and patch pointer (`SPEC-05 §5`)
            if matches!(derived, StubStateStatus::Finalized | StubStateStatus::Healed) {
                if (derived == StubStateStatus::Healed) != orig_leaf.active_patch_cid_opt.is_some() {
                    return Err(LightStubVerifyError::InvalidPatchLeaf(
                        "active_patch_cid_opt must be Some iff status is HEALED",
                    ));
                }
                if derived == StubStateStatus::Finalized && resp.active_patch_cid_opt.is_some() {
                    return Err(LightStubVerifyError::InvalidPatchLeaf(
                        "non-HEALED response carries unexpected active_patch_cid_opt",
                    ));
                }
                match orig_leaf.tx_kind {
                    TAG_TX_GOAL_CREATE | TAG_TX_GOAL_DECOMPOSE => {
                        if orig_leaf.stub_cid_opt.is_some()
                            || orig_leaf.active_patch_cid_opt.is_some()
                            || resp.stub_lean_utf8_opt.is_some()
                        {
                            return Err(LightStubVerifyError::UnexpectedNonNullStubForGoalTx);
                        }
                    }
                    TAG_TX_PROOF_SUBMIT | TAG_TX_PROOF_PATCH => {
                        if let Some(patch_cid) = orig_leaf.active_patch_cid_opt {
                            if orig_leaf.tx_kind != TAG_TX_PROOF_SUBMIT {
                                return Err(LightStubVerifyError::InvalidPatchLeaf(
                                    "non-0x01 leaf has active_patch_cid_opt",
                                ));
                            }
                            if resp.active_patch_cid_opt != Some(patch_cid) {
                                return Err(LightStubVerifyError::InvalidPatchLeaf(
                                    "response active_patch_cid_opt mismatch",
                                ));
                            }
                            let patch_leaf = resp
                                .patch_stub_leaf_opt
                                .ok_or(LightStubVerifyError::MissingPatchProofOrLeaf)?;
                            let patch_proof = resp
                                .patch_smt_proof_opt
                                .ok_or(LightStubVerifyError::MissingPatchProofOrLeaf)?;
                            let patch_key = key_hash32(PREFIX_STUB, &patch_cid);
                            if !jmt_verify_inclusion(
                                stubs_root,
                                &patch_key,
                                &patch_leaf.encode_canonical(),
                                patch_proof,
                            ) {
                                return Err(LightStubVerifyError::InvalidInclusionProof(
                                    "0x11 patch stub proof failed",
                                ));
                            }
                            if patch_leaf.tx_kind != TAG_TX_PROOF_PATCH
                                || patch_leaf.active_patch_cid_opt.is_some()
                                || patch_leaf.orig_revoked
                                || patch_leaf.status != StubLeaf::STATUS_CONFIRMED
                                || !patch_leaf.taint_reasons_sorted.is_empty()
                                || patch_leaf.exported_decls_hash != orig_leaf.exported_decls_hash
                            {
                                return Err(LightStubVerifyError::InvalidPatchLeaf(
                                    "patch leaf invalid tx_kind, unhealthy, or exported_decls_hash mismatch",
                                ));
                            }
                            if verify_stub_body {
                                let expected_scid = patch_leaf
                                    .stub_cid_opt
                                    .ok_or(LightStubVerifyError::MissingStubBody)?;
                                let body = resp
                                    .stub_lean_utf8_opt
                                    .ok_or(LightStubVerifyError::MissingStubBody)?;
                                if sha256(body) != expected_scid {
                                    return Err(LightStubVerifyError::StubHashMismatch);
                                }
                            }
                            effective_cid = patch_cid;
                        } else if verify_stub_body {
                            let expected_scid = orig_leaf
                                .stub_cid_opt
                                .ok_or(LightStubVerifyError::MissingStubBody)?;
                            let body = resp
                                .stub_lean_utf8_opt
                                .ok_or(LightStubVerifyError::MissingStubBody)?;
                            if sha256(body) != expected_scid {
                                return Err(LightStubVerifyError::StubHashMismatch);
                            }
                        }
                    }
                    _ => unreachable!(),
                }
            }

            // 3. Optional `0x14 || active_cid` DA confirmation proof verification (fail-closed!)
            let verified_da = if let Some(da_block) = resp.da_confirmed_block_opt {
                let da_proof = resp
                    .da_smt_proof_opt
                    .ok_or(LightStubVerifyError::InvalidDaProof)?;
                let da_key = key_hash32(PREFIX_DA_CONFIRMED, &effective_cid);
                let da_val = U64Leaf(da_block).encode_canonical();
                if !jmt_verify_inclusion(stubs_root, &da_key, &da_val, da_proof) {
                    return Err(LightStubVerifyError::InvalidDaProof);
                }
                Some(da_block)
            } else {
                None
            };

            Ok(VerifiedLightStub {
                tx_cid: resp.tx_cid,
                effective_cid,
                status: derived,
                at_height: trusted_header.block_height,
                da_confirmed_block_opt: verified_da,
            })
        }
    }
}

fn verify_preconfirm_0x80_record(
    trusted_header: &BlockHeader,
    rec: &TxExecutionRecord,
    expected_tx_cid: &Hash32,
    anchor: &PreconfirmAnchor<'_>,
) -> Result<(), LightStubVerifyError> {
    if anchor.genesis_hash != trusted_header.genesis_hash {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "anchor genesis_hash mismatch with trusted BlockHeader",
        ));
    }
    if rec.tx_header.network != anchor.network
        || rec.tx_header.chain_context_hash != anchor.chain_context_hash
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "tx_header network or chain_context_hash mismatch",
        ));
    }
    if anchor.block_ref != rec.tx_header.block_ref
        || rec.outcome_cert.outcome.block_ref != rec.tx_header.block_ref
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "block_ref mismatch between anchor, tx_header, and outcome",
        ));
    }
    if trusted_header.block_height < anchor.block_ref
        || trusted_header.block_height
            > anchor
                .block_ref
                .saturating_add(anchor.params_at_ref.tx_inclusion_window_blocks)
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "preconfirm tx outside inclusion window at trusted BlockHeader height",
        ));
    }
    let cid = rec.tx_header.tx_cid();
    if &cid != expected_tx_cid
        || &rec.outcome_cert.outcome.tx_cid != expected_tx_cid
        || rec.outcome_cert.outcome.verdict_kind != CommitteeOutcome::VERDICT_PASS
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "tx_cid or PASS verdict mismatch",
        ));
    }
    rec.outcome_cert
        .outcome
        .validate_invariants()
        .map_err(|_| LightStubVerifyError::InvalidPreconfirmCert("invalid outcome invariants"))?;
    if let Some(ref pk) = rec.tx_header.sender_pubkey_opt {
        if pk.derive_wallet_id() != rec.tx_header.sender {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "tx_header sender_pubkey_opt does not derive sender",
            ));
        }
        verify_auth_sig(
            pk,
            &cid,
            &rec.tx_header.sig,
            &anchor.params_at_ref.enabled_sig_algs,
        )
        .map_err(|_| LightStubVerifyError::InvalidPreconfirmCert("invalid tx_header signature"))?;
    }
    let (foundation, cu_declared, expects_stub) = match &rec.tx_header.payload_head {
        crate::types::TxPayloadHead::ProofSubmit {
            foundation,
            compute_units,
            ..
        }
        | crate::types::TxPayloadHead::ProofPatch {
            foundation,
            compute_units,
            ..
        } => (foundation.as_str(), *compute_units, true),
        crate::types::TxPayloadHead::GoalCreate {
            foundation,
            compute_units,
            ..
        }
        | crate::types::TxPayloadHead::GoalDecompose {
            foundation,
            compute_units,
            ..
        } => (foundation.as_str(), *compute_units, false),
        _ => {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "non-compile tx in preconfirm record",
            ));
        }
    };
    if cu_declared == 0 || cu_declared > anchor.params_at_ref.max_tx_cu {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "cu_declared out of bounds",
        ));
    }
    if expects_stub {
        if rec.outcome_cert.outcome.stub_cid.is_none() {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "0x01/0x03 PASS missing stub_cid",
            ));
        }
    } else if rec.outcome_cert.outcome.stub_cid.is_some()
        || !rec.outcome_cert.outcome.exported_decls.is_empty()
    {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "0x20/0x22 PASS must have null stub_cid and empty exported_decls",
        ));
    }
    let expected_vh = rec.outcome_cert.outcome.calc_verdict_hash(
        anchor.network,
        &anchor.genesis_hash,
        foundation,
    );
    if rec.outcome_cert.outcome.verdict_hash != expected_vh {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "outcome verdict_hash mismatch",
        ));
    }
    let (valid_signers, required_votes) = select_committee(
        anchor.roster_at_ref,
        &anchor.seed_at_ref,
        rec.tx_header.block_ref,
        &rec.tx_header.sender,
        rec.tx_header.seq_num,
        foundation,
        rec.outcome_cert.attempt,
        anchor.network,
        anchor.params_at_ref,
    )
    .ok_or(LightStubVerifyError::InvalidPreconfirmCert(
        "committee selection unavailable at H_ref",
    ))?;
    let outcome_hash = rec.outcome_cert.outcome.outcome_hash();
    let max_hb_raw =
        (cu_declared as u64).saturating_mul(anchor.params_at_ref.heartbeats_raw_per_cu);
    let mut verified_count = 0usize;
    let mut prev_signer: Option<NodeId> = None;
    for att in &rec.outcome_cert.attestations {
        if let Some(prev) = prev_signer
            && prev >= att.checker_node_id
        {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "attestations not strictly ascending",
            ));
        }
        prev_signer = Some(att.checker_node_id);
        if att.heartbeats_raw > max_hb_raw {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "attestation heartbeats_raw exceeds CU budget",
            ));
        }
        if !valid_signers.contains(&att.checker_node_id) {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "attestation signer outside committee",
            ));
        }
        let Some(node_leaf) = anchor.roster_at_ref.get(&att.checker_node_id) else {
            return Err(LightStubVerifyError::InvalidPreconfirmCert(
                "signer missing from Roster[H_ref]",
            ));
        };
        let digest = att.reveal_digest(
            anchor.network,
            &anchor.chain_context_hash,
            expected_tx_cid,
            rec.outcome_cert.attempt,
            &outcome_hash,
        );
        verify_auth_sig(
            &node_leaf.auth_pubkey,
            &digest,
            &att.sig,
            &anchor.params_at_ref.enabled_sig_algs,
        )
        .map_err(|_| LightStubVerifyError::InvalidPreconfirmCert("invalid checker signature"))?;
        verified_count += 1;
    }
    if verified_count < required_votes {
        return Err(LightStubVerifyError::InvalidPreconfirmCert(
            "insufficient committee signatures",
        ));
    }
    Ok(())
}
