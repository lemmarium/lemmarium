#![forbid(unsafe_code)]

//! Pluggable `ProofVerifier` trait & deterministic `MockVerifier` (`dev-roadmap.md §2.1 #5`).
//!
//! Mirrors the frozen `harness-protocol-v1` schema (`lemmarium-harness/schema/harness-protocol-v1.schema.json`):
//! - Layer 1 (`ProofVerifier`): decoupled interface consumed by `lemmarium-node` and `SimNet`.
//! - `MockVerifier`: 0-Lean, thread-safe, 3-tier precedence (`(node_id, tx_cid)` fault table >
//!   inline `-- @mock` / `"@mock ..."` directives > deterministic honest baseline), supporting
//!   virtual delay simulation, heartbeat budget enforcement (`J-3`), `REJECT(1..6)`, `VerdictHash`
//!   tampering, and Priority-0 non-billed infrastructure errors (`VerifierInfraError`).

pub mod harness_ipc;

pub use harness_ipc::{HarnessBackend, HarnessIpcConfig, HarnessIpcVerifier};

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use lemmarium_crypto::{Hash32, NodeId, sha256};
use lemmarium_protocol::lean_canon::verify_canonical_source;
use lemmarium_protocol::params::{EXPORT_PROFILE_PROP_ONLY, ProtocolParams};
use lemmarium_protocol::types::{
    CommitteeOutcome, ExportedDecl, Network, TAG_TX_GOAL_CREATE, TAG_TX_GOAL_DECOMPOSE,
    TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxHeader, TxPayloadHead,
};

pub const HARNESS_SCHEMA_VERSION: &str = "harness-protocol-v1";

/// Priority-0 non-billed infrastructure error (`SPEC-01 §3.2`, never generates a billed `0x81`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifierInfraError {
    DepsUnavailable(String),
    SandboxStartupFailed(String),
    InternalExporterError(String),
}

impl fmt::Display for VerifierInfraError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for VerifierInfraError {}

/// Upstream dependency `Stub.lean` input passed to real Lean verifiers (`deps_lock`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepStubInput {
    pub module_name: String,
    pub tx_cid: Hash32,
    pub stub_lean_utf8: String,
    pub transitive_axioms: Vec<String>,
}

/// Request dispatched from a Checker node or Review Panel member to a `ProofVerifier`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyRequest {
    pub network: Network,
    pub genesis_hash: Hash32,
    pub tx_header: TxHeader,
    pub source_utf8: String,
    pub export_profile: u8,
    pub heartbeats_raw_per_cu: u64,
    pub wall_timeout_sec: u64,
    pub node_id: NodeId,
    pub dep_stubs: Vec<DepStubInput>,
    pub goal_close_statement_utf8: Option<String>,
}

impl VerifyRequest {
    pub fn from_tx(
        network: Network,
        genesis_hash: Hash32,
        tx_header: TxHeader,
        source_utf8: String,
        node_id: NodeId,
        params: &ProtocolParams,
    ) -> Self {
        let cu = match &tx_header.payload_head {
            TxPayloadHead::ProofSubmit { compute_units, .. }
            | TxPayloadHead::ProofPatch { compute_units, .. }
            | TxPayloadHead::GoalCreate { compute_units, .. }
            | TxPayloadHead::GoalDecompose { compute_units, .. } => *compute_units as u64,
            _ => 1,
        };
        let base_ms = cu.saturating_mul(params.wall_clock_base_ms_per_cu);
        let slack_ms = base_ms
            .saturating_mul(10_000u64.saturating_add(params.wall_clock_slack_bps as u64))
            / 10_000;
        let wall_timeout_sec = slack_ms.div_ceil(1_000).max(params.wall_clock_min_sec);
        Self {
            network,
            genesis_hash,
            tx_header,
            source_utf8,
            export_profile: params.export_profile,
            heartbeats_raw_per_cu: params.heartbeats_raw_per_cu,
            wall_timeout_sec,
            node_id,
            dep_stubs: Vec::new(),
            goal_close_statement_utf8: None,
        }
    }

    pub fn with_context(
        mut self,
        dep_stubs: Vec<DepStubInput>,
        goal_close_statement_utf8: Option<String>,
    ) -> Self {
        self.dep_stubs = dep_stubs;
        self.goal_close_statement_utf8 = goal_close_statement_utf8;
        self
    }
}

/// Deterministic `harness-protocol-v1` verification output ready for `CommitteeReveal` signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyResult {
    pub schema_version: &'static str,
    pub export_profile: u8,
    pub outcome: CommitteeOutcome,
    pub heartbeats_raw: u64,
    pub stub_lean_raw: Option<Vec<u8>>,
    pub simulated_delay_ms: u64,
    pub error: String,
}

/// Layer-1 pluggable verifier interface (`MockVerifier` on Windows/SimNet,
/// `LinuxSandboxVerifier` on Linux Devnet/Mainnet).
pub trait ProofVerifier: Send + Sync {
    fn verify(&self, req: &VerifyRequest) -> Result<VerifyResult, VerifierInfraError>;
}

/// Scripted override rule for `MockVerifier` (exact mirror of `lemmarium-harness`'s `MockRule`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MockRule {
    pub verdict_kind: Option<u8>,
    pub reject_kind: Option<u8>,
    pub error: Option<String>,
    pub heartbeats_raw: Option<u64>,
    pub delay_ms: Option<u64>,
    pub exported_decl_names: Option<Vec<String>>,
    pub transitive_axioms: Option<Vec<String>>,
    pub used_dep_cids: Option<Vec<Hash32>>,
    pub stub_text: Option<String>,
    pub goal_match: Option<u8>,
    pub matched_decl: Option<String>,
    pub raise_infra_error: Option<String>,
    pub verdict_tamper_salt: Option<String>,
}

impl MockRule {
    pub fn merge(high: Option<MockRule>, low: Option<MockRule>) -> MockRule {
        match (high, low) {
            (None, None) => MockRule::default(),
            (Some(h), None) => h,
            (None, Some(l)) => l,
            (Some(h), Some(l)) => MockRule {
                verdict_kind: h.verdict_kind.or(l.verdict_kind),
                reject_kind: h.reject_kind.or(l.reject_kind),
                error: h.error.or(l.error),
                heartbeats_raw: h.heartbeats_raw.or(l.heartbeats_raw),
                delay_ms: h.delay_ms.or(l.delay_ms),
                exported_decl_names: h.exported_decl_names.or(l.exported_decl_names),
                transitive_axioms: h.transitive_axioms.or(l.transitive_axioms),
                used_dep_cids: h.used_dep_cids.or(l.used_dep_cids),
                stub_text: h.stub_text.or(l.stub_text),
                goal_match: h.goal_match.or(l.goal_match),
                matched_decl: h.matched_decl.or(l.matched_decl),
                raise_infra_error: h.raise_infra_error.or(l.raise_infra_error),
                verdict_tamper_salt: h.verdict_tamper_salt.or(l.verdict_tamper_salt),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockCallRecord {
    pub tx_cid: Hash32,
    pub node_id: NodeId,
    pub verdict_kind: u8,
    pub reject_kind: u8,
    pub heartbeats_raw: u64,
    pub simulated_delay_ms: u64,
}

/// Parse `-- @mock k=v ...` comments and canonical-safe `"@mock k=v ..."` literals.
pub fn parse_inline_mock_directives(source: &str) -> Option<MockRule> {
    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    for line in source.lines() {
        let trimmed = line.trim();
        let body = if let Some(rest) = trimmed.strip_prefix("--") {
            rest.trim().strip_prefix("@mock").map(str::trim)
        } else if let Some(idx) = trimmed.find("\"@mock ") {
            let after = &trimmed[idx + 7..];
            after.find('"').map(|end| &after[..end])
        } else {
            None
        };
        if let Some(body) = body {
            for tok in body.split_whitespace() {
                if let Some((k, v)) = tok.split_once('=') {
                    kv.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
        }
    }
    if kv.is_empty() {
        return None;
    }

    let mut verdict_kind = None;
    let mut reject_kind = None;
    if let Some(v) = kv.get("verdict") {
        match v.to_ascii_uppercase().as_str() {
            "PASS" | "1" => {
                verdict_kind = Some(CommitteeOutcome::VERDICT_PASS);
                reject_kind = Some(CommitteeOutcome::REJECT_NONE);
            }
            "REJECT" | "2" => {
                verdict_kind = Some(CommitteeOutcome::VERDICT_REJECT);
                reject_kind = Some(CommitteeOutcome::REJECT_TYPE_ERROR);
            }
            _ => {}
        }
    }
    if let Some(r) = kv.get("reject").and_then(|s| s.parse::<u8>().ok()) {
        reject_kind = Some(r);
        verdict_kind = Some(if r == 0 {
            CommitteeOutcome::VERDICT_PASS
        } else {
            CommitteeOutcome::VERDICT_REJECT
        });
    }
    let goal_match = kv.get("goal_match").and_then(|s| match s.to_ascii_uppercase().as_str() {
        "0" | "NONE" => Some(CommitteeOutcome::GOAL_MATCH_NONE),
        "1" | "PROVED" => Some(CommitteeOutcome::GOAL_MATCH_PROVED),
        "2" | "REFUTED" => Some(CommitteeOutcome::GOAL_MATCH_REFUTED),
        _ => None,
    });
    let decls = kv.get("decls").map(|s| {
        s.split(',')
            .filter(|x| !x.is_empty())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    });
    let axioms = kv.get("axioms").map(|s| {
        s.split(',')
            .filter(|x| !x.is_empty())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    });

    Some(MockRule {
        verdict_kind,
        reject_kind,
        error: kv.get("error").cloned(),
        heartbeats_raw: kv.get("hb").and_then(|s| s.parse().ok()),
        delay_ms: kv.get("delay_ms").and_then(|s| s.parse().ok()),
        exported_decl_names: decls,
        transitive_axioms: axioms,
        used_dep_cids: None,
        stub_text: None,
        goal_match,
        matched_decl: kv.get("matched_decl").cloned(),
        raise_infra_error: kv.get("infra_error").cloned(),
        verdict_tamper_salt: kv.get("tamper").cloned(),
    })
}

type MockRuleKey = (Option<NodeId>, Option<Hash32>);

/// Deterministic, thread-safe `MockVerifier` with 3-tier fault injection.
pub struct MockVerifier {
    pub enforce_canonical: bool,
    pub default_hb_per_cu: u64,
    pub default_ms_per_cu: u64,
    rules: Mutex<BTreeMap<MockRuleKey, MockRule>>,
    history: Mutex<Vec<MockCallRecord>>,
}

impl Default for MockVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl MockVerifier {
    pub fn new() -> Self {
        Self {
            enforce_canonical: false,
            default_hb_per_cu: 1_000_000, // well within 20_000_000 raw HB / CU
            default_ms_per_cu: 10,
            rules: Mutex::new(BTreeMap::new()),
            history: Mutex::new(Vec::new()),
        }
    }

    pub fn with_canonical_check(mut self, enabled: bool) -> Self {
        self.enforce_canonical = enabled;
        self
    }

    /// Inject a fault/override rule matching `(node_id_opt, tx_cid_opt)`.
    pub fn set_rule(&self, node_id: Option<NodeId>, tx_cid: Option<Hash32>, rule: MockRule) {
        self.rules.lock().unwrap().insert((node_id, tx_cid), rule);
    }

    pub fn clear_rules(&self) {
        self.rules.lock().unwrap().clear();
    }

    pub fn history(&self) -> Vec<MockCallRecord> {
        self.history.lock().unwrap().clone()
    }

    fn resolve_rule(&self, node_id: NodeId, tx_cid: Hash32, source: &str) -> MockRule {
        let inline = parse_inline_mock_directives(source);
        let rules = self.rules.lock().unwrap();
        let ext = rules
            .get(&(Some(node_id), Some(tx_cid)))
            .or_else(|| rules.get(&(None, Some(tx_cid))))
            .or_else(|| rules.get(&(Some(node_id), None)))
            .or_else(|| rules.get(&(None, None)))
            .cloned();
        MockRule::merge(ext, inline)
    }
}

fn extract_public_decls(source: &str) -> Vec<(String, u8)> {
    let mut out = Vec::new();
    for line in source.lines() {
        let t = line.trim();
        let rest = if let Some(r) = t.strip_prefix("public ") {
            r.trim()
        } else {
            t
        };
        let (kind, after) = if let Some(r) = rest.strip_prefix("theorem ") {
            (1u8, r)
        } else if let Some(r) = rest.strip_prefix("lemma ") {
            (1u8, r)
        } else if let Some(r) = rest.strip_prefix("def ") {
            (2u8, r)
        } else if let Some(r) = rest.strip_prefix("structure ") {
            (3u8, r)
        } else if let Some(r) = rest.strip_prefix("inductive ") {
            (4u8, r)
        } else if let Some(r) = rest.strip_prefix("instance ") {
            (5u8, r)
        } else {
            continue;
        };
        if let Some(name) = after
            .split(|c: char| c.is_whitespace() || c == ':' || c == '(' || c == '{' || c == '[')
            .find(|s| !s.is_empty())
        {
            out.push((name.to_string(), kind));
        }
    }
    out.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

impl ProofVerifier for MockVerifier {
    fn verify(&self, req: &VerifyRequest) -> Result<VerifyResult, VerifierInfraError> {
        let tx_cid = req.tx_header.tx_cid();
        let rule = self.resolve_rule(req.node_id, tx_cid, &req.source_utf8);

        if let Some(infra_msg) = rule.raise_infra_error {
            return Err(VerifierInfraError::SandboxStartupFailed(infra_msg));
        }

        let (foundation, cu_declared, deps_lock, goal_close_opt, action_tag) =
            match &req.tx_header.payload_head {
                TxPayloadHead::ProofSubmit {
                    foundation,
                    compute_units,
                    deps_lock,
                    goal_close,
                    ..
                } => (
                    foundation.as_str(),
                    *compute_units,
                    deps_lock,
                    goal_close.as_ref(),
                    TAG_TX_PROOF_SUBMIT,
                ),
                TxPayloadHead::ProofPatch {
                    foundation,
                    compute_units,
                    deps_lock,
                    ..
                } => (
                    foundation.as_str(),
                    *compute_units,
                    deps_lock,
                    None,
                    TAG_TX_PROOF_PATCH,
                ),
                TxPayloadHead::GoalCreate {
                    foundation,
                    compute_units,
                    deps_lock,
                    ..
                } => (
                    foundation.as_str(),
                    *compute_units,
                    deps_lock,
                    None,
                    TAG_TX_GOAL_CREATE,
                ),
                TxPayloadHead::GoalDecompose {
                    foundation,
                    compute_units,
                    deps_lock,
                    ..
                } => (
                    foundation.as_str(),
                    *compute_units,
                    deps_lock,
                    None,
                    TAG_TX_GOAL_DECOMPOSE,
                ),
                _ => {
                    return Err(VerifierInfraError::InternalExporterError(
                        "non-compile tx passed to ProofVerifier".into(),
                    ));
                }
            };

        let delay_ms = rule
            .delay_ms
            .unwrap_or_else(|| (cu_declared as u64).saturating_mul(self.default_ms_per_cu));
        let budget_raw = (cu_declared as u64).saturating_mul(req.heartbeats_raw_per_cu);
        let hb_raw = rule
            .heartbeats_raw
            .unwrap_or_else(|| (cu_declared as u64).saturating_mul(self.default_hb_per_cu));

        let mut verdict_kind = rule.verdict_kind.unwrap_or(CommitteeOutcome::VERDICT_PASS);
        let mut reject_kind = rule.reject_kind.unwrap_or(CommitteeOutcome::REJECT_NONE);
        let mut err_msg = rule.error.unwrap_or_default();

        // Enforce SPEC-02 §1 canonicalization when enabled
        if verdict_kind == CommitteeOutcome::VERDICT_PASS
            && self.enforce_canonical
            && verify_canonical_source(req.source_utf8.as_bytes()).is_err()
        {
            verdict_kind = CommitteeOutcome::VERDICT_REJECT;
            reject_kind = CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL;
            err_msg = "source is not canonical under SPEC-02 §1".into();
        }

        // Enforce heartbeat budget strictly (J-3!)
        if verdict_kind == CommitteeOutcome::VERDICT_PASS && hb_raw > budget_raw {
            verdict_kind = CommitteeOutcome::VERDICT_REJECT;
            reject_kind = CommitteeOutcome::REJECT_HEARTBEAT_EXCEEDED;
            err_msg = format!("heartbeats_raw {hb_raw} exceeds budget {budget_raw}");
        }

        // Enforce export_profile == 0 (PROP_ONLY) rejecting public non-Prop decls unless overridden
        let extracted_decls = extract_public_decls(&req.source_utf8);
        if verdict_kind == CommitteeOutcome::VERDICT_PASS
            && req.export_profile == EXPORT_PROFILE_PROP_ONLY
            && matches!(action_tag, TAG_TX_PROOF_SUBMIT | TAG_TX_PROOF_PATCH)
            && extracted_decls.iter().any(|(_, k)| *k != 1)
        {
            verdict_kind = CommitteeOutcome::VERDICT_REJECT;
            reject_kind = CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL;
            err_msg = "PROP_ONLY profile forbids public non-Prop declarations".into();
        }

        let (outcome, stub_lean_raw) = if verdict_kind == CommitteeOutcome::VERDICT_REJECT {
            let axioms = if reject_kind == CommitteeOutcome::REJECT_AXIOM_VIOLATION {
                let mut a = rule
                    .transitive_axioms
                    .unwrap_or_else(|| vec!["sorryAx".to_string()]);
                a.sort();
                a.dedup();
                a.truncate(16);
                a
            } else {
                Vec::new()
            };
            let mut out = CommitteeOutcome {
                tx_cid,
                block_ref: req.tx_header.block_ref,
                verdict_kind: CommitteeOutcome::VERDICT_REJECT,
                reject_kind,
                verdict_hash: [0u8; 32],
                stub_cid: None,
                goal_match: CommitteeOutcome::GOAL_MATCH_NONE,
                matched_decl: None,
                used_dep_cids: Vec::new(),
                transitive_axioms: axioms,
                exported_decls: Vec::new(),
            };
            out.verdict_hash = out.calc_verdict_hash(req.network, &req.genesis_hash, foundation);
            (out, None)
        } else {
            let mut used_dep_cids = rule
                .used_dep_cids
                .unwrap_or_else(|| deps_lock.values().copied().collect());
            used_dep_cids.sort();
            used_dep_cids.dedup();

            let mut exported_decls: Vec<ExportedDecl> =
                if matches!(action_tag, TAG_TX_GOAL_CREATE | TAG_TX_GOAL_DECOMPOSE) {
                    Vec::new()
                } else if let Some(names) = rule.exported_decl_names {
                    let mut v: Vec<ExportedDecl> = names
                        .into_iter()
                        .map(|name| {
                            let type_hash = sha256(format!("mock-type:{name}").as_bytes());
                            ExportedDecl {
                                name,
                                kind: 1,
                                type_hash,
                            }
                        })
                        .collect();
                    v.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
                    v.dedup_by(|a, b| a.name == b.name);
                    v
                } else if !extracted_decls.is_empty() {
                    extracted_decls
                        .into_iter()
                        .map(|(name, kind)| {
                            let type_hash = sha256(format!("mock-type:{name}").as_bytes());
                            ExportedDecl {
                                name,
                                kind,
                                type_hash,
                            }
                        })
                        .collect()
                } else {
                    let fallback = format!("thm_{}", &hex::encode(tx_cid)[..8]);
                    vec![ExportedDecl {
                        type_hash: sha256(format!("mock-type:{fallback}").as_bytes()),
                        name: fallback,
                        kind: 1,
                    }]
                };
            exported_decls.truncate(128);

            let (stub_raw, stub_cid) = if matches!(action_tag, TAG_TX_PROOF_SUBMIT | TAG_TX_PROOF_PATCH) {
                let text = rule.stub_text.unwrap_or_else(|| {
                    let mut s = String::from("-- Lemmarium Mock Stub v1\n");
                    for d in &exported_decls {
                        s.push_str(&format!("axiom {} : Prop\n", d.name));
                    }
                    s
                });
                let bytes = text.into_bytes();
                let cid = sha256(&bytes);
                (Some(bytes), Some(cid))
            } else {
                (None, None)
            };

            let (goal_match, matched_decl) = if let Some(gm) = rule.goal_match {
                let md = if gm == CommitteeOutcome::GOAL_MATCH_NONE {
                    None
                } else {
                    rule.matched_decl
                        .or_else(|| goal_close_opt.map(|gc| gc.target_decl.clone()))
                        .or_else(|| exported_decls.first().map(|d| d.name.clone()))
                };
                (gm, md)
            } else if let Some(gc) = goal_close_opt {
                (CommitteeOutcome::GOAL_MATCH_PROVED, Some(gc.target_decl.clone()))
            } else {
                (CommitteeOutcome::GOAL_MATCH_NONE, None)
            };

            let mut axioms = rule.transitive_axioms.unwrap_or_default();
            axioms.sort();
            axioms.dedup();
            axioms.truncate(16);

            let mut out = CommitteeOutcome {
                tx_cid,
                block_ref: req.tx_header.block_ref,
                verdict_kind: CommitteeOutcome::VERDICT_PASS,
                reject_kind: CommitteeOutcome::REJECT_NONE,
                verdict_hash: [0u8; 32],
                stub_cid,
                goal_match,
                matched_decl,
                used_dep_cids,
                transitive_axioms: axioms,
                exported_decls,
            };
            out.verdict_hash = out.calc_verdict_hash(req.network, &req.genesis_hash, foundation);
            (out, stub_raw)
        };

        let mut final_outcome = outcome;
        if let Some(salt) = rule.verdict_tamper_salt {
            final_outcome.verdict_hash = sha256(format!("tamper:{salt}").as_bytes());
        }

        let final_hb = if final_outcome.verdict_kind == CommitteeOutcome::VERDICT_REJECT
            && final_outcome.reject_kind == CommitteeOutcome::REJECT_RESOURCE_LIMIT_EXCEEDED
        {
            0
        } else {
            hb_raw
        };

        self.history.lock().unwrap().push(MockCallRecord {
            tx_cid,
            node_id: req.node_id,
            verdict_kind: final_outcome.verdict_kind,
            reject_kind: final_outcome.reject_kind,
            heartbeats_raw: final_hb,
            simulated_delay_ms: delay_ms,
        });

        Ok(VerifyResult {
            schema_version: HARNESS_SCHEMA_VERSION,
            export_profile: req.export_profile,
            outcome: final_outcome,
            heartbeats_raw: final_hb,
            stub_lean_raw,
            simulated_delay_ms: delay_ms,
            error: err_msg,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{AuthKeypair, SIG_ALG_ED25519};
    use lemmarium_protocol::types::{ContentBlobRef, GoalCloseSpec};

    fn dummy_proof_tx(source: &str, cu: u16, goal_close: Option<GoalCloseSpec>) -> TxHeader {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x11; 32]).unwrap();
        let pk = kp.public_key();
        let sender = pk.derive_wallet_id();
        let blob = ContentBlobRef {
            role: 1,
            cid: sha256(source.as_bytes()),
            raw_bytes: source.len() as u32,
            chunk_root: sha256(source.as_bytes()),
        };
        let mut hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: [0x22; 32],
            sender,
            sender_pubkey_opt: Some(pk),
            seq_num: 1,
            block_ref: 0,
            payload_head: TxPayloadHead::ProofSubmit {
                module_name: "U_demo.Thm1".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: cu,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close,
                content_manifest: vec![blob],
            },
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let cid = hdr.tx_cid();
        hdr.sig = kp.sign_deterministic(&cid).unwrap();
        hdr
    }

    #[test]
    fn mock_verifier_honest_byzantine_and_budget() {
        let mv = MockVerifier::new();
        let params = ProtocolParams::devnet_v1();
        let src = "public theorem demo_ok : True := trivial\n";
        let tx = dummy_proof_tx(src, 1, None);
        let cid = tx.tx_cid();
        let n1 = [0x01; 32];
        let n2 = [0x02; 32];

        let r1 = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                tx.clone(),
                src.into(),
                n1,
                &params,
            ))
            .unwrap();
        let r2 = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                tx.clone(),
                src.into(),
                n2,
                &params,
            ))
            .unwrap();
        assert_eq!(r1.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
        assert_eq!(r1.outcome.outcome_hash(), r2.outcome.outcome_hash());
        assert_eq!(r1.outcome.exported_decls[0].name, "demo_ok");

        // Inject Byzantine divergence on n2 only (n1 stays PASS!)
        mv.set_rule(
            Some(n2),
            Some(cid),
            MockRule {
                verdict_kind: Some(CommitteeOutcome::VERDICT_REJECT),
                reject_kind: Some(CommitteeOutcome::REJECT_TYPE_ERROR),
                ..Default::default()
            },
        );
        let r1_after = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                tx.clone(),
                src.into(),
                n1,
                &params,
            ))
            .unwrap();
        let r2_after = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                tx.clone(),
                src.into(),
                n2,
                &params,
            ))
            .unwrap();
        assert_eq!(r1_after.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
        assert_eq!(r2_after.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(r2_after.outcome.reject_kind, CommitteeOutcome::REJECT_TYPE_ERROR);

        // Inline heartbeat budget exceeded (J-3): 1 CU budget = 20_000_000, hb=20_000_001 -> REJECT(1)
        let src_hb = "-- @mock hb=20000001\npublic theorem over_hb : True := trivial\n";
        let tx_hb = dummy_proof_tx(src_hb, 1, None);
        let r_hb = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                tx_hb,
                src_hb.into(),
                n1,
                &params,
            ))
            .unwrap();
        assert_eq!(r_hb.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            r_hb.outcome.reject_kind,
            CommitteeOutcome::REJECT_HEARTBEAT_EXCEEDED
        );
    }
}
