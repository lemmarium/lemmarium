#![forbid(unsafe_code)]

//! Pluggable `ProofVerifier` trait & deterministic `MockVerifier`.
//!
//! Mirrors the frozen `harness-protocol-v1` schema (`harness/schema/harness-protocol-v1.schema.json`):
//! - Layer 1 (`ProofVerifier`): decoupled interface consumed by `lemmarium-node` and `SimNet`.
//! - `MockVerifier`: 0-Lean, thread-safe, 3-tier precedence (`(node_id, tx_cid)` fault table >
//!   inline `-- @mock` / `"@mock ..."` directives > deterministic honest baseline), supporting
//!   virtual delay simulation, heartbeat budget enforcement (`J-3`), `REJECT(1..6)`, `VerdictHash`
//!   tampering, and Priority-0 non-billed infrastructure errors (`VerifierInfraError`).

pub mod harness_ipc;

pub use harness_ipc::{
    HarnessBackend, HarnessIpcConfig, HarnessIpcVerifier, MAX_IPC_PIPE_BYTES,
    validate_strict_lean_ident, validate_strict_module_name,
};

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Mutex;

use lemmarium_crypto::{Hash32, NodeId, sha256};
use lemmarium_protocol::bundles::{is_reserved_lean_root, validate_module_namespace};
use lemmarium_protocol::economics::calc_wall_clock_timeout_sec;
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
    /// Root `0x01` transaction CID locked in `deps_lock`.
    pub tx_cid: Hash32,
    /// Active stub CID (`tx_cid` for unpatched roots, or `active_patch_cid` when patched).
    pub active_cid: Hash32,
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
    /// Subgoal statement sources (`blobs[1..=m]`, len `2..=32`) for `0x22 GOAL_DECOMPOSE`.
    pub subgoal_sources_utf8: Vec<String>,
    /// Parent goal raw UTF-8 statement for `0x22 GOAL_DECOMPOSE`.
    pub parent_goal_statement_utf8: Option<String>,
    /// Target root `tx_cid` for `0x03 PROOF_PATCH`.
    pub patch_target_tx_cid: Option<Hash32>,
    /// Target root's `Stub.lean` UTF-8 for `0x03 PROOF_PATCH` interface preservation check.
    pub root_stub_lean_utf8: Option<String>,
    /// Optional dependency stubs for re-projecting the `0x03 PROOF_PATCH` target root's `Stub.lean` (`R2D-03b`).
    pub root_dep_stubs: Vec<DepStubInput>,
    /// Optional dependency stubs for compiling the target/parent `GoalStatement` on `0x01` (`goal_close`)
    /// and `0x22 GOAL_DECOMPOSE` (`R3D-03`).
    pub goal_dep_stubs: Vec<DepStubInput>,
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
        let cu = tx_header.payload_head.compute_units_opt().unwrap_or(1);
        let wall_timeout_sec = calc_wall_clock_timeout_sec(
            cu,
            params.wall_clock_min_sec,
            params.wall_clock_base_ms_per_cu,
            params.wall_clock_slack_bps,
        )
        .unwrap_or(params.wall_clock_min_sec);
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
            subgoal_sources_utf8: Vec::new(),
            parent_goal_statement_utf8: None,
            patch_target_tx_cid: None,
            root_stub_lean_utf8: None,
            root_dep_stubs: Vec::new(),
            goal_dep_stubs: Vec::new(),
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

    /// Attach `0x22 GOAL_DECOMPOSE` parent statement and subgoal sources (`blobs[1..=m]`).
    pub fn with_decompose_context(
        mut self,
        parent_goal_statement_utf8: Option<String>,
        subgoal_sources_utf8: Vec<String>,
    ) -> Self {
        self.parent_goal_statement_utf8 = parent_goal_statement_utf8;
        self.subgoal_sources_utf8 = subgoal_sources_utf8;
        self
    }

    /// Attach `0x03 PROOF_PATCH` target root CID and root `Stub.lean` UTF-8.
    pub fn with_patch_context(
        mut self,
        patch_target_tx_cid: Hash32,
        root_stub_lean_utf8: String,
    ) -> Self {
        self.patch_target_tx_cid = Some(patch_target_tx_cid);
        self.root_stub_lean_utf8 = Some(root_stub_lean_utf8);
        self
    }

    /// Attach optional `0x03 PROOF_PATCH` target root CID and root `Stub.lean` UTF-8.
    pub fn with_patch_context_opt(
        mut self,
        patch_target_tx_cid: Option<Hash32>,
        root_stub_lean_utf8: Option<String>,
    ) -> Self {
        self.patch_target_tx_cid = patch_target_tx_cid;
        self.root_stub_lean_utf8 = root_stub_lean_utf8;
        self
    }

    /// Attach optional dependency stubs for re-projecting the `0x03 PROOF_PATCH` target root's `Stub.lean` (`R2D-03b`).
    pub fn with_patch_root_deps(mut self, root_dep_stubs: Vec<DepStubInput>) -> Self {
        self.root_dep_stubs = root_dep_stubs;
        self
    }

    /// Attach optional dependency stubs required to compile a target/parent `GoalStatement`
    /// on `0x01 PROOF_SUBMIT` (`goal_close`) and `0x22 GOAL_DECOMPOSE` (`R3D-03`).
    pub fn with_goal_deps(mut self, goal_dep_stubs: Vec<DepStubInput>) -> Self {
        self.goal_dep_stubs = goal_dep_stubs;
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
/// `HarnessIpcVerifier` on Linux Devnet/Mainnet).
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

const MAX_MOCK_HISTORY: usize = 1_024;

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
    /// When `false` (the safe default for `MockVerifier::new_strict()`), untrusted `-- @mock` /
    /// `"@mock ..."` directives embedded in Lean source are ignored (`I1`).
    pub allow_inline_directives: bool,
    pub default_hb_per_cu: u64,
    pub default_ms_per_cu: u64,
    rules: Mutex<BTreeMap<MockRuleKey, MockRule>>,
    history: Mutex<VecDeque<MockCallRecord>>,
}

impl Default for MockVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl MockVerifier {
    /// Construct a `MockVerifier` for in-process `SimNet` / unit tests (inline `@mock` enabled).
    pub fn new() -> Self {
        Self {
            enforce_canonical: false,
            allow_inline_directives: true,
            default_hb_per_cu: 1_000_000, // well within 20_000_000 raw HB / CU
            default_ms_per_cu: 10,
            rules: Mutex::new(BTreeMap::new()),
            history: Mutex::new(VecDeque::new()),
        }
    }

    /// Construct a hardened `MockVerifier` that strictly ignores untrusted inline `-- @mock` /
    /// `"@mock ..."` directives embedded in user Lean source (`I1`).
    pub fn new_strict() -> Self {
        Self {
            allow_inline_directives: false,
            ..Self::new()
        }
    }

    /// Explicitly configure whether inline `-- @mock` / `"@mock ..."` source directives are honored.
    pub fn with_inline_directives(mut self, allow: bool) -> Self {
        self.allow_inline_directives = allow;
        self
    }

    /// Inject a fault/override rule matching `(node_id_opt, tx_cid_opt)`.
    pub fn set_rule(&self, node_id: Option<NodeId>, tx_cid: Option<Hash32>, rule: MockRule) {
        self.rules.lock().unwrap().insert((node_id, tx_cid), rule);
    }

    /// Return recent mock invocation records (bounded ring buffer capped at `MAX_MOCK_HISTORY`).
    pub fn history(&self) -> Vec<MockCallRecord> {
        self.history.lock().unwrap().iter().cloned().collect()
    }

    fn resolve_rule(&self, node_id: NodeId, tx_cid: Hash32, source: &str) -> MockRule {
        let inline = if self.allow_inline_directives {
            parse_inline_mock_directives(source)
        } else {
            None
        };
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

        let (Some(foundation), Some(cu_declared), Some(deps_lock)) = (
            req.tx_header.payload_head.foundation_opt(),
            req.tx_header.payload_head.compute_units_opt(),
            req.tx_header.payload_head.deps_lock_opt(),
        ) else {
            return Err(VerifierInfraError::InternalExporterError(
                "non-compile tx passed to ProofVerifier".into(),
            ));
        };
        let action_tag = req.tx_header.payload_head.tag();
        let goal_close_opt = match &req.tx_header.payload_head {
            TxPayloadHead::ProofSubmit { goal_close, .. } => goal_close.as_ref(),
            _ => None,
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

        // Enforce `R2D-06` / `SPEC-01 §1.1`: `0x01 ProofSubmit` module namespace ownership & reserved roots
        if verdict_kind == CommitteeOutcome::VERDICT_PASS
            && let TxPayloadHead::ProofSubmit { module_name, .. } = &req.tx_header.payload_head
            && let Err(e) = validate_module_namespace(module_name, &req.tx_header.sender)
        {
            verdict_kind = CommitteeOutcome::VERDICT_REJECT;
            reject_kind = CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL;
            err_msg = format!("invalid module namespace '{module_name}': {e}");
        }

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

        // Validate optional `0x03 PROOF_PATCH` target consistency when explicitly supplied
        if let TxPayloadHead::ProofPatch { target_tx_cid, .. } = &req.tx_header.payload_head
            && let Some(req_target) = req.patch_target_tx_cid
            && req_target != *target_tx_cid
        {
            return Err(VerifierInfraError::InternalExporterError(format!(
                "patch_target_tx_cid mismatch: request {} != header {}",
                hex::encode(req_target),
                hex::encode(target_tx_cid)
            )));
        }

        // Enforce `0x22 GOAL_DECOMPOSE` subgoal count bounds (`2..=32`)
        if verdict_kind == CommitteeOutcome::VERDICT_PASS
            && let TxPayloadHead::GoalDecompose { subgoals, .. } = &req.tx_header.payload_head
        {
            let header_bad = !(2..=32).contains(&subgoals.len());
            let sources_bad = !req.subgoal_sources_utf8.is_empty()
                && (!(2..=32).contains(&req.subgoal_sources_utf8.len())
                    || req.subgoal_sources_utf8.len() != subgoals.len());
            if header_bad || sources_bad {
                verdict_kind = CommitteeOutcome::VERDICT_REJECT;
                reject_kind = CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL;
                err_msg = format!(
                    "GOAL_DECOMPOSE requires 2..=32 subgoals matching subgoal sources (header={}, sources={})",
                    subgoals.len(),
                    req.subgoal_sources_utf8.len()
                );
            }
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

            // Enforce `R3D-02`: `0x01` / `0x03` PASS MUST NOT export declarations under a
            // reserved Lean root namespace (case-insensitive, matching `compile_tx.rs`).
            if matches!(action_tag, TAG_TX_PROOF_SUBMIT | TAG_TX_PROOF_PATCH)
                && let Some(bad_decl) = exported_decls.iter().find(|d| {
                    let root_seg = d.name.split('.').next().unwrap_or("");
                    is_reserved_lean_root(root_seg)
                })
            {
                let root_seg = bad_decl.name.split('.').next().unwrap_or("");
                err_msg = format!(
                    "exported declaration '{}' uses reserved Lean root namespace '{root_seg}'",
                    bad_decl.name
                );
                let mut out = CommitteeOutcome {
                    tx_cid,
                    block_ref: req.tx_header.block_ref,
                    verdict_kind: CommitteeOutcome::VERDICT_REJECT,
                    reject_kind: CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                    verdict_hash: [0u8; 32],
                    stub_cid: None,
                    goal_match: CommitteeOutcome::GOAL_MATCH_NONE,
                    matched_decl: None,
                    used_dep_cids: Vec::new(),
                    transitive_axioms: Vec::new(),
                    exported_decls: Vec::new(),
                };
                out.verdict_hash =
                    out.calc_verdict_hash(req.network, &req.genesis_hash, foundation);
                (out, None)
            } else {
                let (stub_raw, stub_cid) =
                    if matches!(action_tag, TAG_TX_PROOF_SUBMIT | TAG_TX_PROOF_PATCH) {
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

                // Enforce `P3D-04`: `0x01` PASS with `goal_match ∈ {1, 2}` MUST match an exported
                // theorem (`kind == 1`) in `exported_decls`.
                let goal_close_invalid = action_tag == TAG_TX_PROOF_SUBMIT
                    && matches!(
                        goal_match,
                        CommitteeOutcome::GOAL_MATCH_PROVED | CommitteeOutcome::GOAL_MATCH_REFUTED
                    )
                    && !matched_decl.as_deref().is_some_and(|decl_name| {
                        let target_ok =
                            goal_close_opt.is_none_or(|gc| gc.target_decl == decl_name);
                        target_ok
                            && exported_decls
                                .iter()
                                .any(|d| d.name == decl_name && d.kind == 1)
                    });

                if goal_close_invalid {
                    err_msg = format!(
                        "goal_close matched_decl '{matched_decl:?}' not found as exported theorem (kind=1)"
                    );
                    let mut out = CommitteeOutcome {
                        tx_cid,
                        block_ref: req.tx_header.block_ref,
                        verdict_kind: CommitteeOutcome::VERDICT_REJECT,
                        reject_kind: CommitteeOutcome::REJECT_INVALID_GOAL_OR_BRIDGE,
                        verdict_hash: [0u8; 32],
                        stub_cid: None,
                        goal_match: CommitteeOutcome::GOAL_MATCH_NONE,
                        matched_decl: None,
                        used_dep_cids: Vec::new(),
                        transitive_axioms: Vec::new(),
                        exported_decls: Vec::new(),
                    };
                    out.verdict_hash =
                        out.calc_verdict_hash(req.network, &req.genesis_hash, foundation);
                    (out, None)
                } else {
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
                    out.verdict_hash =
                        out.calc_verdict_hash(req.network, &req.genesis_hash, foundation);
                    (out, stub_raw)
                }
            }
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

        {
            let mut h = self.history.lock().unwrap();
            if h.len() >= MAX_MOCK_HISTORY {
                h.pop_front();
            }
            h.push_back(MockCallRecord {
                tx_cid,
                node_id: req.node_id,
                verdict_kind: final_outcome.verdict_kind,
                reject_kind: final_outcome.reject_kind,
                heartbeats_raw: final_hb,
                simulated_delay_ms: delay_ms,
            });
        }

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
    use lemmarium_protocol::params::EXPORT_PROFILE_SLIM_ROUTE_C;
    use lemmarium_protocol::types::{ContentBlobRef, GoalCloseSpec, SubgoalHeadSpec};

    fn sign_dummy_tx(payload_head: TxPayloadHead) -> TxHeader {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x11; 32]).unwrap();
        let pk = kp.public_key();
        let sender = pk.derive_wallet_id();
        let mut hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: [0x22; 32],
            sender,
            sender_pubkey_opt: Some(pk),
            seq_num: 1,
            block_ref: 0,
            payload_head,
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let cid = hdr.tx_cid();
        hdr.sig = kp.sign_deterministic(&cid).unwrap();
        hdr
    }

    fn dummy_proof_tx(source: &str, cu: u16) -> TxHeader {
        let blob = ContentBlobRef {
            role: 1,
            cid: sha256(source.as_bytes()),
            raw_bytes: source.len() as u32,
            chunk_root: sha256(source.as_bytes()),
        };
        sign_dummy_tx(TxPayloadHead::ProofSubmit {
            module_name: "Demo.Thm1".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: cu,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: None,
            content_manifest: vec![blob],
        })
    }

    #[test]
    fn mock_verifier_honest_byzantine_and_budget() {
        let mv = MockVerifier::new();
        let params = ProtocolParams::devnet_v1();
        let src = "public theorem demo_ok : True := trivial\n";
        let tx = dummy_proof_tx(src, 1);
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
        let tx_hb = dummy_proof_tx(src_hb, 1);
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

    #[test]
    fn mock_verifier_goal_decompose_bounds_and_empty_exports() {
        let mv = MockVerifier::new();
        let params = ProtocolParams::devnet_v1();
        let bridge_src = "public theorem bridge : True := trivial\n";
        let make_decompose_tx = |count: usize| {
            let mut manifest = vec![ContentBlobRef {
                role: 3,
                cid: sha256(bridge_src.as_bytes()),
                raw_bytes: bridge_src.len() as u32,
                chunk_root: sha256(bridge_src.as_bytes()),
            }];
            let mut subgoals = Vec::with_capacity(count);
            for i in 0..count {
                let sg = format!("def GoalStatement : Prop := True -- {i}\n");
                manifest.push(ContentBlobRef {
                    role: 4,
                    cid: sha256(sg.as_bytes()),
                    raw_bytes: sg.len() as u32,
                    chunk_root: sha256(sg.as_bytes()),
                });
                subgoals.push(SubgoalHeadSpec {
                    goal_id: format!("sg-{i}"),
                    weight_bps: 100,
                });
            }
            sign_dummy_tx(TxPayloadHead::GoalDecompose {
                parent_goal_id: "g-parent".into(),
                foundation: "mathlib-v4.36.0".into(),
                bridge_weight_bps: 1000,
                subgoals,
                sincerity_deposit_lemma: 1_000,
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                content_manifest: manifest,
            })
        };

        // Valid 2 subgoals -> PASS with empty exported_decls and stub_cid == None
        let req_ok = VerifyRequest::from_tx(
            Network::Devnet,
            [0x22; 32],
            make_decompose_tx(2),
            bridge_src.into(),
            [0x01; 32],
            &params,
        )
        .with_decompose_context(
            Some("def GoalStatement : Prop := True\n".into()),
            vec!["sg0".into(), "sg1".into()],
        );
        let res_ok = mv.verify(&req_ok).unwrap();
        assert_eq!(res_ok.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
        assert!(res_ok.outcome.exported_decls.is_empty());
        assert!(res_ok.outcome.stub_cid.is_none());
        assert!(res_ok.stub_lean_raw.is_none());

        // 1 subgoal -> REJECT(4)
        let req_one = VerifyRequest::from_tx(
            Network::Devnet,
            [0x22; 32],
            make_decompose_tx(1),
            bridge_src.into(),
            [0x01; 32],
            &params,
        );
        let res_one = mv.verify(&req_one).unwrap();
        assert_eq!(res_one.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            res_one.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );

        // 33 subgoals -> REJECT(4)
        let req_33 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x22; 32],
            make_decompose_tx(33),
            bridge_src.into(),
            [0x01; 32],
            &params,
        );
        let res_33 = mv.verify(&req_33).unwrap();
        assert_eq!(res_33.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            res_33.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );

        // 2 header subgoals with mismatched 1 subgoal source -> REJECT(4)
        let req_mismatch = VerifyRequest::from_tx(
            Network::Devnet,
            [0x22; 32],
            make_decompose_tx(2),
            bridge_src.into(),
            [0x01; 32],
            &params,
        )
        .with_decompose_context(Some("parent".into()), vec!["only_one".into()]);
        let res_mismatch = mv.verify(&req_mismatch).unwrap();
        assert_eq!(
            res_mismatch.outcome.verdict_kind,
            CommitteeOutcome::VERDICT_REJECT
        );
        assert_eq!(
            res_mismatch.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );

        // 0x20 GOAL_CREATE -> PASS with empty exported_decls and stub_cid == None
        let gc_src = "def GoalStatement : Prop := True\n";
        let gc_tx = sign_dummy_tx(TxPayloadHead::GoalCreate {
            goal_id: "g-1".into(),
            title: "Goal 1".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            compute_units: 1,
            priority_tip_lemma: 0,
            initial_escrow_lemma: 1_000,
            content_manifest: vec![ContentBlobRef {
                role: 2,
                cid: sha256(gc_src.as_bytes()),
                raw_bytes: gc_src.len() as u32,
                chunk_root: sha256(gc_src.as_bytes()),
            }],
        });
        let gc_res = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                gc_tx,
                gc_src.into(),
                [0x01; 32],
                &params,
            ))
            .unwrap();
        assert_eq!(gc_res.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
        assert!(gc_res.outcome.exported_decls.is_empty());
        assert!(gc_res.outcome.stub_cid.is_none());
    }

    #[test]
    fn mock_verifier_goal_close_requires_exported_theorem_and_patch_target_check() {
        let mv = MockVerifier::new();
        let mut params = ProtocolParams::devnet_v1();
        params.export_profile = EXPORT_PROFILE_SLIM_ROUTE_C;

        let make_gc_tx = |target_decl: &str, src: &str| {
            sign_dummy_tx(TxPayloadHead::ProofSubmit {
                module_name: "Demo.Close".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: Some(GoalCloseSpec {
                    goal_id: "g-1".into(),
                    reopen_epoch: 0,
                    target_decl: target_decl.into(),
                    commit_salt_opt: None,
                }),
                content_manifest: vec![ContentBlobRef {
                    role: 1,
                    cid: sha256(src.as_bytes()),
                    raw_bytes: src.len() as u32,
                    chunk_root: sha256(src.as_bytes()),
                }],
            })
        };

        // Matching exported theorem (kind == 1) -> PASS
        let ok_src = "public theorem solve_ok : True := trivial\n";
        let res_ok = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                make_gc_tx("solve_ok", ok_src),
                ok_src.into(),
                [0x01; 32],
                &params,
            ))
            .unwrap();
        assert_eq!(res_ok.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
        assert_eq!(res_ok.outcome.goal_match, CommitteeOutcome::GOAL_MATCH_PROVED);
        assert_eq!(res_ok.outcome.matched_decl.as_deref(), Some("solve_ok"));
        assert!(res_ok
            .outcome
            .exported_decls
            .iter()
            .any(|d| d.name == "solve_ok" && d.kind == 1));

        // Missing target_decl -> REJECT(5)
        let miss_src = "public theorem different_thm : True := trivial\n";
        let res_miss = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                make_gc_tx("solve_ok", miss_src),
                miss_src.into(),
                [0x01; 32],
                &params,
            ))
            .unwrap();
        assert_eq!(res_miss.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            res_miss.outcome.reject_kind,
            CommitteeOutcome::REJECT_INVALID_GOAL_OR_BRIDGE
        );

        // Non-theorem target_decl (`def`, kind == 2) -> REJECT(5)
        let def_src = "public def solve_ok : Nat := 1\n";
        let res_def = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                make_gc_tx("solve_ok", def_src),
                def_src.into(),
                [0x01; 32],
                &params,
            ))
            .unwrap();
        assert_eq!(res_def.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            res_def.outcome.reject_kind,
            CommitteeOutcome::REJECT_INVALID_GOAL_OR_BRIDGE
        );

        // 0x03 PROOF_PATCH target mismatch -> VerifierInfraError
        let root_cid = [0xAA; 32];
        let patch_src = "public theorem patched_ok : True := trivial\n";
        let patch_tx = sign_dummy_tx(TxPayloadHead::ProofPatch {
            target_tx_cid: root_cid,
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            content_manifest: vec![ContentBlobRef {
                role: 6,
                cid: sha256(patch_src.as_bytes()),
                raw_bytes: patch_src.len() as u32,
                chunk_root: sha256(patch_src.as_bytes()),
            }],
        });
        let req_bad_patch = VerifyRequest::from_tx(
            Network::Devnet,
            [0x22; 32],
            patch_tx.clone(),
            patch_src.into(),
            [0x01; 32],
            &params,
        )
        .with_patch_context([0xBB; 32], "axiom patched_ok : True\n".into());
        assert!(matches!(
            mv.verify(&req_bad_patch),
            Err(VerifierInfraError::InternalExporterError(_))
        ));

        let req_good_patch = VerifyRequest::from_tx(
            Network::Devnet,
            [0x22; 32],
            patch_tx,
            patch_src.into(),
            [0x01; 32],
            &params,
        )
        .with_patch_context(root_cid, "axiom patched_ok : True\n".into());
        let res_patch = mv.verify(&req_good_patch).unwrap();
        assert_eq!(res_patch.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
        assert!(res_patch.outcome.stub_cid.is_some());
    }

    #[test]
    fn mock_verifier_enforces_module_namespace_and_patch_root_deps() {
        let mv = MockVerifier::new();
        let params = ProtocolParams::devnet_v1();
        let src = "public theorem ok : True := trivial\n";

        let make_mod_tx = |module_name: &str| {
            let blob = ContentBlobRef {
                role: 1,
                cid: sha256(src.as_bytes()),
                raw_bytes: src.len() as u32,
                chunk_root: sha256(src.as_bytes()),
            };
            sign_dummy_tx(TxPayloadHead::ProofSubmit {
                module_name: module_name.into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: None,
                content_manifest: vec![blob],
            })
        };

        // 1. Non-U_ module (`Demo.Allowed`) -> PASS
        let tx_demo = make_mod_tx("Demo.Allowed");
        let own_prefix = hex::encode(&tx_demo.sender[..8]);
        let r_demo = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                tx_demo,
                src.into(),
                [0x01; 32],
                &params,
            ))
            .unwrap();
        assert_eq!(r_demo.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);

        // 2. Own `U_<sender_hex16>.*` -> PASS
        let tx_own = make_mod_tx(&format!("U_{own_prefix}.OwnMod"));
        let r_own = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                tx_own,
                src.into(),
                [0x01; 32],
                &params,
            ))
            .unwrap();
        assert_eq!(r_own.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);

        // 3. Foreign `U_<victim_hex16>.*`, malformed `U_short.*`, reserved `Mathlib.*` -> REJECT(4)
        for bad_mod in ["U_0000000000000000.Steal", "U_short.Bad", "Mathlib.Fake"] {
            let tx_bad = make_mod_tx(bad_mod);
            let r_bad = mv
                .verify(&VerifyRequest::from_tx(
                    Network::Devnet,
                    [0x22; 32],
                    tx_bad,
                    src.into(),
                    [0x01; 32],
                    &params,
                ))
                .unwrap();
            assert_eq!(
                r_bad.outcome.verdict_kind,
                CommitteeOutcome::VERDICT_REJECT,
                "expected REJECT for '{bad_mod}'"
            );
            assert_eq!(
                r_bad.outcome.reject_kind,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                "expected REJECT(4) for '{bad_mod}'"
            );
        }

        // 4. `VerifyRequest::with_patch_root_deps` preserves existing builders & attaches root_dep_stubs
        let root_dep = DepStubInput {
            module_name: "Demo.OldDep".into(),
            tx_cid: [0x55; 32],
            active_cid: [0x66; 32],
            stub_lean_utf8: "axiom old_dep : True\n".into(),
            transitive_axioms: vec!["propext".into()],
        };
        let req = VerifyRequest::from_tx(
            Network::Devnet,
            [0x22; 32],
            make_mod_tx("Demo.BuilderCheck"),
            src.into(),
            [0x01; 32],
            &params,
        );
        assert!(req.root_dep_stubs.is_empty());
        let req = req
            .with_patch_context([0xAA; 32], "axiom x : True\n".into())
            .with_patch_root_deps(vec![root_dep.clone()]);
        assert_eq!(req.patch_target_tx_cid, Some([0xAA; 32]));
        assert_eq!(req.root_stub_lean_utf8.as_deref(), Some("axiom x : True\n"));
        assert_eq!(req.root_dep_stubs, vec![root_dep]);
    }

    #[test]
    fn mock_verifier_r3d02_reserved_root_decls_and_r3d03_goal_deps_builder() {
        let mv = MockVerifier::new();
        let params = ProtocolParams::devnet_v1();

        // 1. 0x01 ProofSubmit exporting reserved-root declarations (`Mathlib.burn`, `mathlib.burn`) -> billed REJECT(4)
        for decl_name in ["Mathlib.burn", "mathlib.burn"] {
            let src = format!("public theorem {decl_name} : True := trivial\n");
            let tx = dummy_proof_tx(&src, 1);
            let res = mv
                .verify(&VerifyRequest::from_tx(
                    Network::Devnet,
                    [0x22; 32],
                    tx,
                    src,
                    [0x01; 32],
                    &params,
                ))
                .unwrap();
            assert_eq!(
                res.outcome.verdict_kind,
                CommitteeOutcome::VERDICT_REJECT,
                "expected REJECT for 0x01 decl '{decl_name}'"
            );
            assert_eq!(
                res.outcome.reject_kind,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                "expected REJECT(4) for 0x01 decl '{decl_name}'"
            );
            assert!(res.heartbeats_raw > 0);
            assert!(res.stub_lean_raw.is_none());
            assert!(res.outcome.exported_decls.is_empty());
        }

        // 2. 0x03 ProofPatch exporting reserved-root declarations (`Mathlib.burn`, `mathlib.burn`) -> billed REJECT(4)
        let root_cid = [0xAA; 32];
        for decl_name in ["Mathlib.burn", "mathlib.burn"] {
            let patch_src = format!("public theorem {decl_name} : True := trivial\n");
            let patch_tx = sign_dummy_tx(TxPayloadHead::ProofPatch {
                target_tx_cid: root_cid,
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                content_manifest: vec![ContentBlobRef {
                    role: 6,
                    cid: sha256(patch_src.as_bytes()),
                    raw_bytes: patch_src.len() as u32,
                    chunk_root: sha256(patch_src.as_bytes()),
                }],
            });
            let req = VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                patch_tx,
                patch_src,
                [0x01; 32],
                &params,
            )
            .with_patch_context(root_cid, "axiom ok : True\n".into());
            let res = mv.verify(&req).unwrap();
            assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
            assert_eq!(
                res.outcome.reject_kind,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
            );
            assert!(res.heartbeats_raw > 0);
            assert!(res.stub_lean_raw.is_none());
        }

        // 3. `VerifyRequest::with_goal_deps` initializes empty and attaches `goal_dep_stubs`
        let src = "public theorem ok : True := trivial\n";
        let goal_dep = DepStubInput {
            module_name: "Demo.GoalDep".into(),
            tx_cid: [0x77; 32],
            active_cid: [0x88; 32],
            stub_lean_utf8: "axiom g_dep : Prop\n".into(),
            transitive_axioms: vec!["propext".into()],
        };
        let req = VerifyRequest::from_tx(
            Network::Devnet,
            [0x22; 32],
            dummy_proof_tx(src, 1),
            src.into(),
            [0x01; 32],
            &params,
        );
        assert!(req.goal_dep_stubs.is_empty());
        let req = req.with_goal_deps(vec![goal_dep.clone()]);
        assert_eq!(req.goal_dep_stubs, vec![goal_dep]);
    }

    #[test]
    fn mock_verifier_strict_ignores_untrusted_inline_mock_directives_i1() {
        let mv = MockVerifier::new_strict();
        assert!(!mv.allow_inline_directives);
        let params = ProtocolParams::devnet_v1();
        let n1 = [0x01; 32];

        // Untrusted inline directives (`-- @mock` & `"@mock ..."`) MUST be ignored in strict mode!
        let src_comment = "-- @mock reject=2 hb=999999999 infra_error=pwn\npublic theorem ok1 : True := trivial\n";
        let tx1 = dummy_proof_tx(src_comment, 1);
        let r1 = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                tx1.clone(),
                src_comment.into(),
                n1,
                &params,
            ))
            .expect("strict mock verifier must ignore inline infra_error");
        assert_eq!(r1.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
        assert_eq!(r1.outcome.reject_kind, CommitteeOutcome::REJECT_NONE);

        let src_str = "def s : String := \"@mock verdict=REJECT reject=3 tamper=evil\"\npublic theorem ok2 : True := trivial\n";
        let tx2 = dummy_proof_tx(src_str, 1);
        let mut p_route_c = params.clone();
        p_route_c.export_profile = EXPORT_PROFILE_SLIM_ROUTE_C;
        let r2 = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                tx2,
                src_str.into(),
                n1,
                &p_route_c,
            ))
            .unwrap();
        assert_eq!(r2.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);

        // External fault-table rules (`set_rule`) still function in strict mode!
        mv.set_rule(
            Some(n1),
            Some(tx1.tx_cid()),
            MockRule {
                verdict_kind: Some(CommitteeOutcome::VERDICT_REJECT),
                reject_kind: Some(CommitteeOutcome::REJECT_TYPE_ERROR),
                ..Default::default()
            },
        );
        let r1_rule = mv
            .verify(&VerifyRequest::from_tx(
                Network::Devnet,
                [0x22; 32],
                tx1,
                src_comment.into(),
                n1,
                &params,
            ))
            .unwrap();
        assert_eq!(r1_rule.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            r1_rule.outcome.reject_kind,
            CommitteeOutcome::REJECT_TYPE_ERROR
        );
    }
}
