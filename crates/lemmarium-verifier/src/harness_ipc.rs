//! Real Lean 4.36.0 / Multi-Kernel Subprocess JSON IPC `ProofVerifier` (`harness-protocol-v1`).
//!
//! Bridges Rust `lemmarium-node` to `lemmarium-harness`'s `python3 -m verifier.cli`
//! (`--backend=sandbox | shadow-nanoda | shadow | mock`), executing real Lean 4.36.0
//! verification, optional Linux `bwrap --unshare-all` / `systemd-run` cgroup v2 isolation,
//! upstream `Stub.lean` lazy `.olean` compilation, `Lemmarium.KernelGate` `isDefEq` checks,
//! and `Lemmarium.GoalCheck` `goal_close` verification!

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::bundles::{is_reserved_lean_root, validate_module_namespace};
use lemmarium_protocol::types::{
    CommitteeOutcome, ExportedDecl, Network, TAG_TX_GOAL_CREATE, TAG_TX_GOAL_DECOMPOSE,
    TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxPayloadHead, is_valid_lean_ident,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    DepStubInput, HARNESS_SCHEMA_VERSION, ProofVerifier, VerifierInfraError, VerifyRequest,
    VerifyResult,
};

/// Hard cap (4 MiB) on stdout/stderr captured from a single harness subprocess (`P3D-07`).
pub const MAX_IPC_PIPE_BYTES: usize = 4 * 1024 * 1024;

/// Consensus maximum exported declarations per `CommitteeOutcome` (`SPEC-01 §3.2`, `R2D-06`).
const MAX_EXPORTED_DECLS: usize = 128;

/// Consensus maximum byte length for a single `ExportedDecl.name` (`SPEC-01 §3.2`, `R2D-06`).
const MAX_EXPORTED_DECL_NAME_BYTES: usize = 128;

/// Consensus maximum byte length for a single `transitive_axioms` entry (`SPEC-01 §3.2`, `R2D-06`).
const MAX_AXIOM_NAME_BYTES: usize = 128;

/// Consensus maximum `used_dep_cids` entries per `CommitteeOutcome` (`SPEC-01 §3.2`, `R2D-06`).
const MAX_USED_DEP_CIDS: usize = 128;

/// Grace window beyond `req.wall_timeout_sec` allowing Python's inner deadline to emit
/// structured `REJECT(6)` before Rust forcefully kills the subprocess (`P3D-07`).
const HARD_TIMEOUT_GRACE_SECS: u64 = 15;

/// Poll interval for non-blocking `child.try_wait()` under `hard_deadline`.
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Reserved root module namespace prefixes that user modules and dependencies MUST NOT claim (`P3D-01`).
const RESERVED_MODULE_ROOTS: &[&str] = &[
    "Lean",
    "Lake",
    "Init",
    "Std",
    "Mathlib",
    "Lemmarium",
    "LeanExport",
    "_LmrWrap",
];

/// Validate a strict Lean module name (`1..=128` ASCII bytes, dot-separated `[A-Za-z][A-Za-z0-9_]*`,
/// rejecting reserved root prefixes `Lean`, `Lake`, `Init`, `Std`, `Mathlib`, `Lemmarium`,
/// `LeanExport`, `_LmrWrap`) (`P3D-01`).
pub fn validate_strict_module_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err(format!(
            "module name length {} outside 1..=128 bytes",
            name.len()
        ));
    }
    if !name.is_ascii() {
        return Err("module name must be pure ASCII".into());
    }
    let mut segments = name.split('.');
    let first = segments
        .next()
        .ok_or_else(|| "empty module name".to_string())?;
    if RESERVED_MODULE_ROOTS
        .iter()
        .any(|reserved| first.eq_ignore_ascii_case(reserved))
    {
        return Err(format!("module name uses reserved root prefix '{first}'"));
    }
    for seg in std::iter::once(first).chain(segments) {
        let bytes = seg.as_bytes();
        let Some(&head) = bytes.first() else {
            return Err("module name contains empty dot-separated segment".into());
        };
        if !head.is_ascii_alphabetic() {
            return Err(format!(
                "module name segment '{seg}' must start with ASCII letter [A-Za-z]"
            ));
        }
        if !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            return Err(format!(
                "module name segment '{seg}' contains forbidden characters"
            ));
        }
    }
    Ok(())
}

/// Validate a strict Lean declaration identifier (`1..=256` ASCII bytes, dot-separated
/// `[A-Za-z_][A-Za-z0-9_']*`, forbidding whitespace/quotes/newlines/slashes/`..`) (`P3D-02`).
pub fn validate_strict_lean_ident(ident: &str) -> Result<(), String> {
    if ident.is_empty() || ident.len() > 256 {
        return Err(format!(
            "identifier length {} outside 1..=256 bytes",
            ident.len()
        ));
    }
    if !ident.is_ascii() {
        return Err("identifier must be pure ASCII".into());
    }
    for seg in ident.split('.') {
        let bytes = seg.as_bytes();
        let Some(&head) = bytes.first() else {
            return Err("identifier contains empty dot-separated segment".into());
        };
        if !(head.is_ascii_alphabetic() || head == b'_') {
            return Err(format!(
                "identifier segment '{seg}' must start with [A-Za-z_]"
            ));
        }
        if !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'\'')
        {
            return Err(format!(
                "identifier segment '{seg}' contains forbidden characters"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarnessBackend {
    /// Production Lean 4.36.0 C++ kernel + `Lemmarium.Harness` + optional `bwrap`/cgroup sandbox.
    Sandbox,
    /// Lean 4.36.0 C++ primary + Rust `nanoda_bin` shadow kernel (`SPEC-02 §0`).
    ShadowNanoda,
    /// Lean 4.36.0 C++ primary + Mock shadow diffing.
    Shadow,
    /// Python `MockProofVerifier` via JSON IPC (cross-platform IPC bridge test mode).
    Mock,
}

impl HarnessBackend {
    pub const fn as_cli_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::ShadowNanoda => "shadow-nanoda",
            Self::Shadow => "shadow",
            Self::Mock => "mock",
        }
    }
}

#[derive(Clone, Debug)]
pub struct HarnessIpcConfig {
    pub backend: HarnessBackend,
    pub harness_dir: PathBuf,
    pub python_bin: String,
    pub use_bwrap: bool,
    pub use_cgroup: bool,
    pub enforce_prescreen: bool,
    /// Optional explicit Stripped Mathlib + Harness foundation root (`LEMMARIUM_FOUNDATION_DIR`).
    pub foundation_dir: Option<PathBuf>,
}

impl HarnessIpcConfig {
    pub fn new(backend: HarnessBackend, harness_dir: PathBuf) -> Self {
        Self {
            backend,
            harness_dir,
            python_bin: "python3".to_string(),
            use_bwrap: false,
            use_cgroup: false,
            enforce_prescreen: true,
            foundation_dir: None,
        }
    }

    /// Production fail-closed isolation guard (`P3D-07`, `R2D-10`, `SPEC-02 §2.2.1`).
    ///
    /// On production networks (`Mainnet | Testnet`), `HarnessBackend::Mock` is strictly
    /// forbidden, and certified `x86_64-unknown-linux-gnu` `bwrap --unshare-all --seccomp`
    /// (`lmr-seccomp-v1` syscall allowlist) + `cgroup v2` isolation (and prescreening) are mandatory;
    /// non-Linux or non-`x86_64` hosts fail closed for production.
    pub fn validate_for_network(&self, network: Network) -> Result<(), VerifierInfraError> {
        if matches!(network, Network::Mainnet | Network::Testnet)
            && self.backend == HarnessBackend::Mock
        {
            return Err(VerifierInfraError::SandboxStartupFailed(format!(
                "SECURITY VIOLATION: {network:?} strictly forbids HarnessBackend::Mock (use Sandbox, ShadowNanoda, or Shadow)"
            )));
        }
        if !network.is_production() {
            return Ok(());
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            if !self.use_bwrap || !self.use_cgroup {
                return Err(VerifierInfraError::SandboxStartupFailed(format!(
                    "SECURITY VIOLATION: {network:?} requires x86_64 Linux bwrap+seccomp + cgroup v2 isolation (use_bwrap={}, use_cgroup={})",
                    self.use_bwrap, self.use_cgroup
                )));
            }
            if !self.enforce_prescreen {
                return Err(VerifierInfraError::SandboxStartupFailed(format!(
                    "SECURITY VIOLATION: {network:?} requires enforce_prescreen=true"
                )));
            }
            Ok(())
        }
        #[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
        {
            Err(VerifierInfraError::SandboxStartupFailed(format!(
                "SECURITY VIOLATION: {network:?} requires certified x86_64-unknown-linux-gnu bwrap+seccomp sandbox isolation, unsupported target_arch='{}'",
                std::env::consts::ARCH
            )))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(VerifierInfraError::SandboxStartupFailed(format!(
                "SECURITY VIOLATION: {network:?} requires certified x86_64-unknown-linux-gnu bwrap+seccomp + cgroup v2 sandbox isolation, which is unavailable on target_os='{}'",
                std::env::consts::OS
            )))
        }
    }
}

/// Production subprocess `ProofVerifier` invoking `lemmarium-harness` (`verifier.cli`).
pub struct HarnessIpcVerifier {
    cfg: HarnessIpcConfig,
}

impl HarnessIpcVerifier {
    pub fn new(cfg: HarnessIpcConfig) -> Result<Self, String> {
        let cli_py = cfg.harness_dir.join("verifier").join("cli.py");
        if !cli_py.is_file() {
            return Err(format!(
                "lemmarium-harness verifier/cli.py not found under '{}' (pass --harness-dir <PATH>)",
                cfg.harness_dir.display()
            ));
        }
        Ok(Self { cfg })
    }

    pub fn config(&self) -> &HarnessIpcConfig {
        &self.cfg
    }
}

#[derive(Debug, Deserialize)]
struct WireExportedDecl {
    name: String,
    kind: u8,
    pe_type_hash: String,
}

#[derive(Debug, Deserialize)]
struct WireVerifyOutcome {
    schema_version: String,
    export_profile: u8,
    verdict_kind: u8,
    reject_kind: u8,
    error: String,
    heartbeats_raw: u64,
    exported_decls: Vec<WireExportedDecl>,
    transitive_axioms: Vec<String>,
    used_dep_cids: Vec<String>,
    stub_sha256: String,
}

#[derive(Debug, Deserialize)]
struct WireVerifyTxResponse {
    schema_version: String,
    #[serde(default)]
    infra_error: Option<String>,
    #[serde(default)]
    verify: Option<WireVerifyOutcome>,
    #[serde(default)]
    goal_match: u8,
    #[serde(default)]
    matched_decl: Option<String>,
    #[serde(default)]
    stub_text: Option<String>,
}

fn parse_hex32(s: &str, label: &str) -> Result<Hash32, VerifierInfraError> {
    let bytes = hex::decode(s).map_err(|e| {
        VerifierInfraError::InternalExporterError(format!("invalid hex for {label} '{s}': {e}"))
    })?;
    if bytes.len() != 32 {
        return Err(VerifierInfraError::InternalExporterError(format!(
            "{label} must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn make_deterministic_reject(
    req: &VerifyRequest,
    tx_cid: Hash32,
    foundation: &str,
    reject_kind: u8,
    heartbeats_raw: u64,
    error: String,
) -> VerifyResult {
    let mut outcome = CommitteeOutcome {
        tx_cid,
        block_ref: req.tx_header.block_ref,
        verdict_kind: CommitteeOutcome::VERDICT_REJECT,
        reject_kind,
        verdict_hash: [0u8; 32],
        stub_cid: None,
        goal_match: CommitteeOutcome::GOAL_MATCH_NONE,
        matched_decl: None,
        used_dep_cids: Vec::new(),
        transitive_axioms: Vec::new(),
        exported_decls: Vec::new(),
    };
    outcome.verdict_hash = outcome.calc_verdict_hash(req.network, &req.genesis_hash, foundation);
    VerifyResult {
        schema_version: HARNESS_SCHEMA_VERSION,
        export_profile: req.export_profile,
        outcome,
        heartbeats_raw,
        stub_lean_raw: None,
        simulated_delay_ms: 0,
        error,
    }
}

fn serialize_dep_stub_json(d: &DepStubInput) -> serde_json::Value {
    json!({
        "mod_name": d.module_name,
        "tx_cid": hex::encode(d.tx_cid),
        "active_cid": hex::encode(d.active_cid),
        "stub_lean": d.stub_lean_utf8,
        "transitive_axioms": d.transitive_axioms,
    })
}

enum PreSpawnDecision {
    Ready {
        payload: serde_json::Value,
        tx_cid: Hash32,
        action_tag: u8,
        foundation: String,
    },
    DeterministicReject(Box<VerifyResult>),
}

/// Validate untrusted transaction identifiers/context locally in Rust (`P3D-01`, `P3D-02`,
/// `P3D-03`, `P3D-05`) and build the `op: "verify_tx"` JSON IPC payload before spawning Python.
fn prepare_verify_tx(
    cfg: &HarnessIpcConfig,
    req: &VerifyRequest,
) -> Result<PreSpawnDecision, VerifierInfraError> {
    cfg.validate_for_network(req.network)?;

    let tx_cid = req.tx_header.tx_cid();
    let tx_cid_hex = hex::encode(tx_cid);

    let (Some(foundation), Some(cu_declared), Some(deps_lock)) = (
        req.tx_header.payload_head.foundation_opt(),
        req.tx_header.payload_head.compute_units_opt(),
        req.tx_header.payload_head.deps_lock_opt(),
    ) else {
        return Err(VerifierInfraError::InternalExporterError(
            "non-compile tx passed to HarnessIpcVerifier".into(),
        ));
    };
    let action_tag = req.tx_header.payload_head.tag();

    // Validate every upstream dependency module name in `deps_lock` and `req.dep_stubs` (`P3D-01`).
    for dep_mod in deps_lock.keys() {
        if let Err(reason) = validate_strict_module_name(dep_mod) {
            return Ok(PreSpawnDecision::DeterministicReject(Box::new(
                make_deterministic_reject(
                    req,
                    tx_cid,
                    foundation,
                    CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                    0,
                    format!("invalid deps_lock module_name '{dep_mod}': {reason}"),
                ),
            )));
        }
    }
    for dep in &req.dep_stubs {
        if let Err(reason) = validate_strict_module_name(&dep.module_name) {
            return Ok(PreSpawnDecision::DeterministicReject(Box::new(
                make_deterministic_reject(
                    req,
                    tx_cid,
                    foundation,
                    CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                    0,
                    format!("invalid dep module_name '{}': {reason}", dep.module_name),
                ),
            )));
        }
    }

    let (mod_name, goal_close_json) = match &req.tx_header.payload_head {
        TxPayloadHead::ProofSubmit {
            module_name,
            goal_close,
            ..
        } => {
            if let Err(reason) = validate_strict_module_name(module_name) {
                return Ok(PreSpawnDecision::DeterministicReject(Box::new(
                    make_deterministic_reject(
                        req,
                        tx_cid,
                        foundation,
                        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                        0,
                        format!("invalid module_name '{module_name}': {reason}"),
                    ),
                )));
            }
            // Enforce `R2D-06` / `SPEC-01 §1.1`: match `compile_tx.rs` module namespace ownership
            // BEFORE spawning Python so foreign `U_<victim>.*` / reserved namespaces pay `REJECT(4)`
            // with zero Checker CPU burn!
            if let Err(reason) = validate_module_namespace(module_name, &req.tx_header.sender) {
                return Ok(PreSpawnDecision::DeterministicReject(Box::new(
                    make_deterministic_reject(
                        req,
                        tx_cid,
                        foundation,
                        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                        0,
                        format!("invalid module_name namespace '{module_name}': {reason}"),
                    ),
                )));
            }
            let gc = match goal_close {
                Some(gc) => {
                    if let Err(reason) = validate_strict_lean_ident(&gc.target_decl) {
                        return Ok(PreSpawnDecision::DeterministicReject(Box::new(
                            make_deterministic_reject(
                                req,
                                tx_cid,
                                foundation,
                                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                                0,
                                format!(
                                    "invalid goal_close.target_decl '{}': {reason}",
                                    gc.target_decl
                                ),
                            ),
                        )));
                    }
                    let stmt = req.goal_close_statement_utf8.as_deref().ok_or_else(|| {
                        VerifierInfraError::DepsUnavailable(format!(
                            "missing open goal statement for '{}'",
                            gc.goal_id
                        ))
                    })?;
                    Some(json!({
                        "goal_id": gc.goal_id,
                        "target_decl": gc.target_decl,
                        "statement_lean": stmt,
                        "statement_utf8": stmt,
                    }))
                }
                None => None,
            };
            (module_name.as_str(), gc)
        }
        TxPayloadHead::ProofPatch { target_tx_cid, .. } => {
            let Some(req_target) = req.patch_target_tx_cid else {
                return Err(VerifierInfraError::DepsUnavailable(format!(
                    "missing patch_target_tx_cid for 0x03 PROOF_PATCH targeting {}",
                    hex::encode(target_tx_cid)
                )));
            };
            if req_target != *target_tx_cid {
                return Err(VerifierInfraError::InternalExporterError(format!(
                    "patch_target_tx_cid mismatch: request {} != tx_header {}",
                    hex::encode(req_target),
                    hex::encode(target_tx_cid)
                )));
            }
            if req.root_stub_lean_utf8.is_none() {
                return Err(VerifierInfraError::DepsUnavailable(format!(
                    "missing root_stub_lean_utf8 for 0x03 PROOF_PATCH targeting {}",
                    hex::encode(target_tx_cid)
                )));
            }
            if deps_lock.values().any(|cid| cid == target_tx_cid)
                || req
                    .dep_stubs
                    .iter()
                    .any(|d| d.tx_cid == *target_tx_cid || d.active_cid == *target_tx_cid)
            {
                return Ok(PreSpawnDecision::DeterministicReject(Box::new(
                    make_deterministic_reject(
                        req,
                        tx_cid,
                        foundation,
                        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                        0,
                        format!(
                            "0x03 PROOF_PATCH cannot self-depend on target_tx_cid {}",
                            hex::encode(target_tx_cid)
                        ),
                    ),
                )));
            }
            // Validate every optional root re-projection dependency module name (`R2D-03b`).
            for root_dep in &req.root_dep_stubs {
                if let Err(reason) = validate_strict_module_name(&root_dep.module_name) {
                    return Ok(PreSpawnDecision::DeterministicReject(Box::new(
                        make_deterministic_reject(
                            req,
                            tx_cid,
                            foundation,
                            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                            0,
                            format!(
                                "invalid root_dep module_name '{}': {reason}",
                                root_dep.module_name
                            ),
                        ),
                    )));
                }
            }
            ("LmrPatchMod", None)
        }
        TxPayloadHead::GoalCreate { .. } => ("LmrGoalCreate", None),
        TxPayloadHead::GoalDecompose {
            parent_goal_id,
            subgoals,
            ..
        } => {
            let sg_count = req.subgoal_sources_utf8.len();
            if !(2..=32).contains(&sg_count)
                || !(2..=32).contains(&subgoals.len())
                || sg_count != subgoals.len()
            {
                return Ok(PreSpawnDecision::DeterministicReject(Box::new(
                    make_deterministic_reject(
                        req,
                        tx_cid,
                        foundation,
                        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                        0,
                        format!(
                            "0x22 GOAL_DECOMPOSE subgoal count invalid: header={}, subgoals_utf8={sg_count} (required 2..=32 matching)",
                            subgoals.len()
                        ),
                    ),
                )));
            }
            if req.parent_goal_statement_utf8.is_none() {
                return Err(VerifierInfraError::DepsUnavailable(format!(
                    "missing parent goal statement for 0x22 GOAL_DECOMPOSE parent '{parent_goal_id}'"
                )));
            }
            ("LmrGoalDecompose", None)
        }
        _ => unreachable!(),
    };

    // Validate every optional target/parent goal dependency module name (`R3D-03`).
    if matches!(action_tag, TAG_TX_PROOF_SUBMIT | TAG_TX_GOAL_DECOMPOSE)
        && !req.goal_dep_stubs.is_empty()
    {
        for goal_dep in &req.goal_dep_stubs {
            if let Err(reason) = validate_strict_module_name(&goal_dep.module_name) {
                return Ok(PreSpawnDecision::DeterministicReject(Box::new(
                    make_deterministic_reject(
                        req,
                        tx_cid,
                        foundation,
                        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                        0,
                        format!(
                            "invalid goal_dep module_name '{}': {reason}",
                            goal_dep.module_name
                        ),
                    ),
                )));
            }
        }
    }

    let budget_raw = (cu_declared as u64).saturating_mul(req.heartbeats_raw_per_cu);
    let deps_json: Vec<serde_json::Value> = req
        .dep_stubs
        .iter()
        .map(serialize_dep_stub_json)
        .collect();
    let patch_target_tx_cid_hex = req.patch_target_tx_cid.map(hex::encode);

    let mut payload = json!({
        "schema_version": HARNESS_SCHEMA_VERSION,
        "op": "verify_tx",
        "action_tag": action_tag,
        "mod_name": mod_name,
        "source": req.source_utf8,
        "base_env_id": foundation,
        "export_profile": req.export_profile,
        "tx_cid": tx_cid_hex,
        "budget_raw": budget_raw,
        "cu_declared": cu_declared,
        "heartbeats_raw_per_cu": req.heartbeats_raw_per_cu,
        "node_id": hex::encode(req.node_id),
        "use_bwrap": cfg.use_bwrap,
        "use_cgroup": cfg.use_cgroup,
        "wall_timeout_sec": req.wall_timeout_sec,
        "deps": deps_json,
        "goal_close": goal_close_json,
        "subgoals_utf8": req.subgoal_sources_utf8,
        "parent_goal_statement_utf8": req.parent_goal_statement_utf8,
        "patch_target_tx_cid": patch_target_tx_cid_hex,
        "root_stub_lean": req.root_stub_lean_utf8,
    });
    if action_tag == TAG_TX_PROOF_PATCH && !req.root_dep_stubs.is_empty() {
        let root_deps_json: Vec<serde_json::Value> = req
            .root_dep_stubs
            .iter()
            .map(serialize_dep_stub_json)
            .collect();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "root_deps".to_string(),
                serde_json::Value::Array(root_deps_json),
            );
        }
    }
    if matches!(action_tag, TAG_TX_PROOF_SUBMIT | TAG_TX_GOAL_DECOMPOSE)
        && !req.goal_dep_stubs.is_empty()
    {
        let goal_deps_json: Vec<serde_json::Value> = req
            .goal_dep_stubs
            .iter()
            .map(serialize_dep_stub_json)
            .collect();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "goal_deps".to_string(),
                serde_json::Value::Array(goal_deps_json),
            );
        }
    }

    Ok(PreSpawnDecision::Ready {
        payload,
        tx_cid,
        action_tag,
        foundation: foundation.to_string(),
    })
}

/// Read up to `max_bytes` from a pipe without risking runaway child OOM (`P3D-07`).
/// Returns `(bytes, truncated)` where `truncated == true` iff the stream produced `> max_bytes`.
fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    reader.by_ref().take(limit).read_to_end(&mut buf)?;
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    Ok((buf, truncated))
}

enum SubprocessResult {
    Exited {
        status: ExitStatus,
        stdout: Vec<u8>,
        stdout_truncated: bool,
        stderr: Vec<u8>,
        stdin_err: Option<String>,
    },
    TimedOut,
}

/// Spawn a subprocess with bounded stdout/stderr reader threads, async stdin feeding,
/// and a hard wall-clock deadline that kills and reaps hung children (`P3D-07`).
fn run_subprocess_bounded(
    mut cmd: Command,
    stdin_bytes: Vec<u8>,
    hard_timeout: Duration,
    python_bin: &str,
) -> Result<SubprocessResult, VerifierInfraError> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        VerifierInfraError::SandboxStartupFailed(format!(
            "failed to spawn '{python_bin} -m verifier.cli': {e}"
        ))
    })?;

    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VerifierInfraError::SandboxStartupFailed(
            "missing harness stdout pipe".into(),
        ));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VerifierInfraError::SandboxStartupFailed(
            "missing harness stderr pipe".into(),
        ));
    };
    let stdin_pipe = child.stdin.take();

    let stdout_handle = thread::spawn(move || read_bounded(stdout_pipe, MAX_IPC_PIPE_BYTES));
    let stderr_handle = thread::spawn(move || read_bounded(stderr_pipe, MAX_IPC_PIPE_BYTES));
    let stdin_handle =
        stdin_pipe.map(|mut stdin| thread::spawn(move || stdin.write_all(&stdin_bytes)));

    let hard_deadline = Instant::now()
        .checked_add(hard_timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400));

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= hard_deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(CHILD_POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdin_handle {
                    let _ = h.join();
                }
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(VerifierInfraError::SandboxStartupFailed(format!(
                    "wait harness child: {e}"
                )));
            }
        }
    };

    let Some(status) = status else {
        if let Some(h) = stdin_handle {
            let _ = h.join();
        }
        let _ = stdout_handle.join();
        let _ = stderr_handle.join();
        return Ok(SubprocessResult::TimedOut);
    };

    let stdin_err = stdin_handle.and_then(|h| match h.join() {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(format!("write harness stdin: {e}")),
        Err(_) => Some("harness stdin writer thread panicked".to_string()),
    });
    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| {
            VerifierInfraError::SandboxStartupFailed("harness stdout reader thread panicked".into())
        })?
        .map_err(|e| {
            VerifierInfraError::SandboxStartupFailed(format!("read harness stdout: {e}"))
        })?;
    let (stderr, _stderr_truncated) = stderr_handle
        .join()
        .map_err(|_| {
            VerifierInfraError::SandboxStartupFailed("harness stderr reader thread panicked".into())
        })?
        .map_err(|e| {
            VerifierInfraError::SandboxStartupFailed(format!("read harness stderr: {e}"))
        })?;

    Ok(SubprocessResult::Exited {
        status,
        stdout,
        stdout_truncated,
        stderr,
        stdin_err,
    })
}

/// Parse and enforce strict consensus output invariants (`P3D-04`, `P3D-05`, `P3D-10`)
/// over the harness CLI JSON response.
fn parse_and_harden_response(
    req: &VerifyRequest,
    tx_cid: Hash32,
    action_tag: u8,
    foundation: &str,
    stdout_str: &str,
) -> Result<VerifyResult, VerifierInfraError> {
    let resp: WireVerifyTxResponse = serde_json::from_str(stdout_str).map_err(|e| {
        VerifierInfraError::InternalExporterError(format!(
            "invalid harness JSON stdout: {e} (raw='{}')",
            stdout_str.chars().take(300).collect::<String>()
        ))
    })?;

    if resp.schema_version != HARNESS_SCHEMA_VERSION {
        return Err(VerifierInfraError::InternalExporterError(format!(
            "unexpected harness schema_version '{}'",
            resp.schema_version
        )));
    }
    if let Some(msg) = resp.infra_error {
        return Err(VerifierInfraError::SandboxStartupFailed(msg));
    }
    let wire = resp.verify.ok_or_else(|| {
        VerifierInfraError::InternalExporterError(
            "missing 'verify' object in harness response".into(),
        )
    })?;
    if wire.schema_version != HARNESS_SCHEMA_VERSION {
        return Err(VerifierInfraError::InternalExporterError(format!(
            "unexpected VerifyOutcome schema_version '{}'",
            wire.schema_version
        )));
    }

    match wire.verdict_kind {
        CommitteeOutcome::VERDICT_PASS => {
            if wire.reject_kind != CommitteeOutcome::REJECT_NONE {
                return Err(VerifierInfraError::InternalExporterError(format!(
                    "harness PASS returned non-zero reject_kind {}",
                    wire.reject_kind
                )));
            }
        }
        CommitteeOutcome::VERDICT_REJECT => {
            if !(1..=6).contains(&wire.reject_kind) {
                return Err(VerifierInfraError::InternalExporterError(format!(
                    "harness REJECT returned invalid reject_kind {}",
                    wire.reject_kind
                )));
            }
        }
        other => {
            return Err(VerifierInfraError::InternalExporterError(format!(
                "harness returned invalid verdict_kind {other}"
            )));
        }
    }

    let is_pass = wire.verdict_kind == CommitteeOutcome::VERDICT_PASS;
    let mut exported_decls = Vec::with_capacity(wire.exported_decls.len());
    if is_pass {
        for d in wire.exported_decls {
            if !(1..=5).contains(&d.kind) {
                return Err(VerifierInfraError::InternalExporterError(format!(
                    "harness exported_decl '{}' has invalid kind {}",
                    d.name, d.kind
                )));
            }
            if d.name.is_empty() {
                return Err(VerifierInfraError::InternalExporterError(
                    "harness exported_decl has empty name".into(),
                ));
            }
            exported_decls.push(ExportedDecl {
                name: d.name,
                kind: d.kind,
                type_hash: parse_hex32(&d.pe_type_hash, "pe_type_hash")?,
            });
        }
        exported_decls.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        exported_decls.dedup_by(|a, b| a.name == b.name);
    }

    let allowed_dep_root_cids: BTreeSet<Hash32> = req.dep_stubs.iter().map(|d| d.tx_cid).collect();
    let mut used_dep_cids = Vec::with_capacity(wire.used_dep_cids.len());
    if is_pass {
        for c in wire.used_dep_cids {
            let cid = parse_hex32(&c, "used_dep_cid")?;
            if !allowed_dep_root_cids.contains(&cid) {
                return Err(VerifierInfraError::InternalExporterError(format!(
                    "harness reported used_dep_cid {} not in provided dep_stubs root tx_cids",
                    hex::encode(cid)
                )));
            }
            used_dep_cids.push(cid);
        }
        used_dep_cids.sort();
        used_dep_cids.dedup();
    }

    let mut transitive_axioms =
        if is_pass || wire.reject_kind == CommitteeOutcome::REJECT_AXIOM_VIOLATION {
            wire.transitive_axioms
        } else {
            Vec::new()
        };
    if transitive_axioms.iter().any(String::is_empty) {
        return Err(VerifierInfraError::InternalExporterError(
            "harness returned empty transitive_axioms entry".into(),
        ));
    }
    transitive_axioms.sort();
    transitive_axioms.dedup();
    transitive_axioms.truncate(16);

    let (stub_lean_raw, stub_cid) = if is_pass {
        if let Some(stub_txt) = resp.stub_text {
            let raw = stub_txt.into_bytes();
            let computed_cid = sha256(&raw);
            if !wire.stub_sha256.is_empty() {
                let expected_cid = parse_hex32(&wire.stub_sha256, "stub_sha256")?;
                if computed_cid != expected_cid {
                    return Err(VerifierInfraError::InternalExporterError(format!(
                        "harness stub_text SHA-256 mismatch: computed {} != reported {}",
                        hex::encode(computed_cid),
                        wire.stub_sha256
                    )));
                }
            }
            (Some(raw), Some(computed_cid))
        } else if !wire.stub_sha256.is_empty() {
            return Err(VerifierInfraError::InternalExporterError(
                "harness reported non-empty stub_sha256 without stub_text payload".into(),
            ));
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    // Enforce `P3D-10`: `0x20 GOAL_CREATE` and `0x22 GOAL_DECOMPOSE` PASS MUST have empty
    // `exported_decls` and `stub_cid == None`.
    if is_pass && matches!(action_tag, TAG_TX_GOAL_CREATE | TAG_TX_GOAL_DECOMPOSE) {
        if !exported_decls.is_empty() {
            return Err(VerifierInfraError::InternalExporterError(format!(
                "action_tag 0x{action_tag:02x} PASS must have empty exported_decls, got {}",
                exported_decls.len()
            )));
        }
        if stub_cid.is_some() || stub_lean_raw.is_some() {
            return Err(VerifierInfraError::InternalExporterError(format!(
                "action_tag 0x{action_tag:02x} PASS must have stub_cid == None"
            )));
        }
        if resp.goal_match != CommitteeOutcome::GOAL_MATCH_NONE || resp.matched_decl.is_some() {
            return Err(VerifierInfraError::InternalExporterError(format!(
                "action_tag 0x{action_tag:02x} PASS must have goal_match == 0 and matched_decl == None"
            )));
        }
    }
    if is_pass
        && matches!(action_tag, TAG_TX_PROOF_SUBMIT | TAG_TX_PROOF_PATCH)
        && stub_cid.is_none()
    {
        return Err(VerifierInfraError::InternalExporterError(format!(
            "action_tag 0x{action_tag:02x} PASS missing stub_text / stub_cid"
        )));
    }

    // Check exporter-level `goal_match` / `matched_decl` protocol invariants BEFORE user-level
    // deterministic `REJECT(4)` downgrades so genuine exporter bugs still surface as Priority-0.
    let goal_close_spec = match &req.tx_header.payload_head {
        TxPayloadHead::ProofSubmit { goal_close, .. } => goal_close.as_ref(),
        _ => None,
    };
    if is_pass {
        if matches!((action_tag, goal_close_spec), (TAG_TX_PROOF_SUBMIT, Some(_))) {
            if resp.goal_match > CommitteeOutcome::GOAL_MATCH_REFUTED {
                return Err(VerifierInfraError::InternalExporterError(format!(
                    "harness returned invalid goal_match {}",
                    resp.goal_match
                )));
            }
        } else if resp.goal_match != CommitteeOutcome::GOAL_MATCH_NONE
            || resp.matched_decl.is_some()
        {
            return Err(VerifierInfraError::InternalExporterError(format!(
                "action_tag 0x{action_tag:02x} without goal_close returned non-empty goal_match/matched_decl"
            )));
        }
    }

    // Enforce `R2D-06` deterministic user-caused `CommitteeOutcome` & `compile_tx.rs` consensus
    // constraints: downgrade violations cleanly to paid `REJECT(4 = REJECT_SYNTAX_OR_CANONICAL)`
    // preserving `wire.heartbeats_raw` and recomputing `verdict_hash`, instead of failing with
    // unbilled Priority-0 `VerifierInfraError::InternalExporterError`!
    if is_pass {
        if exported_decls.len() > MAX_EXPORTED_DECLS {
            return Ok(make_deterministic_reject(
                req,
                tx_cid,
                foundation,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                wire.heartbeats_raw,
                format!(
                    "exported_decls count {} exceeds consensus limit {MAX_EXPORTED_DECLS}",
                    exported_decls.len()
                ),
            ));
        }
        for d in &exported_decls {
            if d.name.len() > MAX_EXPORTED_DECL_NAME_BYTES {
                return Ok(make_deterministic_reject(
                    req,
                    tx_cid,
                    foundation,
                    CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                    wire.heartbeats_raw,
                    format!(
                        "exported declaration name '{}' length {} exceeds {MAX_EXPORTED_DECL_NAME_BYTES}-byte consensus limit",
                        d.name,
                        d.name.len()
                    ),
                ));
            }
            if !is_valid_lean_ident(&d.name) {
                return Ok(make_deterministic_reject(
                    req,
                    tx_cid,
                    foundation,
                    CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                    wire.heartbeats_raw,
                    format!(
                        "exported declaration name '{}' is not a valid ASCII Lean identifier",
                        d.name
                    ),
                ));
            }
            // Enforce `R3D-02`: `0x01` / `0x03` exported declarations MUST NOT use reserved Lean
            // root namespaces (case-insensitive, matching `compile_tx.rs:303-308, 372-377`).
            if matches!(action_tag, TAG_TX_PROOF_SUBMIT | TAG_TX_PROOF_PATCH) {
                let root_seg = d.name.split('.').next().unwrap_or("");
                if is_reserved_lean_root(root_seg) {
                    return Ok(make_deterministic_reject(
                        req,
                        tx_cid,
                        foundation,
                        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                        wire.heartbeats_raw,
                        format!(
                            "exported declaration '{}' uses reserved Lean root namespace '{root_seg}'",
                            d.name
                        ),
                    ));
                }
            }
        }
        if used_dep_cids.len() > MAX_USED_DEP_CIDS {
            return Ok(make_deterministic_reject(
                req,
                tx_cid,
                foundation,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                wire.heartbeats_raw,
                format!(
                    "used_dep_cids count {} exceeds consensus limit {MAX_USED_DEP_CIDS}",
                    used_dep_cids.len()
                ),
            ));
        }
        // Enforce `R3D-02`: every `used_dep_cid` on `PASS` MUST appear in the tx's declared
        // `deps_lock` values (matching `compile_tx.rs:261-268`). Unknown CIDs absent even from
        // `req.dep_stubs` already failed above as `InternalExporterError`; transitive deps present
        // in `req.dep_stubs` but omitted from `deps_lock` downgrade cleanly to billed `REJECT(4)`.
        let locked_cids: BTreeSet<Hash32> = req
            .tx_header
            .payload_head
            .deps_lock_opt()
            .map(|m| m.values().copied().collect())
            .unwrap_or_default();
        for dep_cid in &used_dep_cids {
            if !locked_cids.contains(dep_cid) {
                return Ok(make_deterministic_reject(
                    req,
                    tx_cid,
                    foundation,
                    CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                    wire.heartbeats_raw,
                    format!(
                        "used_dep_cid {} is absent from declared deps_lock",
                        hex::encode(dep_cid)
                    ),
                ));
            }
        }
        if let Some(long_ax) = transitive_axioms
            .iter()
            .find(|ax| ax.len() > MAX_AXIOM_NAME_BYTES)
        {
            return Ok(make_deterministic_reject(
                req,
                tx_cid,
                foundation,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                wire.heartbeats_raw,
                format!(
                    "transitive axiom name '{long_ax}' length {} exceeds {MAX_AXIOM_NAME_BYTES}-byte consensus limit",
                    long_ax.len()
                ),
            ));
        }
    } else if wire.reject_kind == CommitteeOutcome::REJECT_AXIOM_VIOLATION
        && let Some(long_ax) = transitive_axioms
            .iter()
            .find(|ax| ax.len() > MAX_AXIOM_NAME_BYTES)
    {
        return Ok(make_deterministic_reject(
            req,
            tx_cid,
            foundation,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
            wire.heartbeats_raw,
            format!(
                "axiom violation name '{long_ax}' length {} exceeds {MAX_AXIOM_NAME_BYTES}-byte consensus limit",
                long_ax.len()
            ),
        ));
    }

    // Enforce `SPEC-01 §1.1`: personal `U_<hex16>.*` modules MUST export ONLY declarations
    // under `U_<hex16>.*`, and NO module may export declarations stealing another wallet's `U_*`!
    // Downgrade deterministically to paid `REJECT(4 = REJECT_SYNTAX_OR_CANONICAL)` so attackers
    // cannot burn free Checker CPU with un-includable `PASS` records!
    if is_pass
        && let TxPayloadHead::ProofSubmit { module_name, .. } = &req.tx_header.payload_head
    {
        let personal_prefix = format!("U_{}", hex::encode(&req.tx_header.sender[..8]));
        let is_personal_mod = module_name.starts_with("U_");
        for d in &exported_decls {
            let root_seg = d.name.split('.').next().unwrap_or("");
            if is_personal_mod {
                if root_seg != personal_prefix || !d.name.contains('.') {
                    return Ok(make_deterministic_reject(
                        req,
                        tx_cid,
                        foundation,
                        CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                        wire.heartbeats_raw,
                        format!(
                            "0x01 personal module '{module_name}' exported declaration '{}' outside sender namespace '{personal_prefix}.*'",
                            d.name
                        ),
                    ));
                }
            } else if root_seg.starts_with("U_") && root_seg != personal_prefix {
                return Ok(make_deterministic_reject(
                    req,
                    tx_cid,
                    foundation,
                    CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL,
                    wire.heartbeats_raw,
                    format!(
                        "0x01 exported declaration '{}' steals another wallet's U_* namespace (expected '{personal_prefix}.*')",
                        d.name
                    ),
                ));
            }
        }
    }

    // Enforce `P3D-04`: `0x01` PASS with `goal_match ∈ {1, 2}` MUST match `goal_close.target_decl`
    // AND exist in `exported_decls` with `kind == 1` (theorem/lemma); otherwise downgrade to `REJECT(5)`.
    let (final_goal_match, final_matched_decl) = if !is_pass {
        (CommitteeOutcome::GOAL_MATCH_NONE, None)
    } else if let (TAG_TX_PROOF_SUBMIT, Some(gc)) = (action_tag, goal_close_spec) {
        match resp.goal_match {
            CommitteeOutcome::GOAL_MATCH_PROVED | CommitteeOutcome::GOAL_MATCH_REFUTED => {
                let decl_ok = resp.matched_decl.as_deref() == Some(gc.target_decl.as_str())
                    && exported_decls
                        .iter()
                        .any(|d| d.name == gc.target_decl && d.kind == 1);
                if !decl_ok {
                    return Ok(make_deterministic_reject(
                        req,
                        tx_cid,
                        foundation,
                        CommitteeOutcome::REJECT_INVALID_GOAL_OR_BRIDGE,
                        wire.heartbeats_raw,
                        format!(
                            "goal_close matched_decl '{:?}' is not exported theorem '{}' (kind=1)",
                            resp.matched_decl, gc.target_decl
                        ),
                    ));
                }
                (resp.goal_match, Some(gc.target_decl.clone()))
            }
            CommitteeOutcome::GOAL_MATCH_NONE => {
                return Ok(make_deterministic_reject(
                    req,
                    tx_cid,
                    foundation,
                    CommitteeOutcome::REJECT_INVALID_GOAL_OR_BRIDGE,
                    wire.heartbeats_raw,
                    format!(
                        "goal_close PASS returned GOAL_MATCH_NONE for '{}'",
                        gc.goal_id
                    ),
                ));
            }
            _ => unreachable!("goal_match > 2 already rejected as InternalExporterError"),
        }
    } else {
        (CommitteeOutcome::GOAL_MATCH_NONE, None)
    };

    let final_hb =
        if !is_pass && wire.reject_kind == CommitteeOutcome::REJECT_RESOURCE_LIMIT_EXCEEDED {
            0
        } else {
            wire.heartbeats_raw
        };

    let mut outcome = CommitteeOutcome {
        tx_cid,
        block_ref: req.tx_header.block_ref,
        verdict_kind: wire.verdict_kind,
        reject_kind: wire.reject_kind,
        verdict_hash: [0u8; 32],
        stub_cid,
        goal_match: final_goal_match,
        matched_decl: final_matched_decl,
        used_dep_cids,
        transitive_axioms,
        exported_decls,
    };
    outcome.verdict_hash = outcome.calc_verdict_hash(req.network, &req.genesis_hash, foundation);
    outcome.validate_invariants().map_err(|e| {
        VerifierInfraError::InternalExporterError(format!("invalid CommitteeOutcome invariants: {e}"))
    })?;

    Ok(VerifyResult {
        schema_version: HARNESS_SCHEMA_VERSION,
        export_profile: wire.export_profile,
        outcome,
        heartbeats_raw: final_hb,
        stub_lean_raw,
        simulated_delay_ms: 0,
        error: wire.error,
    })
}

impl ProofVerifier for HarnessIpcVerifier {
    fn verify(&self, req: &VerifyRequest) -> Result<VerifyResult, VerifierInfraError> {
        let (payload, tx_cid, action_tag, foundation) = match prepare_verify_tx(&self.cfg, req)? {
            PreSpawnDecision::DeterministicReject(res) => return Ok(*res),
            PreSpawnDecision::Ready {
                payload,
                tx_cid,
                action_tag,
                foundation,
            } => (payload, tx_cid, action_tag, foundation),
        };

        let req_bytes = serde_json::to_vec(&payload).map_err(|e| {
            VerifierInfraError::InternalExporterError(format!("serialize verify_tx JSON: {e}"))
        })?;

        let mut cmd = Command::new(&self.cfg.python_bin);
        cmd.current_dir(&self.cfg.harness_dir).args([
            "-m",
            "verifier.cli",
            "--backend",
            self.cfg.backend.as_cli_str(),
        ]);
        if let Some(fdir) = &self.cfg.foundation_dir {
            cmd.env("LEMMARIUM_FOUNDATION_DIR", fdir);
        }
        if !self.cfg.enforce_prescreen {
            cmd.arg("--no-prescreen");
        }

        let hard_timeout_secs = req
            .wall_timeout_sec
            .saturating_add(HARD_TIMEOUT_GRACE_SECS)
            .max(HARD_TIMEOUT_GRACE_SECS);
        let SubprocessResult::Exited {
            status,
            stdout,
            stdout_truncated,
            stderr,
            stdin_err,
        } = run_subprocess_bounded(
            cmd,
            req_bytes,
            Duration::from_secs(hard_timeout_secs),
            &self.cfg.python_bin,
        )?
        else {
            return Ok(make_deterministic_reject(
                req,
                tx_cid,
                &foundation,
                CommitteeOutcome::REJECT_RESOURCE_LIMIT_EXCEEDED,
                0,
                format!(
                    "harness subprocess exceeded hard wall-clock deadline ({hard_timeout_secs}s)"
                ),
            ));
        };

        let stdout_str = String::from_utf8_lossy(&stdout);
        let stderr_str = String::from_utf8_lossy(&stderr);

        // Exit code 2 denotes structured Priority-0 VerifierInfraError from harness CLI
        if status.code() == Some(2) {
            if !stdout_truncated
                && let Ok(resp) = serde_json::from_str::<WireVerifyTxResponse>(&stdout_str)
                && let Some(msg) = resp.infra_error
            {
                return Err(VerifierInfraError::SandboxStartupFailed(msg));
            }
            return Err(VerifierInfraError::SandboxStartupFailed(format!(
                "harness infra error (exit 2): {}",
                stderr_str.trim()
            )));
        }

        if !status.success() {
            return Err(VerifierInfraError::SandboxStartupFailed(format!(
                "harness exited {status}: stdout='{}' stderr='{}'",
                stdout_str.chars().take(400).collect::<String>(),
                stderr_str.chars().take(400).collect::<String>()
            )));
        }

        if let Some(err) = stdin_err {
            return Err(VerifierInfraError::SandboxStartupFailed(err));
        }

        if stdout_truncated {
            return Err(VerifierInfraError::InternalExporterError(format!(
                "harness stdout exceeded hard cap of {MAX_IPC_PIPE_BYTES} bytes"
            )));
        }

        parse_and_harden_response(req, tx_cid, action_tag, &foundation, &stdout_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::Cursor;

    use lemmarium_crypto::{AuthKeypair, SIG_ALG_ED25519};
    use lemmarium_protocol::params::ProtocolParams;
    use lemmarium_protocol::types::{ContentBlobRef, GoalCloseSpec, SubgoalHeadSpec, TxHeader};

    fn sign_test_tx(payload_head: TxPayloadHead) -> TxHeader {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x31; 32]).unwrap();
        let mut hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: [0x44; 32],
            sender: kp.wallet_id(),
            sender_pubkey_opt: Some(kp.public_key()),
            seq_num: 1,
            block_ref: 0,
            payload_head,
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let cid = hdr.tx_cid();
        hdr.sig = kp.sign_deterministic(&cid).unwrap();
        hdr
    }

    fn make_proof_submit_tx(
        module_name: &str,
        deps_lock: BTreeMap<String, Hash32>,
        goal_close: Option<GoalCloseSpec>,
        src: &str,
    ) -> TxHeader {
        sign_test_tx(TxPayloadHead::ProofSubmit {
            module_name: module_name.into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock,
            tags: vec![],
            goal_close,
            content_manifest: vec![ContentBlobRef {
                role: 1,
                cid: sha256(src.as_bytes()),
                raw_bytes: src.len() as u32,
                chunk_root: sha256(src.as_bytes()),
            }],
        })
    }

    #[test]
    fn strict_module_name_and_lean_ident_validation() {
        for good_mod in [
            "U_demo.Thm1",
            "U_0123456789abcdef.IpcTest",
            "A",
            "Foo.Bar_2.Baz",
        ] {
            assert!(
                validate_strict_module_name(good_mod).is_ok(),
                "expected valid module name '{good_mod}'"
            );
        }

        let too_long_mod = "A".repeat(129);
        for bad_mod in [
            "",
            too_long_mod.as_str(),
            "foo\n#eval IO.println 1",
            "/etc/passwd",
            "../pwn",
            "Foo..Bar",
            ".Foo",
            "Foo.",
            "Lemmarium.Harness",
            "Lean.Elab",
            "Lake.DSL",
            "Init.Prelude",
            "Std.Data",
            "Mathlib.Algebra",
            "LeanExport.Core",
            "_LmrWrap.Mod",
            "mathlib.LowerCase",
            "123.Bad",
            "_leading_underscore",
            "Foo.Bar'",
            "Foo Bar",
            "Foo\\Bar",
            "Foo\"Bar",
            "Foo.α",
        ] {
            assert!(
                validate_strict_module_name(bad_mod).is_err(),
                "expected invalid module name '{bad_mod}'"
            );
        }

        for good_ident in ["solve_g1", "_helper", "Nat.add_comm'", "A.B_1.c'2"] {
            assert!(
                validate_strict_lean_ident(good_ident).is_ok(),
                "expected valid Lean ident '{good_ident}'"
            );
        }

        let too_long_ident = "a".repeat(257);
        for bad_ident in [
            "",
            too_long_ident.as_str(),
            "foo\n#eval 1",
            "/etc/passwd",
            "../pwn",
            "Foo..Bar",
            ".foo",
            "foo.",
            "foo bar",
            "foo\"bar",
            "'bad",
            "1bad",
            "foo\\bar",
            "foo;bar",
            "foo«bar»",
        ] {
            assert!(
                validate_strict_lean_ident(bad_ident).is_err(),
                "expected invalid Lean ident '{bad_ident}'"
            );
        }
    }

    #[test]
    fn validate_for_network_enforces_production_isolation() {
        let mut cfg = HarnessIpcConfig::new(HarnessBackend::Sandbox, PathBuf::from("."));
        assert!(cfg.validate_for_network(Network::Devnet).is_ok());

        #[cfg(target_os = "linux")]
        {
            assert!(cfg.validate_for_network(Network::Mainnet).is_err());
            assert!(cfg.validate_for_network(Network::Testnet).is_err());
            cfg.use_bwrap = true;
            assert!(cfg.validate_for_network(Network::Mainnet).is_err());
            cfg.use_bwrap = false;
            cfg.use_cgroup = true;
            assert!(cfg.validate_for_network(Network::Testnet).is_err());
            cfg.use_bwrap = true;
            assert!(cfg.validate_for_network(Network::Mainnet).is_ok());
            assert!(cfg.validate_for_network(Network::Testnet).is_ok());
            cfg.enforce_prescreen = false;
            assert!(cfg.validate_for_network(Network::Mainnet).is_err());
        }

        #[cfg(not(target_os = "linux"))]
        {
            cfg.use_bwrap = true;
            cfg.use_cgroup = true;
            let err_main = cfg.validate_for_network(Network::Mainnet).unwrap_err();
            let err_test = cfg.validate_for_network(Network::Testnet).unwrap_err();
            assert!(err_main.to_string().contains("bwrap"));
            assert!(err_test.to_string().contains("cgroup v2"));
        }
    }

    #[test]
    fn pre_spawn_rejects_invalid_identifiers_without_spawning() {
        let params = ProtocolParams::devnet_v1();
        let src = "public theorem ok : True := trivial\n";
        let mut cfg = HarnessIpcConfig::new(HarnessBackend::Mock, PathBuf::from("."));
        cfg.python_bin = "__nonexistent_python_binary_for_test__".to_string();
        let verifier = HarnessIpcVerifier { cfg };

        // 1. Reserved module prefix (`Lemmarium.Harness`) -> REJECT(4) without spawning Python
        let bad_mod_tx = make_proof_submit_tx("Lemmarium.Harness", BTreeMap::new(), None, src);
        let req_bad_mod = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            bad_mod_tx,
            src.into(),
            [0x09; 32],
            &params,
        );
        let res_bad_mod = verifier
            .verify(&req_bad_mod)
            .expect("must return deterministic REJECT(4) without spawning");
        assert_eq!(
            res_bad_mod.outcome.verdict_kind,
            CommitteeOutcome::VERDICT_REJECT
        );
        assert_eq!(
            res_bad_mod.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );

        // 2. Malicious dep module_name (`../pwn`) -> REJECT(4) without spawning Python
        let ok_tx = make_proof_submit_tx("Demo.Safe", BTreeMap::new(), None, src);
        let req_bad_dep = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            ok_tx,
            src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(
            vec![DepStubInput {
                module_name: "../pwn".into(),
                tx_cid: [0x11; 32],
                active_cid: [0x11; 32],
                stub_lean_utf8: "axiom x : Prop\n".into(),
                transitive_axioms: vec![],
            }],
            None,
        );
        let res_bad_dep = verifier
            .verify(&req_bad_dep)
            .expect("must reject malicious dep module_name pre-spawn");
        assert_eq!(
            res_bad_dep.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );

        // 3. Injection in goal_close.target_decl (`foo\n#eval 1`) -> REJECT(4) without spawning
        let bad_gc_tx = make_proof_submit_tx(
            "Demo.SafeGc",
            BTreeMap::new(),
            Some(GoalCloseSpec {
                goal_id: "g-1".into(),
                reopen_epoch: 0,
                target_decl: "foo\n#eval 1".into(),
                commit_salt_opt: None,
            }),
            src,
        );
        let req_bad_gc = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            bad_gc_tx,
            src.into(),
            [0x09; 32],
            &params,
        );
        let res_bad_gc = verifier
            .verify(&req_bad_gc)
            .expect("must reject injected target_decl pre-spawn");
        assert_eq!(
            res_bad_gc.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );
    }

    #[test]
    fn verify_tx_json_serialization_for_0x22_and_0x03_and_patched_deps() {
        let params = ProtocolParams::devnet_v1();
        let cfg = HarnessIpcConfig::new(HarnessBackend::Sandbox, PathBuf::from("."));

        let dep_root = [0xAA; 32];
        let dep_active = [0xBB; 32];
        let patched_dep = DepStubInput {
            module_name: "U_up.Base".into(),
            tx_cid: dep_root,
            active_cid: dep_active,
            stub_lean_utf8: "axiom up_thm : True\n".into(),
            transitive_axioms: vec!["propext".into()],
        };

        // --- 0x22 GOAL_DECOMPOSE ---
        let bridge_src = "public theorem bridge : True := trivial\n";
        let make_0x22_tx = |count: usize| {
            let mut manifest = vec![ContentBlobRef {
                role: 3,
                cid: sha256(bridge_src.as_bytes()),
                raw_bytes: bridge_src.len() as u32,
                chunk_root: sha256(bridge_src.as_bytes()),
            }];
            let mut subgoals = Vec::with_capacity(count);
            for i in 0..count {
                let s = format!("def GoalStatement : Prop := True -- sg{i}\n");
                manifest.push(ContentBlobRef {
                    role: 4,
                    cid: sha256(s.as_bytes()),
                    raw_bytes: s.len() as u32,
                    chunk_root: sha256(s.as_bytes()),
                });
                subgoals.push(SubgoalHeadSpec {
                    goal_id: format!("sg-{i}"),
                    weight_bps: 500,
                });
            }
            let mut deps_lock = BTreeMap::new();
            deps_lock.insert("U_up.Base".into(), dep_root);
            sign_test_tx(TxPayloadHead::GoalDecompose {
                parent_goal_id: "g-parent".into(),
                foundation: "mathlib-v4.36.0".into(),
                bridge_weight_bps: 1_000,
                subgoals,
                sincerity_deposit_lemma: 1_000,
                compute_units: 2,
                priority_tip_lemma: 0,
                deps_lock,
                content_manifest: manifest,
            })
        };

        // Invalid count (1 subgoal) -> deterministic REJECT(4)
        let req_sg1 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            make_0x22_tx(1),
            bridge_src.into(),
            [0x09; 32],
            &params,
        )
        .with_decompose_context(Some("parent".into()), vec!["sg0".into()]);
        match prepare_verify_tx(&cfg, &req_sg1).unwrap() {
            PreSpawnDecision::DeterministicReject(r) => {
                assert_eq!(
                    r.outcome.reject_kind,
                    CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
                );
            }
            PreSpawnDecision::Ready { .. } => panic!("expected REJECT(4) for 1 subgoal"),
        }

        // Missing parent_goal_statement_utf8 -> VerifierInfraError::DepsUnavailable
        let req_no_parent = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            make_0x22_tx(2),
            bridge_src.into(),
            [0x09; 32],
            &params,
        )
        .with_decompose_context(None, vec!["sg0".into(), "sg1".into()]);
        assert!(matches!(
            prepare_verify_tx(&cfg, &req_no_parent),
            Err(VerifierInfraError::DepsUnavailable(_))
        ));

        // Valid 0x22 -> verify serialized JSON fields
        let req_0x22 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            make_0x22_tx(2),
            bridge_src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(vec![patched_dep.clone()], None)
        .with_decompose_context(
            Some("def GoalStatement : Prop := True\n".into()),
            vec!["sg_stmt_0".into(), "sg_stmt_1".into()],
        );
        let PreSpawnDecision::Ready { payload, .. } = prepare_verify_tx(&cfg, &req_0x22).unwrap()
        else {
            panic!("expected Ready for valid 0x22");
        };
        assert_eq!(payload["op"], "verify_tx");
        assert_eq!(payload["action_tag"], TAG_TX_GOAL_DECOMPOSE);
        assert_eq!(payload["heartbeats_raw_per_cu"], params.heartbeats_raw_per_cu);
        assert_eq!(payload["subgoals_utf8"], json!(["sg_stmt_0", "sg_stmt_1"]));
        assert_eq!(
            payload["parent_goal_statement_utf8"],
            "def GoalStatement : Prop := True\n"
        );
        assert_eq!(payload["deps"][0]["tx_cid"], hex::encode(dep_root));
        assert_eq!(payload["deps"][0]["active_cid"], hex::encode(dep_active));
        assert!(payload["patch_target_tx_cid"].is_null());
        assert!(payload["root_stub_lean"].is_null());

        // --- 0x03 PROOF_PATCH ---
        let root_target = [0xCC; 32];
        let patch_src = "public theorem fixed : True := trivial\n";
        let mut patch_deps = BTreeMap::new();
        patch_deps.insert("U_up.Base".into(), dep_root);
        let tx_0x03 = sign_test_tx(TxPayloadHead::ProofPatch {
            target_tx_cid: root_target,
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: patch_deps,
            content_manifest: vec![ContentBlobRef {
                role: 6,
                cid: sha256(patch_src.as_bytes()),
                raw_bytes: patch_src.len() as u32,
                chunk_root: sha256(patch_src.as_bytes()),
            }],
        });

        // Missing root_stub_lean_utf8 -> VerifierInfraError::DepsUnavailable (fail-closed!)
        let req_0x03_missing = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x03.clone(),
            patch_src.into(),
            [0x09; 32],
            &params,
        );
        assert!(matches!(
            prepare_verify_tx(&cfg, &req_0x03_missing),
            Err(VerifierInfraError::DepsUnavailable(_))
        ));

        // Valid 0x03 -> verify serialized JSON fields
        let req_0x03 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x03,
            patch_src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(vec![patched_dep], None)
        .with_patch_context(root_target, "axiom fixed : True\n".into());
        let PreSpawnDecision::Ready { payload: p3, .. } =
            prepare_verify_tx(&cfg, &req_0x03).unwrap()
        else {
            panic!("expected Ready for valid 0x03");
        };
        assert_eq!(p3["action_tag"], TAG_TX_PROOF_PATCH);
        assert_eq!(p3["patch_target_tx_cid"], hex::encode(root_target));
        assert_eq!(p3["root_stub_lean"], "axiom fixed : True\n");
        assert_eq!(p3["deps"][0]["tx_cid"], hex::encode(dep_root));
        assert_eq!(p3["deps"][0]["active_cid"], hex::encode(dep_active));

        // --- 0x01 with goal_close ---
        let gc_src = "public theorem solve_g : True := trivial\n";
        let tx_0x01_gc = make_proof_submit_tx(
            "Demo.SolveG",
            BTreeMap::new(),
            Some(GoalCloseSpec {
                goal_id: "g-7".into(),
                reopen_epoch: 0,
                target_decl: "solve_g".into(),
                commit_salt_opt: None,
            }),
            gc_src,
        );
        let req_0x01_gc = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x01_gc,
            gc_src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(vec![], Some("def GoalStatement : Prop := True\n".into()));
        let PreSpawnDecision::Ready { payload: p1, .. } =
            prepare_verify_tx(&cfg, &req_0x01_gc).unwrap()
        else {
            panic!("expected Ready for valid 0x01 goal_close");
        };
        assert_eq!(p1["goal_close"]["goal_id"], "g-7");
        assert_eq!(p1["goal_close"]["target_decl"], "solve_g");
        assert_eq!(
            p1["goal_close"]["statement_lean"],
            "def GoalStatement : Prop := True\n"
        );
        assert_eq!(
            p1["goal_close"]["statement_utf8"],
            "def GoalStatement : Prop := True\n"
        );
    }

    #[test]
    fn output_consensus_hardening_checks() {
        let params = ProtocolParams::devnet_v1();
        let zero_hash = hex::encode([0x11u8; 32]);

        // 1. 0x20 GOAL_CREATE PASS with non-empty exported_decls -> VerifierInfraError
        let gc_src = "def GoalStatement : Prop := True\n";
        let gc_tx = sign_test_tx(TxPayloadHead::GoalCreate {
            goal_id: "g-1".into(),
            title: "Goal".into(),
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
        let gc_cid = gc_tx.tx_cid();
        let gc_req = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            gc_tx,
            gc_src.into(),
            [0x09; 32],
            &params,
        );
        let bad_0x20_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 100,
                "exported_decls": [{ "name": "GoalStatement", "kind": 2, "pe_type_hash": zero_hash }],
                "transitive_axioms": [],
                "used_dep_cids": [],
                "stub_sha256": ""
            },
            "goal_match": 0,
            "matched_decl": null,
            "stub_text": null
        })
        .to_string();
        assert!(matches!(
            parse_and_harden_response(
                &gc_req,
                gc_cid,
                TAG_TX_GOAL_CREATE,
                "mathlib-v4.36.0",
                &bad_0x20_resp,
            ),
            Err(VerifierInfraError::InternalExporterError(_))
        ));

        // 2. 0x01 PASS with goal_close where matched_decl is kind=2 (non-theorem) -> REJECT(5)
        let src = "public def solve_g : Nat := 1\n";
        let dep_root_a = [0x10; 32];
        let dep_root_b = [0x20; 32];
        let dep_patch_a = [0x99; 32];
        let tx_gc = make_proof_submit_tx(
            "Demo.Solve",
            BTreeMap::from([
                ("U_a.A".into(), dep_root_a),
                ("U_b.B".into(), dep_root_b),
            ]),
            Some(GoalCloseSpec {
                goal_id: "g-1".into(),
                reopen_epoch: 0,
                target_decl: "solve_g".into(),
                commit_salt_opt: None,
            }),
            src,
        );
        let tx_gc_cid = tx_gc.tx_cid();
        let req_gc = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_gc,
            src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(
            vec![
                DepStubInput {
                    module_name: "U_a.A".into(),
                    tx_cid: dep_root_a,
                    active_cid: dep_patch_a,
                    stub_lean_utf8: "axiom a : True\n".into(),
                    transitive_axioms: vec![],
                },
                DepStubInput {
                    module_name: "U_b.B".into(),
                    tx_cid: dep_root_b,
                    active_cid: dep_root_b,
                    stub_lean_utf8: "axiom b : True\n".into(),
                    transitive_axioms: vec![],
                },
            ],
            Some("def GoalStatement : Prop := True\n".into()),
        );
        let stub_txt = "axiom solve_g : True\n";
        let stub_hex = hex::encode(sha256(stub_txt.as_bytes()));

        let kind2_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 1,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 500,
                "exported_decls": [{ "name": "solve_g", "kind": 2, "pe_type_hash": zero_hash }],
                "transitive_axioms": [],
                "used_dep_cids": [],
                "stub_sha256": stub_hex
            },
            "goal_match": 1,
            "matched_decl": "solve_g",
            "stub_text": stub_txt
        })
        .to_string();
        let res_downgraded = parse_and_harden_response(
            &req_gc,
            tx_gc_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &kind2_resp,
        )
        .unwrap();
        assert_eq!(
            res_downgraded.outcome.verdict_kind,
            CommitteeOutcome::VERDICT_REJECT
        );
        assert_eq!(
            res_downgraded.outcome.reject_kind,
            CommitteeOutcome::REJECT_INVALID_GOAL_OR_BRIDGE
        );

        // 2b. 0x01 PASS with goal_close where matched_decl != goal_close.target_decl -> REJECT(5)
        let spoof_decl_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 500,
                "exported_decls": [
                    { "name": "other_thm", "kind": 1, "pe_type_hash": zero_hash },
                    { "name": "solve_g", "kind": 1, "pe_type_hash": zero_hash }
                ],
                "transitive_axioms": [],
                "used_dep_cids": [],
                "stub_sha256": stub_hex
            },
            "goal_match": 1,
            "matched_decl": "other_thm",
            "stub_text": stub_txt
        })
        .to_string();
        let res_spoof = parse_and_harden_response(
            &req_gc,
            tx_gc_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &spoof_decl_resp,
        )
        .unwrap();
        assert_eq!(res_spoof.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            res_spoof.outcome.reject_kind,
            CommitteeOutcome::REJECT_INVALID_GOAL_OR_BRIDGE
        );

        // 2c. 0x22 PASS unexpectedly returning stub_text -> VerifierInfraError
        let bad_0x22_stub_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 100,
                "exported_decls": [],
                "transitive_axioms": [],
                "used_dep_cids": [],
                "stub_sha256": stub_hex
            },
            "goal_match": 0,
            "matched_decl": null,
            "stub_text": stub_txt
        })
        .to_string();
        assert!(matches!(
            parse_and_harden_response(
                &gc_req,
                gc_cid,
                TAG_TX_GOAL_DECOMPOSE,
                "mathlib-v4.36.0",
                &bad_0x22_stub_resp,
            ),
            Err(VerifierInfraError::InternalExporterError(_))
        ));

        // 3. used_dep_cids returning active_cid (patch_cid) instead of root tx_cid -> InfraError
        let bad_dep_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 500,
                "exported_decls": [{ "name": "solve_g", "kind": 1, "pe_type_hash": zero_hash }],
                "transitive_axioms": [],
                "used_dep_cids": [hex::encode(dep_patch_a)],
                "stub_sha256": stub_hex
            },
            "goal_match": 1,
            "matched_decl": "solve_g",
            "stub_text": stub_txt
        })
        .to_string();
        assert!(matches!(
            parse_and_harden_response(
                &req_gc,
                tx_gc_cid,
                TAG_TX_PROOF_SUBMIT,
                "mathlib-v4.36.0",
                &bad_dep_resp,
            ),
            Err(VerifierInfraError::InternalExporterError(_))
        ));

        // 4. Valid unsorted/duplicate root used_dep_cids -> sorted & deduplicated PASS
        let valid_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 500,
                "exported_decls": [{ "name": "solve_g", "kind": 1, "pe_type_hash": zero_hash }],
                "transitive_axioms": ["propext"],
                "used_dep_cids": [hex::encode(dep_root_b), hex::encode(dep_root_a), hex::encode(dep_root_b)],
                "stub_sha256": stub_hex
            },
            "goal_match": 1,
            "matched_decl": "solve_g",
            "stub_text": stub_txt
        })
        .to_string();
        let res_ok = parse_and_harden_response(
            &req_gc,
            tx_gc_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &valid_resp,
        )
        .unwrap();
        assert_eq!(res_ok.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
        assert_eq!(res_ok.outcome.used_dep_cids, vec![dep_root_a, dep_root_b]);
        assert_eq!(res_ok.outcome.matched_decl.as_deref(), Some("solve_g"));

        // 5. Personal `U_<sender[0..8]>.*` module exporting decl outside sender prefix -> paid REJECT(4)
        let mut tx_u = make_proof_submit_tx("U_0101010101010101.BadDecl", BTreeMap::new(), None, src);
        tx_u.sender = [0x01u8; 32];
        let tx_u_cid = tx_u.tx_cid();
        let req_u = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_u,
            src.into(),
            [0x09; 32],
            &params,
        );
        let unprefixed_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 500,
                "exported_decls": [{ "name": "solve_g", "kind": 1, "pe_type_hash": zero_hash }],
                "transitive_axioms": [],
                "used_dep_cids": [],
                "stub_sha256": stub_hex
            },
            "goal_match": 0,
            "matched_decl": null,
            "stub_text": stub_txt
        })
        .to_string();
        let res_u = parse_and_harden_response(
            &req_u,
            tx_u_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &unprefixed_resp,
        )
        .unwrap();
        assert_eq!(res_u.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            res_u.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );
    }

    #[test]
    fn bounded_pipe_reader_caps_output_at_limit() {
        let (buf_over, trunc_over) = read_bounded(Cursor::new(vec![b'x'; 200]), 128).unwrap();
        assert_eq!(buf_over.len(), 128);
        assert!(trunc_over);

        let (buf_exact, trunc_exact) = read_bounded(Cursor::new(vec![b'y'; 128]), 128).unwrap();
        assert_eq!(buf_exact.len(), 128);
        assert!(!trunc_exact);
    }

    #[test]
    fn harness_ipc_mock_backend_roundtrip_if_available() {
        let harness_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("lemmarium-harness");
        if !harness_dir.join("verifier").join("cli.py").is_file() {
            return;
        }
        // Probe available Python executable (`python3` or `python`)
        let py = if Command::new("python3").arg("--version").output().is_ok() {
            "python3"
        } else if Command::new("python").arg("--version").output().is_ok() {
            "python"
        } else {
            return;
        };

        let mut cfg = HarnessIpcConfig::new(HarnessBackend::Mock, harness_dir);
        cfg.python_bin = py.to_string();
        let verifier = HarnessIpcVerifier::new(cfg).expect("init HarnessIpcVerifier");

        let src = "module\npublic theorem ipc_ok : True := trivial\n";
        let hdr = make_proof_submit_tx("Demo.IpcTest", BTreeMap::new(), None, src);

        let params = ProtocolParams::devnet_v1();
        let req = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            hdr,
            src.to_string(),
            [0x09; 32],
            &params,
        );
        let res = verifier.verify(&req).expect("IPC mock verify");
        assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
        assert!(res.stub_lean_raw.is_some());
        assert_eq!(
            res.outcome.stub_cid,
            res.stub_lean_raw.as_deref().map(sha256)
        );
    }

    #[test]
    fn r2d06_foreign_u_namespace_rejected_pre_spawn_without_spawning_python() {
        let params = ProtocolParams::devnet_v1();
        let src = "public theorem burn : True := trivial\n";
        let mut cfg = HarnessIpcConfig::new(HarnessBackend::Mock, PathBuf::from("."));
        cfg.python_bin = "__nonexistent_python_binary_for_r2d06_test__".to_string();
        let verifier = HarnessIpcVerifier { cfg };

        // 1. Foreign `U_<victim_hex16>.Foo` -> deterministic paid REJECT(4) without spawning Python!
        let foreign_tx =
            make_proof_submit_tx("U_0000000000000000.Foo", BTreeMap::new(), None, src);
        let own_prefix = hex::encode(&foreign_tx.sender[..8]);
        assert_ne!(own_prefix, "0000000000000000");

        let req_foreign = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            foreign_tx,
            src.into(),
            [0x09; 32],
            &params,
        );
        let res_foreign = verifier
            .verify(&req_foreign)
            .expect("foreign U_<victim> must return paid REJECT(4) without spawning Python");
        assert_eq!(
            res_foreign.outcome.verdict_kind,
            CommitteeOutcome::VERDICT_REJECT
        );
        assert_eq!(
            res_foreign.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );
        assert_eq!(res_foreign.heartbeats_raw, 0);
        assert!(res_foreign.stub_lean_raw.is_none());
        assert!(res_foreign.outcome.validate_invariants().is_ok());
        assert_eq!(
            res_foreign.outcome.verdict_hash,
            res_foreign.outcome.calc_verdict_hash(
                Network::Devnet,
                &[0x44; 32],
                "mathlib-v4.36.0"
            )
        );

        // 2. Malformed short `U_short.Foo` -> paid REJECT(4) without spawning Python!
        let short_u_tx = make_proof_submit_tx("U_short.Foo", BTreeMap::new(), None, src);
        let req_short_u = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            short_u_tx,
            src.into(),
            [0x09; 32],
            &params,
        );
        let res_short_u = verifier
            .verify(&req_short_u)
            .expect("malformed U_short must return paid REJECT(4) pre-spawn");
        assert_eq!(
            res_short_u.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );

        // 3. Own `U_<sender_hex16>.Mine` and non-U_ `Demo.Allowed` -> PreSpawnDecision::Ready!
        let own_tx =
            make_proof_submit_tx(&format!("U_{own_prefix}.Mine"), BTreeMap::new(), None, src);
        let req_own = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            own_tx,
            src.into(),
            [0x09; 32],
            &params,
        );
        assert!(matches!(
            prepare_verify_tx(verifier.config(), &req_own),
            Ok(PreSpawnDecision::Ready { .. })
        ));

        let demo_tx = make_proof_submit_tx("Demo.Allowed", BTreeMap::new(), None, src);
        let req_demo = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            demo_tx,
            src.into(),
            [0x09; 32],
            &params,
        );
        assert!(matches!(
            prepare_verify_tx(verifier.config(), &req_demo),
            Ok(PreSpawnDecision::Ready { .. })
        ));
    }

    #[test]
    fn r2d06_overlong_and_excess_exported_decls_downgraded_to_paid_reject4() {
        let params = ProtocolParams::devnet_v1();
        let zero_hash = hex::encode([0x11u8; 32]);
        let src = "public theorem ok : True := trivial\n";
        let tx = make_proof_submit_tx("Demo.LongDecl", BTreeMap::new(), None, src);
        let tx_cid = tx.tx_cid();
        let req = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx,
            src.into(),
            [0x09; 32],
            &params,
        );
        let stub_txt = "axiom long_decl : True\n";
        let stub_hex = hex::encode(sha256(stub_txt.as_bytes()));

        // 1. 150-byte exported declaration name -> deterministic paid REJECT(4), preserving heartbeats_raw!
        let long_name = "a".repeat(150);
        let long_decl_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 777,
                "exported_decls": [{ "name": long_name, "kind": 1, "pe_type_hash": zero_hash }],
                "transitive_axioms": [],
                "used_dep_cids": [],
                "stub_sha256": stub_hex
            },
            "goal_match": 0,
            "matched_decl": null,
            "stub_text": stub_txt
        })
        .to_string();
        let res_long = parse_and_harden_response(
            &req,
            tx_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &long_decl_resp,
        )
        .expect("150 B decl name must downgrade to paid REJECT(4), not InternalExporterError");
        assert_eq!(
            res_long.outcome.verdict_kind,
            CommitteeOutcome::VERDICT_REJECT
        );
        assert_eq!(
            res_long.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );
        assert_eq!(res_long.heartbeats_raw, 777);
        assert!(res_long.stub_lean_raw.is_none());
        assert!(res_long.outcome.stub_cid.is_none());
        assert!(res_long.outcome.exported_decls.is_empty());
        assert!(res_long.outcome.validate_invariants().is_ok());
        assert_eq!(
            res_long.outcome.verdict_hash,
            res_long
                .outcome
                .calc_verdict_hash(Network::Devnet, &[0x44; 32], "mathlib-v4.36.0")
        );

        // 2. 129 exported declarations (> MAX_EXPORTED_DECLS = 128) -> deterministic paid REJECT(4)!
        let many_decls: Vec<serde_json::Value> = (0..129)
            .map(|i| json!({ "name": format!("thm_{i:03}"), "kind": 1, "pe_type_hash": zero_hash }))
            .collect();
        let many_decls_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 888,
                "exported_decls": many_decls,
                "transitive_axioms": [],
                "used_dep_cids": [],
                "stub_sha256": stub_hex
            },
            "goal_match": 0,
            "matched_decl": null,
            "stub_text": stub_txt
        })
        .to_string();
        let res_many = parse_and_harden_response(
            &req,
            tx_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &many_decls_resp,
        )
        .expect("129 exported_decls must downgrade to paid REJECT(4)");
        assert_eq!(
            res_many.outcome.verdict_kind,
            CommitteeOutcome::VERDICT_REJECT
        );
        assert_eq!(
            res_many.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );
        assert_eq!(res_many.heartbeats_raw, 888);
        assert!(res_many.outcome.validate_invariants().is_ok());

        // 3. Non-ASCII Lean declaration name (`foo_α`) -> deterministic paid REJECT(4)!
        let unicode_decl_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 555,
                "exported_decls": [{ "name": "foo_α", "kind": 1, "pe_type_hash": zero_hash }],
                "transitive_axioms": [],
                "used_dep_cids": [],
                "stub_sha256": stub_hex
            },
            "goal_match": 0,
            "matched_decl": null,
            "stub_text": stub_txt
        })
        .to_string();
        let res_unicode = parse_and_harden_response(
            &req,
            tx_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &unicode_decl_resp,
        )
        .expect("non-ASCII decl name must downgrade to paid REJECT(4)");
        assert_eq!(
            res_unicode.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );
        assert_eq!(res_unicode.heartbeats_raw, 555);

        // 4. Genuine exporter bugs (malformed JSON, mismatched stub_sha256, empty decl name) MUST remain InternalExporterError!
        assert!(matches!(
            parse_and_harden_response(&req, tx_cid, TAG_TX_PROOF_SUBMIT, "mathlib-v4.36.0", "{bad json"),
            Err(VerifierInfraError::InternalExporterError(_))
        ));
        let bad_stub_hash_resp = json!({
            "schema_version": HARNESS_SCHEMA_VERSION,
            "verify": {
                "schema_version": HARNESS_SCHEMA_VERSION,
                "export_profile": 0,
                "verdict_kind": 1,
                "reject_kind": 0,
                "error": "",
                "heartbeats_raw": 100,
                "exported_decls": [{ "name": "ok_thm", "kind": 1, "pe_type_hash": zero_hash }],
                "transitive_axioms": [],
                "used_dep_cids": [],
                "stub_sha256": zero_hash
            },
            "goal_match": 0,
            "matched_decl": null,
            "stub_text": stub_txt
        })
        .to_string();
        assert!(matches!(
            parse_and_harden_response(
                &req,
                tx_cid,
                TAG_TX_PROOF_SUBMIT,
                "mathlib-v4.36.0",
                &bad_stub_hash_resp,
            ),
            Err(VerifierInfraError::InternalExporterError(_))
        ));
    }

    #[test]
    fn r2d10_validate_for_network_rejects_mock_on_mainnet_and_testnet() {
        let mut cfg = HarnessIpcConfig::new(HarnessBackend::Mock, PathBuf::from("."));
        cfg.use_bwrap = true;
        cfg.use_cgroup = true;
        cfg.enforce_prescreen = true;

        assert!(
            cfg.validate_for_network(Network::Devnet).is_ok(),
            "Devnet must continue to allow HarnessBackend::Mock"
        );

        let err_main = cfg
            .validate_for_network(Network::Mainnet)
            .expect_err("Mainnet must reject HarnessBackend::Mock");
        assert!(matches!(err_main, VerifierInfraError::SandboxStartupFailed(_)));
        assert!(
            err_main.to_string().contains("HarnessBackend::Mock"),
            "unexpected Mainnet error: {err_main}"
        );

        let err_test = cfg
            .validate_for_network(Network::Testnet)
            .expect_err("Testnet must reject HarnessBackend::Mock");
        assert!(matches!(err_test, VerifierInfraError::SandboxStartupFailed(_)));
        assert!(
            err_test.to_string().contains("HarnessBackend::Mock"),
            "unexpected Testnet error: {err_test}"
        );
    }

    #[test]
    fn r2d03b_patch_root_dep_stubs_serialized_into_root_deps_json() {
        let params = ProtocolParams::devnet_v1();
        let cfg = HarnessIpcConfig::new(HarnessBackend::Sandbox, PathBuf::from("."));

        let root_target = [0xCC; 32];
        let patch_dep_root = [0x11; 32];
        let patch_dep_active = [0x22; 32];
        let orig_dep_root = [0x33; 32];
        let orig_dep_active = [0x44; 32];

        let patch_dep = DepStubInput {
            module_name: "Demo.CleanDep".into(),
            tx_cid: patch_dep_root,
            active_cid: patch_dep_active,
            stub_lean_utf8: "axiom clean_thm : True\n".into(),
            transitive_axioms: vec!["propext".into()],
        };
        let orig_root_dep = DepStubInput {
            module_name: "Demo.RevokedDep".into(),
            tx_cid: orig_dep_root,
            active_cid: orig_dep_active,
            stub_lean_utf8: "axiom revoked_thm : True\n".into(),
            transitive_axioms: vec!["Classical.choice".into()],
        };

        let patch_src = "public theorem fixed : True := trivial\n";
        let tx_0x03 = sign_test_tx(TxPayloadHead::ProofPatch {
            target_tx_cid: root_target,
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::from([("Demo.CleanDep".into(), patch_dep_root)]),
            content_manifest: vec![ContentBlobRef {
                role: 6,
                cid: sha256(patch_src.as_bytes()),
                raw_bytes: patch_src.len() as u32,
                chunk_root: sha256(patch_src.as_bytes()),
            }],
        });

        // 1. 0x03 with `with_patch_root_deps(...)` serializes `"root_deps"` with exact `"deps"` schema
        let req_with_root_deps = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x03.clone(),
            patch_src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(vec![patch_dep.clone()], None)
        .with_patch_context(root_target, "axiom fixed : True\n".into())
        .with_patch_root_deps(vec![orig_root_dep]);

        let PreSpawnDecision::Ready { payload, .. } =
            prepare_verify_tx(&cfg, &req_with_root_deps).expect("0x03 with valid root_deps ready")
        else {
            panic!("expected PreSpawnDecision::Ready for valid 0x03 with root_deps");
        };
        assert_eq!(payload["action_tag"], TAG_TX_PROOF_PATCH);
        assert_eq!(
            payload["deps"],
            json!([{
                "mod_name": "Demo.CleanDep",
                "tx_cid": hex::encode(patch_dep_root),
                "active_cid": hex::encode(patch_dep_active),
                "stub_lean": "axiom clean_thm : True\n",
                "transitive_axioms": ["propext"],
            }])
        );
        assert_eq!(
            payload["root_deps"],
            json!([{
                "mod_name": "Demo.RevokedDep",
                "tx_cid": hex::encode(orig_dep_root),
                "active_cid": hex::encode(orig_dep_active),
                "stub_lean": "axiom revoked_thm : True\n",
                "transitive_axioms": ["Classical.choice"],
            }])
        );

        // 2. 0x03 without `root_dep_stubs` omits `"root_deps"` for backwards compatibility
        let req_without_root_deps = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x03.clone(),
            patch_src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(vec![patch_dep], None)
        .with_patch_context(root_target, "axiom fixed : True\n".into());
        let PreSpawnDecision::Ready { payload: p_empty, .. } =
            prepare_verify_tx(&cfg, &req_without_root_deps).unwrap()
        else {
            panic!("expected Ready for 0x03 without root_deps");
        };
        assert!(p_empty.get("root_deps").is_none());

        // 3. Invalid `root_dep` module name -> deterministic pre-spawn REJECT(4)
        let bad_root_dep = DepStubInput {
            module_name: "../evil".into(),
            tx_cid: orig_dep_root,
            active_cid: orig_dep_active,
            stub_lean_utf8: "axiom bad : True\n".into(),
            transitive_axioms: vec![],
        };
        let req_bad_root_dep = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x03,
            patch_src.into(),
            [0x09; 32],
            &params,
        )
        .with_patch_context(root_target, "axiom fixed : True\n".into())
        .with_patch_root_deps(vec![bad_root_dep]);
        match prepare_verify_tx(&cfg, &req_bad_root_dep).unwrap() {
            PreSpawnDecision::DeterministicReject(res) => {
                assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
                assert_eq!(
                    res.outcome.reject_kind,
                    CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
                );
            }
            PreSpawnDecision::Ready { .. } => {
                panic!("expected pre-spawn REJECT(4) for invalid root_dep module_name");
            }
        }

        // 4. Non-0x03 tx (`0x01 PROOF_SUBMIT`) with `root_dep_stubs` attached does NOT emit `"root_deps"`
        let tx_0x01 = make_proof_submit_tx("Demo.NoRootDeps", BTreeMap::new(), None, patch_src);
        let req_0x01 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x01,
            patch_src.into(),
            [0x09; 32],
            &params,
        )
        .with_patch_root_deps(vec![DepStubInput {
            module_name: "Demo.IgnoredOn0x01".into(),
            tx_cid: orig_dep_root,
            active_cid: orig_dep_active,
            stub_lean_utf8: "axiom ignored : True\n".into(),
            transitive_axioms: vec![],
        }]);
        let PreSpawnDecision::Ready { payload: p_0x01, .. } =
            prepare_verify_tx(&cfg, &req_0x01).unwrap()
        else {
            panic!("expected Ready for 0x01");
        };
        assert!(p_0x01.get("root_deps").is_none());
    }

    #[test]
    fn r3d02_reserved_root_exported_decl_downgraded_to_billed_reject4() {
        let params = ProtocolParams::devnet_v1();
        let zero_hash = hex::encode([0x11u8; 32]);
        let src = "public theorem ok : True := trivial\n";
        let stub_txt = "axiom burn : True\n";
        let stub_hex = hex::encode(sha256(stub_txt.as_bytes()));

        let make_pass_resp = |decl_names: &[&str], hb: u64| {
            let decls: Vec<serde_json::Value> = decl_names
                .iter()
                .map(|name| json!({ "name": name, "kind": 1, "pe_type_hash": zero_hash }))
                .collect();
            json!({
                "schema_version": HARNESS_SCHEMA_VERSION,
                "verify": {
                    "schema_version": HARNESS_SCHEMA_VERSION,
                    "export_profile": 0,
                    "verdict_kind": 1,
                    "reject_kind": 0,
                    "error": "",
                    "heartbeats_raw": hb,
                    "exported_decls": decls,
                    "transitive_axioms": [],
                    "used_dep_cids": [],
                    "stub_sha256": stub_hex
                },
                "goal_match": 0,
                "matched_decl": null,
                "stub_text": stub_txt
            })
            .to_string()
        };

        // 1. 0x01 ProofSubmit exporting reserved root decls (`Mathlib.burn`, `mathlib.burn`, `IO.burn`) -> billed REJECT(4)
        let tx_0x01 = make_proof_submit_tx("Demo.Burn", BTreeMap::new(), None, src);
        let tx_0x01_cid = tx_0x01.tx_cid();
        let req_0x01 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x01,
            src.into(),
            [0x09; 32],
            &params,
        );
        for (decl_names, hb) in [
            (&["Mathlib.burn"][..], 612u64),
            (&["mathlib.burn"][..], 613u64),
            (&["Demo.safe", "IO.burn"][..], 614u64),
        ] {
            let resp = make_pass_resp(decl_names, hb);
            let res = parse_and_harden_response(
                &req_0x01,
                tx_0x01_cid,
                TAG_TX_PROOF_SUBMIT,
                "mathlib-v4.36.0",
                &resp,
            )
            .expect("0x01 reserved-root exported decl must downgrade cleanly to REJECT(4)");
            assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
            assert_eq!(
                res.outcome.reject_kind,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
            );
            assert_eq!(res.heartbeats_raw, hb);
            assert!(res.stub_lean_raw.is_none());
            assert!(res.outcome.stub_cid.is_none());
            assert!(res.outcome.exported_decls.is_empty());
            assert!(res.outcome.validate_invariants().is_ok());
            assert_eq!(
                res.outcome.verdict_hash,
                res.outcome
                    .calc_verdict_hash(Network::Devnet, &[0x44; 32], "mathlib-v4.36.0")
            );
        }

        // Positive control on 0x01: non-reserved `Demo.safe` stays PASS
        let ok_resp_0x01 = make_pass_resp(&["Demo.safe"], 615);
        let res_ok_0x01 = parse_and_harden_response(
            &req_0x01,
            tx_0x01_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &ok_resp_0x01,
        )
        .unwrap();
        assert_eq!(res_ok_0x01.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);

        // 2. 0x03 ProofPatch exporting reserved root decls (`Mathlib.burn`, `mathlib.burn`) -> billed REJECT(4)
        let root_target = [0xCC; 32];
        let tx_0x03 = sign_test_tx(TxPayloadHead::ProofPatch {
            target_tx_cid: root_target,
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            content_manifest: vec![ContentBlobRef {
                role: 6,
                cid: sha256(src.as_bytes()),
                raw_bytes: src.len() as u32,
                chunk_root: sha256(src.as_bytes()),
            }],
        });
        let tx_0x03_cid = tx_0x03.tx_cid();
        let req_0x03 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x03,
            src.into(),
            [0x09; 32],
            &params,
        )
        .with_patch_context(root_target, "axiom ok : True\n".into());

        for (decl_names, hb) in [
            (&["Mathlib.burn"][..], 712u64),
            (&["mathlib.burn"][..], 713u64),
        ] {
            let resp = make_pass_resp(decl_names, hb);
            let res = parse_and_harden_response(
                &req_0x03,
                tx_0x03_cid,
                TAG_TX_PROOF_PATCH,
                "mathlib-v4.36.0",
                &resp,
            )
            .expect("0x03 reserved-root exported decl must downgrade cleanly to REJECT(4)");
            assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
            assert_eq!(
                res.outcome.reject_kind,
                CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
            );
            assert_eq!(res.heartbeats_raw, hb);
            assert!(res.stub_lean_raw.is_none());
            assert!(res.outcome.stub_cid.is_none());
            assert!(res.outcome.exported_decls.is_empty());
            assert!(res.outcome.validate_invariants().is_ok());
            assert_eq!(
                res.outcome.verdict_hash,
                res.outcome
                    .calc_verdict_hash(Network::Devnet, &[0x44; 32], "mathlib-v4.36.0")
            );
        }

        // Positive control on 0x03: non-reserved `Demo.safe` stays PASS
        let ok_resp_0x03 = make_pass_resp(&["Demo.safe"], 714);
        let res_ok_0x03 = parse_and_harden_response(
            &req_0x03,
            tx_0x03_cid,
            TAG_TX_PROOF_PATCH,
            "mathlib-v4.36.0",
            &ok_resp_0x03,
        )
        .unwrap();
        assert_eq!(res_ok_0x03.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
    }

    #[test]
    fn r3d02_transitive_used_dep_absent_from_deps_lock_downgraded_to_billed_reject4() {
        let params = ProtocolParams::devnet_v1();
        let zero_hash = hex::encode([0x11u8; 32]);
        let src = "public theorem use_trans : True := trivial\n";
        let stub_txt = "axiom use_trans : True\n";
        let stub_hex = hex::encode(sha256(stub_txt.as_bytes()));

        // `cid_a` is a transitive dependency present in `req.dep_stubs` (transitive closure),
        // but OMITTED from the tx's declared `deps_lock` (which only locks `cid_b`).
        let cid_a = [0xA1; 32];
        let cid_b = [0xB2; 32];
        let cid_unknown = [0xFF; 32];
        let dep_stubs = vec![
            DepStubInput {
                module_name: "Demo.DepA".into(),
                tx_cid: cid_a,
                active_cid: cid_a,
                stub_lean_utf8: "axiom dep_a : True\n".into(),
                transitive_axioms: vec![],
            },
            DepStubInput {
                module_name: "Demo.DepB".into(),
                tx_cid: cid_b,
                active_cid: cid_b,
                stub_lean_utf8: "axiom dep_b : True\n".into(),
                transitive_axioms: vec![],
            },
        ];

        let tx = make_proof_submit_tx(
            "Demo.UseTrans",
            BTreeMap::from([("Demo.DepB".into(), cid_b)]),
            None,
            src,
        );
        let tx_cid = tx.tx_cid();
        let req = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx,
            src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(dep_stubs.clone(), None);

        let make_dep_resp = |used: &[Hash32], hb: u64| {
            let used_hex: Vec<String> = used.iter().map(hex::encode).collect();
            json!({
                "schema_version": HARNESS_SCHEMA_VERSION,
                "verify": {
                    "schema_version": HARNESS_SCHEMA_VERSION,
                    "export_profile": 0,
                    "verdict_kind": 1,
                    "reject_kind": 0,
                    "error": "",
                    "heartbeats_raw": hb,
                    "exported_decls": [{ "name": "use_trans", "kind": 1, "pe_type_hash": zero_hash }],
                    "transitive_axioms": [],
                    "used_dep_cids": used_hex,
                    "stub_sha256": stub_hex
                },
                "goal_match": 0,
                "matched_decl": null,
                "stub_text": stub_txt
            })
            .to_string()
        };

        // 1. Transitive `cid_a` in `dep_stubs` but absent from `deps_lock` -> deterministic billed REJECT(4)
        let resp_undeclared = make_dep_resp(&[cid_a, cid_b], 901);
        let res_undeclared = parse_and_harden_response(
            &req,
            tx_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &resp_undeclared,
        )
        .expect("transitive used_dep absent from deps_lock must downgrade cleanly to REJECT(4)");
        assert_eq!(
            res_undeclared.outcome.verdict_kind,
            CommitteeOutcome::VERDICT_REJECT
        );
        assert_eq!(
            res_undeclared.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );
        assert_eq!(res_undeclared.heartbeats_raw, 901);
        assert!(res_undeclared.stub_lean_raw.is_none());
        assert!(res_undeclared.outcome.stub_cid.is_none());
        assert!(res_undeclared.outcome.used_dep_cids.is_empty());
        assert!(res_undeclared.outcome.validate_invariants().is_ok());
        assert_eq!(
            res_undeclared.outcome.verdict_hash,
            res_undeclared
                .outcome
                .calc_verdict_hash(Network::Devnet, &[0x44; 32], "mathlib-v4.36.0")
        );

        // 2. Declared `cid_b` only -> PASS with `used_dep_cids == [cid_b]`
        let resp_declared = make_dep_resp(&[cid_b], 902);
        let res_declared = parse_and_harden_response(
            &req,
            tx_cid,
            TAG_TX_PROOF_SUBMIT,
            "mathlib-v4.36.0",
            &resp_declared,
        )
        .unwrap();
        assert_eq!(
            res_declared.outcome.verdict_kind,
            CommitteeOutcome::VERDICT_PASS
        );
        assert_eq!(res_declared.outcome.used_dep_cids, vec![cid_b]);

        // 3. Unknown CID not even in `req.dep_stubs` -> MUST remain Priority-0 InternalExporterError
        let resp_unknown = make_dep_resp(&[cid_unknown], 903);
        assert!(matches!(
            parse_and_harden_response(
                &req,
                tx_cid,
                TAG_TX_PROOF_SUBMIT,
                "mathlib-v4.36.0",
                &resp_unknown,
            ),
            Err(VerifierInfraError::InternalExporterError(_))
        ));

        // 4. Also enforced on 0x03 ProofPatch (matches `compile_tx.rs:261-268` across all compile tx types)
        let root_target = [0xCC; 32];
        let tx_0x03 = sign_test_tx(TxPayloadHead::ProofPatch {
            target_tx_cid: root_target,
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::from([("Demo.DepB".into(), cid_b)]),
            content_manifest: vec![ContentBlobRef {
                role: 6,
                cid: sha256(src.as_bytes()),
                raw_bytes: src.len() as u32,
                chunk_root: sha256(src.as_bytes()),
            }],
        });
        let tx_0x03_cid = tx_0x03.tx_cid();
        let req_0x03 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x03,
            src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(dep_stubs, None)
        .with_patch_context(root_target, "axiom use_trans : True\n".into());
        let resp_0x03_undeclared = make_dep_resp(&[cid_a], 904);
        let res_0x03 = parse_and_harden_response(
            &req_0x03,
            tx_0x03_cid,
            TAG_TX_PROOF_PATCH,
            "mathlib-v4.36.0",
            &resp_0x03_undeclared,
        )
        .expect("0x03 undeclared transitive dep must downgrade cleanly to REJECT(4)");
        assert_eq!(res_0x03.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
        assert_eq!(
            res_0x03.outcome.reject_kind,
            CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
        );
        assert_eq!(res_0x03.heartbeats_raw, 904);
    }

    #[test]
    fn r3d03_goal_dep_stubs_serialized_into_goal_deps_json() {
        let params = ProtocolParams::devnet_v1();
        let cfg = HarnessIpcConfig::new(HarnessBackend::Sandbox, PathBuf::from("."));

        let tx_dep_root = [0x11; 32];
        let tx_dep_active = [0x12; 32];
        let goal_dep_root = [0x21; 32];
        let goal_dep_active = [0x22; 32];

        let tx_dep = DepStubInput {
            module_name: "Demo.TxDep".into(),
            tx_cid: tx_dep_root,
            active_cid: tx_dep_active,
            stub_lean_utf8: "axiom tx_dep : True\n".into(),
            transitive_axioms: vec!["propext".into()],
        };
        let goal_dep = DepStubInput {
            module_name: "Demo.GoalDep".into(),
            tx_cid: goal_dep_root,
            active_cid: goal_dep_active,
            stub_lean_utf8: "axiom goal_dep_pred : Prop\n".into(),
            transitive_axioms: vec!["Classical.choice".into()],
        };
        let expected_goal_deps_json = json!([{
            "mod_name": "Demo.GoalDep",
            "tx_cid": hex::encode(goal_dep_root),
            "active_cid": hex::encode(goal_dep_active),
            "stub_lean": "axiom goal_dep_pred : Prop\n",
            "transitive_axioms": ["Classical.choice"],
        }]);

        // 1. 0x01 ProofSubmit (`goal_close`) with `with_goal_deps(...)` serializes `"goal_deps"`
        let gc_src = "public theorem solve_g : True := trivial\n";
        let tx_0x01_gc = make_proof_submit_tx(
            "Demo.SolveGoal",
            BTreeMap::from([("Demo.TxDep".into(), tx_dep_root)]),
            Some(GoalCloseSpec {
                goal_id: "g-99".into(),
                reopen_epoch: 0,
                target_decl: "solve_g".into(),
                commit_salt_opt: None,
            }),
            gc_src,
        );
        let req_0x01 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x01_gc.clone(),
            gc_src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(
            vec![tx_dep.clone()],
            Some("import Demo.GoalDep\ndef GoalStatement : Prop := goal_dep_pred\n".into()),
        )
        .with_goal_deps(vec![goal_dep.clone()]);

        let PreSpawnDecision::Ready { payload: p1, .. } =
            prepare_verify_tx(&cfg, &req_0x01).expect("0x01 goal_close with goal_deps ready")
        else {
            panic!("expected Ready for valid 0x01 goal_close with goal_deps");
        };
        assert_eq!(p1["action_tag"], TAG_TX_PROOF_SUBMIT);
        assert_eq!(p1["goal_deps"], expected_goal_deps_json);
        assert_eq!(p1["deps"][0]["mod_name"], "Demo.TxDep");

        // 1b. 0x01 without `goal_dep_stubs` omits `"goal_deps"` for backwards compatibility
        let req_0x01_no_gd = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x01_gc.clone(),
            gc_src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(
            vec![tx_dep.clone()],
            Some("def GoalStatement : Prop := True\n".into()),
        );
        let PreSpawnDecision::Ready {
            payload: p1_empty, ..
        } = prepare_verify_tx(&cfg, &req_0x01_no_gd).unwrap()
        else {
            panic!("expected Ready for 0x01 without goal_deps");
        };
        assert!(p1_empty.get("goal_deps").is_none());

        // 2. 0x22 GOAL_DECOMPOSE with `with_goal_deps(...)` serializes `"goal_deps"`
        let bridge_src = "public theorem bridge : True := trivial\n";
        let sg0 = "def GoalStatement : Prop := True -- 0\n";
        let sg1 = "def GoalStatement : Prop := True -- 1\n";
        let tx_0x22 = sign_test_tx(TxPayloadHead::GoalDecompose {
            parent_goal_id: "g-parent".into(),
            foundation: "mathlib-v4.36.0".into(),
            bridge_weight_bps: 1_000,
            subgoals: vec![
                SubgoalHeadSpec {
                    goal_id: "sg-0".into(),
                    weight_bps: 500,
                },
                SubgoalHeadSpec {
                    goal_id: "sg-1".into(),
                    weight_bps: 500,
                },
            ],
            sincerity_deposit_lemma: 1_000,
            compute_units: 2,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::from([("Demo.TxDep".into(), tx_dep_root)]),
            content_manifest: vec![
                ContentBlobRef {
                    role: 3,
                    cid: sha256(bridge_src.as_bytes()),
                    raw_bytes: bridge_src.len() as u32,
                    chunk_root: sha256(bridge_src.as_bytes()),
                },
                ContentBlobRef {
                    role: 4,
                    cid: sha256(sg0.as_bytes()),
                    raw_bytes: sg0.len() as u32,
                    chunk_root: sha256(sg0.as_bytes()),
                },
                ContentBlobRef {
                    role: 4,
                    cid: sha256(sg1.as_bytes()),
                    raw_bytes: sg1.len() as u32,
                    chunk_root: sha256(sg1.as_bytes()),
                },
            ],
        });
        let req_0x22 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x22.clone(),
            bridge_src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(vec![tx_dep], None)
        .with_decompose_context(
            Some("import Demo.GoalDep\ndef GoalStatement : Prop := goal_dep_pred\n".into()),
            vec![sg0.into(), sg1.into()],
        )
        .with_goal_deps(vec![goal_dep.clone()]);

        let PreSpawnDecision::Ready { payload: p22, .. } =
            prepare_verify_tx(&cfg, &req_0x22).expect("0x22 GOAL_DECOMPOSE with goal_deps ready")
        else {
            panic!("expected Ready for valid 0x22 with goal_deps");
        };
        assert_eq!(p22["action_tag"], TAG_TX_GOAL_DECOMPOSE);
        assert_eq!(p22["goal_deps"], expected_goal_deps_json);

        // 2b. 0x22 without `goal_dep_stubs` omits `"goal_deps"`
        let req_0x22_no_gd = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x22.clone(),
            bridge_src.into(),
            [0x09; 32],
            &params,
        )
        .with_decompose_context(
            Some("def GoalStatement : Prop := True\n".into()),
            vec![sg0.into(), sg1.into()],
        );
        let PreSpawnDecision::Ready {
            payload: p22_empty, ..
        } = prepare_verify_tx(&cfg, &req_0x22_no_gd).unwrap()
        else {
            panic!("expected Ready for 0x22 without goal_deps");
        };
        assert!(p22_empty.get("goal_deps").is_none());

        // 3. Invalid `goal_dep` module_name on both 0x01 and 0x22 -> pre-spawn paid REJECT(4)
        let bad_goal_dep = DepStubInput {
            module_name: "../evil".into(),
            tx_cid: goal_dep_root,
            active_cid: goal_dep_active,
            stub_lean_utf8: "axiom bad : True\n".into(),
            transitive_axioms: vec![],
        };
        let req_0x01_bad_gd = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x01_gc,
            gc_src.into(),
            [0x09; 32],
            &params,
        )
        .with_context(vec![], Some("def GoalStatement : Prop := True\n".into()))
        .with_goal_deps(vec![bad_goal_dep.clone()]);
        match prepare_verify_tx(&cfg, &req_0x01_bad_gd).unwrap() {
            PreSpawnDecision::DeterministicReject(res) => {
                assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
                assert_eq!(
                    res.outcome.reject_kind,
                    CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
                );
                assert_eq!(res.heartbeats_raw, 0);
            }
            PreSpawnDecision::Ready { .. } => {
                panic!("expected pre-spawn REJECT(4) for invalid goal_dep module_name on 0x01");
            }
        }

        let req_0x22_bad_gd = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x22,
            bridge_src.into(),
            [0x09; 32],
            &params,
        )
        .with_decompose_context(
            Some("def GoalStatement : Prop := True\n".into()),
            vec![sg0.into(), sg1.into()],
        )
        .with_goal_deps(vec![bad_goal_dep]);
        match prepare_verify_tx(&cfg, &req_0x22_bad_gd).unwrap() {
            PreSpawnDecision::DeterministicReject(res) => {
                assert_eq!(res.outcome.verdict_kind, CommitteeOutcome::VERDICT_REJECT);
                assert_eq!(
                    res.outcome.reject_kind,
                    CommitteeOutcome::REJECT_SYNTAX_OR_CANONICAL
                );
                assert_eq!(res.heartbeats_raw, 0);
            }
            PreSpawnDecision::Ready { .. } => {
                panic!("expected pre-spawn REJECT(4) for invalid goal_dep module_name on 0x22");
            }
        }

        // 4. Non-{0x01, 0x22} tx (`0x03 PROOF_PATCH`) with `goal_dep_stubs` attached does NOT emit `"goal_deps"`
        let root_target = [0xCC; 32];
        let tx_0x03 = sign_test_tx(TxPayloadHead::ProofPatch {
            target_tx_cid: root_target,
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            content_manifest: vec![ContentBlobRef {
                role: 6,
                cid: sha256(gc_src.as_bytes()),
                raw_bytes: gc_src.len() as u32,
                chunk_root: sha256(gc_src.as_bytes()),
            }],
        });
        let req_0x03 = VerifyRequest::from_tx(
            Network::Devnet,
            [0x44; 32],
            tx_0x03,
            gc_src.into(),
            [0x09; 32],
            &params,
        )
        .with_patch_context(root_target, "axiom solve_g : True\n".into())
        .with_goal_deps(vec![goal_dep]);
        let PreSpawnDecision::Ready { payload: p3, .. } =
            prepare_verify_tx(&cfg, &req_0x03).unwrap()
        else {
            panic!("expected Ready for 0x03");
        };
        assert!(p3.get("goal_deps").is_none());
    }
}
