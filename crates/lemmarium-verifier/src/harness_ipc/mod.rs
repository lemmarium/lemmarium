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
mod tests;
