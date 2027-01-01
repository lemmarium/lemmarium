//! Local Researcher & AI Agent Preflight & Verification Command (`lemmarium-cli check`).
//!
//! Runs two layers before spending any on-chain QED:
//! 1. **Pure-Rust Fast Preflight (always runs, cross-platform)**:
//!    - `SPEC-02 §1` Lean source canonicalization (`canonicalize_lean_source`)
//!    - `SPEC-02 §2.1` static escape & forbidden token scan (`scan_static_escapes`) with 1-based line diagnostics
//!    - `SPEC-01 §1.1` module namespace ownership validation (`validate_module_namespace`)
//!    - Exact wire Zstd frame sizing (`compress_cli_wire_zstd`: level 6 -> 15 -> 19) & protocol cap check
//! 2. **Real Local Lean 4.36.0 Verification (`--local`, invokes `lemmarium-harness` `verifier.cli`)**:
//!    - Auto-resolves `--dep Mod=TX_CID` upstream stubs from `--catalog` or `--rpc` (plus offline `--dep-stub Mod=FILE`)
//!    - Auto-resolves `--goal-id` / `--parent-goal-id` statements & `--patch-target` root stubs
//!    - Measures exact `heartbeats_raw`, `cu_used`, **`recommended_cu`** (+25% margin), `stub_bytes`,
//!      `exported_decls`, `used_dep_cids`, `transitive_axioms`, and `goal_match`!

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use clap::{Args, ValueEnum};
use lemmarium_crypto::{Hash32, sha256};
use lemmarium_common::fs_utils::atomic_write_file;
use lemmarium_common::strict_json::parse_hash32_str;
use lemmarium_protocol::bundles::{scan_static_escapes, validate_module_namespace};
use lemmarium_protocol::lean_canon::canonicalize_lean_source;
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::types::{
    MAX_BLOB_RAW_BYTES, TAG_TX_GOAL_CREATE, TAG_TX_GOAL_DECOMPOSE, TAG_TX_PROOF_PATCH,
    TAG_TX_PROOF_SUBMIT,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::catalog::{lookup_catalog_active_stub, lookup_catalog_open_goal};
use crate::commands::compress_cli_wire_zstd;
use crate::rpc_client::RpcClient;
use crate::wallet::WalletKeystore;

const HEARTBEATS_RAW_PER_CU: u64 = 20_000_000;
const MAX_TX_CU_V1: u16 = 300;
const MAX_GOAL_STATEMENT_RAW_BYTES: usize = 32_768;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CheckMode {
    ProofSubmit,
    ProofPatch,
    GoalCreate,
    GoalDecompose,
}

#[derive(Args, Debug, Clone)]
pub(crate) struct CheckArgs {
    /// Transaction mode to check (`proof-submit`, `proof-patch`, `goal-create`, `goal-decompose`)
    #[arg(long, value_enum, default_value_t = CheckMode::ProofSubmit)]
    pub(crate) mode: CheckMode,

    /// Input Lean 4.36.0 source file (proof, patch, goal statement, or decompose bridge)
    #[arg(long)]
    pub(crate) file: PathBuf,

    /// Target Lean module name for `proof-submit` (e.g. `U_<hex16>.MyLemma`)
    #[arg(long)]
    pub(crate) module: Option<String>,

    /// Optional wallet keystore JSON (used to verify personal `U_<hex16>.*` namespace ownership)
    #[arg(long)]
    pub(crate) key: Option<PathBuf>,

    /// Optional 64-hex sender WalletId (alternative to `--key` for namespace verification)
    #[arg(long)]
    pub(crate) sender: Option<String>,

    /// Repeatable upstream dependency lock `<MOD_NAME>=<TX_CID_HEX>` (resolved via `--catalog` or `--rpc`)
    #[arg(long = "dep")]
    pub(crate) deps: Vec<String>,

    /// Repeatable offline local upstream stub `<MOD_NAME>=<STUB_FILE.lean>` (for multi-hop local dev)
    #[arg(long = "dep-stub")]
    pub(crate) dep_stubs: Vec<String>,

    /// Optional open `goal_id` to verify goal closure against (with `--target-decl`)
    #[arg(long)]
    pub(crate) goal_id: Option<String>,

    /// Target exported theorem name closing `--goal-id`
    #[arg(long)]
    pub(crate) target_decl: Option<String>,

    /// Optional offline Lean goal statement file (overrides `--catalog` / `--rpc` for `--goal-id` / `--parent-goal-id`)
    #[arg(long)]
    pub(crate) goal_file: Option<PathBuf>,

    /// Target `0x01` root `tx_cid` (64-hex) when checking `--mode proof-patch`
    #[arg(long)]
    pub(crate) patch_target: Option<String>,

    /// Offline root `Stub.lean` file when checking `--mode proof-patch` without `--catalog` / `--rpc`
    #[arg(long)]
    pub(crate) root_stub_file: Option<PathBuf>,

    /// Parent `goal_id` when checking `--mode goal-decompose`
    #[arg(long)]
    pub(crate) parent_goal_id: Option<String>,

    /// Repeatable subgoal files for `--mode goal-decompose`: `<SUBGOAL_ID>=<WEIGHT_BPS>=<FILE.lean>` or just `<FILE.lean>`
    #[arg(long = "subgoal")]
    pub(crate) subgoals: Vec<String>,

    /// Optional synced local catalog directory (`catalog.sqlite`) for offline dep/goal lookup
    #[arg(long)]
    pub(crate) catalog: Option<PathBuf>,

    /// Optional Public RPC URL used to fetch deps/goals when not found in `--catalog`
    #[arg(long)]
    pub(crate) rpc: Option<String>,

    /// Run real Lean 4.36.0 local verification via `lemmarium-harness` (`verifier.cli --backend sandbox`)
    #[arg(long)]
    pub(crate) local: bool,

    /// Path to Lemmarium Lean harness directory (defaults to `LEMMARIUM_HARNESS_DIR` or installed runtime harness)
    #[arg(long)]
    pub(crate) harness_dir: Option<PathBuf>,

    /// Path to packaged Stripped Mathlib + Harness foundation dir (`LEMMARIUM_FOUNDATION_DIR`)
    #[arg(long)]
    pub(crate) foundation_dir: Option<PathBuf>,

    /// Python interpreter for `lemmarium-harness` (`python3` by default)
    #[arg(long, default_value = "python3")]
    pub(crate) python_bin: String,

    /// Enable Linux `bwrap + lmr-seccomp-v1` sandbox during `--local` check
    #[arg(long)]
    pub(crate) use_bwrap: bool,

    /// Enable Linux `cgroup v2` isolation during `--local` check
    #[arg(long)]
    pub(crate) use_cgroup: bool,

    /// Foundation ID (`mathlib-v4.36.0` by default)
    #[arg(long, default_value = "mathlib-v4.36.0")]
    pub(crate) foundation: String,

    /// Export profile (`0` = PROP_ONLY mainnet default, `1` = SLIM_ROUTE_C devnet)
    #[arg(long, default_value_t = 0)]
    pub(crate) export_profile: u8,

    /// Compute unit budget cap during `--local` check (`1..=300`, default `30`)
    #[arg(long, default_value_t = 30)]
    pub(crate) budget_cu: u16,

    /// Wall-clock timeout in seconds during `--local` check (default `120`)
    #[arg(long, default_value_t = 120)]
    pub(crate) wall_timeout_sec: u64,

    /// Optional path to write canonicalized Lean source
    #[arg(long)]
    pub(crate) emit_canonical: Option<PathBuf>,

    /// Optional path to write the generated `Stub.lean` after `--local` PASS
    #[arg(long)]
    pub(crate) out_stub: Option<PathBuf>,

    /// Exit with non-zero status code when preflight or `--local` verification is not PASS
    #[arg(long)]
    pub(crate) strict: bool,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct LineDiagnostic {
    pub(crate) line: usize,
    pub(crate) severity: &'static str, // "error" | "warn"
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

/// Fast line-numbered static diagnostics helping researchers spot Lemmarium incompatibilities immediately.
pub(crate) fn scan_line_diagnostics(raw_source: &str, mode: CheckMode) -> Vec<LineDiagnostic> {
    let mut diags = Vec::new();
    let stripped_bom = raw_source.strip_prefix('\u{feff}').unwrap_or(raw_source);
    if raw_source.starts_with('\u{feff}') {
        diags.push(LineDiagnostic {
            line: 1,
            severity: "error",
            code: "BOM_FORBIDDEN",
            message: "UTF-8 BOM is forbidden by SPEC-02 §1 canonicalization".into(),
        });
    }
    if stripped_bom.contains('\r') {
        diags.push(LineDiagnostic {
            line: 1,
            severity: "warn",
            code: "CRLF_LINE_ENDINGS",
            message: "CRLF line endings found (use LF; `lemmarium-cli shake` normalizes this automatically)".into(),
        });
    }

    let mut saw_first_code_line = false;
    let mut saw_public_decl = false;
    let mut saw_goal_statement = false;
    let mut block_comment_depth: usize = 0;

    for (idx, line) in stripped_bom.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Lightweight nested `/- ... -/` comment tracking for accurate line hints
        if block_comment_depth > 0 {
            if trimmed.contains("/-") {
                block_comment_depth += trimmed.matches("/-").count();
            }
            if trimmed.contains("-/") {
                block_comment_depth = block_comment_depth.saturating_sub(trimmed.matches("-/").count());
            }
            continue;
        }
        if trimmed.starts_with("--") {
            continue;
        }
        if trimmed.starts_with("/-") {
            let opens = trimmed.matches("/-").count();
            let closes = trimmed.matches("-/").count();
            block_comment_depth = opens.saturating_sub(closes);
            continue;
        }

        // Strip trailing line comment for keyword detection
        let code = trimmed.split("--").next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }

        if !saw_first_code_line {
            saw_first_code_line = true;
            if code != "module" {
                diags.push(LineDiagnostic {
                    line: lineno,
                    severity: "error",
                    code: "MISSING_MODULE_HEADER",
                    message: "First code line must be `module` (Lean 4.36.0 module system required by SPEC-02)".into(),
                });
            }
        }

        if let Some(rest) = code.strip_prefix("import ") {
            let mod_tok = rest.split_whitespace().next().unwrap_or("");
            diags.push(LineDiagnostic {
                line: lineno,
                severity: "warn",
                code: "NON_PUBLIC_IMPORT",
                message: format!(
                    "Plain `import {mod_tok}`: prefer `public import {mod_tok}` (run `lemmarium-cli shake`)"
                ),
            });
            if matches!(mod_tok, "Mathlib" | "Mathlib.Tactic") {
                diags.push(LineDiagnostic {
                    line: lineno,
                    severity: "warn",
                    code: "UMBRELLA_IMPORT",
                    message: format!(
                        "Broad umbrella import `{mod_tok}` slows verification; run `lemmarium-cli shake --local` to minimize"
                    ),
                });
            }
        } else if let Some(rest) = code.strip_prefix("public import ") {
            let mod_tok = rest.split_whitespace().next().unwrap_or("");
            if matches!(mod_tok, "Mathlib" | "Mathlib.Tactic") {
                diags.push(LineDiagnostic {
                    line: lineno,
                    severity: "warn",
                    code: "UMBRELLA_IMPORT",
                    message: format!(
                        "Broad umbrella import `{mod_tok}` slows verification; run `lemmarium-cli shake --local` to minimize"
                    ),
                });
            }
        }

        if code.starts_with("public theorem ")
            || code.starts_with("public lemma ")
            || code.starts_with("public def ")
            || code.starts_with("@[expose] public ")
        {
            saw_public_decl = true;
        }
        if code.contains("def GoalStatement") {
            saw_goal_statement = true;
        }
        if mode == CheckMode::ProofSubmit
            && (code.starts_with("theorem ") || code.starts_with("lemma "))
        {
            diags.push(LineDiagnostic {
                line: lineno,
                severity: "warn",
                code: "UNANNOTATED_THEOREM",
                message: "Top-level `theorem`/`lemma` in `module` mode is private by default; prefix with `public` to export".into(),
            });
        }

        for (kw, code_tag) in [
            ("sorry", "FORBIDDEN_SORRY"),
            ("admit", "FORBIDDEN_ADMIT"),
            ("axiom ", "FORBIDDEN_AXIOM"),
            ("native_decide", "FORBIDDEN_NATIVE_DECIDE"),
            ("public opaque ", "FORBIDDEN_PUBLIC_OPAQUE"),
            ("unsafe ", "FORBIDDEN_UNSAFE"),
            ("partial ", "FORBIDDEN_PARTIAL"),
            ("dbg_trace", "FORBIDDEN_DBG_TRACE"),
            ("run_cmd", "FORBIDDEN_META_EXEC"),
            ("run_tac", "FORBIDDEN_META_EXEC"),
            ("#eval", "FORBIDDEN_HASH_CMD"),
            ("#check", "FORBIDDEN_HASH_CMD"),
            ("#print", "FORBIDDEN_HASH_CMD"),
            ("#reduce", "FORBIDDEN_HASH_CMD"),
        ] {
            if contains_word_or_prefix(code, kw) {
                diags.push(LineDiagnostic {
                    line: lineno,
                    severity: "error",
                    code: code_tag,
                    message: format!("Forbidden Lean construct `{}` detected on line {lineno}", kw.trim()),
                });
            }
        }
    }

    if mode == CheckMode::ProofSubmit && !saw_public_decl {
        diags.push(LineDiagnostic {
            line: 1,
            severity: "warn",
            code: "NO_PUBLIC_DECL_FOUND",
            message: "No `public theorem`/`public lemma` detected; `0x01 PROOF_SUBMIT` requires >= 1 exported declaration".into(),
        });
    }
    if mode == CheckMode::GoalCreate && !saw_goal_statement {
        diags.push(LineDiagnostic {
            line: 1,
            severity: "error",
            code: "MISSING_GOAL_STATEMENT",
            message: "`0x20 GOAL_CREATE` must declare `@[expose] public def GoalStatement : Prop := ...`".into(),
        });
    }

    diags
}

fn contains_word_or_prefix(line: &str, needle: &str) -> bool {
    if needle.ends_with(' ') || needle.starts_with('#') {
        return line.contains(needle);
    }
    let bytes = line.as_bytes();
    let nbytes = needle.as_bytes();
    if nbytes.len() > bytes.len() {
        return false;
    }
    for i in 0..=bytes.len() - nbytes.len() {
        if &bytes[i..i + nbytes.len()] == nbytes {
            let left_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let right_ok = i + nbytes.len() == bytes.len()
                || !(bytes[i + nbytes.len()].is_ascii_alphanumeric()
                    || bytes[i + nbytes.len()] == b'_');
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

/// Extract embedded 64-hex `tx_cid` from `Lemmarium.Stub.tx<64hex>` inside an exported `Stub.lean`.
fn extract_stub_embedded_tx_cid(stub_text: &str) -> Option<String> {
    let marker = "Lemmarium.Stub.tx";
    let start = stub_text.find(marker)? + marker.len();
    let cand = stub_text.get(start..start + 64)?;
    if cand.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Some(cand.to_string())
    } else {
        None
    }
}

/// Compute recommended `--cu` declaration with a 25% safety margin above measured `heartbeats_raw`.
pub(crate) fn recommend_cu(heartbeats_raw: u64) -> u16 {
    if heartbeats_raw == 0 {
        return 1;
    }
    let padded = (heartbeats_raw as u128).saturating_mul(125).div_ceil(100);
    let cu = padded.div_ceil(HEARTBEATS_RAW_PER_CU as u128);
    cu.clamp(1, MAX_TX_CU_V1 as u128) as u16
}

fn is_valid_harness_dir(dir: &Path) -> bool {
    dir.join("verifier").join("cli.py").is_file()
}

/// Safe harness directory resolution (`I9`):
/// 1. Explicit `--harness-dir` flag
/// 2. `$LEMMARIUM_HARNESS_DIR`
/// 3. `/opt/lemmarium/harness`
/// 4. `~/.local/share/lemmarium-runtime/harness`
/// 5. Executable-sibling `harness` or `../harness`
///
/// Untrusted `./harness` in the current working directory is NEVER loaded implicitly.
pub(crate) fn resolve_cli_harness_dir_with(
    cli_opt: Option<&Path>,
    env_opt: Option<&str>,
    system_dir: &Path,
    home_dir_opt: Option<&Path>,
    exe_path_opt: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(p) = cli_opt {
        return Ok(p.to_path_buf());
    }
    if let Some(env_p) = env_opt.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(env_p));
    }
    if is_valid_harness_dir(system_dir) {
        return Ok(system_dir.to_path_buf());
    }
    if let Some(home) = home_dir_opt {
        let user_runtime = home
            .join(".local")
            .join("share")
            .join("lemmarium-runtime")
            .join("harness");
        if is_valid_harness_dir(&user_runtime) {
            return Ok(user_runtime);
        }
    }
    if let Some(exe) = exe_path_opt
        && exe.is_absolute()
        && let Some(exe_dir) = exe.parent()
    {
        let sibling = exe_dir.join("harness");
        if is_valid_harness_dir(&sibling) {
            return Ok(sibling);
        }
        if let Some(parent) = exe_dir.parent()
            && !parent.as_os_str().is_empty()
        {
            let parent_harness = parent.join("harness");
            if is_valid_harness_dir(&parent_harness) {
                return Ok(parent_harness);
            }
        }
    }
    Err(
        "lemmarium-harness not found in installed runtime paths (/opt/lemmarium/harness, ~/.local/share/lemmarium-runtime/harness, or executable-sibling harness); pass --harness-dir <PATH>, set LEMMARIUM_HARNESS_DIR, or install the Lemmarium runtime"
            .into(),
    )
}

pub(crate) fn resolve_cli_harness_dir(cli_opt: Option<&Path>) -> Result<PathBuf, String> {
    let env_val = std::env::var("LEMMARIUM_HARNESS_DIR").ok();
    let home_dir = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let exe_path = std::env::current_exe().ok();
    resolve_cli_harness_dir_with(
        cli_opt,
        env_val.as_deref(),
        Path::new("/opt/lemmarium/harness"),
        home_dir.as_deref(),
        exe_path.as_deref(),
    )
}

pub(crate) fn resolve_cli_foundation_dir(cli_opt: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = cli_opt {
        return Some(p.to_path_buf());
    }
    if let Ok(env_p) = std::env::var("LEMMARIUM_FOUNDATION_DIR")
        && !env_p.trim().is_empty()
    {
        return Some(PathBuf::from(env_p));
    }
    None
}

fn parse_optional_cid_field(val_opt: Option<&Value>, label: &str) -> Result<Option<Hash32>, String> {
    match val_opt {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| format!("SECURITY VIOLATION: {label} must be a 64-hex string"))?;
            Ok(Some(parse_hash32_str(s.trim(), label)?))
        }
    }
}

/// Verify content integrity (`SHA256(stub_lean_utf8) == stub_cid`) of an RPC `lmr_getStub`
/// response before passing it into local Lean verification (`I8`).
pub(crate) fn verify_rpc_dep_stub_response(
    root_cid: &Hash32,
    tx_cid_hex: &str,
    resp: &Value,
) -> Result<(String, String), String> {
    if let Some(got_cid) = parse_optional_cid_field(resp.get("tx_cid_opt"), "tx_cid_opt")?
        && &got_cid != root_cid
    {
        return Err(format!(
            "SECURITY VIOLATION: RPC lmr_getStub({tx_cid_hex}) tx_cid_opt {} != requested {}",
            hex::encode(got_cid),
            hex::encode(root_cid)
        ));
    }
    if let Some(st) = resp.get("state_status").and_then(Value::as_str)
        && matches!(st, "REVOKED" | "TAINTED" | "UNKNOWN")
    {
        return Err(format!(
            "SECURITY VIOLATION: RPC lmr_getStub({tx_cid_hex}) returned non-healthy status '{st}'"
        ));
    }
    let stub_lean = resp
        .get("stub_lean_utf8_opt")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("RPC lmr_getStub({tx_cid_hex}) returned no stub_lean_utf8_opt"))?;

    let resp_patch_cid =
        parse_optional_cid_field(resp.get("active_patch_cid_opt"), "active_patch_cid_opt")?;
    let stub_leaf_opt = resp.get("stub_leaf_opt").filter(|v| !v.is_null());
    let leaf_patch_cid = match stub_leaf_opt {
        Some(leaf) => parse_optional_cid_field(
            leaf.get("active_patch_cid_opt"),
            "stub_leaf_opt.active_patch_cid_opt",
        )?,
        None => None,
    };
    if stub_leaf_opt.is_some() && leaf_patch_cid != resp_patch_cid {
        return Err(format!(
            "SECURITY VIOLATION: RPC lmr_getStub({tx_cid_hex}) active_patch_cid_opt mismatches stub_leaf_opt.active_patch_cid_opt"
        ));
    }

    let (expected_stub_cid, active_hex) = if let Some(patch_cid) = leaf_patch_cid.or(resp_patch_cid)
    {
        let patch_leaf = resp
            .get("patch_stub_leaf_opt")
            .filter(|v| !v.is_null())
            .ok_or_else(|| {
                format!(
                    "SECURITY VIOLATION: RPC lmr_getStub({tx_cid_hex}) missing patch_stub_leaf_opt for patched stub"
                )
            })?;
        let patch_stub_cid = parse_optional_cid_field(
            patch_leaf.get("stub_cid_opt"),
            "patch_stub_leaf_opt.stub_cid_opt",
        )?
        .ok_or_else(|| {
            format!(
                "SECURITY VIOLATION: RPC lmr_getStub({tx_cid_hex}) missing patch_stub_leaf_opt.stub_cid_opt"
            )
        })?;
        (patch_stub_cid, hex::encode(patch_cid))
    } else if let Some(leaf) = stub_leaf_opt {
        let leaf_stub_cid = parse_optional_cid_field(
            leaf.get("stub_cid_opt"),
            "stub_leaf_opt.stub_cid_opt",
        )?
        .ok_or_else(|| {
            format!(
                "SECURITY VIOLATION: RPC lmr_getStub({tx_cid_hex}) missing stub_leaf_opt.stub_cid_opt"
            )
        })?;
        (leaf_stub_cid, hex::encode(root_cid))
    } else if resp.get("state_status").and_then(Value::as_str) == Some("PRECONFIRMED") {
        let pre_stub_cid = parse_optional_cid_field(
            resp.pointer("/preconfirm_record_opt/outcome_cert/outcome/stub_cid"),
            "preconfirm_record_opt.outcome_cert.outcome.stub_cid",
        )?
        .ok_or_else(|| {
            format!(
                "SECURITY VIOLATION: RPC lmr_getStub({tx_cid_hex}) PRECONFIRMED response missing outcome.stub_cid"
            )
        })?;
        (pre_stub_cid, hex::encode(root_cid))
    } else {
        return Err(format!(
            "SECURITY VIOLATION: RPC lmr_getStub({tx_cid_hex}) missing stub_leaf_opt.stub_cid_opt"
        ));
    };

    let actual_stub_cid = sha256(stub_lean.as_bytes());
    if actual_stub_cid != expected_stub_cid {
        return Err(format!(
            "SECURITY VIOLATION: RPC lmr_getStub({tx_cid_hex}) SHA256(stub_lean_utf8) {} != expected stub_cid {}",
            hex::encode(actual_stub_cid),
            hex::encode(expected_stub_cid)
        ));
    }

    Ok((stub_lean.to_string(), active_hex))
}

/// Verify content integrity (`SHA256(statement_utf8) == goal_leaf.statement_cid`) of an RPC
/// `lmr_getGoal` response before passing it into local Lean verification (`I8`).
pub(crate) fn verify_rpc_goal_statement_response(
    goal_id: &str,
    resp: &Value,
) -> Result<String, String> {
    if let Some(got_gid) = resp.get("goal_id").and_then(Value::as_str)
        && got_gid != goal_id
    {
        return Err(format!(
            "SECURITY VIOLATION: RPC lmr_getGoal('{goal_id}') returned mismatched goal_id '{got_gid}'"
        ));
    }
    let stmt = resp
        .get("statement_utf8_opt")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("RPC lmr_getGoal('{goal_id}') returned no statement_utf8_opt"))?;
    let expected_cid = parse_optional_cid_field(
        resp.pointer("/goal_leaf/statement_cid"),
        "goal_leaf.statement_cid",
    )?
    .ok_or_else(|| {
        format!(
            "SECURITY VIOLATION: RPC lmr_getGoal('{goal_id}') missing goal_leaf.statement_cid"
        )
    })?;
    let actual_cid = sha256(stmt.as_bytes());
    if actual_cid != expected_cid {
        return Err(format!(
            "SECURITY VIOLATION: RPC lmr_getGoal('{goal_id}') SHA256(statement_utf8) {} != goal_leaf.statement_cid {}",
            hex::encode(actual_cid),
            hex::encode(expected_cid)
        ));
    }
    Ok(stmt.to_string())
}

async fn resolve_dep_stub_json(
    mod_name: &str,
    tx_cid_hex: &str,
    catalog_opt: Option<&Path>,
    rpc_opt: Option<&RpcClient>,
) -> Result<Value, String> {
    let root_cid = parse_hash32_str(tx_cid_hex, "--dep tx_cid")?;
    if let Some(cat_dir) = catalog_opt
        && let Some((active_cid, stub_lean, axioms)) = lookup_catalog_active_stub(cat_dir, &root_cid)?
    {
        return Ok(json!({
            "mod_name": mod_name,
            "tx_cid": hex::encode(root_cid),
            "active_cid": hex::encode(active_cid),
            "stub_lean": stub_lean,
            "transitive_axioms": axioms,
        }));
    }
    if let Some(client) = rpc_opt {
        let resp = client
            .call(
                "lmr_getStub",
                json!({ "tx_cid": hex::encode(root_cid), "include_stub": true, "include_proof": false }),
            )
            .await?;
        let (stub_lean, active_hex) = verify_rpc_dep_stub_response(&root_cid, tx_cid_hex, &resp)?;
        let axioms: Vec<String> = match client
            .call("lmr_getTx", json!({ "tx_cid": &active_hex }))
            .await
        {
            Ok(tx_resp) => tx_resp
                .pointer("/execution_record_opt/outcome_cert/outcome/transitive_axioms")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        return Ok(json!({
            "mod_name": mod_name,
            "tx_cid": hex::encode(root_cid),
            "active_cid": active_hex,
            "stub_lean": stub_lean,
            "transitive_axioms": axioms,
        }));
    }
    Err(format!(
        "Cannot resolve --dep {mod_name}={tx_cid_hex}: pass --catalog <DIR>, --rpc <URL>, or offline --dep-stub {mod_name}=<STUB.lean>"
    ))
}

async fn resolve_goal_statement(
    goal_id: &str,
    goal_file_opt: Option<&Path>,
    catalog_opt: Option<&Path>,
    rpc_opt: Option<&RpcClient>,
) -> Result<String, String> {
    if let Some(gf) = goal_file_opt {
        let raw = fs::read_to_string(gf)
            .map_err(|e| format!("failed to read --goal-file '{}': {e}", gf.display()))?;
        return canonicalize_lean_source(&raw)
            .map_err(|e| format!("--goal-file canonicalization failed: {e}"));
    }
    if let Some(cat_dir) = catalog_opt
        && let Some(stmt) = lookup_catalog_open_goal(cat_dir, goal_id)?
    {
        return Ok(stmt);
    }
    if let Some(client) = rpc_opt {
        let resp = client
            .call("lmr_getGoal", json!({ "goal_id": goal_id }))
            .await?;
        return verify_rpc_goal_statement_response(goal_id, &resp);
    }
    Err(format!(
        "Cannot resolve open goal '{goal_id}': pass --goal-file <FILE.lean>, --catalog <DIR>, or --rpc <URL>"
    ))
}

pub(crate) async fn run_check_cli(args: CheckArgs) -> Result<Value, String> {
    let raw_src = fs::read_to_string(&args.file)
        .map_err(|e| format!("failed to read '{}': {e}", args.file.display()))?;
    let diagnostics = scan_line_diagnostics(&raw_src, args.mode);

    let sender_opt = match (&args.key, &args.sender) {
        (Some(kpath), _) => {
            let (_, kp) = WalletKeystore::load(kpath)?;
            Some(kp.wallet_id())
        }
        (None, Some(s_hex)) => Some(parse_hash32_str(s_hex.trim(), "--sender")?),
        (None, None) => None,
    };

    let default_mod = match sender_opt {
        Some(w) => format!("U_{}.LocalCheck", hex::encode(&w[..8])),
        None => "U_0000000000000000.LocalCheck".to_string(),
    };
    let effective_mod = args.module.clone().unwrap_or(default_mod);

    // 1. Canonicalization
    let (canon_res, canon_err) = match canonicalize_lean_source(&raw_src) {
        Ok(c) => (Some(c), None),
        Err(e) => (None, Some(e.to_string())),
    };

    // 2. Static escape scan
    let static_escape_err = match &canon_res {
        Some(c) => scan_static_escapes(c).err().map(|e| e.to_string()),
        None => scan_static_escapes(&raw_src).err().map(|e| e.to_string()),
    };

    // 3. Module namespace validation (for 0x01 ProofSubmit)
    let namespace_err = if args.mode == CheckMode::ProofSubmit {
        let check_wallet = sender_opt.unwrap_or([0u8; 32]);
        validate_module_namespace(&effective_mod, &check_wallet)
            .err()
            .map(|e| e.to_string())
    } else {
        None
    };

    // 4. Size & Zstd wire compression check
    let mut size_err: Option<String> = None;
    let mut raw_bytes_len = raw_src.len();
    let mut zstd_bytes_len = 0usize;
    let mut zstd_level = 0i32;
    let mut source_cid_hex = String::new();
    let mut chunk_root_hex = String::new();

    if let Some(ref c) = canon_res {
        let bytes = c.as_bytes();
        raw_bytes_len = bytes.len();
        source_cid_hex = hex::encode(sha256(bytes));
        if let Ok(cr) = chunk_root(bytes) {
            chunk_root_hex = hex::encode(cr);
        }
        let limit = match args.mode {
            CheckMode::GoalCreate => MAX_GOAL_STATEMENT_RAW_BYTES,
            _ => MAX_BLOB_RAW_BYTES as usize,
        };
        if raw_bytes_len == 0 || raw_bytes_len > limit {
            size_err = Some(format!(
                "canonical raw size {raw_bytes_len} B outside allowed 1..={limit} B"
            ));
        } else if let Ok((zbytes, lvl)) = compress_cli_wire_zstd(bytes) {
            zstd_bytes_len = zbytes.len();
            zstd_level = lvl;
        }
        if let Some(ref out_p) = args.emit_canonical {
            atomic_write_file(out_p, bytes)
                .map_err(|e| format!("failed to write --emit-canonical '{}': {e}", out_p.display()))?;
        }
    }

    let preflight_ok = canon_err.is_none()
        && static_escape_err.is_none()
        && namespace_err.is_none()
        && size_err.is_none();

    let preflight_json = json!({
        "ok": preflight_ok,
        "mode": format!("{:?}", args.mode),
        "module": effective_mod,
        "canonical_bytes": raw_bytes_len,
        "wire_zstd_bytes": zstd_bytes_len,
        "wire_zstd_level": zstd_level,
        "source_cid": source_cid_hex,
        "chunk_root": chunk_root_hex,
        "canonical_error": canon_err,
        "static_escape_error": static_escape_err,
        "namespace_error": namespace_err,
        "size_error": size_err,
        "diagnostics": diagnostics,
    });

    if !args.local || !preflight_ok {
        let out = json!({
            "ok": preflight_ok && !args.local,
            "preflight": preflight_json,
            "local_verify": Value::Null,
        });
        if args.strict && !preflight_ok {
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            return Err("check preflight failed (--strict)".into());
        }
        return Ok(out);
    }

    // 5. `--local`: Invoke real Lean 4.36.0 `lemmarium-harness` `verifier.cli --backend sandbox`!
    let canon_src = canon_res.expect("preflight_ok guarantees canon_res");
    let harness_dir = resolve_cli_harness_dir(args.harness_dir.as_deref())?;
    let cli_py = harness_dir.join("verifier").join("cli.py");
    if !cli_py.is_file() {
        return Err(format!(
            "lemmarium-harness verifier/cli.py not found under '{}' (pass --harness-dir <PATH> or set LEMMARIUM_HARNESS_DIR)",
            harness_dir.display()
        ));
    }

    let rpc_client = args.rpc.as_deref().map(RpcClient::new);
    let mut deps_json: Vec<Value> = Vec::new();
    for entry in &args.deps {
        let (m, cid_hex) = entry
            .split_once('=')
            .ok_or_else(|| format!("--dep must be '<MOD_NAME>=<TX_CID_HEX>', got '{entry}'"))?;
        deps_json.push(
            resolve_dep_stub_json(
                m.trim(),
                cid_hex.trim(),
                args.catalog.as_deref(),
                rpc_client.as_ref(),
            )
            .await?,
        );
    }
    for entry in &args.dep_stubs {
        let (m, path_s) = entry
            .split_once('=')
            .ok_or_else(|| format!("--dep-stub must be '<MOD_NAME>=<STUB_FILE>', got '{entry}'"))?;
        let stub_raw = fs::read_to_string(path_s.trim())
            .map_err(|e| format!("failed to read --dep-stub '{}': {e}", path_s.trim()))?;
        let synthetic_cid = hex::encode(sha256(stub_raw.as_bytes()));
        deps_json.push(json!({
            "mod_name": m.trim(),
            "tx_cid": synthetic_cid,
            "active_cid": synthetic_cid,
            "stub_lean": stub_raw,
            "transitive_axioms": [],
        }));
    }

    let action_tag: u8 = match args.mode {
        CheckMode::ProofSubmit => TAG_TX_PROOF_SUBMIT,
        CheckMode::ProofPatch => TAG_TX_PROOF_PATCH,
        CheckMode::GoalCreate => TAG_TX_GOAL_CREATE,
        CheckMode::GoalDecompose => TAG_TX_GOAL_DECOMPOSE,
    };

    let mod_name_for_ipc = match args.mode {
        CheckMode::ProofSubmit => effective_mod.clone(),
        CheckMode::ProofPatch => "LmrPatchMod".to_string(),
        CheckMode::GoalCreate => "LmrGoalCreate".to_string(),
        CheckMode::GoalDecompose => "LmrGoalDecompose".to_string(),
    };

    let goal_close_json = match (&args.goal_id, &args.target_decl) {
        (Some(gid), Some(tdecl)) if args.mode == CheckMode::ProofSubmit => {
            let stmt = resolve_goal_statement(
                gid,
                args.goal_file.as_deref(),
                args.catalog.as_deref(),
                rpc_client.as_ref(),
            )
            .await?;
            Some(json!({
                "goal_id": gid,
                "target_decl": tdecl,
                "statement_utf8": stmt,
            }))
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err("--goal-id and --target-decl must both be set together".into());
        }
        _ => None,
    };

    let (patch_target_hex, root_stub_lean) = if args.mode == CheckMode::ProofPatch {
        let root_stub = if let Some(ref rf) = args.root_stub_file {
            fs::read_to_string(rf)
                .map_err(|e| format!("failed to read --root-stub-file '{}': {e}", rf.display()))?
        } else if let Some(ref pt) = args.patch_target {
            let dep_v = resolve_dep_stub_json(
                "RootTarget",
                pt.trim(),
                args.catalog.as_deref(),
                rpc_client.as_ref(),
            )
            .await?;
            dep_v["stub_lean"]
                .as_str()
                .ok_or("missing root stub_lean")?
                .to_string()
        } else {
            return Err(
                "--mode proof-patch --local requires --patch-target <TX_CID> or --root-stub-file <FILE>"
                    .into(),
            );
        };
        let target_hex = match &args.patch_target {
            Some(pt) => hex::encode(parse_hash32_str(pt.trim(), "--patch-target")?),
            None => extract_stub_embedded_tx_cid(&root_stub)
                .unwrap_or_else(|| hex::encode(sha256(root_stub.as_bytes()))),
        };
        (Some(target_hex), Some(root_stub))
    } else {
        (None, None)
    };

    let (parent_goal_stmt, subgoals_utf8) = if args.mode == CheckMode::GoalDecompose {
        let pg_id = args.parent_goal_id.as_deref().unwrap_or("local/parent");
        let parent_stmt = resolve_goal_statement(
            pg_id,
            args.goal_file.as_deref(),
            args.catalog.as_deref(),
            rpc_client.as_ref(),
        )
        .await?;
        if !(2..=32).contains(&args.subgoals.len()) {
            return Err("--mode goal-decompose requires 2..=32 --subgoal entries".into());
        }
        let mut sgs = Vec::with_capacity(args.subgoals.len());
        for entry in &args.subgoals {
            let path_str = if entry.matches('=').count() >= 2 {
                entry.splitn(3, '=').nth(2).unwrap()
            } else {
                entry.as_str()
            };
            let sg_raw = fs::read_to_string(path_str)
                .map_err(|e| format!("failed to read subgoal '{path_str}': {e}"))?;
            let sg_canon = canonicalize_lean_source(&sg_raw)
                .map_err(|e| format!("subgoal '{path_str}' canonicalization failed: {e}"))?;
            sgs.push(sg_canon);
        }
        (Some(parent_stmt), sgs)
    } else {
        (None, Vec::new())
    };

    let cu_budget = args.budget_cu.clamp(1, MAX_TX_CU_V1);
    let budget_raw = (cu_budget as u64).saturating_mul(HEARTBEATS_RAW_PER_CU);
    let tx_cid_hex = hex::encode(sha256(canon_src.as_bytes()));
    let ipc_payload = json!({
        "schema_version": "harness-protocol-v1",
        "op": "verify_tx",
        "action_tag": action_tag,
        "mod_name": mod_name_for_ipc,
        "source": canon_src,
        "base_env_id": args.foundation,
        "export_profile": args.export_profile,
        "tx_cid": tx_cid_hex,
        "budget_raw": budget_raw,
        "cu_declared": cu_budget,
        "heartbeats_raw_per_cu": HEARTBEATS_RAW_PER_CU,
        "node_id": "00".repeat(32),
        "use_bwrap": args.use_bwrap,
        "use_cgroup": args.use_cgroup,
        "wall_timeout_sec": args.wall_timeout_sec,
        "deps": deps_json,
        "goal_close": goal_close_json,
        "subgoals_utf8": subgoals_utf8,
        "parent_goal_statement_utf8": parent_goal_stmt,
        "patch_target_tx_cid": patch_target_hex,
        "root_stub_lean": root_stub_lean,
    });

    let req_bytes = serde_json::to_vec(&ipc_payload).map_err(|e| e.to_string())?;
    let foundation_dir_opt = resolve_cli_foundation_dir(args.foundation_dir.as_deref());
    let python_bin = args.python_bin.clone();
    let t0 = Instant::now();

    let output = tokio::task::spawn_blocking(move || -> Result<std::process::Output, String> {
        let mut cmd = Command::new(&python_bin);
        cmd.current_dir(&harness_dir)
            .args(["-m", "verifier.cli", "--backend", "sandbox"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(ref fdir) = foundation_dir_opt {
            cmd.env("LEMMARIUM_FOUNDATION_DIR", fdir);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn '{python_bin} -m verifier.cli': {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&req_bytes)
                .map_err(|e| format!("failed writing stdin to verifier.cli: {e}"))?;
        }
        child
            .wait_with_output()
            .map_err(|e| format!("failed waiting on verifier.cli: {e}"))
    })
    .await
    .map_err(|e| format!("local verify task panicked: {e}"))??;

    let wall_sec = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let resp: Value = serde_json::from_str(&stdout_str).map_err(|e| {
        let stderr_snip: String = String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(300)
            .collect();
        format!(
            "invalid JSON from verifier.cli (rc={:?}): {e}; stderr={stderr_snip}",
            output.status.code()
        )
    })?;

    if let Some(infra_err) = resp.get("infra_error").and_then(Value::as_str) {
        return Err(format!("local verifier infra_error: {infra_err}"));
    }

    let ver = resp
        .get("verify")
        .ok_or("verifier.cli response missing 'verify' field")?;
    let verdict_kind = ver.get("verdict_kind").and_then(Value::as_u64).unwrap_or(0);
    let reject_kind = ver.get("reject_kind").and_then(Value::as_u64).unwrap_or(0);
    let hb_raw = ver.get("heartbeats_raw").and_then(Value::as_u64).unwrap_or(0);
    let cu_used = ((hb_raw as f64 / HEARTBEATS_RAW_PER_CU as f64) * 1000.0).round() / 1000.0;
    let rec_cu = recommend_cu(hb_raw);
    let local_ok = verdict_kind == 1;

    if local_ok
        && let (Some(out_stub_p), Some(stub_txt)) = (
            args.out_stub.as_ref(),
            resp.get("stub_text").and_then(Value::as_str),
        )
    {
        atomic_write_file(out_stub_p, stub_txt.as_bytes())
            .map_err(|e| format!("failed to write --out-stub '{}': {e}", out_stub_p.display()))?;
    }

    let out = json!({
        "ok": local_ok,
        "preflight": preflight_json,
        "local_verify": {
            "ok": local_ok,
            "verdict_kind": verdict_kind,
            "reject_kind": reject_kind,
            "error": ver.get("error").cloned().unwrap_or(Value::String(String::new())),
            "wall_sec": wall_sec,
            "heartbeats_raw": hb_raw,
            "cu_used": cu_used,
            "recommended_cu": rec_cu,
            "exported_decls": ver.get("exported_decls").cloned().unwrap_or_else(|| json!([])),
            "used_dep_cids": ver.get("used_dep_cids").cloned().unwrap_or_else(|| json!([])),
            "transitive_axioms": ver.get("transitive_axioms").cloned().unwrap_or_else(|| json!([])),
            "stub_bytes": ver.get("stub_bytes").cloned().unwrap_or(json!(0)),
            "stub_sha256": ver.get("stub_sha256").cloned().unwrap_or(Value::String(String::new())),
            "goal_match": resp.get("goal_match").cloned().unwrap_or(json!(0)),
            "matched_decl": resp.get("matched_decl").cloned().unwrap_or(Value::Null),
            "out_stub_written": args.out_stub.as_ref().filter(|_| local_ok).map(|p| p.display().to_string()),
        },
    });

    if args.strict && !local_ok {
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return Err(format!(
            "local Lean verification rejected (verdict_kind={verdict_kind}, reject_kind={reject_kind})"
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommend_cu_applies_25_percent_safety_margin_and_bounds() {
        assert_eq!(recommend_cu(0), 1);
        assert_eq!(recommend_cu(1_500_000), 1);
        assert_eq!(recommend_cu(20_000_000), 2); // 1.0 CU * 1.25 = 1.25 -> 2 CU
        assert_eq!(recommend_cu(80_000_000), 5); // 4.0 CU * 1.25 = 5.0 -> 5 CU
        assert_eq!(recommend_cu(10_000_000_000), MAX_TX_CU_V1);
    }

    #[test]
    fn line_diagnostics_pinpoints_missing_module_sorry_and_umbrella_import() {
        let src = "import Mathlib\ntheorem foo : True := by\n  sorry\n";
        let diags = scan_line_diagnostics(src, CheckMode::ProofSubmit);
        assert!(diags.iter().any(|d| d.code == "MISSING_MODULE_HEADER" && d.line == 1));
        assert!(diags.iter().any(|d| d.code == "UMBRELLA_IMPORT" && d.line == 1));
        assert!(diags.iter().any(|d| d.code == "UNANNOTATED_THEOREM" && d.line == 2));
        assert!(diags.iter().any(|d| d.code == "FORBIDDEN_SORRY" && d.line == 3));
    }

    #[test]
    fn i9_harness_resolution_ignores_cwd_and_follows_safe_precedence() {
        let root = std::env::temp_dir().join(format!(
            "lemmarium_cli_i9_harness_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);

        let touch_cli = |dir: &Path| {
            let p = dir.join("verifier").join("cli.py");
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, "# stub\n").unwrap();
        };

        let explicit_dir = root.join("explicit_harness");
        let env_dir = root.join("env_harness");
        let sys_dir = root.join("opt_lemmarium_harness");
        let home_dir = root.join("fake_home");
        let user_runtime_dir = home_dir
            .join(".local")
            .join("share")
            .join("lemmarium-runtime")
            .join("harness");
        let exe_parent = root.join("install");
        let exe_bin_dir = exe_parent.join("bin");
        let exe_path = exe_bin_dir.join("lemmarium-cli");
        let exe_sibling = exe_bin_dir.join("harness");
        let exe_parent_harness = exe_parent.join("harness");
        let missing_dir = root.join("does_not_exist");

        touch_cli(&sys_dir);
        touch_cli(&user_runtime_dir);
        touch_cli(&exe_sibling);
        touch_cli(&exe_parent_harness);

        // 1. Explicit --harness-dir wins over everything
        assert_eq!(
            resolve_cli_harness_dir_with(
                Some(explicit_dir.as_path()),
                Some(env_dir.to_str().unwrap()),
                &sys_dir,
                Some(home_dir.as_path()),
                Some(exe_path.as_path()),
            )
            .unwrap(),
            explicit_dir
        );
        // 2. $LEMMARIUM_HARNESS_DIR wins over system / user / exe paths
        assert_eq!(
            resolve_cli_harness_dir_with(
                None,
                Some(env_dir.to_str().unwrap()),
                &sys_dir,
                Some(home_dir.as_path()),
                Some(exe_path.as_path()),
            )
            .unwrap(),
            env_dir
        );
        // 3. System /opt/lemmarium/harness wins over user runtime and exe sibling
        assert_eq!(
            resolve_cli_harness_dir_with(
                None,
                Some("   "),
                &sys_dir,
                Some(home_dir.as_path()),
                Some(exe_path.as_path()),
            )
            .unwrap(),
            sys_dir
        );
        // 4. ~/.local/share/lemmarium-runtime/harness wins over exe sibling
        assert_eq!(
            resolve_cli_harness_dir_with(
                None,
                None,
                &missing_dir,
                Some(home_dir.as_path()),
                Some(exe_path.as_path()),
            )
            .unwrap(),
            user_runtime_dir
        );
        // 5a. Executable-sibling `harness` wins over `../harness`
        assert_eq!(
            resolve_cli_harness_dir_with(
                None,
                None,
                &missing_dir,
                Some(missing_dir.as_path()),
                Some(exe_path.as_path()),
            )
            .unwrap(),
            exe_sibling
        );
        // 5b. Executable `../harness` used when sibling `harness` absent
        let _ = fs::remove_dir_all(&exe_sibling);
        assert_eq!(
            resolve_cli_harness_dir_with(
                None,
                None,
                &missing_dir,
                Some(missing_dir.as_path()),
                Some(exe_path.as_path()),
            )
            .unwrap(),
            exe_parent_harness
        );
        // 6. When none of 1..=5 exist, MUST return Err — NEVER fall back to CWD `./harness`!
        let missing_exe = missing_dir.join("bin").join("lemmarium-cli");
        let err = resolve_cli_harness_dir_with(
            None,
            None,
            &missing_dir,
            Some(missing_dir.as_path()),
            Some(missing_exe.as_path()),
        )
        .unwrap_err();
        assert!(
            err.contains("--harness-dir") && err.contains("LEMMARIUM_HARNESS_DIR"),
            "expected actionable missing-harness error, got: {err}"
        );
        // 7. Relative exe path MUST NOT synthesize relative `./harness`
        assert!(
            resolve_cli_harness_dir_with(
                None,
                None,
                &missing_dir,
                Some(missing_dir.as_path()),
                Some(Path::new("bin/lemmarium-cli")),
            )
            .is_err()
        );
        // 8. Even if CWD contains `./harness/verifier/cli.py`, default lookup never returns relative `./harness`
        if std::env::var_os("LEMMARIUM_HARNESS_DIR").is_none()
            && let Ok(resolved) = resolve_cli_harness_dir(None)
        {
            assert_ne!(resolved, PathBuf::from("harness"));
            assert_ne!(resolved, PathBuf::from("./harness"));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn i8_rpc_goal_and_dep_stub_verify_sha256_cids_and_fail_closed() {
        // 1. lmr_getGoal verification
        let stmt = "module\n@[expose] public def GoalStatement : Prop := True\n";
        let stmt_cid = hex::encode(sha256(stmt.as_bytes()));
        let valid_goal = json!({
            "goal_id": "devnet/g1",
            "goal_leaf": { "statement_cid": stmt_cid },
            "statement_utf8_opt": stmt,
        });
        assert_eq!(
            verify_rpc_goal_statement_response("devnet/g1", &valid_goal).unwrap(),
            stmt
        );

        // Tampered statement -> MUST fail closed
        let mut tampered_goal = valid_goal.clone();
        tampered_goal["statement_utf8_opt"] =
            json!("module\n@[expose] public def GoalStatement : Prop := False\n");
        let err = verify_rpc_goal_statement_response("devnet/g1", &tampered_goal).unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("statement_cid"),
            "expected statement_cid mismatch, got: {err}"
        );

        // Missing statement_cid -> MUST fail closed
        let missing_cid_goal = json!({
            "goal_id": "devnet/g1",
            "goal_leaf": {},
            "statement_utf8_opt": stmt,
        });
        assert!(
            verify_rpc_goal_statement_response("devnet/g1", &missing_cid_goal)
                .unwrap_err()
                .contains("SECURITY VIOLATION")
        );

        // 2. lmr_getStub verification (unpatched FINALIZED)
        let root_cid = sha256(b"dep-root");
        let root_hex = hex::encode(root_cid);
        let stub_body = "-- stub\naxiom dep_ok : True\n";
        let stub_cid = hex::encode(sha256(stub_body.as_bytes()));
        let valid_stub = json!({
            "tx_cid_opt": root_hex,
            "state_status": "FINALIZED",
            "active_patch_cid_opt": null,
            "stub_leaf_opt": {
                "stub_cid_opt": stub_cid,
                "active_patch_cid_opt": null,
            },
            "stub_lean_utf8_opt": stub_body,
        });
        let (got_stub, got_active) =
            verify_rpc_dep_stub_response(&root_cid, &root_hex, &valid_stub).unwrap();
        assert_eq!(got_stub, stub_body);
        assert_eq!(got_active, root_hex);

        // Tampered stub body -> MUST fail closed
        let mut tampered_stub = valid_stub.clone();
        tampered_stub["stub_lean_utf8_opt"] = json!("-- evil\naxiom dep_ok : False\n");
        let err = verify_rpc_dep_stub_response(&root_cid, &root_hex, &tampered_stub).unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("stub_cid"),
            "expected stub_cid mismatch, got: {err}"
        );

        // Missing stub_leaf_opt -> MUST fail closed
        let missing_leaf_stub = json!({
            "tx_cid_opt": root_hex,
            "state_status": "FINALIZED",
            "stub_lean_utf8_opt": stub_body,
        });
        assert!(
            verify_rpc_dep_stub_response(&root_cid, &root_hex, &missing_leaf_stub)
                .unwrap_err()
                .contains("SECURITY VIOLATION")
        );

        // 3. Patched HEALED stub verifies against patch_stub_leaf_opt.stub_cid_opt
        let patch_cid = sha256(b"dep-patch");
        let patch_hex = hex::encode(patch_cid);
        let patch_body = "-- patched stub\naxiom dep_ok : True\n";
        let patch_stub_cid = hex::encode(sha256(patch_body.as_bytes()));
        let healed_stub = json!({
            "tx_cid_opt": root_hex,
            "state_status": "HEALED",
            "active_patch_cid_opt": patch_hex,
            "stub_leaf_opt": {
                "stub_cid_opt": stub_cid,
                "active_patch_cid_opt": patch_hex,
            },
            "patch_stub_leaf_opt": {
                "stub_cid_opt": patch_stub_cid,
                "active_patch_cid_opt": null,
            },
            "stub_lean_utf8_opt": patch_body,
        });
        let (got_patch_stub, got_patch_active) =
            verify_rpc_dep_stub_response(&root_cid, &root_hex, &healed_stub).unwrap();
        assert_eq!(got_patch_stub, patch_body);
        assert_eq!(got_patch_active, patch_hex);

        // Tampered HEALED stub body -> MUST fail closed
        let mut tampered_healed = healed_stub;
        tampered_healed["stub_lean_utf8_opt"] = json!(stub_body);
        assert!(
            verify_rpc_dep_stub_response(&root_cid, &root_hex, &tampered_healed)
                .unwrap_err()
                .contains("SECURITY VIOLATION")
        );
    }
}
