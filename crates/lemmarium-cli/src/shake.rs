//! Lean 4.36.0 Lemmarium Module Adapter & Import Shaker (`lemmarium-cli shake`).
//!
//! Solves the top friction points when porting external Lean 4 / Mathlib files to Lemmarium:
//! 1. **Deterministic Static Adaptation (cross-platform, zero Lean required)**:
//!    - Strips BOM, normalizes CRLF -> LF, trims trailing whitespace
//!    - Inserts missing `module` header at line 1
//!    - Upgrades plain `import X` -> `public import X`
//!    - Upgrades unannotated top-level `theorem` / `lemma` -> `public theorem` / `public lemma`
//!    - Optionally wraps declarations inside personal `namespace U_<hex16> ... end U_<hex16>`
//!    - Validates canonicalization + static escapes and reports line-numbered warnings/errors
//! 2. **Real Lean 4.36.0 Import Minimization (`--local`)**:
//!    - Invokes `lemmarium-harness/tools/shake.py --json` to expand umbrella imports
//!      (`Mathlib`, `Mathlib.Tactic`) and greedy delta-prune unused `public import` lines!

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use clap::Args;
use lemmarium_common::fs_utils::atomic_write_file;
use lemmarium_protocol::bundles::scan_static_escapes;
use lemmarium_protocol::lean_canon::canonicalize_lean_source;
use serde_json::{Value, json};

use crate::local_check::{
    CheckMode, resolve_cli_foundation_dir, resolve_cli_harness_dir, scan_line_diagnostics,
};
use crate::wallet::WalletKeystore;

#[derive(Args, Debug, Clone)]
pub(crate) struct ShakeArgs {
    /// Input external Lean 4 file to adapt for Lemmarium
    #[arg(long)]
    pub(crate) file: PathBuf,

    /// Optional output path to write the adapted `.lean` file
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,

    /// Overwrite `--file` atomically in place with the adapted output
    #[arg(long)]
    pub(crate) in_place: bool,

    /// Optional wallet keystore JSON to automatically wrap body in personal `namespace U_<hex16>`
    #[arg(long)]
    pub(crate) key: Option<PathBuf>,

    /// Optional explicit namespace to wrap body in (e.g. `U_0123456789abcdef` or `MyNs`)
    #[arg(long)]
    pub(crate) namespace: Option<String>,

    /// Canonicalize the final adapted output (strips comments and redundant whitespace per SPEC-02 §1)
    #[arg(long)]
    pub(crate) canonicalize: bool,

    /// Run real Lean 4.36.0 umbrella expansion & greedy unused-import pruning via `tools/shake.py`
    #[arg(long)]
    pub(crate) local: bool,

    /// Path to Lemmarium Lean harness directory (defaults to `LEMMARIUM_HARNESS_DIR` or installed runtime harness)
    #[arg(long)]
    pub(crate) harness_dir: Option<PathBuf>,

    /// Path to packaged Stripped Mathlib + Harness foundation dir (`LEMMARIUM_FOUNDATION_DIR`)
    #[arg(long)]
    pub(crate) foundation_dir: Option<PathBuf>,

    /// Python interpreter (`python3` by default)
    #[arg(long, default_value = "python3")]
    pub(crate) python_bin: String,

    /// Explicit Lean 4.36.0 binary path
    #[arg(long)]
    pub(crate) lean_bin: Option<PathBuf>,

    /// Enable Linux `bwrap + lmr-seccomp-v1` sandbox during `--local` shaking
    #[arg(long)]
    pub(crate) use_bwrap: bool,

    /// Enable Linux `cgroup v2` isolation during `--local` shaking
    #[arg(long)]
    pub(crate) use_cgroup: bool,

    /// Repeatable offline local upstream stub `<MOD_NAME>=<STUB_FILE.lean>`
    #[arg(long = "dep-stub")]
    pub(crate) dep_stubs: Vec<String>,

    /// Keep umbrella imports (`Mathlib`, `Mathlib.Tactic`) unexpanded during `--local` shaking
    #[arg(long)]
    pub(crate) no_expand_umbrella: bool,
}

pub(crate) struct StaticAdaptation {
    pub(crate) adapted: String,
    pub(crate) changes: Vec<String>,
    pub(crate) original_imports: Vec<String>,
    pub(crate) adapted_imports: Vec<String>,
}

/// Pure-Rust deterministic Lemmarium Lean 4.36.0 module header / visibility / namespace adapter.
pub(crate) fn adapt_lean_source_static(raw: &str, wrap_namespace: Option<&str>) -> StaticAdaptation {
    let mut changes = Vec::new();
    let no_bom = if let Some(rest) = raw.strip_prefix('\u{feff}') {
        changes.push("stripped UTF-8 BOM".into());
        rest
    } else {
        raw
    };
    let normalized = if no_bom.contains('\r') {
        changes.push("normalized CRLF to LF".into());
        no_bom.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        no_bom.to_string()
    };

    let mut has_module_header = false;
    let mut original_imports: Vec<String> = Vec::new();
    let mut adapted_imports: Vec<String> = Vec::new();
    let mut header_imports_lines: Vec<String> = Vec::new();
    let mut body_lines: Vec<String> = Vec::new();
    let mut in_header = true;
    let mut block_depth: usize = 0;
    let mut upgraded_imports = 0usize;
    let mut upgraded_theorems = 0usize;

    for raw_line in normalized.lines() {
        let line = raw_line.trim_end_matches([' ', '\t']);
        let trimmed = line.trim();

        if block_depth > 0 {
            if trimmed.contains("/-") {
                block_depth += trimmed.matches("/-").count();
            }
            if trimmed.contains("-/") {
                block_depth = block_depth.saturating_sub(trimmed.matches("-/").count());
            }
            body_lines.push(line.to_string());
            continue;
        }
        if trimmed.starts_with("/-") {
            let opens = trimmed.matches("/-").count();
            let closes = trimmed.matches("-/").count();
            block_depth = opens.saturating_sub(closes);
            body_lines.push(line.to_string());
            continue;
        }

        if in_header {
            if trimmed.is_empty() || trimmed.starts_with("--") {
                if !has_module_header && header_imports_lines.is_empty() {
                    // Defer leading comments to body (must come AFTER `module` + imports in Lean 4.36)
                    if !trimmed.is_empty() {
                        body_lines.push(line.to_string());
                    }
                } else {
                    body_lines.push(line.to_string());
                }
                continue;
            }
            if trimmed == "module" {
                has_module_header = true;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("public import ") {
                let mod_tok = rest.split_whitespace().next().unwrap_or("").to_string();
                if !mod_tok.is_empty() {
                    original_imports.push(mod_tok.clone());
                    adapted_imports.push(mod_tok.clone());
                    header_imports_lines.push(format!("public import {mod_tok}"));
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("import ") {
                let mod_tok = rest.split_whitespace().next().unwrap_or("").to_string();
                if !mod_tok.is_empty() {
                    original_imports.push(mod_tok.clone());
                    adapted_imports.push(mod_tok.clone());
                    header_imports_lines.push(format!("public import {mod_tok}"));
                    upgraded_imports += 1;
                }
                continue;
            }
            in_header = false;
        }

        // Body lines: promote column-0 unannotated `theorem ` / `lemma ` -> `public theorem ` / `public lemma `
        if line.starts_with("theorem ") || line.starts_with("lemma ") {
            upgraded_theorems += 1;
            body_lines.push(format!("public {line}"));
        } else {
            body_lines.push(line.to_string());
        }
    }

    if !has_module_header {
        changes.push("inserted `module` header at line 1".into());
    }
    if upgraded_imports > 0 {
        changes.push(format!("upgraded {upgraded_imports} `import` line(s) to `public import`"));
    }
    if upgraded_theorems > 0 {
        changes.push(format!(
            "promoted {upgraded_theorems} top-level `theorem`/`lemma` declaration(s) to `public`"
        ));
    }

    // Trim leading blank lines from body
    while body_lines.first().is_some_and(|l| l.trim().is_empty()) {
        body_lines.remove(0);
    }

    let mut body_text = body_lines.join("\n");
    if let Some(ns) = wrap_namespace {
        let ns_decl = format!("namespace {ns}");
        if !body_text.contains(&ns_decl) {
            body_text = format!("namespace {ns}\n\n{body_text}\n\nend {ns}");
            changes.push(format!("wrapped body in `namespace {ns} ... end {ns}`"));
        }
    }

    let mut out = String::from("module\n");
    for imp in &header_imports_lines {
        out.push_str(imp);
        out.push('\n');
    }
    if !body_text.is_empty() {
        out.push_str(&body_text);
        out.push('\n');
    }

    StaticAdaptation {
        adapted: out,
        changes,
        original_imports,
        adapted_imports,
    }
}

pub(crate) async fn run_shake_cli(args: ShakeArgs) -> Result<Value, String> {
    if args.out.is_some() && args.in_place {
        return Err("cannot specify both --out and --in-place".into());
    }
    let raw_src = fs::read_to_string(&args.file)
        .map_err(|e| format!("failed to read '{}': {e}", args.file.display()))?;

    let wrap_ns: Option<String> = match (&args.namespace, &args.key) {
        (Some(ns), _) => Some(ns.clone()),
        (None, Some(kpath)) => {
            let (_, kp) = WalletKeystore::load(kpath)?;
            Some(format!("U_{}", hex::encode(&kp.wallet_id()[..8])))
        }
        (None, None) => None,
    };

    let mut stat = adapt_lean_source_static(&raw_src, wrap_ns.as_deref());
    let mut final_src = stat.adapted.clone();
    let mut local_shake_json = Value::Null;

    if args.local {
        let harness_dir = resolve_cli_harness_dir(args.harness_dir.as_deref())?;
        let shake_py = harness_dir.join("tools").join("shake.py");
        if !shake_py.is_file() {
            return Err(format!(
                "lemmarium-harness tools/shake.py not found under '{}' (pass --harness-dir <PATH>)",
                harness_dir.display()
            ));
        }

        // Write statically adapted source to a unique temp file for `tools/shake.py`
        let tmp_path = std::env::temp_dir().join(format!(
            "lemmarium_shake_in_{}_{}.lean",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::write(&tmp_path, final_src.as_bytes())
            .map_err(|e| format!("failed to write temp shake input: {e}"))?;

        let foundation_dir_opt = resolve_cli_foundation_dir(args.foundation_dir.as_deref());
        let python_bin = args.python_bin.clone();
        let lean_bin = args.lean_bin.clone();
        let use_bwrap = args.use_bwrap;
        let use_cgroup = args.use_cgroup;
        let dep_stubs = args.dep_stubs.clone();
        let no_expand = args.no_expand_umbrella;
        let tmp_clone = tmp_path.clone();

        let output = tokio::task::spawn_blocking(move || -> Result<std::process::Output, String> {
            let mut cmd = Command::new(&python_bin);
            cmd.current_dir(&harness_dir)
                .arg(&shake_py)
                .arg("--file")
                .arg(&tmp_clone)
                .arg("--json");
            if let Some(ref fdir) = foundation_dir_opt {
                cmd.arg("--foundation-dir").arg(fdir);
            }
            if let Some(ref lbin) = lean_bin {
                cmd.arg("--lean-bin").arg(lbin);
            }
            if use_bwrap {
                cmd.arg("--use-bwrap");
            }
            if use_cgroup {
                cmd.arg("--use-cgroup");
            }
            if no_expand {
                cmd.arg("--no-expand-umbrella");
            }
            for ds in &dep_stubs {
                cmd.arg("--dep-stub").arg(ds);
            }
            cmd.output()
                .map_err(|e| format!("failed to spawn '{python_bin} tools/shake.py': {e}"))
        })
        .await
        .map_err(|e| format!("shake task panicked: {e}"))??;
        let _ = fs::remove_file(&tmp_path);

        let stdout_str = String::from_utf8_lossy(&output.stdout);
        let parsed: Value = serde_json::from_str(&stdout_str).map_err(|e| {
            let stderr_snip: String = String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(300)
                .collect();
            format!(
                "invalid JSON from tools/shake.py (rc={:?}): {e}; stderr={stderr_snip}",
                output.status.code()
            )
        })?;
        if parsed.get("ok").and_then(Value::as_bool) == Some(true)
            && let Some(shaken_src) = parsed.get("adapted_source").and_then(Value::as_str)
        {
            final_src = shaken_src.to_string();
            if let Some(arr) = parsed.get("shaken_imports").and_then(Value::as_array) {
                stat.adapted_imports = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect();
            }
            if let Some(rem) = parsed.get("removed_imports").and_then(Value::as_array)
                && !rem.is_empty()
            {
                let names: Vec<&str> = rem.iter().filter_map(Value::as_str).collect();
                stat.changes
                    .push(format!("pruned {} unused import(s): {}", names.len(), names.join(", ")));
            }
            if let Some(exp) = parsed.get("expanded_umbrellas").and_then(Value::as_array)
                && !exp.is_empty()
            {
                let names: Vec<&str> = exp.iter().filter_map(Value::as_str).collect();
                stat.changes
                    .push(format!("expanded umbrella import(s): {}", names.join(", ")));
            }
        }
        local_shake_json = parsed;
    }

    if args.canonicalize {
        final_src = canonicalize_lean_source(&final_src)
            .map_err(|e| format!("canonicalize_lean_source failed on shaken output: {e}"))?;
        stat.changes.push("canonicalized source per SPEC-02 §1".into());
    }

    let canon_err = canonicalize_lean_source(&final_src).err().map(|e| e.to_string());
    let static_err = scan_static_escapes(&final_src).err().map(|e| e.to_string());
    let diagnostics = scan_line_diagnostics(&final_src, CheckMode::ProofSubmit);
    let preflight_ok = canon_err.is_none() && static_err.is_none();

    let written_path = if args.in_place {
        atomic_write_file(&args.file, final_src.as_bytes())
            .map_err(|e| format!("failed to write '{}': {e}", args.file.display()))?;
        Some(args.file.display().to_string())
    } else if let Some(ref out_p) = args.out {
        atomic_write_file(out_p, final_src.as_bytes())
            .map_err(|e| format!("failed to write '{}': {e}", out_p.display()))?;
        Some(out_p.display().to_string())
    } else {
        None
    };

    let local_ok = local_shake_json
        .get("ok")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    Ok(json!({
        "ok": preflight_ok && local_ok,
        "preflight_ok": preflight_ok,
        "written_to": written_path,
        "changes": stat.changes,
        "original_imports": stat.original_imports,
        "adapted_imports": stat.adapted_imports,
        "canonical_error": canon_err,
        "static_escape_error": static_err,
        "diagnostics": diagnostics,
        "local_shake": local_shake_json,
        "adapted_source": final_src,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_shake_adds_module_public_imports_public_theorems_and_namespace() {
        let raw = "\u{feff}import Mathlib.Tactic.Ring\r\nimport Mathlib.Tactic.Linarith\r\n\r\nprivate def helper (n : Nat) := n + 1\r\ntheorem demo (a b : Int) : (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2 := by ring\r\n";
        let res = adapt_lean_source_static(raw, Some("U_0123456789abcdef"));
        assert!(res.adapted.starts_with("module\npublic import Mathlib.Tactic.Ring\npublic import Mathlib.Tactic.Linarith\n"));
        assert!(res.adapted.contains("namespace U_0123456789abcdef"));
        assert!(res.adapted.contains("private def helper"));
        assert!(res.adapted.contains("public theorem demo"));
        assert!(res.adapted.contains("end U_0123456789abcdef"));
        assert!(canonicalize_lean_source(&res.adapted).is_ok());
        assert!(scan_static_escapes(&res.adapted).is_ok());
    }
}
