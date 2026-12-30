//! `lemmarium-node doctor` & `--preflight` operator readiness checks (`SPEC-02 §2.2`, `SPEC-04 §3.2`).
//!
//! Combines pure safe Rust host checks (CPU cores, `/proc/meminfo` RAM headroom, writable `--data-dir`,
//! available disk space) with `lemmarium-harness/tools/doctor.py` probes (`bwrap + lmr-seccomp-v1`,
//! `cgroup v2` `systemd-run --scope`, Lean 4.36.0 toolchain, Stripped Mathlib, `Lemmarium.*.olean`,
//! live sandbox verification smoke test, and optional `--bench` single-core `ms/CU` calibration).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Args;
use lemmarium_protocol::types::Network;
use serde::{Deserialize, Serialize};

use super::{Cli, NetworkArg, VerifierBackendArg, resolve_foundation_dir, resolve_harness_dir};

/// CLI arguments for `lemmarium-node doctor`.
#[derive(Args, Debug, Clone)]
pub(crate) struct DoctorArgs {
    /// Target network profile (`devnet`, `testnet`, `mainnet`)
    #[arg(long, value_enum, default_value_t = NetworkArg::Devnet)]
    pub(crate) network: NetworkArg,

    /// Node data directory whose parent/volume writability and free space will be verified
    #[arg(long, default_value = "./lemmarium-data")]
    pub(crate) data_dir: PathBuf,

    /// Path to Lemmarium Lean harness directory (defaults to `LEMMARIUM_HARNESS_DIR` or `./harness`)
    #[arg(long)]
    pub(crate) harness_dir: Option<PathBuf>,

    /// Path to packaged Stripped Mathlib + Harness foundation root (`LEMMARIUM_FOUNDATION_DIR`)
    #[arg(long)]
    pub(crate) foundation_dir: Option<PathBuf>,

    /// Python interpreter for running `tools/doctor.py`
    #[arg(long, default_value = "python3")]
    pub(crate) python_bin: String,

    /// Explicit path to Lean 4.36.0 `lean` binary (overrides `LEMMARIUM_LEAN_BIN` / elan default)
    #[arg(long)]
    pub(crate) lean_bin: Option<PathBuf>,

    /// Check Archive DA node disk headroom thresholds (`>= 100 GiB` recommended) instead of Hot node (`>= 30 GiB`)
    #[arg(long)]
    pub(crate) archive: bool,

    /// Do not require `bwrap + lmr-seccomp-v1` (devnet only)
    #[arg(long)]
    pub(crate) no_bwrap: bool,

    /// Do not require `cgroup v2` `systemd-run --scope` (devnet only)
    #[arg(long)]
    pub(crate) no_cgroup: bool,

    /// Skip live Lean 4.36.0 sandbox verification smoke test
    #[arg(long)]
    pub(crate) skip_smoke: bool,

    /// Run single-core Lean 4.36.0 calibration benchmark (`ms/CU` vs `SPEC-02` 2,041 ms/CU baseline)
    #[arg(long)]
    pub(crate) bench: bool,

    /// Emit machine-readable JSON report to stdout
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CheckItem {
    pub(crate) name: String,
    pub(crate) status: String, // "OK" | "WARN" | "FAIL" | "SKIP"
    pub(crate) fatal: bool,
    pub(crate) detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) metrics: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct DoctorReport {
    pub(crate) schema_version: &'static str,
    pub(crate) network: &'static str,
    pub(crate) ok: bool,
    pub(crate) fatal_failures: Vec<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) checks: Vec<CheckItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) benchmark: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct HarnessDoctorJson {
    #[serde(default)]
    checks: Vec<CheckItem>,
    #[serde(default)]
    benchmark: Option<serde_json::Value>,
}

fn network_label(net: Network) -> &'static str {
    match net {
        Network::Devnet => "devnet",
        Network::Testnet => "testnet",
        Network::Mainnet => "mainnet",
    }
}

fn ok_item(name: &str, detail: String, metrics: Option<serde_json::Value>) -> CheckItem {
    CheckItem {
        name: name.to_string(),
        status: "OK".to_string(),
        fatal: false,
        detail,
        remediation: None,
        metrics,
    }
}

fn warn_item(
    name: &str,
    detail: String,
    remediation: Option<String>,
    metrics: Option<serde_json::Value>,
) -> CheckItem {
    CheckItem {
        name: name.to_string(),
        status: "WARN".to_string(),
        fatal: false,
        detail,
        remediation,
        metrics,
    }
}

fn fail_item(
    name: &str,
    detail: String,
    fatal: bool,
    remediation: Option<String>,
    metrics: Option<serde_json::Value>,
) -> CheckItem {
    CheckItem {
        name: name.to_string(),
        status: "FAIL".to_string(),
        fatal,
        detail,
        remediation,
        metrics,
    }
}

fn skip_item(name: &str, detail: String) -> CheckItem {
    CheckItem {
        name: name.to_string(),
        status: "SKIP".to_string(),
        fatal: false,
        detail,
        remediation: None,
        metrics: None,
    }
}

/// Parse `MemTotal` and `MemAvailable` (in KiB) from `/proc/meminfo` text.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_proc_meminfo_kib(content: &str) -> Option<(u64, u64)> {
    let mut total_kib = None;
    let mut avail_kib = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        }
    }
    Some((total_kib?, avail_kib.unwrap_or(0)))
}

/// Parse available KiB from POSIX `df -Pk <path>` output (second line, 4th column).
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn parse_df_pk_avail_kib(stdout: &str) -> Option<u64> {
    let mut lines = stdout.lines().skip(1);
    let data_line = lines.next()?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    if cols.len() >= 4 {
        cols[3].parse::<u64>().ok()
    } else if let Some(next_line) = lines.next() {
        // Wrapped filesystem device name on line 2, numbers on line 3
        let cols2: Vec<&str> = next_line.split_whitespace().collect();
        cols2.get(2)?.parse::<u64>().ok()
    } else {
        None
    }
}

fn check_host_cpu(net: Network) -> CheckItem {
    let cores = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let metrics = Some(serde_json::json!({ "logical_cores": cores }));
    if net.is_production() {
        if cores < 4 {
            fail_item(
                "host_cpu",
                format!("{cores} logical CPU cores detected (production validator minimum: 4, recommended: 8+)"),
                true,
                Some("Provision at least 4 high-IPC x86_64 vCPU cores (8+ cores recommended for mainnet/testnet).".into()),
                metrics,
            )
        } else if cores < 6 {
            warn_item(
                "host_cpu",
                format!("{cores} logical CPU cores detected (meets 4-core floor; 6-8+ cores recommended for peak committee bursts)"),
                None,
                metrics,
            )
        } else {
            ok_item(
                "host_cpu",
                format!("{cores} logical CPU cores detected"),
                metrics,
            )
        }
    } else if cores < 2 {
        warn_item(
            "host_cpu",
            format!("{cores} logical CPU core detected (Devnet recommends >= 2-4 cores)"),
            None,
            metrics,
        )
    } else {
        ok_item(
            "host_cpu",
            format!("{cores} logical CPU cores detected"),
            metrics,
        )
    }
}

fn check_host_ram(net: Network) -> CheckItem {
    #[cfg(target_os = "linux")]
    {
        match fs::read_to_string("/proc/meminfo") {
            Ok(text) => match parse_proc_meminfo_kib(&text) {
                Some((total_kib, avail_kib)) => {
                    let total_gib = total_kib as f64 / (1024.0 * 1024.0);
                    let avail_gib = avail_kib as f64 / (1024.0 * 1024.0);
                    let metrics = Some(serde_json::json!({
                        "total_kib": total_kib,
                        "available_kib": avail_kib,
                        "total_gib": (total_gib * 10.0).round() / 10.0,
                        "available_gib": (avail_gib * 10.0).round() / 10.0,
                    }));
                    // Single Lean sandbox allows up to 8 GiB cgroup MemoryMax (`SPEC-02 §2.2`).
                    if total_gib < 7.5 {
                        fail_item(
                            "host_ram",
                            format!(
                                "Total RAM {total_gib:.1} GiB (available {avail_gib:.1} GiB) < 8 GiB minimum for single Lean 8 GiB sandbox"
                            ),
                            true,
                            Some("Provision >= 16 GiB RAM (12 GiB minimum floor; 8 GiB only for tiny smoke tests).".into()),
                            metrics,
                        )
                    } else if total_gib < 11.5 {
                        if net.is_production() {
                            fail_item(
                                "host_ram",
                                format!(
                                    "Total RAM {total_gib:.1} GiB (available {avail_gib:.1} GiB) below 12 GiB production floor (16 GiB recommended)"
                                ),
                                true,
                                Some("Upgrade node memory to >= 16 GiB RAM (12 GiB minimum floor) for production networks.".into()),
                                metrics,
                            )
                        } else {
                            warn_item(
                                "host_ram",
                                format!(
                                    "Total RAM {total_gib:.1} GiB (available {avail_gib:.1} GiB): ok for light early Devnet, >= 16 GiB recommended for heavy proofs"
                                ),
                                None,
                                metrics,
                            )
                        }
                    } else if total_gib < 15.0 && net.is_production() {
                        warn_item(
                            "host_ram",
                            format!(
                                "Total RAM {total_gib:.1} GiB (available {avail_gib:.1} GiB): meets 12 GiB floor; 16-32 GiB recommended for production"
                            ),
                            None,
                            metrics,
                        )
                    } else {
                        ok_item(
                            "host_ram",
                            format!("Total RAM {total_gib:.1} GiB (available {avail_gib:.1} GiB)"),
                            metrics,
                        )
                    }
                }
                None => warn_item(
                    "host_ram",
                    "Could not parse MemTotal from /proc/meminfo".into(),
                    None,
                    None,
                ),
            },
            Err(e) => warn_item(
                "host_ram",
                format!("Could not read /proc/meminfo: {e}"),
                None,
                None,
            ),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = net;
        skip_item(
            "host_ram",
            format!(
                "Host RAM probe via /proc/meminfo skipped on target_os='{}'",
                std::env::consts::OS
            ),
        )
    }
}

fn nearest_existing_dir(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut cur = abs.as_path();
    loop {
        if cur.exists() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

fn check_data_dir_and_disk(data_dir: &Path, net: Network, is_archive: bool) -> CheckItem {
    let Some(existing) = nearest_existing_dir(data_dir) else {
        return fail_item(
            "data_dir_disk",
            format!("Cannot resolve any existing parent directory for '{}'", data_dir.display()),
            true,
            Some("Pass a valid writable --data-dir path.".into()),
            None,
        );
    };
    let meta = match fs::metadata(&existing) {
        Ok(m) => m,
        Err(e) => {
            return fail_item(
                "data_dir_disk",
                format!("Cannot stat '{}': {e}", existing.display()),
                true,
                Some("Ensure --data-dir exists and is owned by the lemmarium user.".into()),
                None,
            );
        }
    };
    if !meta.is_dir() {
        return fail_item(
            "data_dir_disk",
            format!("'{}' exists but is not a directory", existing.display()),
            true,
            Some("Point --data-dir to a directory path.".into()),
            None,
        );
    }
    if meta.permissions().readonly() {
        return fail_item(
            "data_dir_disk",
            format!("Directory '{}' is read-only", existing.display()),
            true,
            Some(format!("Make '{}' writable by the current user.", existing.display())),
            None,
        );
    }

    #[cfg(unix)]
    {
        if let Ok(out) = Command::new("df").arg("-Pk").arg(&existing).output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(avail_kib) = parse_df_pk_avail_kib(&text) {
                let avail_gib = avail_kib as f64 / (1024.0 * 1024.0);
                let (min_gib, rec_gib, role) = if is_archive {
                    (20.0, 100.0, "archive")
                } else {
                    (10.0, 30.0, "hot")
                };
                let metrics = Some(serde_json::json!({
                    "checked_path": existing.display().to_string(),
                    "available_gib": (avail_gib * 10.0).round() / 10.0,
                    "role": role,
                }));
                if net.is_production() && avail_gib < min_gib {
                    return fail_item(
                        "data_dir_disk",
                        format!(
                            "Free space {avail_gib:.1} GiB at '{}' below {min_gib:.0} GiB minimum for {role} node",
                            existing.display()
                        ),
                        true,
                        Some(format!("Free disk space or mount a larger SSD volume (>={rec_gib:.0} GiB recommended).")),
                        metrics,
                    );
                } else if avail_gib < if net.is_production() { rec_gib } else { 5.0 } {
                    return warn_item(
                        "data_dir_disk",
                        format!(
                            "Free space {avail_gib:.1} GiB at '{}' (recommended >= {rec_gib:.0} GiB for {role} node)",
                            existing.display()
                        ),
                        None,
                        metrics,
                    );
                }
                return ok_item(
                    "data_dir_disk",
                    format!(
                        "Writable volume at '{}' with {avail_gib:.1} GiB free ({role} node)",
                        existing.display()
                    ),
                    metrics,
                );
            }
        }
    }

    let _ = (net, is_archive);
    ok_item(
        "data_dir_disk",
        format!("Writable parent directory verified at '{}'", existing.display()),
        None,
    )
}

fn run_harness_doctor(args: &DoctorArgs, net: Network) -> (Vec<CheckItem>, Option<serde_json::Value>) {
    let harness_dir = resolve_harness_dir(args.harness_dir.as_deref());
    let doctor_py = harness_dir.join("tools").join("doctor.py");
    if !doctor_py.is_file() {
        return (
            vec![fail_item(
                "harness_doctor",
                format!(
                    "lemmarium-harness tools/doctor.py not found at '{}'",
                    doctor_py.display()
                ),
                true,
                Some("Pass --harness-dir <PATH> or set LEMMARIUM_HARNESS_DIR pointing to the Lemmarium harness directory.".into()),
                None,
            )],
            None,
        );
    }

    let mut cmd = Command::new(&args.python_bin);
    cmd.current_dir(&harness_dir)
        .arg(&doctor_py)
        .arg("--json")
        .arg("--network")
        .arg(network_label(net));

    if args.no_bwrap && !net.is_production() {
        cmd.arg("--no-bwrap");
    }
    if args.no_cgroup && !net.is_production() {
        cmd.arg("--no-cgroup");
    }
    if args.skip_smoke {
        cmd.arg("--skip-smoke");
    }
    if args.bench {
        cmd.arg("--bench");
    }
    if let Some(fdir) = resolve_foundation_dir(args.foundation_dir.as_deref()) {
        cmd.arg("--foundation-dir").arg(fdir);
    }
    if let Some(lbin) = &args.lean_bin {
        cmd.arg("--lean-bin").arg(lbin);
    }

    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => {
            return (
                vec![fail_item(
                    "harness_doctor",
                    format!("Failed to execute '{} {}': {e}", args.python_bin, doctor_py.display()),
                    true,
                    Some("Install Python 3.10+ or pass --python-bin <PATH>.".into()),
                    None,
                )],
                None,
            );
        }
    };

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    match serde_json::from_str::<HarnessDoctorJson>(&stdout_str) {
        Ok(parsed) => (parsed.checks, parsed.benchmark),
        Err(e) => {
            let stderr_snip: String = String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(240)
                .collect();
            (
                vec![fail_item(
                    "harness_doctor",
                    format!(
                        "Failed to parse harness doctor JSON (rc={:?}): {e}; stderr={stderr_snip}",
                        output.status.code()
                    ),
                    true,
                    Some("Run `python3 tools/doctor.py` directly inside lemmarium-harness to inspect the traceback.".into()),
                    None,
                )],
                None,
            )
        }
    }
}

pub(crate) fn evaluate_doctor(args: &DoctorArgs, include_harness: bool) -> DoctorReport {
    let net: Network = args.network.into();
    let mut checks = vec![
        check_host_cpu(net),
        check_host_ram(net),
        check_data_dir_and_disk(&args.data_dir, net, args.archive),
    ];

    let benchmark = if include_harness {
        let (h_checks, bench) = run_harness_doctor(args, net);
        checks.extend(h_checks);
        bench
    } else {
        checks.push(skip_item(
            "harness_doctor",
            "Skipped harness/sandbox checks (--verifier mock on devnet)".into(),
        ));
        None
    };

    let fatal_failures: Vec<String> = checks
        .iter()
        .filter(|c| c.status == "FAIL" && c.fatal)
        .map(|c| c.name.clone())
        .collect();
    let warnings: Vec<String> = checks
        .iter()
        .filter(|c| c.status == "WARN")
        .map(|c| c.name.clone())
        .collect();

    DoctorReport {
        schema_version: "lemmarium-node-doctor-v1",
        network: network_label(net),
        ok: fatal_failures.is_empty(),
        fatal_failures,
        warnings,
        checks,
        benchmark,
    }
}

fn print_human_report(report: &DoctorReport) {
    println!(
        "Lemmarium Node Doctor (network={}, ok={}, fatal_failures={}, warnings={}):",
        report.network,
        report.ok,
        report.fatal_failures.len(),
        report.warnings.len()
    );
    for c in &report.checks {
        println!("  [{:<4}] {:<20} | {}", c.status, c.name, c.detail);
        if let Some(fix) = &c.remediation {
            println!("         -> Fix: {fix}");
        }
    }
    if report.ok {
        println!("Result: READY");
    } else {
        println!("Result: NOT READY (failed: {})", report.fatal_failures.join(", "));
    }
}

pub(crate) fn run_doctor_cli(args: &DoctorArgs) -> Result<(), String> {
    let report = evaluate_doctor(args, true);
    if args.json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize doctor JSON: {e}"))?;
        println!("{out}");
    } else {
        print_human_report(&report);
    }
    if report.ok {
        Ok(())
    } else {
        Err(format!(
            "doctor preflight failed ({} fatal check(s): {})",
            report.fatal_failures.len(),
            report.fatal_failures.join(", ")
        ))
    }
}

/// Run fast fail-closed startup preflight when `lemmarium-node --preflight ...` is passed.
pub(crate) fn run_startup_preflight(cli: &Cli) -> Result<(), String> {
    let args = DoctorArgs {
        network: cli.network,
        data_dir: cli.data_dir.clone(),
        harness_dir: cli.harness_dir.clone(),
        foundation_dir: cli.foundation_dir.clone(),
        python_bin: cli.python_bin.clone(),
        lean_bin: None,
        archive: cli.is_archive(),
        no_bwrap: !cli.effective_use_bwrap(),
        no_cgroup: !cli.effective_use_cgroup(),
        skip_smoke: false,
        bench: false,
        json: false,
    };
    let include_harness = cli.effective_verifier() != VerifierBackendArg::Mock;
    let report = evaluate_doctor(&args, include_harness);
    print_human_report(&report);
    if report.ok {
        Ok(())
    } else {
        Err(format!(
            "startup --preflight aborted node boot ({} fatal check(s): {})",
            report.fatal_failures.len(),
            report.fatal_failures.join(", ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_meminfo_and_df_pk_outputs() {
        let meminfo = "\
MemTotal:       16384000 kB\n\
MemFree:         4096000 kB\n\
MemAvailable:   12288000 kB\n";
        assert_eq!(parse_proc_meminfo_kib(meminfo), Some((16_384_000, 12_288_000)));

        let df_out = "\
Filesystem     1024-blocks      Used Available Capacity Mounted on\n\
/dev/nvme0n1p2   500000000 120000000 355000000      26% /\n";
        assert_eq!(parse_df_pk_avail_kib(df_out), Some(355_000_000));

        let df_wrapped = "\
Filesystem     1024-blocks      Used Available Capacity Mounted on\n\
/dev/mapper/very-long-vg-root\n\
                 500000000 120000000 220000000      36% /\n";
        assert_eq!(parse_df_pk_avail_kib(df_wrapped), Some(220_000_000));
    }

    #[test]
    fn doctor_native_checks_pass_without_harness_on_devnet() {
        let tmp = std::env::temp_dir().join(format!("lmr_doctor_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let args = DoctorArgs {
            network: NetworkArg::Devnet,
            data_dir: tmp.clone(),
            harness_dir: None,
            foundation_dir: None,
            python_bin: "python3".into(),
            lean_bin: None,
            archive: false,
            no_bwrap: true,
            no_cgroup: true,
            skip_smoke: true,
            bench: false,
            json: false,
        };
        let rep = evaluate_doctor(&args, false);
        assert_eq!(rep.network, "devnet");
        assert!(rep.checks.iter().any(|c| c.name == "host_cpu"));
        assert!(rep.checks.iter().any(|c| c.name == "data_dir_disk" && c.status != "FAIL"));
        let _ = fs::remove_dir_all(&tmp);
    }
}
