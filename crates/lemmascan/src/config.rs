//! Declarative JSON configuration (`lemmascan.json`) for `lemmascan`.
//!
//! Resolution precedence:
//! 1. Built-in defaults (`listen = 127.0.0.1:8080`, `rpc = http://127.0.0.1:31416`,
//!    `source_cache_mb = 64`, `rate_limit_rps = 60`, `poll_interval_ms = 2000`,
//!    `faucet.cooldown_secs = 300`)
//! 2. `lemmascan.json` (explicit `-c/--config <PATH>`, or auto-discovered `<data_dir>/lemmascan.json`)
//! 3. Explicit CLI flags passed on this invocation

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Cli, NetworkArg};

pub(crate) const DEFAULT_UPSTREAM_RPC: &str = "http://127.0.0.1:31416";
pub(crate) const DEFAULT_CORS_ALLOW_ORIGIN: &str = "*";
pub(crate) const DEFAULT_SOURCE_CACHE_MB: usize = 64;
pub(crate) const DEFAULT_RATE_LIMIT_RPS: u32 = 60;
pub(crate) const DEFAULT_POLL_INTERVAL_MS: u64 = 2_000;
pub(crate) const DEFAULT_FAUCET_COOLDOWN_SECS: u64 = 300;

pub(crate) fn default_listen_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LemmascanFaucetConfig {
    /// Enable `POST /api/v1/faucet` (`0xF0` Devnet Airdrop); refused unless upstream network == devnet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) enabled: Option<bool>,
    /// Per-IP and per-wallet cooldown seconds for Devnet faucet requests (default `300`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cooldown_secs: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LemmascanConfigFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rpc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) data_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cors_allow_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) network: Option<NetworkArg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) genesis_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) genesis_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) genesis_goals_file: Option<PathBuf>,
    /// Bounded in-memory LRU cache capacity in MiB for immutable `lmr_getSource` payloads (default `64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source_cache_mb: Option<usize>,
    /// Per-IP steady-state rate limit in requests per second (burst = 2x; default `60`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rate_limit_rps: Option<u32>,
    /// Periodic catch-up poll fallback interval in ms (`>= 250`; default `2000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) poll_interval_ms: Option<u64>,
    #[serde(default)]
    pub(crate) faucet: LemmascanFaucetConfig,
}

impl LemmascanConfigFile {
    pub(crate) fn starter_template() -> Self {
        Self {
            rpc: Some(DEFAULT_UPSTREAM_RPC.to_string()),
            listen: Some(default_listen_addr()),
            data_dir: Some(PathBuf::from("/var/lib/lemmascan")),
            cors_allow_origin: Some(DEFAULT_CORS_ALLOW_ORIGIN.to_string()),
            network: Some(NetworkArg::Devnet),
            genesis_hash: None,
            genesis_file: None,
            genesis_goals_file: None,
            source_cache_mb: Some(128),
            rate_limit_rps: Some(DEFAULT_RATE_LIMIT_RPS),
            poll_interval_ms: Some(DEFAULT_POLL_INTERVAL_MS),
            faucet: LemmascanFaucetConfig {
                enabled: Some(false),
                cooldown_secs: Some(DEFAULT_FAUCET_COOLDOWN_SECS),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedLemmascanConfig {
    pub(crate) rpc: String,
    pub(crate) listen: SocketAddr,
    pub(crate) data_dir: PathBuf,
    pub(crate) cors_allow_origin: String,
    pub(crate) network: Option<NetworkArg>,
    pub(crate) genesis_hash: Option<String>,
    pub(crate) genesis_file: Option<PathBuf>,
    pub(crate) genesis_goals_file: Option<PathBuf>,
    pub(crate) source_cache_mb: usize,
    pub(crate) rate_limit_rps: u32,
    pub(crate) poll_interval_ms: u64,
    pub(crate) enable_devnet_faucet: bool,
    pub(crate) faucet_cooldown_secs: u64,
}

pub(crate) fn load_lemmascan_config(path: &Path) -> Result<LemmascanConfigFile, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read lemmascan config '{}': {e}", path.display()))?;
    serde_json::from_str::<LemmascanConfigFile>(&raw)
        .map_err(|e| format!("invalid lemmascan config JSON '{}': {e}", path.display()))
}

pub(crate) fn write_starter_config(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!(
            "refusing to overwrite existing '{}' (remove it first to regenerate)",
            path.display()
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create dir '{}': {e}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(&LemmascanConfigFile::starter_template())
        .map_err(|e| e.to_string())?;
    fs::write(path, format!("{body}\n"))
        .map_err(|e| format!("failed to write '{}': {e}", path.display()))
}

pub(crate) fn resolve_lemmascan_config(cli: &Cli) -> Result<ResolvedLemmascanConfig, String> {
    let file = if let Some(ref cfg_path) = cli.config {
        load_lemmascan_config(cfg_path)?
    } else {
        let probe_dir = cli
            .data_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("./lemmascan-data"));
        let auto_path = probe_dir.join("lemmascan.json");
        if auto_path.is_file() {
            load_lemmascan_config(&auto_path)?
        } else {
            LemmascanConfigFile::default()
        }
    };

    let resolved = ResolvedLemmascanConfig {
        rpc: cli
            .rpc
            .clone()
            .or(file.rpc)
            .unwrap_or_else(|| DEFAULT_UPSTREAM_RPC.to_string()),
        listen: cli
            .listen
            .or(file.listen)
            .unwrap_or_else(default_listen_addr),
        data_dir: cli
            .data_dir
            .clone()
            .or(file.data_dir)
            .unwrap_or_else(|| PathBuf::from("./lemmascan-data")),
        cors_allow_origin: cli
            .cors_allow_origin
            .clone()
            .or(file.cors_allow_origin)
            .unwrap_or_else(|| DEFAULT_CORS_ALLOW_ORIGIN.to_string()),
        network: cli.network.or(file.network),
        genesis_hash: cli.genesis_hash.clone().or(file.genesis_hash),
        genesis_file: cli.genesis_file.clone().or(file.genesis_file),
        genesis_goals_file: cli.genesis_goals_file.clone().or(file.genesis_goals_file),
        source_cache_mb: file.source_cache_mb.unwrap_or(DEFAULT_SOURCE_CACHE_MB),
        rate_limit_rps: file.rate_limit_rps.unwrap_or(DEFAULT_RATE_LIMIT_RPS),
        poll_interval_ms: file.poll_interval_ms.unwrap_or(DEFAULT_POLL_INTERVAL_MS),
        enable_devnet_faucet: cli.enable_devnet_faucet || file.faucet.enabled.unwrap_or(false),
        faucet_cooldown_secs: file
            .faucet
            .cooldown_secs
            .unwrap_or(DEFAULT_FAUCET_COOLDOWN_SECS),
    };

    if resolved.source_cache_mb == 0 {
        return Err("source_cache_mb must be >= 1 MiB".into());
    }
    if resolved.rate_limit_rps == 0 {
        return Err("rate_limit_rps must be >= 1".into());
    }
    if resolved.poll_interval_ms < 250 {
        return Err("poll_interval_ms must be >= 250 ms".into());
    }
    if resolved.faucet_cooldown_secs == 0 {
        return Err("faucet.cooldown_secs must be >= 1 second".into());
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SCAN_CFG_CTR: AtomicU64 = AtomicU64::new(0);

    fn temp_scan_dir(tag: &str) -> PathBuf {
        let n = SCAN_CFG_CTR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmascan_cfg_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn lemmascan_config_defaults_overrides_and_removed_numeric_flags() {
        let dir = temp_scan_dir("merge");

        // Built-in defaults keep 127.0.0.1:8080 intact
        let cli_def = Cli::try_parse_from(["lemmascan"]).unwrap();
        let def = resolve_lemmascan_config(&cli_def).unwrap();
        assert_eq!(def.listen, default_listen_addr());
        assert_eq!(def.source_cache_mb, 64);
        assert_eq!(def.rate_limit_rps, 60);
        assert_eq!(def.poll_interval_ms, 2_000);
        assert_eq!(def.faucet_cooldown_secs, 300);

        // Starter template round-trips and CLI overrides config
        let cfg_path = dir.join("lemmascan.json");
        write_starter_config(&cfg_path).unwrap();
        let cli_ov = Cli::try_parse_from([
            "lemmascan",
            "--config",
            cfg_path.to_str().unwrap(),
            "--listen",
            "127.0.0.1:18080",
            "--enable-devnet-faucet",
        ])
        .unwrap();
        let merged = resolve_lemmascan_config(&cli_ov).unwrap();
        assert_eq!(merged.listen, "127.0.0.1:18080".parse().unwrap());
        assert_eq!(merged.source_cache_mb, 128);
        assert!(merged.enable_devnet_faucet);

        // Unknown fields fail closed
        let bad_path = dir.join("bad.json");
        fs::write(&bad_path, r#"{ "bogus_key": 1 }"#).unwrap();
        assert!(load_lemmascan_config(&bad_path).is_err());

        // Stripped numeric flags must no longer parse on CLI
        for removed in [
            "--source-cache-mb",
            "--rate-limit-rps",
            "--poll-interval-ms",
            "--faucet-cooldown-secs",
        ] {
            assert!(
                Cli::try_parse_from(["lemmascan", removed, "10"]).is_err(),
                "removed flag '{removed}' must not be accepted on lemmascan CLI"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
