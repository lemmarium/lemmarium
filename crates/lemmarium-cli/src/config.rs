//! Persistent `lemmarium-cli` network profile & default RPC endpoint configuration.
//!
//! Built-in network profiles:
//! - `devnet`  (current release default) -> `https://devnet.lemmarium.org`
//! - `mainnet`                           -> `https://mainnet.lemmarium.org`
//! - `testnet`                           -> `https://testnet.lemmarium.org`
//! - `local`                             -> `http://127.0.0.1:31416`
//!
//! Resolution precedence for `--rpc` when omitted on the command line:
//! 1. `LEMMARIUM_RPC` environment variable
//! 2. `LEMMARIUM_NETWORK` environment variable (`devnet|mainnet|testnet|local`)
//! 3. Saved `~/.lemmarium/config.json` (or `$LEMMARIUM_CONFIG`)
//! 4. Built-in default (`devnet` -> `https://devnet.lemmarium.org`)

use std::fs;
use std::path::{Path, PathBuf};

use lemmarium_protocol::types::Network;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Built-in official Devnet public JSON-RPC / WebSocket endpoint.
pub const DEVNET_RPC_URL: &str = "https://devnet.lemmarium.org";
/// Built-in official Mainnet public JSON-RPC / WebSocket endpoint.
pub const MAINNET_RPC_URL: &str = "https://mainnet.lemmarium.org";
/// Built-in official Testnet public JSON-RPC / WebSocket endpoint.
pub const TESTNET_RPC_URL: &str = "https://testnet.lemmarium.org";
/// Built-in local node public JSON-RPC / WebSocket endpoint (`31416/tcp`).
pub const LOCAL_RPC_URL: &str = "http://127.0.0.1:31416";

/// Default active network profile for the current release (`devnet`).
pub const DEFAULT_NETWORK_PROFILE: CliNetworkProfile = CliNetworkProfile::Devnet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliNetworkProfile {
    Devnet,
    Mainnet,
    Testnet,
    Local,
}

impl CliNetworkProfile {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "devnet" | "dev" => Ok(Self::Devnet),
            "mainnet" | "main" => Ok(Self::Mainnet),
            "testnet" | "test" => Ok(Self::Testnet),
            "local" | "localhost" => Ok(Self::Local),
            other => Err(format!(
                "unsupported network '{other}' (expected one of: devnet, mainnet, testnet, local)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Devnet => "devnet",
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Local => "local",
        }
    }

    pub const fn default_rpc_url(self) -> &'static str {
        match self {
            Self::Devnet => DEVNET_RPC_URL,
            Self::Mainnet => MAINNET_RPC_URL,
            Self::Testnet => TESTNET_RPC_URL,
            Self::Local => LOCAL_RPC_URL,
        }
    }
}

/// Infer an automatic protocol network safety pin when targeting one of the built-in official
/// public RPC hostnames so a hijacked endpoint cannot trick the wallet into cross-network signing.
/// Custom or local RPC URLs return `None` (unless the user explicitly passes `--network`).
pub fn infer_protocol_network_from_rpc(rpc: &str) -> Option<Network> {
    let normalized = rpc.trim().trim_end_matches('/');
    if normalized.eq_ignore_ascii_case(DEVNET_RPC_URL) {
        Some(Network::Devnet)
    } else if normalized.eq_ignore_ascii_case(MAINNET_RPC_URL) {
        Some(Network::Mainnet)
    } else if normalized.eq_ignore_ascii_case(TESTNET_RPC_URL) {
        Some(Network::Testnet)
    } else {
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliConfig {
    pub version: u8,
    pub network: CliNetworkProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_override: Option<String>,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            version: 1,
            network: DEFAULT_NETWORK_PROFILE,
            rpc_override: None,
        }
    }
}

impl CliConfig {
    pub fn effective_rpc_url(&self) -> &str {
        self.rpc_override
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.network.default_rpc_url())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedNetworkConfig {
    pub network: CliNetworkProfile,
    pub rpc_url: String,
    pub rpc_override: Option<String>,
    pub config_path: PathBuf,
    pub source: &'static str,
}

/// Default CLI config location:
/// `$LEMMARIUM_CONFIG` -> `$HOME/.lemmarium/config.json` (or `%USERPROFILE%\.lemmarium\config.json`).
pub fn default_config_path() -> PathBuf {
    if let Ok(env_p) = std::env::var("LEMMARIUM_CONFIG")
        && !env_p.trim().is_empty()
    {
        return PathBuf::from(env_p.trim());
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    match home {
        Some(h) => h.join(".lemmarium").join("config.json"),
        None => PathBuf::from("lemmarium-cli-config.json"),
    }
}

pub fn validate_rpc_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("invalid RPC URL '{raw}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "invalid RPC URL '{raw}': scheme must be 'http://' or 'https://'"
        ));
    }
    if parsed.host_str().is_none() {
        return Err(format!("invalid RPC URL '{raw}': missing host"));
    }
    Ok(trimmed.to_string())
}

pub fn load_config(path: &Path) -> Result<Option<CliConfig>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read CLI config '{}': {e}", path.display()))?;
    let cfg: CliConfig = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid CLI config '{}': {e}", path.display()))?;
    if cfg.version != 1 {
        return Err(format!(
            "unsupported CLI config '{}' version {} (expected 1)",
            path.display(),
            cfg.version
        ));
    }
    if let Some(ref ov) = cfg.rpc_override {
        validate_rpc_url(ov)?;
    }
    Ok(Some(cfg))
}

pub fn save_config(path: &Path, cfg: &CliConfig) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create CLI config directory '{}': {e}",
                parent.display()
            )
        })?;
    }
    let body = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    fs::write(path, format!("{body}\n"))
        .map_err(|e| format!("failed to write CLI config '{}': {e}", path.display()))
}

pub fn resolve_network_config_at(
    path: &Path,
    env_rpc: Option<&str>,
    env_network: Option<&str>,
) -> ResolvedNetworkConfig {
    let saved = load_config(path).ok().flatten();
    let (mut network, mut rpc_override, mut source) = match saved {
        Some(cfg) => (cfg.network, cfg.rpc_override, "config"),
        None => (DEFAULT_NETWORK_PROFILE, None, "default"),
    };
    let mut rpc_url = rpc_override
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| network.default_rpc_url().to_string());

    if let Some(net_str) = env_network.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(parsed) = CliNetworkProfile::parse(net_str)
    {
        network = parsed;
        rpc_override = None;
        rpc_url = parsed.default_rpc_url().to_string();
        source = "env:LEMMARIUM_NETWORK";
    }
    if let Some(rpc_str) = env_rpc.map(str::trim).filter(|s| !s.is_empty()) {
        rpc_url = rpc_str.trim_end_matches('/').to_string();
        source = "env:LEMMARIUM_RPC";
    }

    ResolvedNetworkConfig {
        network,
        rpc_url,
        rpc_override,
        config_path: path.to_path_buf(),
        source,
    }
}

pub fn resolve_active_network() -> ResolvedNetworkConfig {
    let path = default_config_path();
    let env_rpc = std::env::var("LEMMARIUM_RPC").ok();
    let env_network = std::env::var("LEMMARIUM_NETWORK").ok();
    resolve_network_config_at(&path, env_rpc.as_deref(), env_network.as_deref())
}

pub fn resolve_default_rpc_url() -> String {
    resolve_active_network().rpc_url
}

fn presets_json() -> Value {
    json!({
        "devnet": DEVNET_RPC_URL,
        "mainnet": MAINNET_RPC_URL,
        "testnet": TESTNET_RPC_URL,
        "local": LOCAL_RPC_URL,
    })
}

pub fn execute_network_command(
    target: Option<String>,
    name: Option<String>,
    rpc: Option<String>,
) -> Result<Value, String> {
    let path = default_config_path();
    let env_rpc = std::env::var("LEMMARIUM_RPC")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_net = std::env::var("LEMMARIUM_NETWORK")
        .ok()
        .filter(|s| !s.trim().is_empty());
    execute_network_command_at(&path, env_rpc.as_deref(), env_net.as_deref(), target, name, rpc)
}

pub(crate) fn execute_network_command_at(
    path: &Path,
    env_rpc: Option<&str>,
    env_net: Option<&str>,
    target: Option<String>,
    name: Option<String>,
    rpc: Option<String>,
) -> Result<Value, String> {
    let show_status = || -> Result<Value, String> {
        let resolved = resolve_network_config_at(path, env_rpc, env_net);
        let mut out = json!({
            "active_network": resolved.network.as_str(),
            "rpc_url": resolved.rpc_url,
            "source": resolved.source,
            "config_path": resolved.config_path.display().to_string(),
            "presets": presets_json(),
        });
        if let Some(ov) = resolved.rpc_override {
            out["rpc_override"] = Value::String(ov);
        }
        Ok(out)
    };

    let normalized_target = target.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let normalized_name = name.as_deref().map(str::trim).filter(|s| !s.is_empty());

    // Read-only inspect mode: `network`, `network show`, `network status`, `network list`
    if normalized_target.is_none() && rpc.is_none() {
        return show_status();
    }
    if let Some(t) = normalized_target
        && matches!(
            t.to_ascii_lowercase().as_str(),
            "show" | "status" | "list" | "current"
        )
    {
        if normalized_name.is_some() || rpc.is_some() {
            return Err(format!(
                "`network {t}` takes no additional arguments; use `lemmarium-cli network <devnet|mainnet|testnet|local> [--rpc <URL>]`"
            ));
        }
        return show_status();
    }

    let current = load_config(path)?.unwrap_or_default();
    let previous_network = current.network;

    let (next_network, next_rpc_override) = match normalized_target {
        None => {
            // `lemmarium-cli network --rpc <URL>` updates custom RPC on current profile
            let validated = validate_rpc_url(rpc.as_deref().unwrap())?;
            (current.network, Some(validated))
        }
        Some(t) if t.eq_ignore_ascii_case("reset") => {
            if normalized_name.is_some() || rpc.is_some() {
                return Err("`network reset` takes no additional arguments".into());
            }
            (DEFAULT_NETWORK_PROFILE, None)
        }
        Some(t)
            if matches!(
                t.to_ascii_lowercase().as_str(),
                "use" | "switch" | "set"
            ) =>
        {
            let net_name = normalized_name.ok_or_else(|| {
                format!(
                    "missing network name after `network {t}` (expected: devnet, mainnet, testnet, local)"
                )
            })?;
            let parsed = CliNetworkProfile::parse(net_name)?;
            let ov = rpc.as_deref().map(validate_rpc_url).transpose()?;
            (parsed, ov)
        }
        Some(t) => {
            if let Some(extra) = normalized_name {
                return Err(format!(
                    "unexpected extra argument '{extra}' after network '{t}'"
                ));
            }
            let parsed = CliNetworkProfile::parse(t)?;
            let ov = rpc.as_deref().map(validate_rpc_url).transpose()?;
            (parsed, ov)
        }
    };

    let updated = CliConfig {
        version: 1,
        network: next_network,
        rpc_override: next_rpc_override,
    };
    save_config(path, &updated)?;

    let mut out = json!({
        "switched": true,
        "previous_network": previous_network.as_str(),
        "active_network": updated.network.as_str(),
        "rpc_url": updated.effective_rpc_url(),
        "config_path": path.display().to_string(),
        "presets": presets_json(),
    });
    if let Some(ref ov) = updated.rpc_override {
        out["rpc_override"] = Value::String(ov.clone());
    }
    if env_rpc.is_some() || env_net.is_some() {
        let mut active_envs = Vec::new();
        if let Some(v) = env_rpc {
            active_envs.push(format!("LEMMARIUM_RPC={v}"));
        }
        if let Some(v) = env_net {
            active_envs.push(format!("LEMMARIUM_NETWORK={v}"));
        }
        out["env_override_warning"] = Value::String(format!(
            "environment override currently active in this shell ({}); unset it to use saved config",
            active_envs.join(", ")
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static CFG_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_config_path(tag: &str) -> PathBuf {
        let n = CFG_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_cli_cfg_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        dir.join("config.json")
    }

    #[test]
    fn default_network_is_devnet_and_switch_persists_across_profiles() {
        let path = temp_config_path("switch");

        // Fresh environment defaults to devnet -> https://devnet.lemmarium.org
        let init = resolve_network_config_at(&path, None, None);
        assert_eq!(init.network, CliNetworkProfile::Devnet);
        assert_eq!(init.rpc_url, DEVNET_RPC_URL);
        assert_eq!(init.source, "default");

        // `network mainnet` persists mainnet -> https://mainnet.lemmarium.org
        let sw = execute_network_command_at(&path, None, None, Some("mainnet".into()), None, None)
            .unwrap();
        assert_eq!(sw["switched"], true);
        assert_eq!(sw["previous_network"], "devnet");
        assert_eq!(sw["active_network"], "mainnet");
        assert_eq!(sw["rpc_url"], MAINNET_RPC_URL);

        let after_main = resolve_network_config_at(&path, None, None);
        assert_eq!(after_main.network, CliNetworkProfile::Mainnet);
        assert_eq!(after_main.rpc_url, MAINNET_RPC_URL);
        assert_eq!(after_main.source, "config");

        // `network use local` switches cleanly to http://127.0.0.1:31416
        let sw_local = execute_network_command_at(
            &path,
            None,
            None,
            Some("use".into()),
            Some("local".into()),
            None,
        )
        .unwrap();
        assert_eq!(sw_local["active_network"], "local");
        assert_eq!(sw_local["rpc_url"], LOCAL_RPC_URL);

        // Custom RPC override works and is cleared on clean `network devnet`
        let sw_custom = execute_network_command_at(
            &path,
            None,
            None,
            Some("devnet".into()),
            None,
            Some("https://rpc2.devnet.lemmarium.org/".into()),
        )
        .unwrap();
        assert_eq!(sw_custom["rpc_url"], "https://rpc2.devnet.lemmarium.org");

        let sw_clean =
            execute_network_command_at(&path, None, None, Some("devnet".into()), None, None)
                .unwrap();
        assert_eq!(sw_clean["rpc_url"], DEVNET_RPC_URL);
        assert!(sw_clean.get("rpc_override").is_none());

        // Environment variables take precedence over saved config
        let env_net = resolve_network_config_at(&path, None, Some("mainnet"));
        assert_eq!(env_net.network, CliNetworkProfile::Mainnet);
        assert_eq!(env_net.rpc_url, MAINNET_RPC_URL);
        assert_eq!(env_net.source, "env:LEMMARIUM_NETWORK");

        let env_rpc =
            resolve_network_config_at(&path, Some("http://127.0.0.1:18545/"), Some("mainnet"));
        assert_eq!(env_rpc.rpc_url, "http://127.0.0.1:18545");
        assert_eq!(env_rpc.source, "env:LEMMARIUM_RPC");

        // Official RPC domains automatically infer strict cross-network safety pins
        assert_eq!(
            infer_protocol_network_from_rpc("https://devnet.lemmarium.org/"),
            Some(Network::Devnet)
        );
        assert_eq!(
            infer_protocol_network_from_rpc("https://mainnet.lemmarium.org"),
            Some(Network::Mainnet)
        );
        assert_eq!(
            infer_protocol_network_from_rpc("https://testnet.lemmarium.org"),
            Some(Network::Testnet)
        );
        assert_eq!(infer_protocol_network_from_rpc("http://127.0.0.1:31416"), None);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
