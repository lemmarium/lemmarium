//! Persistent `lemmarium-cli` network profile, default RPC endpoint, and safety guardrail
//! defaults (`~/.lemmarium/config.json` or `$LEMMARIUM_CONFIG`).
//!
//! Built-in network profiles:
//! - `devnet`  (current release default) -> `https://devnet-api.lemmarium.org`
//! - `mainnet`                           -> `https://mainnet-api.lemmarium.org`
//! - `testnet`                           -> `https://testnet-api.lemmarium.org`
//! - `local`                             -> `http://127.0.0.1:31416`
//!
//! Resolution precedence for `--rpc` when omitted on the command line:
//! 1. `LEMMARIUM_RPC` environment variable
//! 2. `LEMMARIUM_NETWORK` environment variable (`devnet|mainnet|testnet|local`)
//! 3. Saved `~/.lemmarium/config.json` (or `$LEMMARIUM_CONFIG`)
//! 4. Built-in default (`devnet` -> `https://devnet-api.lemmarium.org`)

use std::fs;
use std::path::{Path, PathBuf};

use lemmarium_protocol::types::Network;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ConfigAction;

/// Built-in official Devnet public JSON-RPC / WebSocket endpoint.
pub const DEVNET_RPC_URL: &str = "https://devnet-api.lemmarium.org";
/// Built-in official Mainnet public JSON-RPC / WebSocket endpoint.
pub const MAINNET_RPC_URL: &str = "https://mainnet-api.lemmarium.org";
/// Built-in official Testnet public JSON-RPC / WebSocket endpoint.
pub const TESTNET_RPC_URL: &str = "https://testnet-api.lemmarium.org";
/// Built-in local node public JSON-RPC / WebSocket endpoint (`31416/tcp`).
pub const LOCAL_RPC_URL: &str = "http://127.0.0.1:31416";

/// Default active network profile for the current release (`devnet`).
pub const DEFAULT_NETWORK_PROFILE: CliNetworkProfile = CliNetworkProfile::Devnet;

pub const DEFAULT_MAX_FEE_QED: u64 = 5;
pub const DEFAULT_MAX_SINCERITY_QED: u64 = 20;
pub const DEFAULT_MAX_BOND_QED: u64 = 50;
pub const DEFAULT_COMMIT_WINDOW_BLOCKS: u64 = 10;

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

/// Default CU budgets used when `--cu` is omitted on compile transactions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CliDefaultCu {
    pub submit_proof: u16,
    pub goal_create: u16,
    pub submit_patch: u16,
    pub goal_decompose: u16,
}

impl Default for CliDefaultCu {
    fn default() -> Self {
        Self {
            submit_proof: 1,
            goal_create: 2,
            submit_patch: 2,
            goal_decompose: 5,
        }
    }
}

/// Declarative safety guardrails & personal defaults stored in `~/.lemmarium/config.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CliDefaults {
    /// Safety ceiling on signed transfer / compile fees in whole QED (default `5`).
    pub max_fee_qed: u64,
    /// Safety ceiling on `0x22 GOAL_DECOMPOSE` sincerity deposit in whole QED (default `20`).
    pub max_sincerity_qed: u64,
    /// Safety ceiling on `0x02 PROOF_CHALLENGE` bond in whole QED (default `50`).
    pub max_bond_qed: u64,
    /// Exclusive reveal priority window in blocks for `0x23 GOAL_COMMIT` (`1..=360`; default `10`).
    pub commit_window_blocks: u64,
    /// Optional explicit transfer `max_fee_lemma` ceiling (overrides `2 * rpc_transfer_fee` when set).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_fee_lemma: Option<u64>,
    /// Optional explicit `0x23 GOAL_COMMIT` `max_deposit_lemma` ceiling.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_commit_deposit_lemma: Option<u64>,
    /// Optional explicit `0x02 PROOF_CHALLENGE` `max_bond_lemma` ceiling.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_challenge_bond_lemma: Option<u64>,
    /// Optional default wallet keystore path (overridden by `--key` or `$LEMMARIUM_WALLET`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wallet: Option<PathBuf>,
    /// Optional default local catalog directory (overridden by `--catalog`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog: Option<PathBuf>,
    /// Optional default independent peer RPC URL (overridden by `--peer-rpc`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_rpc: Option<String>,
    /// Optional default foundation string (overridden by `--foundation`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub foundation: Option<String>,
    /// Per-command default CU declarations used when `--cu` is omitted.
    pub cu: CliDefaultCu,
}

impl Default for CliDefaults {
    fn default() -> Self {
        Self {
            max_fee_qed: DEFAULT_MAX_FEE_QED,
            max_sincerity_qed: DEFAULT_MAX_SINCERITY_QED,
            max_bond_qed: DEFAULT_MAX_BOND_QED,
            commit_window_blocks: DEFAULT_COMMIT_WINDOW_BLOCKS,
            max_fee_lemma: None,
            max_commit_deposit_lemma: None,
            max_challenge_bond_lemma: None,
            wallet: None,
            catalog: None,
            peer_rpc: None,
            foundation: None,
            cu: CliDefaultCu::default(),
        }
    }
}

impl CliDefaults {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_fee_qed == 0 {
            return Err("defaults.max_fee_qed must be >= 1".into());
        }
        if self.max_sincerity_qed == 0 {
            return Err("defaults.max_sincerity_qed must be >= 1".into());
        }
        if self.max_bond_qed == 0 {
            return Err("defaults.max_bond_qed must be >= 1".into());
        }
        if !(1..=360).contains(&self.commit_window_blocks) {
            return Err(format!(
                "defaults.commit_window_blocks must be within 1..=360, got {}",
                self.commit_window_blocks
            ));
        }
        for (name, val) in [
            ("defaults.cu.submit_proof", self.cu.submit_proof),
            ("defaults.cu.goal_create", self.cu.goal_create),
            ("defaults.cu.submit_patch", self.cu.submit_patch),
            ("defaults.cu.goal_decompose", self.cu.goal_decompose),
        ] {
            if !(1..=300).contains(&val) {
                return Err(format!("{name} must be within 1..=300, got {val}"));
            }
        }
        if let Some(ref peer) = self.peer_rpc {
            validate_rpc_url(peer)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliConfig {
    pub version: u8,
    pub network: CliNetworkProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_override: Option<String>,
    #[serde(default)]
    pub defaults: CliDefaults,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            version: 1,
            network: DEFAULT_NETWORK_PROFILE,
            rpc_override: None,
            defaults: CliDefaults::default(),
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
    cfg.defaults.validate()?;
    Ok(Some(cfg))
}

pub fn save_config(path: &Path, cfg: &CliConfig) -> Result<(), String> {
    cfg.defaults.validate()?;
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

pub fn resolve_cli_defaults() -> Result<CliDefaults, String> {
    let path = default_config_path();
    Ok(load_config(&path)?.unwrap_or_default().defaults)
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
        defaults: current.defaults,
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

fn is_clear_sentinel(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "null" | "none" | "unset" | ""
    )
}

fn parse_u64_key(key: &str, raw: &str) -> Result<u64, String> {
    raw.trim()
        .parse::<u64>()
        .map_err(|e| format!("invalid integer for '{key}': '{raw}' ({e})"))
}

fn parse_u16_key(key: &str, raw: &str) -> Result<u16, String> {
    raw.trim()
        .parse::<u16>()
        .map_err(|e| format!("invalid integer for '{key}': '{raw}' ({e})"))
}

pub(crate) fn apply_config_set(cfg: &mut CliConfig, key: &str, value: &str) -> Result<(), String> {
    let norm_key = key.trim().strip_prefix("defaults.").unwrap_or(key.trim());
    match norm_key {
        "max_fee_qed" => cfg.defaults.max_fee_qed = parse_u64_key(norm_key, value)?,
        "max_sincerity_qed" => cfg.defaults.max_sincerity_qed = parse_u64_key(norm_key, value)?,
        "max_bond_qed" => cfg.defaults.max_bond_qed = parse_u64_key(norm_key, value)?,
        "commit_window_blocks" => {
            cfg.defaults.commit_window_blocks = parse_u64_key(norm_key, value)?;
        }
        "max_fee_lemma" => {
            cfg.defaults.max_fee_lemma = if is_clear_sentinel(value) {
                None
            } else {
                Some(parse_u64_key(norm_key, value)?)
            };
        }
        "max_commit_deposit_lemma" => {
            cfg.defaults.max_commit_deposit_lemma = if is_clear_sentinel(value) {
                None
            } else {
                Some(parse_u64_key(norm_key, value)?)
            };
        }
        "max_challenge_bond_lemma" => {
            cfg.defaults.max_challenge_bond_lemma = if is_clear_sentinel(value) {
                None
            } else {
                Some(parse_u64_key(norm_key, value)?)
            };
        }
        "wallet" => {
            cfg.defaults.wallet = if is_clear_sentinel(value) {
                None
            } else {
                Some(PathBuf::from(value.trim()))
            };
        }
        "catalog" => {
            cfg.defaults.catalog = if is_clear_sentinel(value) {
                None
            } else {
                Some(PathBuf::from(value.trim()))
            };
        }
        "peer_rpc" => {
            cfg.defaults.peer_rpc = if is_clear_sentinel(value) {
                None
            } else {
                Some(validate_rpc_url(value)?)
            };
        }
        "foundation" => {
            cfg.defaults.foundation = if is_clear_sentinel(value) {
                None
            } else {
                Some(value.trim().to_string())
            };
        }
        "cu.submit_proof" => cfg.defaults.cu.submit_proof = parse_u16_key(norm_key, value)?,
        "cu.goal_create" => cfg.defaults.cu.goal_create = parse_u16_key(norm_key, value)?,
        "cu.submit_patch" => cfg.defaults.cu.submit_patch = parse_u16_key(norm_key, value)?,
        "cu.goal_decompose" => cfg.defaults.cu.goal_decompose = parse_u16_key(norm_key, value)?,
        other => {
            return Err(format!(
                "unknown config key '{other}' (supported: max_fee_qed, max_sincerity_qed, max_bond_qed, \
                 commit_window_blocks, max_fee_lemma, max_commit_deposit_lemma, max_challenge_bond_lemma, \
                 wallet, catalog, peer_rpc, foundation, cu.submit_proof, cu.goal_create, cu.submit_patch, cu.goal_decompose)"
            ));
        }
    }
    cfg.defaults.validate()
}

pub fn execute_config_command(action: ConfigAction) -> Result<Value, String> {
    let path = default_config_path();
    execute_config_command_at(&path, action)
}

pub(crate) fn execute_config_command_at(path: &Path, action: ConfigAction) -> Result<Value, String> {
    match action {
        ConfigAction::Show => {
            let exists = path.is_file();
            let cfg = load_config(path)?.unwrap_or_default();
            Ok(json!({
                "config_path": path.display().to_string(),
                "exists": exists,
                "effective_rpc_url": cfg.effective_rpc_url(),
                "config": cfg,
            }))
        }
        ConfigAction::Init { force } => {
            if path.exists() && !force {
                return Err(format!(
                    "refusing to overwrite existing '{}' (pass --force to replace)",
                    path.display()
                ));
            }
            let cfg = CliConfig::default();
            save_config(path, &cfg)?;
            Ok(json!({
                "initialized": true,
                "config_path": path.display().to_string(),
                "config": cfg,
            }))
        }
        ConfigAction::Set { key, value } => {
            let mut cfg = load_config(path)?.unwrap_or_default();
            apply_config_set(&mut cfg, &key, &value)?;
            save_config(path, &cfg)?;
            Ok(json!({
                "updated": true,
                "key": key,
                "config_path": path.display().to_string(),
                "defaults": cfg.defaults,
            }))
        }
        ConfigAction::Reset => {
            let mut cfg = load_config(path)?.unwrap_or_default();
            cfg.defaults = CliDefaults::default();
            save_config(path, &cfg)?;
            Ok(json!({
                "reset": true,
                "config_path": path.display().to_string(),
                "defaults": cfg.defaults,
            }))
        }
    }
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

        let init = resolve_network_config_at(&path, None, None);
        assert_eq!(init.network, CliNetworkProfile::Devnet);
        assert_eq!(init.rpc_url, DEVNET_RPC_URL);
        assert_eq!(init.source, "default");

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

        let env_net = resolve_network_config_at(&path, None, Some("mainnet"));
        assert_eq!(env_net.network, CliNetworkProfile::Mainnet);
        assert_eq!(env_net.rpc_url, MAINNET_RPC_URL);
        assert_eq!(env_net.source, "env:LEMMARIUM_NETWORK");

        let env_rpc =
            resolve_network_config_at(&path, Some("http://127.0.0.1:18545/"), Some("mainnet"));
        assert_eq!(env_rpc.rpc_url, "http://127.0.0.1:18545");
        assert_eq!(env_rpc.source, "env:LEMMARIUM_RPC");

        assert_eq!(
            infer_protocol_network_from_rpc("https://devnet-api.lemmarium.org/"),
            Some(Network::Devnet)
        );
        assert_eq!(
            infer_protocol_network_from_rpc("https://mainnet-api.lemmarium.org"),
            Some(Network::Mainnet)
        );
        assert_eq!(
            infer_protocol_network_from_rpc("https://testnet-api.lemmarium.org"),
            Some(Network::Testnet)
        );
        assert_eq!(infer_protocol_network_from_rpc("http://127.0.0.1:31416"), None);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn cli_config_defaults_init_set_reset_and_backward_compat() {
        let path = temp_config_path("defaults");

        // Backward compatibility: legacy config.json without `defaults` loads cleanly
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{ "version": 1, "network": "devnet" }"#).unwrap();
        let loaded = load_config(&path).unwrap().unwrap();
        assert_eq!(loaded.defaults, CliDefaults::default());

        // `config set` updates guardrails & CU defaults and validates bounds
        execute_config_command_at(
            &path,
            ConfigAction::Set {
                key: "max_fee_qed".into(),
                value: "12".into(),
            },
        )
        .unwrap();
        execute_config_command_at(
            &path,
            ConfigAction::Set {
                key: "commit_window_blocks".into(),
                value: "25".into(),
            },
        )
        .unwrap();
        execute_config_command_at(
            &path,
            ConfigAction::Set {
                key: "cu.submit_proof".into(),
                value: "4".into(),
            },
        )
        .unwrap();
        let after_set = load_config(&path).unwrap().unwrap();
        assert_eq!(after_set.defaults.max_fee_qed, 12);
        assert_eq!(after_set.defaults.commit_window_blocks, 25);
        assert_eq!(after_set.defaults.cu.submit_proof, 4);

        // Switching networks preserves `defaults`
        execute_network_command_at(&path, None, None, Some("local".into()), None, None).unwrap();
        let after_net = load_config(&path).unwrap().unwrap();
        assert_eq!(after_net.network, CliNetworkProfile::Local);
        assert_eq!(after_net.defaults.max_fee_qed, 12);

        // Out-of-range values fail closed
        assert!(
            execute_config_command_at(
                &path,
                ConfigAction::Set {
                    key: "commit_window_blocks".into(),
                    value: "361".into(),
                }
            )
            .is_err()
        );
        assert!(
            execute_config_command_at(
                &path,
                ConfigAction::Set {
                    key: "max_fee_qed".into(),
                    value: "0".into(),
                }
            )
            .is_err()
        );

        // `config reset` restores built-in defaults while preserving network profile
        execute_config_command_at(&path, ConfigAction::Reset).unwrap();
        let after_reset = load_config(&path).unwrap().unwrap();
        assert_eq!(after_reset.network, CliNetworkProfile::Local);
        assert_eq!(after_reset.defaults, CliDefaults::default());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
