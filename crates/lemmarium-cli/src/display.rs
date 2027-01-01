//! Human-readable terminal presentation layer for `lemmarium-cli`.
//!
//! All subcommands internally return structured `serde_json::Value` payloads.
//! By default `lemmarium-cli` renders concise, high-signal text for humans and
//! token-efficient AI agents; pass global `--json` (or `LEMMARIUM_OUTPUT=json`)
//! to emit the full structured JSON payload verbatim.

use std::fmt::Write as _;

use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::state_leaves::GoalLeaf;
use serde_json::Value;

use crate::{AdminAction, Commands, WalletAction};

/// Display layout selector captured before dispatching a `Commands` variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DisplayKind {
    Balance,
    Account { full: bool },
    Health,
    Status,
    Network,
    Config,
    WalletNew,
    WalletInfo,
    TxSubmit,
    TxQuery,
    Goal,
    Source { written_out: Option<String> },
    Stub,
    SyncCatalog { out_dir: String },
    Check,
    Shake,
    AdminInfo,
    AdminPeers,
    AdminSignRegister { written_out: Option<String> },
    AdminGeneric,
}

impl DisplayKind {
    pub(crate) fn from_command(cmd: &Commands) -> Self {
        match cmd {
            Commands::Balance { .. } => Self::Balance,
            Commands::Account { full, .. } => Self::Account { full: *full },
            Commands::Health { .. } => Self::Health,
            Commands::Status { .. } => Self::Status,
            Commands::Network { .. } => Self::Network,
            Commands::Config { .. } => Self::Config,
            Commands::Wallet { action } => match action {
                WalletAction::Keygen { .. } => Self::WalletNew,
                WalletAction::Show { .. } => Self::WalletInfo,
            },
            Commands::Airdrop { .. }
            | Commands::Transfer { .. }
            | Commands::Bond { .. }
            | Commands::NodeBond { .. }
            | Commands::GoalCreate { .. }
            | Commands::GoalSponsor { .. }
            | Commands::GoalCommit { .. }
            | Commands::SubmitProof { .. }
            | Commands::SubmitPatch { .. }
            | Commands::GoalDecompose { .. }
            | Commands::ProofChallenge { .. } => Self::TxSubmit,
            Commands::Tx { .. } => Self::TxQuery,
            Commands::Goal { .. } => Self::Goal,
            Commands::Source { out, .. } => Self::Source {
                written_out: out.as_ref().map(|p| p.display().to_string()),
            },
            Commands::Stub { .. } => Self::Stub,
            Commands::SyncCatalog { out, .. } => Self::SyncCatalog {
                out_dir: out.display().to_string(),
            },
            Commands::Check(_) => Self::Check,
            Commands::Shake(_) => Self::Shake,
            Commands::Admin { action, .. } => match action {
                AdminAction::Info => Self::AdminInfo,
                AdminAction::Peers => Self::AdminPeers,
                AdminAction::SignRegister { out, .. } => Self::AdminSignRegister {
                    written_out: out.as_ref().map(|p| p.display().to_string()),
                },
                AdminAction::ExportBundle { .. }
                | AdminAction::SealSectors
                | AdminAction::Leave
                | AdminAction::Heartbeat { .. } => Self::AdminGeneric,
            },
        }
    }
}

/// Exact fixed-point formatter for integer `lemma` (`1 QED = 1_000_000_000 lemma`), zero float error.
pub(crate) fn format_lemma_as_qed_str(lemma: u64) -> String {
    let whole = lemma / LEMMA_PER_QED;
    let frac = lemma % LEMMA_PER_QED;
    if frac == 0 {
        whole.to_string()
    } else {
        let frac_padded = format!("{frac:09}");
        let trimmed = frac_padded.trim_end_matches('0');
        format!("{whole}.{trimmed}")
    }
}

fn format_lemma_value_as_qed(val: Option<&Value>) -> Option<(String, u64)> {
    let lemma = match val? {
        Value::String(s) => s.parse::<u64>().ok()?,
        Value::Number(n) => n.as_u64()?,
        _ => return None,
    };
    Some((format_lemma_as_qed_str(lemma), lemma))
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("-")
}

fn u64_str_field(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => "-".to_string(),
    }
}

fn short_hex(s: &str, head: usize, tail: usize) -> String {
    if s.len() <= head + tail + 3 {
        s.to_string()
    } else {
        format!("{}...{}", &s[..head], &s[s.len() - tail..])
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn goal_status_label(code: u64) -> &'static str {
    match code as u8 {
        GoalLeaf::STATUS_OPEN => "OPEN",
        GoalLeaf::STATUS_PENDING_SUPERSEDE => "PENDING_SUPERSEDE",
        GoalLeaf::STATUS_PROVED => "PROVED",
        GoalLeaf::STATUS_REFUTED => "REFUTED",
        GoalLeaf::STATUS_REOPENED => "REOPENED",
        GoalLeaf::STATUS_SUPERSEDED => "SUPERSEDED",
        _ => "UNKNOWN",
    }
}

/// Render a command's JSON output either as pretty JSON (`json_mode == true`)
/// or concise human-readable terminal text (`json_mode == false`).
pub(crate) fn render_output(kind: &DisplayKind, val: &Value, json_mode: bool) -> String {
    if json_mode {
        return serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string());
    }
    match kind {
        DisplayKind::Balance => render_balance(val),
        DisplayKind::Account { full } => render_account(val, *full),
        DisplayKind::Health => render_health(val),
        DisplayKind::Status => render_status(val),
        DisplayKind::Network => render_network(val),
        DisplayKind::Config => render_config(val),
        DisplayKind::WalletNew => render_wallet_new(val),
        DisplayKind::WalletInfo => render_wallet_info(val),
        DisplayKind::TxSubmit => render_tx_submit(val),
        DisplayKind::TxQuery => render_tx_query(val),
        DisplayKind::Goal => render_goal(val),
        DisplayKind::Source { written_out } => render_source(val, written_out.as_deref()),
        DisplayKind::Stub => render_stub(val),
        DisplayKind::SyncCatalog { out_dir } => render_sync_catalog(val, out_dir),
        DisplayKind::Check => render_check(val),
        DisplayKind::Shake => render_shake(val),
        DisplayKind::AdminInfo => render_admin_info(val),
        DisplayKind::AdminPeers => render_admin_peers(val),
        DisplayKind::AdminSignRegister { written_out } => {
            render_admin_sign_register(val, written_out.as_deref())
        }
        DisplayKind::AdminGeneric => render_flat_kv(val),
    }
}

fn render_balance(val: &Value) -> String {
    if let Some(qed) = val.get("balance_qed").and_then(Value::as_str) {
        return format!("{qed} QED");
    }
    if let Some((qed, _)) = format_lemma_value_as_qed(val.get("balance_lemma")) {
        return format!("{qed} QED");
    }
    serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string())
}

fn render_account(val: &Value, full: bool) -> String {
    let wallet = str_field(val, "wallet");
    let balance_str = match (
        val.get("balance_qed").and_then(Value::as_str),
        val.get("balance_lemma").and_then(Value::as_str),
    ) {
        (Some(qed), Some(lemma)) => format!("{qed} QED ({lemma} lemma)"),
        (None, Some(lemma)) => match lemma.parse::<u64>() {
            Ok(n) => format!("{} QED ({lemma} lemma)", format_lemma_as_qed_str(n)),
            Err(_) => format!("{lemma} lemma"),
        },
        _ => "-".to_string(),
    };
    let base_seq = u64_str_field(val, "base_seq");
    let pending_len = val
        .get("pending_seqs")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let window = u64_str_field(val, "recommended_window_w");
    let cached = val
        .get("pubkey_cached")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pubkey_line = if !cached {
        "not cached yet (attached on first tx)".to_string()
    } else if let Some(alg) = val.get("pubkey_alg").and_then(Value::as_str) {
        match val.get("pubkey_bytes").and_then(Value::as_u64) {
            Some(sz) => format!("cached ({alg}, {sz} B)"),
            None => format!("cached ({alg})"),
        }
    } else if let Some(pk) = val.get("auth_pubkey_opt").and_then(Value::as_object) {
        let alg_id = pk.get("alg_id").and_then(Value::as_u64).unwrap_or(0);
        let hex_s = pk.get("bytes_hex").and_then(Value::as_str).unwrap_or("");
        if full {
            format!("cached (alg_id={alg_id}, {} B)\nPubkey Hex: {hex_s}", hex_s.len() / 2)
        } else {
            format!("cached (alg_id={alg_id}, {} B)", hex_s.len() / 2)
        }
    } else {
        "cached".to_string()
    };

    format!(
        "Wallet:  {wallet}\nBalance: {balance_str}\nNonce:   {base_seq} (pending: {pending_len}, window: {window})\nPubkey:  {pubkey_line}"
    )
}

fn render_health(val: &Value) -> String {
    let status = u64_str_field(val, "http_status");
    let health = val.get("health");
    let ok = health
        .and_then(|h| h.get("ok"))
        .and_then(Value::as_bool)
        .unwrap_or(status == "200");
    let mut out = if ok {
        format!("OK (HTTP {status})")
    } else {
        format!("DEGRADED (HTTP {status})")
    };
    if let Some(h) = health.and_then(Value::as_object) {
        let mut extras = Vec::new();
        if let Some(net) = h.get("network").and_then(Value::as_str) {
            extras.push(format!("network={net}"));
        }
        if let Some(ht) = h.get("latest_height") {
            let hs = match ht {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            };
            if !hs.is_empty() {
                extras.push(format!("height=#{hs}"));
            }
        }
        if let Some(halted) = h.get("chain_halted").and_then(Value::as_bool)
            && halted
        {
            extras.push("HALTED".to_string());
        }
        if !extras.is_empty() {
            let _ = write!(out, "  [{}]", extras.join(", "));
        }
    }
    out
}

fn render_status(val: &Value) -> String {
    let node = val.get("node").unwrap_or(&Value::Null);
    let chain = val.get("chain").unwrap_or(&Value::Null);
    let fees = val.get("fees").unwrap_or(&Value::Null);

    let net = str_field(chain, "network");
    let height = u64_str_field(chain, "latest_height");
    let block_ref = u64_str_field(chain, "recommended_block_ref");
    let window = u64_str_field(chain, "tx_inclusion_window_blocks");
    let roster = u64_str_field(chain, "active_roster_count");
    let archives = u64_str_field(chain, "active_archive_count");
    let peers = u64_str_field(node, "connected_peers");

    let ok = node.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let halted = node
        .get("chain_halted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut caps = Vec::new();
    if node.get("is_archive").and_then(Value::as_bool) == Some(true) {
        caps.push("archive");
    } else {
        caps.push("hot");
    }
    if node.get("serve_catalog").and_then(Value::as_bool) == Some(true) {
        caps.push("catalog");
    }
    if node.get("serve_snapshots").and_then(Value::as_bool) == Some(true) {
        caps.push("snapshots");
    }
    let state_label = if halted {
        "HALTED"
    } else if ok {
        "OK"
    } else {
        "SYNCING"
    };

    let transfer_fee = u64_str_field(fees, "transfer_fee");
    let base_rate = u64_str_field(fees, "base_rate");
    let ema_rate = u64_str_field(fees, "ema_base_rate");

    let foundations = chain
        .get("active_foundations")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".into());

    let genesis = str_field(chain, "genesis_hash");
    let tip = str_field(chain, "latest_header_hash");

    let mut out = format!(
        "Network:     {net}\n\
         Status:      {state_label} ({})\n\
         Height:      #{height} (block_ref: #{block_ref}, window: {window})\n\
         Validators:  {roster} active ({archives} archive) | Peers: {peers}\n\
         Fees:        transfer {transfer_fee} lemma | compile base {base_rate} lemma/CU (ema {ema_rate})\n\
         Foundations: {foundations}\n\
         Genesis:     {genesis}\n\
         Tip Hash:    {tip}",
        caps.join(", ")
    );

    if let Some(alerts) = val.get("unknown_lip_alerts").and_then(Value::as_array)
        && !alerts.is_empty()
    {
        let _ = write!(
            out,
            "\nUpgrade:     {} active unknown LIP alert(s) (run with --json to inspect)",
            alerts.len()
        );
    }
    out
}

fn render_network(val: &Value) -> String {
    let active = str_field(val, "active_network");
    let rpc = str_field(val, "rpc_url");
    let cfg = str_field(val, "config_path");
    let mut out = String::new();
    if val.get("switched").and_then(Value::as_bool) == Some(true) {
        let prev = str_field(val, "previous_network");
        let _ = writeln!(out, "Switched: {prev} -> {active}");
    } else {
        let src = str_field(val, "source");
        let _ = writeln!(out, "Network:  {active} (source: {src})");
    }
    let _ = writeln!(out, "RPC URL:  {rpc}");
    let _ = write!(out, "Config:   {cfg}");
    if let Some(warn) = val.get("env_override_warning").and_then(Value::as_str) {
        let _ = write!(out, "\nWarning:  {warn}");
    }
    out
}

fn render_config(val: &Value) -> String {
    let mut out = String::new();
    if let Some(action) = val.get("action").and_then(Value::as_str) {
        let _ = writeln!(out, "Action:   {action}");
    }
    let cfg_path = str_field(val, "config_path");
    let net = val
        .get("active_network")
        .or_else(|| val.get("network"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    let rpc = val
        .get("effective_rpc_url")
        .or_else(|| val.get("rpc_url"))
        .and_then(Value::as_str)
        .unwrap_or("-");
    let _ = writeln!(out, "Config:   {cfg_path}");
    let _ = writeln!(out, "Network:  {net} ({rpc})");
    if let Some(defs) = val.get("defaults").and_then(Value::as_object) {
        let max_fee = defs
            .get("max_fee_qed")
            .and_then(Value::as_u64)
            .map_or("-".into(), |n| format!("{n} QED"));
        let max_sinc = defs
            .get("max_sincerity_qed")
            .and_then(Value::as_u64)
            .map_or("-".into(), |n| format!("{n} QED"));
        let max_bond = defs
            .get("max_bond_qed")
            .and_then(Value::as_u64)
            .map_or("-".into(), |n| format!("{n} QED"));
        let cw = defs
            .get("commit_window_blocks")
            .and_then(Value::as_u64)
            .map_or("-".into(), |n| format!("{n} blocks"));
        let _ = write!(
            out,
            "Caps:     max_fee={max_fee} | max_sincerity={max_sinc} | max_bond={max_bond} | commit_window={cw}"
        );
        if let Some(w) = defs.get("wallet").and_then(Value::as_str) {
            let _ = write!(out, "\nWallet:   {w}");
        }
        if let Some(c) = defs.get("catalog").and_then(Value::as_str) {
            let _ = write!(out, "\nCatalog:  {c}");
        }
    }
    out
}

fn render_wallet_new(val: &Value) -> String {
    let wid = str_field(val, "wallet_id");
    let alg = str_field(val, "alg");
    let saved = str_field(val, "saved_to");
    let prefix = if wid.len() >= 16 {
        format!("U_{}", &wid[..16])
    } else {
        "-".to_string()
    };
    format!(
        "Wallet:  {wid}\n\
         Prefix:  {prefix}\n\
         Alg:     {alg}\n\
         Saved:   {saved} (0600)"
    )
}

fn render_wallet_info(val: &Value) -> String {
    let wid = str_field(val, "wallet_id");
    let nid = str_field(val, "node_id");
    let alg = str_field(val, "alg");
    let pk_bytes = u64_str_field(val, "pubkey_bytes");
    let path = str_field(val, "path");
    let prefix = if wid.len() >= 16 {
        format!("U_{}", &wid[..16])
    } else {
        "-".to_string()
    };
    format!(
        "Wallet:  {wid}\n\
         Prefix:  {prefix}\n\
         Node ID: {nid}\n\
         Alg:     {alg} ({pk_bytes} B pubkey)\n\
         Path:    {path}"
    )
}

fn render_tx_submit(val: &Value) -> String {
    // Handle `--preflight-only` responses (no `tx_cid`, has `ok` / `estimated_cu`)
    if val.get("tx_cid").is_none() && val.get("ok").is_some() {
        let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let mut out = format!("Preflight: {}", if ok { "PASS" } else { "FAIL" });
        if let Some(cu) = val.get("estimated_cu").and_then(Value::as_u64) {
            let _ = write!(out, "\nEst. CU:   {cu}");
        }
        if let Some(err) = val.get("error_opt").and_then(Value::as_str)
            && !err.is_empty()
        {
            let _ = write!(out, "\nError:     {err}");
        }
        if let Some(stderr) = val.get("stderr_preview").and_then(Value::as_str)
            && !stderr.is_empty()
        {
            let _ = write!(out, "\nStderr:    {stderr}");
        }
        return out;
    }

    let tx_cid = str_field(val, "tx_cid");
    let term = val.get("terminal");
    let status = term
        .and_then(|t| t.get("status"))
        .and_then(Value::as_str)
        .or_else(|| val.get("status").and_then(Value::as_str))
        .unwrap_or("SUBMITTED");
    let blk = term
        .and_then(|t| t.get("included_block"))
        .and_then(Value::as_str);

    let mut out = match blk {
        Some(h) => format!("Status:  {status} (block #{h})\nTx CID:  {tx_cid}"),
        None => format!("Status:  {status}\nTx CID:  {tx_cid}"),
    };

    if let Some(nid) = val.get("node_id").and_then(Value::as_str) {
        let _ = write!(out, "\nNode ID: {nid}");
    }
    if let Some((qed, lemma)) = format_lemma_value_as_qed(val.get("bond_amount_lemma")) {
        let _ = write!(out, "\nBond:    {qed} QED ({lemma} lemma)");
    }
    if let Some(salt) = val.get("commit_salt").and_then(Value::as_str) {
        let _ = write!(out, "\nSalt:    {salt}");
    }
    if let Some(da_ok) = term.and_then(|t| t.get("da_confirmed")).and_then(Value::as_bool)
        && da_ok
    {
        if let Some(da_blk) = term
            .and_then(|t| t.get("da_confirmed_block"))
            .and_then(Value::as_str)
        {
            let _ = write!(out, "\nDA:      confirmed (block #{da_blk})");
        } else {
            let _ = write!(out, "\nDA:      confirmed");
        }
    }
    if let Some(stderr) = term
        .and_then(|t| t.get("stderr_preview"))
        .and_then(Value::as_str)
        && !stderr.is_empty()
    {
        let _ = write!(out, "\nStderr:  {stderr}");
    }
    out
}

fn render_tx_query(val: &Value) -> String {
    let tx_cid = str_field(val, "tx_cid");
    let status = str_field(val, "status");
    let blk = val.get("included_block").and_then(Value::as_str);
    let mut out = match blk {
        Some(h) => format!("Tx CID:  {tx_cid}\nStatus:  {status} (block #{h})"),
        None => format!("Tx CID:  {tx_cid}\nStatus:  {status}"),
    };
    let da = val
        .get("da_confirmed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if da {
        let da_blk = val
            .get("da_confirmed_block")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let _ = write!(out, "\nDA:      confirmed (block #{da_blk})");
    } else {
        let _ = write!(out, "\nDA:      pending");
    }
    if let Some(rec) = val.get("execution_record_opt").and_then(Value::as_object)
        && let Some(oc) = rec.get("outcome_cert").and_then(Value::as_object)
    {
        let vk = oc.get("verdict_kind").and_then(Value::as_u64).unwrap_or(0);
        let rk = oc.get("reject_kind").and_then(Value::as_u64).unwrap_or(0);
        let label = if vk == 1 {
            "PASS".to_string()
        } else {
            format!("REJECT(kind={rk})")
        };
        let _ = write!(out, "\nVerdict: {label}");
    }
    if let Some(stderr) = val.get("stderr_preview").and_then(Value::as_str)
        && !stderr.is_empty()
    {
        let _ = write!(out, "\nStderr:  {stderr}");
    }
    out
}

fn render_goal(val: &Value) -> String {
    let gid = str_field(val, "goal_id");
    let leaf = val.get("goal_leaf").unwrap_or(&Value::Null);
    let status_code = leaf.get("status").and_then(Value::as_u64).unwrap_or(0);
    let status = goal_status_label(status_code);
    let bounty = match format_lemma_value_as_qed(leaf.get("escrow_lemma")) {
        Some((qed, lemma)) => format!("{qed} QED ({lemma} lemma)"),
        None => "-".into(),
    };
    let foundation = str_field(leaf, "foundation");
    let parent = leaf
        .get("parent_id_opt")
        .and_then(Value::as_str)
        .unwrap_or("root");
    let commits = val
        .get("active_commits")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let routes = val
        .get("routes")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let cases = val
        .get("blocking_cases")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    let mut out = format!(
        "Goal:       {gid}\n\
         Status:     {status}\n\
         Bounty:     {bounty}\n\
         Foundation: {foundation}\n\
         Parent:     {parent}\n\
         Activity:   {commits} active commit(s) | {routes} route(s) | {cases} blocking case(s)"
    );
    if let Some(closed_by) = leaf.get("closed_by_tx_opt").and_then(Value::as_str) {
        let _ = write!(out, "\nClosed By:  {closed_by}");
    }
    if let Some(stmt) = val.get("statement_utf8_opt").and_then(Value::as_str)
        && !stmt.is_empty()
    {
        let _ = write!(out, "\n\n{stmt}");
    }
    out
}

fn render_source(val: &Value, written_out: Option<&str>) -> String {
    let tx_cid = str_field(val, "tx_cid");
    let idx = u64_str_field(val, "blob_index");
    if val.get("evicted").and_then(Value::as_bool) == Some(true) {
        return format!("Evicted: tx {tx_cid} blob #{idx}");
    }
    let raw_bytes = u64_str_field(val, "raw_bytes");
    let chunk_root = str_field(val, "chunk_root");
    if let Some(path) = written_out {
        return format!(
            "Saved:      {path} ({raw_bytes} B, verified)\nTx CID:     {tx_cid} (blob #{idx})\nChunk Root: {chunk_root}"
        );
    }
    let src = val.get("source_utf8").and_then(Value::as_str).unwrap_or("");
    format!(
        "Tx CID:     {tx_cid} (blob #{idx}, {raw_bytes} B, verified)\nChunk Root: {chunk_root}\n\n{src}"
    )
}

fn render_stub(val: &Value) -> String {
    let found = val.get("found").and_then(Value::as_bool).unwrap_or(false);
    let status = str_field(val, "state_status");
    let at_h = u64_str_field(val, "at_height");
    let tx_cid = val
        .get("tx_cid_opt")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let mut out = format!(
        "Found:   {}\nStatus:  {status} (at height #{at_h})\nTx CID:  {tx_cid}",
        if found { "yes" } else { "no" }
    );
    if let Some(v) = val.get("verified").and_then(Value::as_bool) {
        let _ = write!(out, "\nVerify:  {}", if v { "PASS (JMT)" } else { "FAIL" });
    }
    if let Some(fresh) = val.get("freshness").and_then(Value::as_str) {
        let _ = write!(out, " | freshness={fresh}");
    }
    if let Some(patch) = val.get("active_patch_cid_opt").and_then(Value::as_str) {
        let _ = write!(out, "\nPatch:   {patch}");
    }
    if let Some(stub_lean) = val.get("stub_lean_utf8_opt").and_then(Value::as_str)
        && !stub_lean.is_empty()
    {
        let _ = write!(out, "\n\n{stub_lean}");
    }
    out
}

fn render_sync_catalog(val: &Value, out_dir: &str) -> String {
    let height = u64_str_field(val, "synced_height");
    let blocks = u64_str_field(val, "blocks_applied");
    let goals = u64_str_field(val, "goals_verified");
    let stubs = u64_str_field(val, "stubs_verified");
    let cold = val
        .get("cold_boot_height")
        .and_then(|v| match v {
            Value::Number(n) => Some(format!("#{n}")),
            Value::String(s) => Some(format!("#{s}")),
            _ => None,
        })
        .unwrap_or_else(|| "incremental".into());
    format!(
        "Catalog:  {out_dir}\n\
         Height:   #{height} (boot: {cold}, applied {blocks} block(s))\n\
         Verified: {goals} goal(s), {stubs} stub(s)"
    )
}

fn render_check(val: &Value) -> String {
    let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let mut out = format!("Check:   {}", if ok { "PASS" } else { "FAIL" });
    if let Some(pf) = val.get("preflight").and_then(Value::as_object) {
        let pf_ok = pf.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let zst_b = pf.get("zstd_bytes").and_then(Value::as_u64);
        let _ = write!(
            out,
            "\nPreflight: {}{}",
            if pf_ok { "PASS" } else { "FAIL" },
            zst_b.map_or(String::new(), |b| format!(" ({b} B zstd)"))
        );
        if let Some(diags) = pf.get("diagnostics").and_then(Value::as_array) {
            for d in diags.iter().take(8) {
                if let Some(msg) = d.get("message").and_then(Value::as_str) {
                    let line = d.get("line").and_then(Value::as_u64);
                    match line {
                        Some(l) => {
                            let _ = write!(out, "\n  L{l}: {msg}");
                        }
                        None => {
                            let _ = write!(out, "\n  - {msg}");
                        }
                    }
                }
            }
        }
    }
    if let Some(lv) = val.get("local_verify").and_then(Value::as_object) {
        let lv_ok = lv.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let wall = lv.get("wall_sec").and_then(Value::as_f64).unwrap_or(0.0);
        let cu_used = lv.get("cu_used").and_then(Value::as_f64).unwrap_or(0.0);
        let rec_cu = lv.get("recommended_cu").and_then(Value::as_u64).unwrap_or(1);
        let _ = write!(
            out,
            "\nLean:    {} ({wall:.2}s, {cu_used} CU used, recommended --cu {rec_cu})",
            if lv_ok { "PASS" } else { "FAIL" }
        );
        if let Some(err) = lv.get("error").and_then(Value::as_str)
            && !err.is_empty()
        {
            let _ = write!(out, "\nError:   {err}");
        }
    }
    out
}

fn render_shake(val: &Value) -> String {
    let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let orig = val
        .get("original_imports")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let adapted = val
        .get("adapted_imports")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let mut out = format!(
        "Shake:   {}\nImports: {orig} -> {adapted}",
        if ok { "PASS" } else { "FAIL" }
    );
    if let Some(path) = val.get("written_to").and_then(Value::as_str) {
        let _ = write!(out, "\nWritten: {path}");
    }
    if let Some(changes) = val.get("changes").and_then(Value::as_array)
        && !changes.is_empty()
    {
        let _ = write!(out, "\nChanges:");
        for c in changes.iter().take(12) {
            if let Some(s) = c.as_str() {
                let _ = write!(out, "\n  - {s}");
            }
        }
    }
    if let Some(err) = val
        .get("canonical_error")
        .or_else(|| val.get("static_escape_error"))
        .and_then(Value::as_str)
        && !err.is_empty()
    {
        let _ = write!(out, "\nError:   {err}");
    }
    out
}

fn render_admin_info(val: &Value) -> String {
    let nid = str_field(val, "node_id");
    let ep = str_field(val, "endpoint_id");
    let net = str_field(val, "network");
    let height = u64_str_field(val, "latest_height");
    let is_archive = val
        .get("is_archive")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let peers = u64_str_field(val, "connected_peers");
    let roster = val.get("roster").unwrap_or(&Value::Null);
    let in_roster = roster
        .get("in_roster")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let leave_def = roster
        .get("leave_deferred")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let bond = match format_lemma_value_as_qed(roster.get("earned_bond_lemma")) {
        Some((qed, lemma)) => format!("{qed} QED ({lemma} lemma)"),
        None => "-".into(),
    };
    let archive = val.get("archive").unwrap_or(&Value::Null);
    let sectors = u64_str_field(archive, "sealed_sectors");
    let packs = u64_str_field(archive, "pack_files");
    let hot_cache = archive
        .get("hot_cache_bytes")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .map_or("-".into(), format_bytes);
    let cat = if val.get("serve_catalog").and_then(Value::as_bool) == Some(true) {
        "on"
    } else {
        "off"
    };
    let snap = if val.get("serve_snapshots").and_then(Value::as_bool) == Some(true) {
        "on"
    } else {
        "off"
    };
    let interval = u64_str_field(val, "bundle_interval");

    let roster_status = if in_roster {
        if leave_def {
            "in roster (leave deferred)"
        } else {
            "in roster"
        }
    } else {
        "observer / not bonded"
    };
    format!(
        "Node ID:     {nid}\n\
         Endpoint ID: {ep}\n\
         Network:     {net} | Height: #{height}\n\
         Role:        {} | Status: {roster_status}\n\
         Peers:       {peers} connected\n\
         Bond:        {bond}\n\
         Storage:     {sectors} sealed sector(s), {packs} pack(s), hot cache {hot_cache}\n\
         Bundles:     catalog={cat}, snapshots={snap} (interval {interval} blocks)",
        if is_archive { "Archive DA" } else { "Hot Validator" }
    )
}

fn render_admin_peers(val: &Value) -> String {
    let peers = val
        .get("peers")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut out = String::new();
    if peers.is_empty() {
        out.push_str("Connected Peers: 0");
    } else {
        let _ = writeln!(out, "Connected Peers: {}", peers.len());
        let _ = writeln!(
            out,
            "{:<19}  {:<19}  {:<14}  {:<7}  {}",
            "NODE_ID", "ENDPOINT_ID", "VERSION", "ROLE", "RTT"
        );
        for p in peers {
            let nid = short_hex(str_field(p, "node_id"), 8, 8);
            let ep = p
                .get("endpoint_id_opt")
                .and_then(Value::as_str)
                .map_or("-".into(), |s| short_hex(s, 8, 8));
            let ver = p
                .get("software_version_opt")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let role = if p.get("is_archive").and_then(Value::as_bool) == Some(true) {
                "archive"
            } else {
                "hot"
            };
            let rtt = format!("{} ms", u64_str_field(p, "rtt_ms_rounded"));
            let _ = writeln!(out, "{nid:<19}  {ep:<19}  {ver:<14}  {role:<7}  {rtt}");
        }
        out = out.trim_end_matches('\n').to_string();
    }
    if let Some(rv) = val.get("roster_peer_versions").and_then(Value::as_object)
        && !rv.is_empty()
    {
        let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for v in rv.values().filter_map(Value::as_str) {
            *counts.entry(v).or_insert(0) += 1;
        }
        if !counts.is_empty() {
            let summary = counts
                .into_iter()
                .map(|(ver, n)| format!("{ver} x{n}"))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = write!(out, "\nRoster Versions: {summary}");
        }
    }
    out
}

fn render_admin_sign_register(val: &Value, written_out: Option<&str>) -> String {
    if let Some(path) = written_out {
        let nid = str_field(val, "node_id");
        let bond = match format_lemma_value_as_qed(val.get("required_bond_lemma")) {
            Some((qed, lemma)) => format!("{qed} QED ({lemma} lemma)"),
            None => "-".into(),
        };
        return format!(
            "Signed NodeRegisterSpec -> {path}\nNode ID:       {nid}\nRequired Bond: {bond}"
        );
    }
    // Without `--out`, stdout IS the JSON reg-spec meant for `> reg.json` piping into `node-bond --reg-spec`.
    serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string())
}

fn render_flat_kv(val: &Value) -> String {
    let Some(obj) = val.as_object() else {
        return serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string());
    };
    if obj.values().any(|v| v.is_object() || v.is_array()) {
        return serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string());
    }
    let width = obj.keys().map(String::len).max().unwrap_or(0);
    obj.iter()
        .map(|(k, v)| {
            let vs = match v {
                Value::String(s) => s.clone(),
                Value::Null => "-".into(),
                other => other.to_string(),
            };
            format!("{k:<width$} : {vs}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn balance_renders_single_line_qed_by_default_and_json_when_requested() {
        let val = json!({
            "wallet": "1c".repeat(32),
            "balance_qed": "1.25",
            "balance_lemma": "1250000000",
            "base_seq": "1",
            "pending_seqs": [],
            "pubkey_cached": true,
            "pubkey_alg": "mldsa44",
            "pubkey_bytes": 1312,
            "recommended_window_w": 16,
            "seq_bitmap_u64": "0"
        });
        assert_eq!(render_output(&DisplayKind::Balance, &val, false), "1.25 QED");

        let j = render_output(&DisplayKind::Balance, &val, true);
        let parsed: Value = serde_json::from_str(&j).expect("valid json");
        assert_eq!(parsed["balance_qed"], "1.25");
        assert_eq!(parsed["balance_lemma"], "1250000000");

        let acc = render_output(&DisplayKind::Account { full: false }, &val, false);
        assert!(acc.contains("Balance: 1.25 QED (1250000000 lemma)"));
        assert!(acc.contains("Pubkey:  cached (mldsa44, 1312 B)"));
        assert!(!acc.contains('{'));
    }

    #[test]
    fn status_and_admin_peers_render_clean_human_summaries() {
        let st = json!({
            "node": {
                "ok": true,
                "chain_halted": false,
                "is_archive": true,
                "serve_catalog": true,
                "serve_snapshots": true,
                "connected_peers": 2
            },
            "chain": {
                "network": "devnet",
                "genesis_hash": "42".repeat(32),
                "latest_height": "42",
                "latest_header_hash": "ab".repeat(32),
                "recommended_block_ref": "42",
                "tx_inclusion_window_blocks": "64",
                "active_roster_count": 3,
                "active_archive_count": 1,
                "active_foundations": ["mathlib-v4.36.0"]
            },
            "fees": {
                "transfer_fee": "1000",
                "base_rate": "100000",
                "ema_base_rate": "100000"
            }
        });
        let s = render_output(&DisplayKind::Status, &st, false);
        assert!(s.contains("Network:     devnet"));
        assert!(s.contains("Height:      #42"));
        assert!(s.contains("Validators:  3 active (1 archive) | Peers: 2"));
        assert!(!s.contains('{'));

        let peers = json!({
            "peers": [{
                "node_id": "aa".repeat(32),
                "endpoint_id_opt": "bb".repeat(32),
                "rtt_ms_rounded": "12",
                "is_archive": true,
                "software_version_opt": "v1.0.0-rc.17"
            }],
            "roster_peer_versions": {
                "node0": "v1.0.0-rc.17"
            }
        });
        let pt = render_output(&DisplayKind::AdminPeers, &peers, false);
        assert!(pt.contains("Connected Peers: 1"));
        assert!(pt.contains("v1.0.0-rc.17"));
        assert!(pt.contains("12 ms"));
        assert!(pt.contains("Roster Versions: v1.0.0-rc.17 x1"));
    }

    #[test]
    fn tx_submit_and_goal_render_key_fields_concisely() {
        let tx = json!({
            "tx_cid": "dd".repeat(32),
            "status": "ACCEPTED",
            "commit_salt": "ee".repeat(32),
            "terminal": {
                "status": "FINALIZED",
                "included_block": "19",
                "da_confirmed": true,
                "da_confirmed_block": "20"
            }
        });
        let ts = render_output(&DisplayKind::TxSubmit, &tx, false);
        assert!(ts.contains("Status:  FINALIZED (block #19)"));
        assert!(ts.contains(&format!("Tx CID:  {}", "dd".repeat(32))));
        assert!(ts.contains(&format!("Salt:    {}", "ee".repeat(32))));
        assert!(ts.contains("DA:      confirmed (block #20)"));

        let goal = json!({
            "goal_id": "t0/example",
            "goal_leaf": {
                "status": 1,
                "escrow_lemma": "15000000000",
                "foundation": "mathlib-v4.36.0",
                "parent_id_opt": null
            },
            "statement_utf8_opt": "def GoalStatement : Prop := True",
            "routes": [],
            "active_commits": [],
            "blocking_cases": []
        });
        let gs = render_output(&DisplayKind::Goal, &goal, false);
        assert!(gs.contains("Goal:       t0/example"));
        assert!(gs.contains("Status:     OPEN"));
        assert!(gs.contains("Bounty:     15 QED (15000000000 lemma)"));
        assert!(gs.contains("def GoalStatement : Prop := True"));
    }
}
