//! Subcommand execution handlers for `lemmarium-cli` (`SPEC-05`, hardened for `P3C-01`, `P3C-07`,
//! `R2C-01`, `R2C-04`, `R2C-05`, `R2C-06`, `R2C-10`, `R3C-03`).


mod admin;
mod query_verify;
mod tx_ledger;
mod tx_proof;
#[cfg(test)]
mod tests;

use lemmarium_crypto::Hash32;
use lemmarium_common::strict_json::parse_hash32_str;
use lemmarium_common::zstd_codec::{
    CLI_SUBMIT_ZSTD_DEFAULT_LEVEL, CLI_SUBMIT_ZSTD_ESCALATION_LEVELS, encode_wire_zstd_with_level,
};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::economics::calc_storage_rate_per_kib;
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::types::Network;
use serde_json::Value;

use crate::verify_helpers::parse_network_flag;
use crate::Commands;

#[cfg(test)]
use self::tx_proof::{parse_challenge_kind, parse_subgoal_arg};

/// Default safety ceiling on signed transaction fees (`5 QED = 5_000_000_000 lemma`, `P3C-07`).
pub(crate) const DEFAULT_MAX_FEE_CAP_QED: u64 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StubQueryKey {
    TxCid(Hash32),
    ModuleName(String),
    DeclFqn(String),
}

pub(super) struct SubmitContext {
    pub(super) network: Network,
    pub(super) genesis_hash: Hash32,
    pub(super) chain_context_hash: Hash32,
    pub(super) block_ref: u64,
    pub(super) seq: u64,
    pub(super) pubkey_cached: bool,
    pub(super) transfer_fee: u64,
    pub(super) base_rate: u64,
    pub(super) ema_base_rate: u64,
    pub(super) foundations: Vec<String>,
}

const CLI_SUBMIT_ESCALATION_THRESHOLD_BYTES: usize = 65_536; // 64 KiB (`SPEC-01 §0.2 #5`, `TODO §6`)

/// Compress a CLI proof submission blob using tiered Zstd (`SPEC-01 §0.2 #5`, `TODO §6`):
/// - Starts at `CLI_SUBMIT_ZSTD_DEFAULT_LEVEL` (`level = 6`, single-frame, no-dict, `window_log = 19`).
/// - If the compressed frame exceeds `64 KiB` (`65_536 B`), automatically retries at `level = 15`
///   and `level = 19`, returning the smallest valid single-frame output and the level that produced it.
pub(crate) fn compress_cli_wire_zstd(raw: &[u8]) -> Result<(Vec<u8>, i32), String> {
    let mut best = encode_wire_zstd_with_level(raw, CLI_SUBMIT_ZSTD_DEFAULT_LEVEL)
        .map_err(|e| e.to_string())?;
    let mut best_level = CLI_SUBMIT_ZSTD_DEFAULT_LEVEL;
    if best.len() <= CLI_SUBMIT_ESCALATION_THRESHOLD_BYTES {
        return Ok((best, best_level));
    }
    for level in CLI_SUBMIT_ZSTD_ESCALATION_LEVELS {
        let cand = encode_wire_zstd_with_level(raw, level).map_err(|e| e.to_string())?;
        if cand.len() < best.len() {
            best = cand;
            best_level = level;
        }
        if best.len() <= CLI_SUBMIT_ESCALATION_THRESHOLD_BYTES {
            break;
        }
    }
    Ok((best, best_level))
}

pub(super) fn parse_optional_chain_pins(
    rpc: &str,
    network_opt: Option<&str>,
    genesis_hash_opt: Option<&str>,
) -> Result<(Option<Network>, Option<Hash32>), String> {
    let exp_net = match network_opt {
        Some(s) => Some(parse_network_flag(s)?),
        None => crate::config::infer_protocol_network_from_rpc(rpc),
    };
    let exp_gh = genesis_hash_opt
        .map(|s| parse_hash32_str(s.trim(), "genesis_hash"))
        .transpose()?;
    Ok((exp_net, exp_gh))
}

/// Enforce bounded transfer fee cap (`P3C-07`) so an untrusted RPC cannot trick the wallet
/// into signing an exorbitant `2 * transfer_fee`.
pub(crate) fn compute_bounded_transfer_max_fee(
    rpc_transfer_fee: u64,
    explicit_max_fee_lemma: Option<u64>,
    max_fee_qed: Option<u64>,
) -> Result<u64, String> {
    let cap_qed = max_fee_qed.unwrap_or(DEFAULT_MAX_FEE_CAP_QED);
    let cap_lemma = cap_qed.saturating_mul(LEMMA_PER_QED);
    if rpc_transfer_fee > cap_lemma {
        return Err(format!(
            "SECURITY VIOLATION: RPC reported transfer_fee {rpc_transfer_fee} lemma exceeds defaults.max_fee_qed safety cap ({cap_qed} QED = {cap_lemma} lemma); run `lemmarium-cli config set max_fee_qed <N>` to adjust"
        ));
    }
    if let Some(user_max) = explicit_max_fee_lemma {
        if user_max > cap_lemma {
            return Err(format!(
                "SECURITY VIOLATION: defaults.max_fee_lemma {user_max} lemma exceeds defaults.max_fee_qed safety cap ({cap_qed} QED = {cap_lemma} lemma); run `lemmarium-cli config set max_fee_qed <N>` to adjust"
            ));
        }
        if rpc_transfer_fee > user_max {
            return Err(format!(
                "RPC reported transfer_fee {rpc_transfer_fee} lemma exceeds defaults.max_fee_lemma {user_max} lemma"
            ));
        }
        Ok(user_max)
    } else {
        Ok(rpc_transfer_fee.saturating_mul(2).min(cap_lemma))
    }
}

/// Enforce exact consensus compile debit safety ceiling in `u128` (`P3C-07`, `R2C-05`):
/// `cu * (base_rate + tip_lemma) + ceil(canon_bytes_len / 1024) * calc_storage_rate_per_kib(ema_base_rate, params)`.
pub(crate) fn enforce_compile_fee_cap(
    cu: u16,
    base_rate: u64,
    ema_base_rate: u64,
    tip_lemma: u64,
    canon_bytes_len: u64,
    params: &ProtocolParams,
    max_fee_qed: Option<u64>,
) -> Result<u128, String> {
    let cap_qed = max_fee_qed.unwrap_or(DEFAULT_MAX_FEE_CAP_QED);
    let cap_lemma = (cap_qed as u128) * (LEMMA_PER_QED as u128);
    let per_cu_rate = (base_rate as u128)
        .checked_add(tip_lemma as u128)
        .ok_or_else(|| "SECURITY VIOLATION: compile fee rate overflow".to_string())?;
    let compute_fee = (cu as u128)
        .checked_mul(per_cu_rate)
        .ok_or_else(|| "SECURITY VIOLATION: compile compute fee overflow".to_string())?;
    let stor_rate = calc_storage_rate_per_kib(ema_base_rate, params) as u128;
    let storage_fee = if canon_bytes_len == 0 {
        0u128
    } else {
        (canon_bytes_len.div_ceil(1024) as u128)
            .checked_mul(stor_rate)
            .ok_or_else(|| "SECURITY VIOLATION: compile storage fee overflow".to_string())?
    };
    let exact_fee = compute_fee
        .checked_add(storage_fee)
        .ok_or_else(|| "SECURITY VIOLATION: total compile fee overflow".to_string())?;
    if exact_fee > u64::MAX as u128 {
        return Err(format!(
            "SECURITY VIOLATION: exact consensus compile fee ({exact_fee} lemma) exceeds u64::MAX"
        ));
    }
    if exact_fee > cap_lemma {
        return Err(format!(
            "SECURITY VIOLATION: exact consensus compile fee ({exact_fee} lemma = compute {compute_fee} + storage {storage_fee}) exceeds defaults.max_fee_qed safety cap ({cap_qed} QED = {cap_lemma} lemma); run `lemmarium-cli config set max_fee_qed <N>` to adjust"
        ));
    }
    Ok(exact_fee)
}

pub(crate) async fn execute(command: Commands) -> Result<Value, String> {
    match command {
        Commands::Config { action } => crate::config::execute_config_command(action),
        Commands::Network { target, name, rpc } => {
            crate::config::execute_network_command(target, name, rpc)
        }
        Commands::Check(check_args) => crate::local_check::run_check_cli(*check_args).await,
        Commands::Shake(shake_args) => crate::shake::run_shake_cli(*shake_args).await,
        cmd @ (Commands::Wallet { .. }
        | Commands::Airdrop { .. }
        | Commands::Transfer { .. }
        | Commands::Bond { .. }
        | Commands::NodeBond { .. }
        | Commands::GoalCreate { .. }
        | Commands::GoalSponsor { .. }
        | Commands::GoalCommit { .. }) => tx_ledger::execute_ledger_command(cmd).await,
        cmd @ (Commands::SubmitProof { .. }
        | Commands::SubmitPatch { .. }
        | Commands::GoalDecompose { .. }
        | Commands::ProofChallenge { .. }) => tx_proof::execute_proof_command(cmd).await,
        cmd @ (Commands::Health { .. }
        | Commands::Status { .. }
        | Commands::Balance { .. }
        | Commands::Account { .. }
        | Commands::Tx { .. }
        | Commands::Goal { .. }
        | Commands::Source { .. }
        | Commands::Stub { .. }
        | Commands::SyncCatalog { .. }) => query_verify::execute_query_command(cmd).await,
        cmd @ Commands::Admin { .. } => admin::execute_admin_command(cmd).await,
    }
}
