//! Operator identity generation & inspection (`lemmarium-node keygen`).
//!
//! Creates or loads the persistent `0600` keystore at `<home>/keys/node.key.json` and exports
//! a public-only JSON descriptor (`PublicOperatorIdentity`, zero private keys) suitable for
//! Testnet/Mainnet multi-party ceremonies (`lemmarium-genesis ceremony`) or peer inspection.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use lemmarium_crypto::{SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, WalletId};
use lemmarium_node::cli_support::keys::{load_or_create_node_keys, validate_bootstrap_addr_str};
use lemmarium_node::cli_support::{KeyAlgArg, PublicOperatorIdentity};
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_node::wal::atomic_write_file;

use super::config::{NodeHomeLayout, resolve_home_dir};

/// CLI arguments for `lemmarium-node keygen`.
#[derive(Args, Debug, Clone)]
pub(crate) struct KeygenArgs {
    /// Structured node home directory where `0600` `<home>/keys/node.key.json` is stored or loaded
    /// (defaults to `$LEMMARIUM_HOME`, `/var/lib/lemmarium` for root, or `~/.lemmarium/node`)
    #[arg(long)]
    pub(crate) home: Option<PathBuf>,

    /// Signature algorithm for newly generated keys (`mldsa44` default, or `ed25519`)
    #[arg(long, value_enum, default_value_t = KeyAlgArg::Mldsa44)]
    pub(crate) alg: KeyAlgArg,

    /// Optional human-readable operator label embedded in public ceremony JSON
    #[arg(long)]
    pub(crate) name: Option<String>,

    /// Required 64-hex `WalletId` receiving block/committee/archive rewards
    /// (generate offline first via `lemmarium-cli wallet new` -> `lemmarium-cli wallet info`)
    #[arg(long)]
    pub(crate) reward_wallet: String,

    /// Mark this node as an Archive DA node (`is_archive = true`) in the exported public descriptor
    #[arg(long)]
    pub(crate) archive: bool,

    /// Repeatable public UDP `IP:PORT` or DNS `hostname:PORT` addresses for `bootstrap.toml` `direct_addrs`
    /// (optional — only needed for permanent public bootstrap entrypoints; regular nodes can omit this!)
    #[arg(long = "direct-addr")]
    pub(crate) direct_addrs: Vec<String>,

    /// Optional output path to write the public-only JSON descriptor (NEVER writes secret seeds)
    #[arg(long)]
    pub(crate) out_pub: Option<PathBuf>,
}

/// Load or create `<home>/keys/node.key.json` and build the zero-private-key `PublicOperatorIdentity`.
/// Optionally atomically writes the pretty JSON descriptor to `out_pub`.
pub(crate) fn ensure_node_identity_and_export(
    layout: &NodeHomeLayout,
    alg: KeyAlgArg,
    name: Option<String>,
    reward_wallet: WalletId,
    is_archive: bool,
    raw_direct_addrs: &[String],
    out_pub: Option<&Path>,
) -> Result<PublicOperatorIdentity, String> {
    if reward_wallet == [0u8; 32] {
        return Err(
            "--reward-wallet cannot be the all-zero burn address; generate a real wallet first via `lemmarium-cli wallet new`"
                .into(),
        );
    }
    let (auth, bls, iroh_sk) = load_or_create_node_keys(&layout.home_dir, alg)?;
    let auth_pk = auth.public_key();
    let seed_pk = bls.public_key();
    let nid = auth_pk.derive_node_id();
    let alg_name = match auth_pk.alg_id {
        SIG_ALG_ML_DSA_44 => "mldsa44",
        SIG_ALG_ED25519 => "ed25519",
        other => return Err(format!("unsupported auth key alg_id {other}")),
    };

    let mut direct_addrs = Vec::new();
    for (idx, raw) in raw_direct_addrs.iter().enumerate() {
        let norm = validate_bootstrap_addr_str(raw, &format!("--direct-addr[{idx}]"))?;
        if !direct_addrs.contains(&norm) {
            direct_addrs.push(norm);
        }
    }

    let pub_doc = PublicOperatorIdentity {
        version: 1,
        name,
        alg: alg_name.to_string(),
        alg_id: auth_pk.alg_id,
        node_id: hex::encode(nid),
        auth_pubkey: (auth_pk.alg_id, hex::encode(&auth_pk.pk_bytes)),
        seed_pubkey: (seed_pk.seed_alg_id, hex::encode(&seed_pk.pk_bytes)),
        endpoint_id: iroh_sk.public().to_string(),
        reward_wallet: hex::encode(reward_wallet),
        is_archive,
        direct_addrs,
    };

    if let Some(out_p) = out_pub {
        let pretty = serde_json::to_string_pretty(&pub_doc)
            .map_err(|e| format!("failed to serialize public identity JSON: {e}"))?;
        if let Some(parent) = out_p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
        atomic_write_file(out_p, format!("{pretty}\n").as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", out_p.display()))?;
    }

    Ok(pub_doc)
}

pub(crate) fn run_keygen_cli(args: &KeygenArgs) -> Result<PublicOperatorIdentity, String> {
    let reward_wallet = parse_hash32_str(args.reward_wallet.trim(), "--reward-wallet")?;
    if reward_wallet == [0u8; 32] {
        return Err(
            "--reward-wallet cannot be the all-zero burn address; generate a real wallet first via `lemmarium-cli wallet new`"
                .into(),
        );
    }
    let layout = NodeHomeLayout::from_home(resolve_home_dir(args.home.as_deref()));
    let pub_doc = ensure_node_identity_and_export(
        &layout,
        args.alg,
        args.name.clone(),
        reward_wallet,
        args.archive,
        &args.direct_addrs,
        args.out_pub.as_deref(),
    )?;

    if let Some(out_p) = &args.out_pub {
        eprintln!(
            "[lemmarium-node keygen] Keystore: {} | Public descriptor written to {}",
            layout.key_file_path().display(),
            out_p.display()
        );
    }
    let pretty = serde_json::to_string_pretty(&pub_doc)
        .map_err(|e| format!("failed to serialize public identity JSON: {e}"))?;
    println!("{pretty}");
    Ok(pub_doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_cli::{Cli, NodeCommand};
    use clap::Parser;

    #[test]
    fn keygen_requires_non_zero_reward_wallet_i12() {
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_keygen_i12_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Missing `--reward-wallet` MUST be rejected at CLI parse time
        assert!(
            Cli::try_parse_from(["lemmarium-node", "keygen", "--home", dir.to_str().unwrap()])
                .is_err(),
            "lemmarium-node keygen without --reward-wallet must be rejected"
        );

        // All-zero burn address MUST be rejected
        let zero = "00".repeat(32);
        let cli_zero = Cli::try_parse_from([
            "lemmarium-node",
            "keygen",
            "--home",
            dir.to_str().unwrap(),
            "--reward-wallet",
            &zero,
        ])
        .unwrap();
        let Some(NodeCommand::Keygen(args_zero)) = cli_zero.command else {
            panic!("expected Keygen subcommand");
        };
        assert!(run_keygen_cli(&args_zero).is_err());

        // Valid `--reward-wallet` succeeds and exports zero-private-key public JSON
        let good_wallet = "cd".repeat(32);
        let out_pub = dir.join("op.pub.json");
        let cli_ok = Cli::try_parse_from([
            "lemmarium-node",
            "keygen",
            "--home",
            dir.to_str().unwrap(),
            "--reward-wallet",
            &good_wallet,
            "--out-pub",
            out_pub.to_str().unwrap(),
        ])
        .unwrap();
        let Some(NodeCommand::Keygen(args_ok)) = cli_ok.command else {
            panic!("expected Keygen subcommand");
        };
        let pub_id = run_keygen_cli(&args_ok).expect("keygen with valid wallet must succeed");
        assert_eq!(pub_id.reward_wallet, good_wallet);
        let txt = fs::read_to_string(&out_pub).unwrap();
        assert!(!txt.contains("seed_hex"));

        let _ = fs::remove_dir_all(&dir);
    }
}
