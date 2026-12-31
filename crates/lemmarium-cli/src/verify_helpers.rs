//! Shared zero-trust verification & security guard helpers for `lemmarium-cli` (`P3C-01`, `P3C-07`, `R2C-01`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use lemmarium_crypto::{Hash32, NodeId, validate_seed_pubkey, verify_auth_sig};
use lemmarium_common::rpc_codec::{network_to_str, parse_auth_sig, parse_tx_header};
use lemmarium_common::strict_json::{
    deny_unknown_keys, parse_hash32_hex, parse_hash32_str, parse_u8_int, parse_u32_int,
    parse_u64_dec_str, req_field, req_str,
};
use lemmarium_common::zstd_codec::{
    MAX_GENESIS_GOALS_ZSTD_BYTES, decode_genesis_goals_zstd,
};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor};
use lemmarium_protocol::executor::{bft_quorum_for_roster, select_witnesses};
use lemmarium_protocol::merkle::JmtTree;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::state_leaves::{PREFIX_ROSTER_NODE, RosterNodeLeaf, key_hash32};
use lemmarium_protocol::types::{
    BlockHeader, CommitteeAttestation, CommitteeOutcome, CommitteeOutcomeCert, ExportedDecl,
    FinalityCert, Network, TxExecutionRecord, Vote,
};
use serde_json::Value;

const MAX_GENESIS_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Parse `--trusted-checkpoint <height>:<64-hex-manifest-sha256>` (`SPEC-03 §4.1`, `R2C-01`).
pub(crate) fn parse_trusted_checkpoint(raw: &str) -> Result<(u64, Hash32), String> {
    let (h_str, hash_str) = raw.split_once(':').ok_or_else(|| {
        "--trusted-checkpoint must use '<height>:<64-hex-manifest-sha256>' format".to_string()
    })?;
    let height: u64 = h_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid --trusted-checkpoint height '{h_str}': {e}"))?;
    if height == 0 {
        return Err(
            "--trusted-checkpoint height must be >= 1 (for height 0 cold boot use --genesis)".into(),
        );
    }
    let digest = parse_hash32_str(hash_str.trim(), "--trusted-checkpoint manifest_sha256")?;
    Ok((height, digest))
}

/// Load and validate a `GenesisConfig` file (`--genesis <path>`, canonical CBOR `<= 128 KiB`, `#40`).
pub(crate) fn load_genesis_file(path: &Path) -> Result<GenesisConfig, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("failed to read --genesis '{}': {e}", path.display()))?;
    if raw.len() > MAX_GENESIS_FILE_BYTES {
        return Err(format!(
            "--genesis '{}' exceeds {} B hard cap",
            path.display(),
            MAX_GENESIS_FILE_BYTES
        ));
    }
    GenesisConfig::decode_canonical_checked(&raw)
        .map_err(|e| format!("invalid Canonical CBOR in --genesis '{}': {e}", path.display()))
}

/// Load and decode a Zstd-compressed Canonical-CBOR `genesis-goals.cbor.zst` file (`#39`, `#40`, `SPEC-01:707`).
pub(crate) fn load_genesis_goals_file(path: &Path) -> Result<Vec<GenesisGoalEntry>, String> {
    let compressed = fs::read(path)
        .map_err(|e| format!("failed to read --genesis-goals '{}': {e}", path.display()))?;
    if compressed.len() > MAX_GENESIS_GOALS_ZSTD_BYTES {
        return Err(format!(
            "--genesis-goals '{}' exceeds {} B compressed cap",
            path.display(),
            MAX_GENESIS_GOALS_ZSTD_BYTES
        ));
    }
    let raw = decode_genesis_goals_zstd(&compressed)
        .map_err(|e| format!("failed to decompress --genesis-goals '{}': {e}", path.display()))?;
    let cv = decode_strict_cbor(&raw)
        .map_err(|e| format!("invalid CBOR in --genesis-goals '{}': {e}", path.display()))?;
    let CborValue::Array(items) = cv else {
        return Err("--genesis-goals CBOR root must be an array".into());
    };
    items
        .iter()
        .map(|item| {
            GenesisGoalEntry::from_cbor(item)
                .map_err(|e| format!("invalid GenesisGoalEntry in --genesis-goals: {e}"))
        })
        .collect()
}

pub(crate) type RosterLeafMap = BTreeMap<Vec<u8>, Vec<u8>>;

/// Deterministically derive exact `State[0]` Tree 0 `Roster` leaves and `roster_merkle_root_0`
/// from `GenesisConfig`, validating all seed keys and ordering identically to `compute_genesis_state_roots`
/// (`R2C-01`).
pub(crate) fn build_genesis_roster_leaves_and_root(
    genesis: &GenesisConfig,
    params: &ProtocolParams,
) -> Result<(RosterLeafMap, Hash32), String> {
    if genesis.network.is_production() && genesis.genesis_seeds.len() < params.min_genesis_nodes {
        return Err(format!(
            "SECURITY VIOLATION: production genesis has {} seeds (need >= {})",
            genesis.genesis_seeds.len(),
            params.min_genesis_nodes
        ));
    }
    let seed_ids: Vec<NodeId> = genesis
        .genesis_seeds
        .iter()
        .map(GenesisSeed::node_id)
        .collect();
    for w in seed_ids.windows(2) {
        if w[0] >= w[1] {
            return Err("SECURITY VIOLATION: genesis_seeds not strictly sorted ascending by node_id".into());
        }
    }
    let mut seen_seed_pks = BTreeSet::new();
    let mut leaves = BTreeMap::new();
    let mut jmt = JmtTree::new();
    for (s, &nid) in genesis.genesis_seeds.iter().zip(seed_ids.iter()) {
        s.auth_pubkey
            .validate_shape()
            .map_err(|e| format!("SECURITY VIOLATION: genesis seed invalid auth_pubkey: {e}"))?;
        if !params.enabled_sig_algs.contains(&s.auth_pubkey.alg_id) {
            return Err("SECURITY VIOLATION: genesis seed uses disabled sig_alg".into());
        }
        validate_seed_pubkey(&s.seed_pubkey, &params.enabled_seed_algs)
            .map_err(|e| format!("SECURITY VIOLATION: genesis seed invalid seed_pubkey: {e}"))?;
        if !seen_seed_pks.insert(s.seed_pubkey.clone()) {
            return Err("SECURITY VIOLATION: duplicate seed_pubkey in genesis_seeds".into());
        }
        let leaf = RosterNodeLeaf {
            auth_pubkey: s.auth_pubkey.clone(),
            seed_pubkey: s.seed_pubkey.clone(),
            reward_wallet: s.reward_wallet,
            is_archive: s.is_archive,
            joined_block: 0,
            lease_until_block: params.lease_expiry_blocks,
            kernel_stack: "lean-cpp-4.36.0".to_string(),
            supported_foundations_sorted: vec![genesis.initial_foundation.clone()],
            supported_features_sorted: Vec::new(),
            leave_deferred: false,
        };
        let key = key_hash32(PREFIX_ROSTER_NODE, &nid);
        let val = leaf.encode_canonical();
        jmt.insert_raw(&key, &val);
        leaves.insert(key, val);
    }
    Ok((leaves, jmt.root()))
}

/// Parse `--network` CLI flag (`mainnet | testnet | devnet`, case-insensitive).
pub(crate) fn parse_network_flag(raw: &str) -> Result<Network, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" => Ok(Network::Testnet),
        "devnet" => Ok(Network::Devnet),
        other => Err(format!(
            "invalid --network '{other}' (expected 'mainnet', 'testnet', or 'devnet')"
        )),
    }
}

/// Fail-closed validation of RPC-reported `(network, genesis_hash)` against pinned CLI/catalog expectations.
pub(crate) fn validate_chain_pin(
    reported_network: Network,
    reported_genesis_hash: &Hash32,
    expected_network: Option<Network>,
    expected_genesis_hash: Option<&Hash32>,
) -> Result<(), String> {
    if let Some(exp_net) = expected_network
        && reported_network != exp_net
    {
        return Err(format!(
            "SECURITY VIOLATION: cross-network mismatch (expected '{}', RPC reported '{}')",
            network_to_str(exp_net),
            network_to_str(reported_network)
        ));
    }
    if let Some(exp_gh) = expected_genesis_hash
        && reported_genesis_hash != exp_gh
    {
        return Err(format!(
            "SECURITY VIOLATION: genesis_hash mismatch (expected {}, RPC reported {})",
            hex::encode(exp_gh),
            hex::encode(reported_genesis_hash)
        ));
    }
    Ok(())
}

/// Enforce strict loopback-only `--admin-rpc` target (`127.0.0.1`, `[::1]`, or `localhost` only)
/// BEFORE reading or transmitting the bearer `webui.token` (`P3C-07`, `SPEC-05 §6`).
pub(crate) fn validate_loopback_admin_url(raw_url: &str) -> Result<(), String> {
    let url = reqwest::Url::parse(raw_url)
        .map_err(|e| format!("SECURITY VIOLATION: invalid --admin-rpc URL '{raw_url}': {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "SECURITY VIOLATION: --admin-rpc scheme '{}' is forbidden (expected http or https)",
            url.scheme()
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(
            "SECURITY VIOLATION: --admin-rpc URL must not contain userinfo credentials".into(),
        );
    }
    let Some(host) = url.host_str() else {
        return Err("SECURITY VIOLATION: --admin-rpc URL missing host".into());
    };
    let is_loopback = matches!(host, "127.0.0.1" | "[::1]")
        || host.eq_ignore_ascii_case("localhost");
    if !is_loopback {
        return Err(format!(
            "SECURITY VIOLATION: refusing to send webui.token to non-loopback --admin-rpc host '{host}' (allowed: 127.0.0.1, [::1], localhost)"
        ));
    }
    Ok(())
}

/// Apply single-node Devnet bootstrap allowance on top of explicit base `ProtocolParams`
/// (preserving `genesis.devnet_overrides` such as `blocks_per_epoch` across witness selection).
pub(crate) fn effective_params_for_roster(
    network: Network,
    base_params: &ProtocolParams,
    roster_len: usize,
) -> ProtocolParams {
    let mut p = base_params.clone();
    if network == Network::Devnet && roster_len < 4 {
        p.allow_single_node_bootstrap = true;
    }
    p
}

/// Derive baseline `ProtocolParams` for `network` (allowing single-node bootstrap ONLY on Devnet when `roster_len < 4`).
pub(crate) fn params_for_network_and_roster(network: Network, roster_len: usize) -> ProtocolParams {
    let base = match network {
        Network::Mainnet | Network::Testnet => ProtocolParams::mainnet_v1(),
        Network::Devnet => ProtocolParams::devnet_v1(),
    };
    effective_params_for_roster(network, &base, roster_len)
}

/// Strictly parse `FinalityCert` JSON produced by `finality_cert_to_json`.
pub(crate) fn parse_finality_cert(val: &Value) -> Result<FinalityCert, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "FinalityCert must be a JSON object".to_string())?;
    deny_unknown_keys(obj, &["round", "precommits"]).map_err(|e| e.message)?;
    let round = parse_u32_int(req_field(obj, "round").map_err(|e| e.message)?, "round")
        .map_err(|e| e.message)?;
    let pre_arr = req_field(obj, "precommits")
        .map_err(|e| e.message)?
        .as_array()
        .ok_or_else(|| "FinalityCert.precommits must be an array".to_string())?;
    let mut precommits = Vec::with_capacity(pre_arr.len());
    for (idx, item) in pre_arr.iter().enumerate() {
        let p = item
            .as_object()
            .ok_or_else(|| format!("FinalityCert.precommits[{idx}] must be an object"))?;
        deny_unknown_keys(p, &["witness_id", "sig"]).map_err(|e| e.message)?;
        let witness_id = parse_hash32_hex(
            req_field(p, "witness_id").map_err(|e| e.message)?,
            "witness_id",
        )
        .map_err(|e| e.message)?;
        let sig = parse_auth_sig(req_field(p, "sig").map_err(|e| e.message)?, "sig")
            .map_err(|e| e.message)?;
        precommits.push((witness_id, sig));
    }
    Ok(FinalityCert { round, precommits })
}

/// Verify mandatory structural `FinalityCert` invariants (`orig_round <= round`, non-empty strictly ascending signers, valid sig shapes).
pub(crate) fn verify_finality_cert_structure(
    hdr: &BlockHeader,
    fc: &FinalityCert,
) -> Result<(), String> {
    if hdr.orig_round > fc.round {
        return Err(format!(
            "FinalityCert invalid at height {}: header orig_round {} > cert round {}",
            hdr.block_height, hdr.orig_round, fc.round
        ));
    }
    if fc.precommits.is_empty() {
        return Err(format!(
            "FinalityCert invalid at height {}: empty precommits",
            hdr.block_height
        ));
    }
    for w in fc.precommits.windows(2) {
        if w[0].0 >= w[1].0 {
            return Err(format!(
                "FinalityCert invalid at height {}: precommits not strictly ascending by witness_id",
                hdr.block_height
            ));
        }
    }
    for (nid, sig) in &fc.precommits {
        sig.validate_shape().map_err(|e| {
            format!(
                "FinalityCert invalid sig shape for witness {} at height {}: {e}",
                hex::encode(nid),
                hdr.block_height
            )
        })?;
    }
    Ok(())
}

/// Verify full cryptographic `FinalityCert` `Q(W)` witness quorum signatures against a trusted `(prev_roster, prev_seed)`.
pub(crate) fn verify_finality_cert_quorum(
    network: Network,
    chain_context_hash: &Hash32,
    hdr: &BlockHeader,
    fc: &FinalityCert,
    prev_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    prev_seed: &Hash32,
    params: &ProtocolParams,
) -> Result<(), String> {
    verify_finality_cert_structure(hdr, fc)?;
    let h = hdr.block_height;
    let witnesses = select_witnesses(prev_roster, prev_seed, h, params);
    let quorum = bft_quorum_for_roster(network, params, witnesses.len()).ok_or_else(|| {
        format!(
            "FinalityCert invalid at height {h}: insufficient witness seats ({})",
            witnesses.len()
        )
    })?;
    let hh = hdr.header_hash();
    let mut valid_signers = BTreeSet::new();
    for (nid, sig) in &fc.precommits {
        if !witnesses.contains(nid) {
            return Err(format!(
                "FinalityCert invalid at height {h}: signer {} not in witness set",
                hex::encode(nid)
            ));
        }
        let Some(leaf) = prev_roster.get(nid) else {
            return Err(format!(
                "FinalityCert invalid at height {h}: signer {} missing from roster",
                hex::encode(nid)
            ));
        };
        let vote = Vote {
            block_height: h,
            round: fc.round,
            header_hash_opt: Some(hh),
            witness_id: *nid,
            sig: sig.clone(),
        };
        let digest = vote.precommit_digest(network, chain_context_hash);
        verify_auth_sig(&leaf.auth_pubkey, &digest, sig, &params.enabled_sig_algs).map_err(
            |e| {
                format!(
                    "FinalityCert invalid precommit signature from {} at height {h}: {e}",
                    hex::encode(nid)
                )
            },
        )?;
        if !valid_signers.insert(*nid) {
            return Err(format!(
                "FinalityCert duplicate witness {} at height {h}",
                hex::encode(nid)
            ));
        }
    }
    if valid_signers.len() < quorum {
        return Err(format!(
            "FinalityCert quorum failure at height {h}: got {} valid precommits, need >= {quorum}",
            valid_signers.len()
        ));
    }
    Ok(())
}

/// Extract active `0x01 || node_id` `RosterNodeLeaf` entries from raw Tree 0 leaves.
pub(crate) fn parse_roster_map_from_leaves(
    leaves: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<BTreeMap<NodeId, RosterNodeLeaf>, String> {
    let mut roster = BTreeMap::new();
    for (k, v) in leaves {
        if k.len() == 33 && k[0] == PREFIX_ROSTER_NODE {
            let mut nid = [0u8; 32];
            nid.copy_from_slice(&k[1..33]);
            let cv = decode_strict_cbor(v)
                .map_err(|e| format!("invalid CBOR in Tree 0 roster leaf: {e}"))?;
            let leaf = RosterNodeLeaf::from_cbor(&cv)
                .map_err(|e| format!("invalid RosterNodeLeaf CBOR: {e}"))?;
            roster.insert(nid, leaf);
        }
    }
    Ok(roster)
}

/// Strictly parse `TxExecutionRecord` JSON produced by `tx_execution_record_to_json`.
pub(crate) fn parse_tx_execution_record(val: &Value) -> Result<TxExecutionRecord, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "TxExecutionRecord must be a JSON object".to_string())?;
    let tx_header = parse_tx_header(req_field(obj, "tx_header").map_err(|e| e.message)?, false)
        .map_err(|e| e.message)?;
    if let Some(cid_val) = obj.get("tx_cid") {
        let claimed_cid = parse_hash32_hex(cid_val, "tx_cid").map_err(|e| e.message)?;
        let derived_cid = tx_header.tx_cid();
        if claimed_cid != derived_cid {
            return Err(format!(
                "TxExecutionRecord tx_cid mismatch: claimed {} != derived {}",
                hex::encode(claimed_cid),
                hex::encode(derived_cid)
            ));
        }
    }

    let cert_obj = req_field(obj, "outcome_cert")
        .map_err(|e| e.message)?
        .as_object()
        .ok_or_else(|| "outcome_cert must be a JSON object".to_string())?;
    deny_unknown_keys(cert_obj, &["attempt", "outcome", "attestations"]).map_err(|e| e.message)?;
    let attempt = parse_u8_int(
        req_field(cert_obj, "attempt").map_err(|e| e.message)?,
        "attempt",
    )
    .map_err(|e| e.message)?;

    let out_obj = req_field(cert_obj, "outcome")
        .map_err(|e| e.message)?
        .as_object()
        .ok_or_else(|| "outcome must be a JSON object".to_string())?;
    deny_unknown_keys(
        out_obj,
        &[
            "tx_cid",
            "block_ref",
            "verdict_kind",
            "reject_kind",
            "verdict_hash",
            "stub_cid",
            "goal_match",
            "matched_decl",
            "used_dep_cids",
            "transitive_axioms",
            "exported_decls",
        ],
    )
    .map_err(|e| e.message)?;

    let stub_cid = match req_field(out_obj, "stub_cid").map_err(|e| e.message)? {
        Value::Null => None,
        v => Some(parse_hash32_hex(v, "stub_cid").map_err(|e| e.message)?),
    };
    let matched_decl = match req_field(out_obj, "matched_decl").map_err(|e| e.message)? {
        Value::Null => None,
        v => Some(
            v.as_str()
                .ok_or_else(|| "matched_decl must be string|null".to_string())?
                .to_string(),
        ),
    };
    let used_dep_cids = req_field(out_obj, "used_dep_cids")
        .map_err(|e| e.message)?
        .as_array()
        .ok_or_else(|| "used_dep_cids must be an array".to_string())?
        .iter()
        .map(|v| parse_hash32_hex(v, "used_dep_cids").map_err(|e| e.message))
        .collect::<Result<Vec<_>, _>>()?;
    let transitive_axioms = req_field(out_obj, "transitive_axioms")
        .map_err(|e| e.message)?
        .as_array()
        .ok_or_else(|| "transitive_axioms must be an array".to_string())?
        .iter()
        .map(|v| {
            v.as_str()
                .map(ToString::to_string)
                .ok_or_else(|| "transitive_axioms entries must be strings".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let exported_decls_arr = req_field(out_obj, "exported_decls")
        .map_err(|e| e.message)?
        .as_array()
        .ok_or_else(|| "exported_decls must be an array".to_string())?;
    let mut exported_decls = Vec::with_capacity(exported_decls_arr.len());
    for d in exported_decls_arr {
        let dobj = d
            .as_object()
            .ok_or_else(|| "exported_decls entry must be an object".to_string())?;
        deny_unknown_keys(dobj, &["name", "kind", "type_hash"]).map_err(|e| e.message)?;
        exported_decls.push(ExportedDecl {
            name: req_str(dobj, "name").map_err(|e| e.message)?.to_string(),
            kind: parse_u8_int(req_field(dobj, "kind").map_err(|e| e.message)?, "kind")
                .map_err(|e| e.message)?,
            type_hash: parse_hash32_hex(
                req_field(dobj, "type_hash").map_err(|e| e.message)?,
                "type_hash",
            )
            .map_err(|e| e.message)?,
        });
    }

    let outcome = CommitteeOutcome {
        tx_cid: parse_hash32_hex(
            req_field(out_obj, "tx_cid").map_err(|e| e.message)?,
            "tx_cid",
        )
        .map_err(|e| e.message)?,
        block_ref: parse_u64_dec_str(
            req_field(out_obj, "block_ref").map_err(|e| e.message)?,
            "block_ref",
        )
        .map_err(|e| e.message)?,
        verdict_kind: parse_u8_int(
            req_field(out_obj, "verdict_kind").map_err(|e| e.message)?,
            "verdict_kind",
        )
        .map_err(|e| e.message)?,
        reject_kind: parse_u8_int(
            req_field(out_obj, "reject_kind").map_err(|e| e.message)?,
            "reject_kind",
        )
        .map_err(|e| e.message)?,
        verdict_hash: parse_hash32_hex(
            req_field(out_obj, "verdict_hash").map_err(|e| e.message)?,
            "verdict_hash",
        )
        .map_err(|e| e.message)?,
        stub_cid,
        goal_match: parse_u8_int(
            req_field(out_obj, "goal_match").map_err(|e| e.message)?,
            "goal_match",
        )
        .map_err(|e| e.message)?,
        matched_decl,
        used_dep_cids,
        transitive_axioms,
        exported_decls,
    };

    let att_arr = req_field(cert_obj, "attestations")
        .map_err(|e| e.message)?
        .as_array()
        .ok_or_else(|| "attestations must be an array".to_string())?;
    let mut attestations = Vec::with_capacity(att_arr.len());
    for a in att_arr {
        let aobj = a
            .as_object()
            .ok_or_else(|| "attestation entry must be an object".to_string())?;
        deny_unknown_keys(aobj, &["checker_node_id", "nonce", "heartbeats_raw", "sig"])
            .map_err(|e| e.message)?;
        attestations.push(CommitteeAttestation {
            checker_node_id: parse_hash32_hex(
                req_field(aobj, "checker_node_id").map_err(|e| e.message)?,
                "checker_node_id",
            )
            .map_err(|e| e.message)?,
            nonce: parse_hash32_hex(req_field(aobj, "nonce").map_err(|e| e.message)?, "nonce")
                .map_err(|e| e.message)?,
            heartbeats_raw: parse_u64_dec_str(
                req_field(aobj, "heartbeats_raw").map_err(|e| e.message)?,
                "heartbeats_raw",
            )
            .map_err(|e| e.message)?,
            sig: parse_auth_sig(req_field(aobj, "sig").map_err(|e| e.message)?, "sig")
                .map_err(|e| e.message)?,
        });
    }

    Ok(TxExecutionRecord {
        tx_header,
        outcome_cert: CommitteeOutcomeCert {
            attempt,
            outcome,
            attestations,
        },
        stub_lean_zstd: None,
        goal_statements_zstd: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519, sha256};

    #[test]
    fn loopback_admin_url_guard_allows_only_loopback_and_rejects_remote_or_userinfo() {
        assert!(validate_loopback_admin_url("http://127.0.0.1:8546").is_ok());
        assert!(validate_loopback_admin_url("https://127.0.0.1:8546").is_ok());
        assert!(validate_loopback_admin_url("http://[::1]:8546").is_ok());
        assert!(validate_loopback_admin_url("http://localhost:8546").is_ok());
        assert!(validate_loopback_admin_url("http://LOCALHOST:8546/").is_ok());

        for bad in [
            "http://0.0.0.0:8546",
            "http://192.168.1.10:8546",
            "http://10.0.0.1:8546",
            "https://evil.example:8546",
            "http://127.0.0.1.evil.example:8546",
            "http://localhost.evil.example:8546",
            "http://127.0.0.1@evil.example:8546",
            "http://user:pass@127.0.0.1:8546",
            "http://[::]:8546",
            "ftp://127.0.0.1:8546",
            "not-a-url",
        ] {
            assert!(
                validate_loopback_admin_url(bad).is_err(),
                "admin loopback guard MUST reject '{bad}'"
            );
        }
    }

    #[test]
    fn chain_pin_rejects_cross_network_and_genesis_mismatch() {
        let gh_a = sha256(b"gen-a");
        let gh_b = sha256(b"gen-b");
        assert!(validate_chain_pin(Network::Devnet, &gh_a, Some(Network::Devnet), Some(&gh_a)).is_ok());
        assert!(validate_chain_pin(Network::Mainnet, &gh_a, Some(Network::Devnet), None).is_err());
        assert!(validate_chain_pin(Network::Devnet, &gh_b, None, Some(&gh_a)).is_err());
        assert!(validate_chain_pin(Network::Devnet, &gh_a, None, None).is_ok());
    }

    #[test]
    fn finality_cert_quorum_accepts_valid_and_rejects_forged_or_short_quorum() {
        let mut roster = BTreeMap::new();
        let mut kps = Vec::new();
        for i in 0..4u8 {
            let mut seed = [0u8; 32];
            seed[0] = i + 1;
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed).unwrap();
            let bls = BlsSecretKey::keygen_ietf(&seed, b"fc-test").unwrap();
            let nid = kp.node_id();
            roster.insert(
                nid,
                RosterNodeLeaf {
                    auth_pubkey: kp.public_key(),
                    seed_pubkey: bls.public_key(),
                    reward_wallet: sha256(&[i]),
                    is_archive: true,
                    joined_block: 0,
                    lease_until_block: 100,
                    kernel_stack: "lean-cpp-4.36.0".into(),
                    supported_foundations_sorted: vec!["mathlib-v4.36.0".into()],
                    supported_features_sorted: vec![],
                    leave_deferred: false,
                },
            );
            kps.push((nid, kp, bls));
        }
        let gh = sha256(b"gen-fc");
        let prev_seed = sha256(b"seed-0");
        let hdr = BlockHeader {
            genesis_hash: gh,
            block_height: 1,
            prev_block_hash: sha256(b"gsh"),
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_060,
            body_hash: sha256(b"body"),
            proposer_bls_reveal: kps[0].2.sign_pop(&prev_seed),
            roster_merkle_root: sha256(b"r"),
            stubs_merkle_root: sha256(b"s"),
            goals_state_merkle_root: sha256(b"g"),
            gas_state_merkle_root: sha256(b"gas"),
            next_block_seed: sha256(b"seed-1"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let hh = hdr.header_hash();
        let params = ProtocolParams::devnet_v1();

        // Build 3-of-4 valid precommits (`Q(4) = 3`)
        let mut precommits = Vec::new();
        for (nid, kp, _) in kps.iter().take(3) {
            let vote = Vote {
                block_height: 1,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: *nid,
                sig: AuthSig {
                    alg_id: SIG_ALG_ED25519,
                    sig_bytes: vec![0u8; 64],
                },
            };
            let dig = vote.precommit_digest(Network::Devnet, &gh);
            precommits.push((*nid, kp.sign_deterministic(&dig).unwrap()));
        }
        precommits.sort_by_key(|(nid, _)| *nid);
        let fc_ok = FinalityCert {
            round: 0,
            precommits: precommits.clone(),
        };
        assert!(verify_finality_cert_quorum(
            Network::Devnet,
            &gh,
            &hdr,
            &fc_ok,
            &roster,
            &prev_seed,
            &params
        )
        .is_ok());

        // Short quorum (2 of 4 < 3) MUST fail!
        let fc_short = FinalityCert {
            round: 0,
            precommits: precommits[..2].to_vec(),
        };
        assert!(verify_finality_cert_quorum(
            Network::Devnet,
            &gh,
            &hdr,
            &fc_short,
            &roster,
            &prev_seed,
            &params
        )
        .is_err());

        // Tampered signature MUST fail!
        let mut bad_pre = precommits;
        bad_pre[0].1.sig_bytes[0] ^= 0xFF;
        let fc_bad = FinalityCert {
            round: 0,
            precommits: bad_pre,
        };
        assert!(verify_finality_cert_quorum(
            Network::Devnet,
            &gh,
            &hdr,
            &fc_bad,
            &roster,
            &prev_seed,
            &params
        )
        .is_err());
    }

    #[test]
    fn trusted_checkpoint_parser_and_genesis_roster_derivation_match_protocol() {
        let digest = sha256(b"checkpoint-manifest");
        let spec = format!("42:{}", hex::encode(digest));
        assert_eq!(parse_trusted_checkpoint(&spec).unwrap(), (42, digest));
        assert!(parse_trusted_checkpoint(&format!("0:{}", hex::encode(digest))).is_err());
        assert!(parse_trusted_checkpoint("no-colon").is_err());
        assert!(parse_trusted_checkpoint("42:not-hex").is_err());

        let mut seeds = Vec::new();
        for i in 0..4u8 {
            let mut s = [0u8; 32];
            s[0] = i + 5;
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
            let bls = BlsSecretKey::keygen_ietf(&s, b"gen-roster").unwrap();
            seeds.push(GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: sha256(&[i + 100]),
                is_archive: true,
            });
        }
        seeds.sort_by_key(GenesisSeed::node_id);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: sha256(b"g-seed"),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"mathlib"),
            genesis_seeds: seeds,
            genesis_goals_merkle_root: lemmarium_protocol::merkle::merkle_root(&[]),
            devnet_overrides: None,
        };
        let params = ProtocolParams::devnet_v1();
        let (leaves, root) = build_genesis_roster_leaves_and_root(&genesis, &params).unwrap();
        let (mem0, roots0) =
            lemmarium_protocol::state_leaves::MemStateStore::from_genesis(&genesis, &[], &params)
                .unwrap();
        assert_eq!(root, roots0.roster_merkle_root_0);
        assert_eq!(leaves, mem0.trees()[0]);
    }
}
