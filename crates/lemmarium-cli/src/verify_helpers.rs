//! Shared zero-trust verification & security guard helpers for `lemmarium-cli` (`P3C-01`, `P3C-07`).

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{Hash32, NodeId, verify_auth_sig};
use lemmarium_node::rpc::codec::{network_to_str, parse_auth_sig, parse_tx_header};
use lemmarium_node::rpc::strict_json::{
    deny_unknown_keys, parse_hash32_hex, parse_u8_int, parse_u32_int, parse_u64_dec_str,
    req_field, req_str,
};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::{bft_quorum_for_roster, select_witnesses};
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::state_leaves::{PREFIX_ROSTER_NODE, RosterNodeLeaf};
use lemmarium_protocol::types::{
    BlockHeader, CommitteeAttestation, CommitteeOutcome, CommitteeOutcomeCert, ExportedDecl,
    FinalityCert, Network, TxExecutionRecord, Vote,
};
use serde_json::Value;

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

/// Derive baseline `ProtocolParams` for `network` (allowing single-node bootstrap ONLY on Devnet when `roster_len < 4`).
pub(crate) fn params_for_network_and_roster(network: Network, roster_len: usize) -> ProtocolParams {
    let mut p = match network {
        Network::Mainnet | Network::Testnet => ProtocolParams::mainnet_v1(),
        Network::Devnet => ProtocolParams::devnet_v1(),
    };
    if network == Network::Devnet && roster_len < 4 {
        p.allow_single_node_bootstrap = true;
    }
    p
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
}
