//! 100% byte-for-byte conformance test against `lemmarium-specs/spec-vectors/golden_vectors.json`
//! locked to `spec-v1.0.0-rc17` (`LOCKED_GOLDEN_VECTORS_SHA256`).

use std::collections::BTreeMap;
use std::path::Path;

use lemmarium_crypto::{
    AuthPubKey, AuthSig, Hash32, SeedPubKey, SeedReveal, derive_node_id, derive_wallet_id, sha256,
};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::consensus::{
    VrfCandidate, blind_tally_epoch_end, consume_window64, double_sign_header_lt,
    reconcile_phase6_bond, select_archive_reward_recipients, select_vrf_top_k_str,
};
use lemmarium_protocol::economics::{
    bucket_mature_block, calc_channel_a_capacity, calc_channel_b_effective_load,
    calc_commit_grace_ms, calc_decompose_sincerity, calc_dismissed_challenge_split,
    calc_ema_epoch_end, calc_min_goal_escrow, calc_next_base_rate, calc_next_transfer_mult_bps,
    calc_reject6_split, calc_required_challenge_bond, calc_required_commit_deposit,
    calc_storage_rate_per_kib, calc_transfer_fee_lemma, calc_wall_clock_timeout_sec,
    can_disburse_goal, distribute_divmod, lip_adjust_bond_cap, multi_lip_net_cap,
    route_node_reward,
};
use lemmarium_protocol::fec::{MAX_BLOCK_BODY_BYTES, s2d_fec_params, s2d_rs_decode, s2d_rs_encode};
use lemmarium_protocol::lean_canon::{canonicalize_lean_source, verify_canonical_source};
use lemmarium_protocol::merkle::{
    SmtProof, empty_tree_root, jmt_leaf_hash, jmt_prove, jmt_root, jmt_verify_inclusion,
    jmt_verify_non_existence, merkle_leaf, merkle_root,
};
use lemmarium_protocol::params::{
    GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams,
    compute_genesis_state_roots_unchecked_keys,
};
use lemmarium_protocol::settlement::{
    CompNode, calc_claim_id, calc_close_direct_event_id, calc_close_route_event_id, calc_plan_id,
    calc_route_id, cross_route_d09, cross_route_mode2, init_unlock_block, sort_goals_bottom_up,
    winning_layer_split,
};
use lemmarium_protocol::types::{
    BlockBody, BlockFinalizedAnnounce, BlockHeader, BlockShardPush, BlockShardSync,
    DoubleSignReport, ExportedDecl, FinalityCert, Network, NodeControl, NodeRegisterSpec,
    PeerHello, PrevoteQc, ReviewCert, ReviewRuling, TOTAL_PROTOCOL_TAGS, TOTAL_SIGNATURE_DOMAINS,
    TxHeader, TxPayloadHead, Vote, WantProposal, calc_case_id, calc_exported_decls_hash,
    empty_stub_iface_v3_cbor, gossip_blk_topic_id, gossip_tx_topic_id,
};
use lemmarium_protocol::{
    LEMMA_PER_QED, LOCKED_GOLDEN_VECTORS_SHA256, LOCKED_SPEC_TAG, LOCKED_SPEC_VERSION,
};
use serde_json::Value;

fn load_golden() -> (Vec<u8>, Value) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../lemmarium-specs/spec-vectors/golden_vectors.json");
    let raw = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
    let json: Value = serde_json::from_slice(&raw).expect("valid golden_vectors.json");
    (raw, json)
}

fn b32(val: u8) -> Hash32 {
    let mut out = [0u8; 32];
    out[31] = val;
    out
}

fn mldsa_pk_bytes(seed: usize) -> Vec<u8> {
    (0..1312).map(|i| ((seed + i) % 256) as u8).collect()
}

fn mldsa_sig() -> AuthSig {
    AuthSig {
        alg_id: 2,
        sig_bytes: vec![0xD4u8; 2420],
    }
}

fn ed_sig() -> AuthSig {
    AuthSig {
        alg_id: 1,
        sig_bytes: vec![0u8; 64],
    }
}

fn hex32(v: &Value) -> Hash32 {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn golden_01_lock_sha256_and_cbor_vectors() {
    let (raw, g) = load_golden();
    assert_eq!(g["spec_version"], LOCKED_SPEC_VERSION);
    assert_eq!(LOCKED_SPEC_TAG, format!("spec-{LOCKED_SPEC_VERSION}"));
    assert_eq!(hex::encode(sha256(&raw)), LOCKED_GOLDEN_VECTORS_SHA256);
    assert_eq!(TOTAL_PROTOCOL_TAGS, g["rc9_consensus_slimming_vectors"]["protocol_tags_total"].as_u64().unwrap() as usize);
    assert_eq!(TOTAL_SIGNATURE_DOMAINS, g["rc9_consensus_slimming_vectors"]["signature_domains_total"].as_u64().unwrap() as usize);

    let cv = &g["cbor_vectors"];
    let map_sorted = CborValue::Map(vec![
        (CborValue::text("bb"), CborValue::uint(1)),
        (CborValue::text("a"), CborValue::uint(2)),
        (CborValue::text("aa"), CborValue::uint(3)),
        (CborValue::text("b"), CborValue::uint(4)),
    ]);
    assert_eq!(hex::encode(encode_cbor(&map_sorted)), cv["rfc8949_map_key_order"]["hex"]);

    let bm_leaf = CborValue::Array(vec![CborValue::uint(0), CborValue::uint(0), CborValue::uint(2), CborValue::Null]);
    assert_eq!(hex::encode(encode_cbor(&bm_leaf)), cv["wallet_leaf_0x31_u64_bitmap"]["hex"]);

    let bm64 = CborValue::Array(vec![CborValue::uint(0), CborValue::uint(0), CborValue::uint(1u64 << 63), CborValue::Null]);
    assert_eq!(hex::encode(encode_cbor(&bm64)), cv["wallet_leaf_0x31_u64_slot64"]["hex"]);

    let enum23 = CborValue::Array(vec![CborValue::uint(23), CborValue::Null]);
    let enum24 = CborValue::Array(vec![CborValue::uint(24), CborValue::Null]);
    assert_eq!(hex::encode(encode_cbor(&enum23)), cv["enum_23_1byte"]["hex"]);
    assert_eq!(hex::encode(encode_cbor(&enum24)), cv["enum_24_2byte"]["hex"]);

    let f0 = TxPayloadHead::DevnetAirdrop { recipient: [0u8; 32] }.encode_canonical();
    assert_eq!(f0.len(), cv["enum_0xf0_devnet_airdrop"]["total_bytes"].as_u64().unwrap() as usize);
    assert_eq!(hex::encode(&f0[..6]), cv["enum_0xf0_devnet_airdrop"]["hex_prefix"]);

    // All 5 TxHeader 0x10 vectors (first-spend ML-DSA-44, cached None/Some/Max, Ed25519 compat)
    let w10_pk = AuthPubKey::new(2, mldsa_pk_bytes(10)).unwrap();
    let w10_id = w10_pk.derive_wallet_id();
    let w11_id = derive_wallet_id(2, &mldsa_pk_bytes(11));

    let mk_tx = |sender, pk_opt, seq, blk, amt, fee, memo, sig| TxHeader {
        version: 1,
        network: Network::Mainnet,
        chain_context_hash: [0u8; 32],
        sender,
        sender_pubkey_opt: pk_opt,
        seq_num: seq,
        block_ref: blk,
        payload_head: TxPayloadHead::QedTransfer {
            to_wallet: w11_id,
            amount_lemma: amt,
            max_fee_lemma: fee,
            memo_opt: memo,
        },
        sig,
    };

    let t1 = mk_tx(w10_id, Some(w10_pk.clone()), 1, 1, 10 * LEMMA_PER_QED, 2_000_000, None, mldsa_sig()).encode_canonical();
    let t2 = mk_tx(w10_id, None, 2, 1, 10 * LEMMA_PER_QED, 2_000_000, None, mldsa_sig()).encode_canonical();
    let t3 = mk_tx(w10_id, None, 2, 1, 10 * LEMMA_PER_QED, 2_000_000, Some(123_456_789), mldsa_sig()).encode_canonical();
    let t4 = mk_tx(w10_id, None, u64::MAX, u64::MAX, u64::MAX, u64::MAX, Some(u64::MAX), mldsa_sig()).encode_canonical();
    let t5 = mk_tx(derive_wallet_id(1, &b32(10)), None, 1, 1, 10 * LEMMA_PER_QED, 2_000_000, None, ed_sig()).encode_canonical();

    for (raw_tx, key) in [
        (&t1, "tx_0x10_first_spend_mldsa44"),
        (&t2, "tx_0x10_transfer_memo_none"),
        (&t3, "tx_0x10_transfer_memo_some_123456789"),
        (&t4, "tx_0x10_transfer_memo_max_u64"),
        (&t5, "tx_0x10_transfer_ed25519_compat"),
    ] {
        assert_eq!(raw_tx.len(), cv[key]["total_bytes"].as_u64().unwrap() as usize, "{key}");
        assert_eq!(hex::encode(sha256(raw_tx)), cv[key]["sha256"], "{key}");
        let round = TxHeader::decode_canonical(raw_tx).unwrap();
        assert_eq!(round.encode_canonical(), *raw_tx);
    }

    // Invalid CBOR reject vectors
    for row in g["invalid_cbor_reject_vectors"].as_array().unwrap() {
        let bad = hex::decode(row["hex"].as_str().unwrap()).unwrap();
        assert!(decode_strict_cbor(&bad).is_err(), "failed rejecting {}", row["name"]);
    }
}

#[test]
fn golden_02_merkle_jmt_and_genesis_state0() {
    let (_, g) = load_golden();
    let mv = &g["d12_merkle_vectors"];
    assert_eq!(hex::encode(empty_tree_root()), mv["empty_tree_root_sha256"]);

    let k = |b: u8| {
        let mut out = vec![0x31u8; 33];
        out[1..].fill(b);
        out
    };
    let e0 = (k(1), encode_cbor(&CborValue::Array(vec![CborValue::uint(100 * LEMMA_PER_QED), CborValue::uint(0), CborValue::uint(2), CborValue::Null])));
    let e1 = (k(2), encode_cbor(&CborValue::Array(vec![CborValue::uint(50 * LEMMA_PER_QED), CborValue::uint(1), CborValue::uint(0), CborValue::Null])));
    let e2 = (k(3), encode_cbor(&CborValue::Array(vec![CborValue::uint(LEMMA_PER_QED), CborValue::uint(0), CborValue::uint(0), CborValue::Null])));
    let e3 = (k(8), encode_cbor(&CborValue::Array(vec![CborValue::uint(8 * LEMMA_PER_QED), CborValue::uint(0), CborValue::uint(0), CborValue::Null])));

    assert_eq!(hex::encode(merkle_leaf(&e0.0, &e0.1)), mv["leaf0_sha256"]);
    assert_eq!(
        hex::encode(merkle_root(&[(&e0.0, &e0.1), (&e1.0, &e1.1), (&e2.0, &e2.1)])),
        mv["odd_3leaf_root_sha256"]
    );

    // 256-bit Binary SMT / JMT vectors
    let jv = &g["jmt_state_tree_vectors"];
    assert_eq!(hex::encode(jmt_root(&[]).unwrap()), jv["empty_tree_root_sha256"]);
    assert_eq!(hex::encode(jmt_root(&[(&e0.0, &e0.1)]).unwrap()), jv["jmt_1leaf_root_sha256"]);
    assert_eq!(
        hex::encode(jmt_root(&[(&e0.0, &e0.1), (&e1.0, &e1.1), (&e2.0, &e2.1)]).unwrap()),
        jv["jmt_3leaf_root_sha256"]
    );
    let entries4 = [(&e0.0[..], &e0.1[..]), (&e1.0[..], &e1.1[..]), (&e2.0[..], &e2.1[..]), (&e3.0[..], &e3.1[..])];
    let root4 = jmt_root(&entries4).unwrap();
    assert_eq!(hex::encode(root4), jv["jmt_4leaf_deep_root_sha256"]);

    let p0 = jmt_prove(&entries4, &e0.0).unwrap();
    let p_deep = jmt_prove(&entries4, &e2.0).unwrap();
    assert_eq!(p0.siblings_top_down.len(), jv["inclusion_leaf0_depth"].as_u64().unwrap() as usize);
    assert_eq!(hex::encode(p0.encode_canonical()), jv["inclusion_leaf0_proof_cbor_hex"]);
    assert_eq!(p_deep.siblings_top_down.len(), jv["inclusion_deep_leaf2_depth"].as_u64().unwrap() as usize);
    assert!(jmt_verify_inclusion(&root4, &e0.0, &e0.1, &p0));
    assert!(jmt_verify_inclusion(&root4, &e2.0, &e2.1, &p_deep));
    assert_eq!(SmtProof::decode_canonical(&p0.encode_canonical()).unwrap(), p0);

    let c1_key = hex::decode(jv["non_existence_case1_empty_slot_key_hex"].as_str().unwrap()).unwrap();
    let c2_key = hex::decode(jv["non_existence_case2_compressed_leaf_key_hex"].as_str().unwrap()).unwrap();
    let c1_proof = jmt_prove(&entries4, &c1_key).unwrap();
    let c2_proof = jmt_prove(&entries4, &c2_key).unwrap();
    assert_eq!(hex::encode(c1_proof.encode_canonical()), jv["non_existence_case1_proof_cbor_hex"]);
    assert_eq!(hex::encode(c2_proof.encode_canonical()), jv["non_existence_case2_proof_cbor_hex"]);
    assert!(jmt_verify_non_existence(&root4, &c1_key, &c1_proof));
    assert!(jmt_verify_non_existence(&root4, &c2_key, &c2_proof));

    // Genesis State[0] exact 4 JMT roots & genesis_state_hash
    let c02 = &g["c02_genesis_state0_vector"];
    let mut seeds: Vec<GenesisSeed> = (1..=4usize)
        .map(|i| GenesisSeed {
            auth_pubkey: AuthPubKey::new(2, mldsa_pk_bytes(i)).unwrap(),
            seed_pubkey: SeedPubKey::new(1, vec![(0xB0 + i) as u8; 48]).unwrap(),
            reward_wallet: derive_wallet_id(2, &mldsa_pk_bytes(10 + i)),
            is_archive: true,
        })
        .collect();
    seeds.sort_by_key(GenesisSeed::node_id);

    let g0_entry = GenesisGoalEntry {
        goal_id: "goal-0000".into(),
        title: "Bootstrap Trivial Goal".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 10 * LEMMA_PER_QED,
        statement_raw_bytes: b"def GoalStatement : Prop := True\n".to_vec(),
    };
    let g0_enc = g0_entry.encode_canonical();
    let g0_root = merkle_root(&[(b"goal-0000".as_slice(), g0_enc.as_slice())]);

    let genesis = GenesisConfig {
        version: 1,
        network: Network::Mainnet,
        genesis_seed: [0x42u8; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x77u8; 32],
        genesis_seeds: seeds,
        genesis_goals_merkle_root: g0_root,
        devnet_overrides: None,
    };
    let state0 =
        compute_genesis_state_roots_unchecked_keys(&genesis, &[g0_entry], &ProtocolParams::mainnet_v1())
            .unwrap();
    assert_eq!(hex::encode(state0.genesis_hash), c02["genesis_hash"]);
    assert_eq!(hex::encode(state0.genesis_goals_merkle_root), c02["genesis_goals_merkle_root"]);
    assert_eq!(hex::encode(state0.roster_merkle_root_0), c02["roster_merkle_root_0"]);
    assert_eq!(hex::encode(state0.stubs_merkle_root_0), c02["stubs_merkle_root_0"]);
    assert_eq!(hex::encode(state0.goals_merkle_root_0), c02["goals_merkle_root_0"]);
    assert_eq!(hex::encode(state0.gas_merkle_root_0), c02["gas_merkle_root_0"]);
    assert_eq!(hex::encode(state0.genesis_state_hash), c02["genesis_state_hash"]);
}

#[test]
fn golden_03_scheme_a2_0x11_peer_hello_and_vrf() {
    let (_, g) = load_golden();
    let a2 = &g["a2_bond_seats_and_0x11_vectors"];
    let genesis_hash = hex32(&g["c02_genesis_state0_vector"]["genesis_hash"]);

    let node5_pk = AuthPubKey::new(2, mldsa_pk_bytes(5)).unwrap();
    let node5_id = node5_pk.derive_node_id();
    let w11_id = derive_wallet_id(2, &mldsa_pk_bytes(11));
    let seed_pk_5 = SeedPubKey::new(1, vec![0xB5u8; 48]).unwrap();
    let seed_pop_5 = SeedReveal::new(1, vec![0xC5u8; 96]).unwrap();

    let reg_spec = NodeRegisterSpec {
        auth_pubkey: node5_pk.clone(),
        seed_pubkey: seed_pk_5.clone(),
        seed_pop_sig: seed_pop_5,
        reward_wallet: w11_id,
        is_archive: true,
        kernel_stack: "lean-cpp-4.36.0".into(),
        supported_foundations_sorted: vec!["mathlib-v4.36.0".into()],
        supported_features_sorted: vec![],
        node_sig: mldsa_sig(),
    };
    let tx_reg = TxHeader {
        version: 1,
        network: Network::Mainnet,
        chain_context_hash: genesis_hash,
        sender: w11_id,
        sender_pubkey_opt: None,
        seq_num: 1,
        block_ref: 1,
        payload_head: TxPayloadHead::NodeBond {
            node_id: node5_id,
            amount_lemma: 25 * LEMMA_PER_QED,
            max_fee_lemma: 2_000_000,
            register_opt: Some(reg_spec.clone()),
        },
        sig: mldsa_sig(),
    }
    .encode_canonical();
    assert_eq!(tx_reg.len(), a2["tx_0x11_node_bond_register_bytes"].as_u64().unwrap() as usize);
    assert_eq!(hex::encode(sha256(&tx_reg)), a2["tx_0x11_node_bond_register_sha256"]);

    // Derive seed_node_ids[0]
    let mut seed_ids: Vec<Hash32> = (1..=4usize).map(|i| derive_node_id(2, &mldsa_pk_bytes(i))).collect();
    seed_ids.sort();
    let tx_topup = TxHeader {
        version: 1,
        network: Network::Mainnet,
        chain_context_hash: genesis_hash,
        sender: w11_id,
        sender_pubkey_opt: None,
        seq_num: 2,
        block_ref: 1,
        payload_head: TxPayloadHead::NodeBond {
            node_id: seed_ids[0],
            amount_lemma: 25 * LEMMA_PER_QED,
            max_fee_lemma: 2_000_000,
            register_opt: None,
        },
        sig: mldsa_sig(),
    }
    .encode_canonical();
    assert_eq!(tx_topup.len(), a2["tx_0x11_node_bond_topup_bytes"].as_u64().unwrap() as usize);
    assert_eq!(hex::encode(sha256(&tx_topup)), a2["tx_0x11_node_bond_topup_sha256"]);

    let reg_dig = lemmarium_protocol::types::sign_digest(
        lemmarium_protocol::types::DOMAIN_NODE_REG_V1,
        Network::Mainnet,
        &genesis_hash,
        reg_spec.node_reg_unsigned_body(&w11_id, &node5_id),
    );
    assert_eq!(hex::encode(reg_dig), a2["lmr_node_reg_v1_digest"]);

    let pop_dig = lemmarium_protocol::types::sign_digest(
        lemmarium_protocol::types::DOMAIN_BLS_POP_V1,
        Network::Mainnet,
        &genesis_hash,
        reg_spec.bls_pop_unsigned_body(&node5_id),
    );
    assert_eq!(hex::encode(pop_dig), a2["lmr_bls_pop_v1_digest"]);

    let hello = PeerHello {
        protocol_version: 1,
        network: Network::Mainnet,
        genesis_hash,
        latest_block: 100,
        latest_block_hash: b32(0xAA),
        is_archive: true,
        observed_peer_addr: Some("203.0.113.10:4433".into()),
        node_id: node5_id,
        iroh_endpoint_id: b32(0x40),
        auth_pubkey_opt: Some(node5_pk),
        handshake_nonce: b32(0x99),
        handshake_sig: mldsa_sig(),
    };
    assert_eq!(hex::encode(hello.sign_digest()), a2["lmr_peer_hello_v1_digest"]);
    assert_eq!(1 + hello.encode_canonical().len(), a2["peer_hello_0x40_mldsa44_frame_bytes"].as_u64().unwrap() as usize);

    // VRF top-4 exact order
    let vrf_pool = vec![
        VrfCandidate { id: "N1".to_string(), tier_priority: 0, sub_tier: 0 },
        VrfCandidate { id: "N2".to_string(), tier_priority: 0, sub_tier: 0 },
        VrfCandidate { id: "N3".to_string(), tier_priority: 0, sub_tier: 0 },
        VrfCandidate { id: "N4".to_string(), tier_priority: 1, sub_tier: 10 },
        VrfCandidate { id: "N5".to_string(), tier_priority: 1, sub_tier: 20 },
    ];
    let got = select_vrf_top_k_str(
        &vrf_pool,
        "LMR_SEL_WITNESS_V1",
        CborValue::Array(vec![CborValue::uint(100), CborValue::hash32(&[0u8; 32])]),
        4,
    );
    let exp: Vec<String> = a2["vrf_top_4_expected_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(got, exp);

    // Phase 6c guard
    let (r_def, d_def) = reconcile_phase6_bond(&["N1", "N2", "N3", "N4"], &["N1"], &[], 4);
    assert_eq!(r_def, vec!["N1", "N2", "N3", "N4"]);
    assert_eq!(d_def, vec!["N1"]);
    let (r_sw, d_sw) = reconcile_phase6_bond(&["N1", "N2", "N3", "N4"], &["N1", "N2"], &["N5"], 4);
    assert_eq!(r_sw, vec!["N2", "N3", "N4", "N5"]);
    assert_eq!(d_sw, vec!["N2"]);
}

#[test]
fn golden_04_economics_settlement_wave5_wave6_delta_rc9() {
    let (_, g) = load_golden();
    let params = ProtocolParams::mainnet_v1();

    // D04 delta
    let qc5 = PrevoteQc {
        locked_round: u32::MAX - 1,
        header_hash: [0u8; 32],
        votes: (1..=5u8).map(|i| (b32(i), mldsa_sig())).collect(),
    };
    let d04_delta = (encode_cbor(&CborValue::uint(u32::MAX as u64)).len() - encode_cbor(&CborValue::uint(0)).len())
        + (qc5.encode_canonical().len() - encode_cbor(&CborValue::Null).len());
    assert_eq!(d04_delta, g["d04_block_propose_budget"]["round_u32max_5sig_mldsa44_delta_bytes"].as_u64().unwrap() as usize);

    // D09 & Mode-2
    let (d09_sh, d09_w) = cross_route_d09(100_000_000_003, &[7000, 6000]);
    assert_eq!(d09_sh, vec![53_846_153_848, 46_153_846_155]);
    assert_eq!(d09_w, 0);
    let (at_sh, at_w) = cross_route_d09(100_000_000_000, &[4800, 4800]);
    assert_eq!(at_sh, vec![48_000_000_000, 48_000_000_000]);
    assert_eq!(at_w, 4_000_000_000);
    assert_eq!(winning_layer_split(6_000_000_001, &[0, 5000, 5000]), vec![0, 3_000_000_001, 3_000_000_000]);

    // D11 Channel A & B
    let d11 = &g["d11_fee_controller_vectors"];
    assert_eq!(calc_channel_a_capacity(4, 2, 3), d11["effective_capacity_4node_m3"].as_u64().unwrap());
    assert_eq!(calc_channel_a_capacity(10, 2, 3), d11["effective_capacity_10node_m3"].as_u64().unwrap());
    assert_eq!(calc_channel_a_capacity(4, 2, 5), d11["effective_capacity_4node_m5"].as_u64().unwrap());
    assert_eq!(calc_next_base_rate(1_000_000, 160, 0).to_string(), d11["channel_a"]["idle_floor_clamp_0_001_qed"]);
    assert_eq!(calc_next_base_rate(2_000_000, 160, 0).to_string(), d11["channel_a"]["decay_from_0_002_qed_idle"]);
    assert_eq!(calc_next_base_rate(200_000_000, 160, 90).to_string(), d11["channel_a"]["cold_4node_m3_cap160_u90"]);
    assert_eq!(calc_next_base_rate(1_000_000, 160, 300).to_string(), d11["channel_a"]["cold_4node_m3_cap160_heavy300_clamp_10pct"]);
    let cb = &d11["channel_b"];
    assert_eq!(calc_channel_b_effective_load(1000, 3_880_000), cb["option_a_mldsa_first_spend_1000_bytes_3880k_u_eff"].as_u64().unwrap());
    assert_eq!(calc_next_transfer_mult_bps(10_000, 1000, 1024, 3_880_000), cb["option_a_mldsa_first_spend_1000_bytes_3880k_mult"].as_u64().unwrap() as u32);
    assert_eq!(calc_transfer_fee_lemma(2_000_000, 18_505), cb["option_a_mldsa_first_spend_1000_bytes_3880k_fee_lemma"].as_u64().unwrap());
    assert_eq!(calc_channel_b_effective_load(1000, 4_177_408), cb["option_a_full_4mib_block_body_bytes_4177408_u_eff"].as_u64().unwrap());
    assert_eq!(calc_next_transfer_mult_bps(10_000, 1000, 1024, 4_177_408), cb["option_a_full_4mib_block_body_bytes_4177408_mult"].as_u64().unwrap() as u32);

    // rc6 wall clock, grace, reject_kind=6
    let rc6 = &g["rc6_resource_limit_vectors"];
    for (cu_s, exp) in rc6["wall_clock_sec_by_cu"].as_object().unwrap() {
        let cu: u16 = cu_s.parse().unwrap();
        assert_eq!(calc_wall_clock_timeout_sec(cu, 120, 2_041, 2_000).unwrap(), exp.as_u64().unwrap());
    }
    for (ms_s, exp) in rc6["commit_grace_ms_by_elapsed"].as_object().unwrap() {
        let ms: u64 = ms_s.parse().unwrap();
        assert_eq!(calc_commit_grace_ms(ms), exp.as_u64().unwrap());
    }
    let (p6, b6, c6) = calc_reject6_split(30 * LEMMA_PER_QED + 3);
    assert_eq!(p6.to_string(), rc6["reject_kind_6_split_30000000003"]["proposer_share"]);
    assert_eq!(b6.to_string(), rc6["reject_kind_6_split_30000000003"]["burned_comp"]);
    assert_eq!(c6.to_string(), rc6["reject_kind_6_split_30000000003"]["checker_share"]);

    // Wave-5 E01 route_id & claim_id
    let w5 = &g["wave5_state_and_e01_vectors"];
    let mut br1 = [0u8; 32];
    br1[30..32].copy_from_slice(&0x0101u16.to_be_bytes());
    let mut br2 = [0u8; 32];
    br2[30..32].copy_from_slice(&0x0202u16.to_be_bytes());
    let rid1 = calc_route_id(&br1);
    let rid2 = calc_route_id(&br2);
    assert_eq!(hex::encode(rid1), w5["c01_route_id_r1"]);
    assert_eq!(hex::encode(rid2), w5["c01_route_id_r2"]);
    assert_eq!(hex::encode(calc_claim_id(&[0u8; 32], "B")), w5["e01_claim_id_zero_B"]);
    assert_eq!(hex::encode(calc_claim_id(&[0u8; 32], "C")), w5["e01_claim_id_zero_C"]);
    let (_, e01_pay, e01_win) = cross_route_mode2(
        180_000 * LEMMA_PER_QED + 1,
        &[
            CompNode {
                id: "Q1".into(),
                weight_bps: 7000,
                matched_whole: false,
                route_id: rid1,
                children: vec![
                    CompNode { id: "Q1a".into(), weight_bps: 6000, matched_whole: true, route_id: rid2, children: vec![] },
                    CompNode { id: "Q1b".into(), weight_bps: 4000, matched_whole: true, route_id: rid2, children: vec![] },
                ],
            },
            CompNode { id: "Q3".into(), weight_bps: 6000, matched_whole: true, route_id: rid2, children: vec![] },
        ],
    );
    assert_eq!(e01_win, 0);
    for (k, v) in w5["e01_2level_tree_payouts"].as_object().unwrap() {
        assert_eq!(e01_pay[k].to_string(), v.as_str().unwrap());
    }

    // B-group reward routing, 4-archive genesis calibration & 0x33 leaf SHA-256
    let bg = &g["b_group_reward_routing_vectors"];
    let mut cal_bond = 0u64;
    let mut full_blk = None;
    let mut buckets: BTreeMap<u64, u64> = BTreeMap::new();
    for bh in 1..=304u64 {
        let (tb, tq) = route_node_reward(cal_bond, 250_000_000, 25 * LEMMA_PER_QED, 5_000);
        cal_bond += tb;
        if cal_bond == 25 * LEMMA_PER_QED && full_blk.is_none() {
            full_blk = Some(bh);
        }
        let mb = bucket_mature_block(bh, 1_440, 60);
        *buckets.entry(mb).or_insert(0) += tq;
    }
    assert_eq!(full_blk, Some(bg["calibration_4arch_full_bond_block"].as_u64().unwrap()));
    assert_eq!(buckets[&1500].to_string(), bg["calibration_4arch_first_bucket_lemma"]);
    assert_eq!(buckets[&1680].to_string(), bg["calibration_4arch_transition_bucket_1680_lemma"]);
    assert_eq!(buckets[&1740].to_string(), bg["calibration_4arch_full_speed_bucket_1740_lemma"]);

    let mut key33 = Vec::with_capacity(73);
    key33.push(0x33);
    key33.extend_from_slice(&1500u64.to_be_bytes());
    key33.extend_from_slice(&[0x11u8; 32]);
    key33.extend_from_slice(&[0xAAu8; 32]);
    let val33 = encode_cbor(&CborValue::Array(vec![CborValue::uint(7_500_000_000)]));
    assert_eq!(key33.len(), 73);
    assert_eq!(hex::encode(jmt_leaf_hash(&sha256(&key33), &sha256(&val33))), bg["leaf_0x33_sha256"]);

    let mut m_down = BTreeMap::new();
    m_down.insert("n0", 100 * LEMMA_PER_QED);
    m_down.insert("n1", 40 * LEMMA_PER_QED);
    assert!(lip_adjust_bond_cap(&m_down, 25 * LEMMA_PER_QED - 1, 5760, 1440, 60, true).is_err());
    let (nb, refd) = lip_adjust_bond_cap(&m_down, 50 * LEMMA_PER_QED, 5760, 1440, 60, true).unwrap();
    assert_eq!(nb["n0"], 50 * LEMMA_PER_QED);
    assert_eq!(refd["n0"], (7200, 50 * LEMMA_PER_QED));

    // Simplify bundle & Wave-6
    assert_eq!(hex::encode(NodeControl::Leave.encode_canonical()), g["simplify_bundle_vectors"]["node_leave_0x31_empty_hex"]);
    let w6 = &g["wave6_final_audit_vectors"];
    let a02 = &w6["a02_closure_and_decls_derivation"];
    let cid_dir = calc_close_direct_event_id(&b32(0xA1));
    assert_eq!(hex::encode(cid_dir), a02["direct_close_event_id"]);
    assert_eq!(hex::encode(calc_plan_id("goal-alpha", 0, &cid_dir)), a02["direct_plan_id_epoch0"]);
    assert_eq!(hex::encode(calc_plan_id("goal-alpha", 1, &cid_dir)), a02["direct_plan_id_epoch1"]);
    assert_eq!(hex::encode(calc_close_route_event_id(&rid1)), a02["route_close_event_id"]);
    assert_eq!(hex::encode(calc_exported_decls_hash(&[])), a02["exported_decls_empty_hash"]);
    let d2 = vec![
        ExportedDecl { name: "A.foo".into(), kind: 1, type_hash: b32(0xD1) },
        ExportedDecl { name: "B.bar".into(), kind: 2, type_hash: b32(0xD2) },
    ];
    assert_eq!(hex::encode(calc_exported_decls_hash(&d2)), a02["exported_decls_2_hash"]);

    let mut goals_a03 = vec![(0, "P".into()), (1, "B".into()), (1, "A".into()), (2, "A1".into())];
    sort_goals_bottom_up(&mut goals_a03);
    assert_eq!(goals_a03, vec![(2, "A1".into()), (1, "A".into()), (1, "B".into()), (0, "P".into())]);
    assert_eq!(init_unlock_block(11, 10, &[Some(2)]), Some(21));
    assert_eq!(init_unlock_block(1, 10, &[Some(4)]), Some(14));
    assert_eq!(init_unlock_block(1, 0, &[None]), Some(1));
    assert_eq!(init_unlock_block(1, 10, &[Some(2), None]), None);
    assert_eq!(multi_lip_net_cap(100 * LEMMA_PER_QED, &[50 * LEMMA_PER_QED, 70 * LEMMA_PER_QED], 100 * LEMMA_PER_QED), (70 * LEMMA_PER_QED, 30 * LEMMA_PER_QED));

    // Delta ratchets
    let dv = &g["delta_economic_ratchet_vectors"];
    assert_eq!(calc_ema_epoch_end(1_000_000, 1440 * 10_000_000, 1440).unwrap().to_string(), dv["ema_1epoch_alpha_1_8"]["surge_10x_epoch_end"]);
    assert_eq!(calc_required_commit_deposit(180_000 * LEMMA_PER_QED, 1_000_000, 360, &params).unwrap().2.to_string(), dv["goal_commit_curve_a_deposits"]["escrow_180k_ema_0_001"]["360"]);
    assert_eq!(calc_required_challenge_bond(300, 10_000_000, &params).to_string(), dv["proof_challenge_compute_bonds"]["ema_0_01_cu300"]);
    let (r_odd, b_odd) = calc_dismissed_challenge_split(42 * LEMMA_PER_QED + 1);
    assert_eq!(r_odd.to_string(), dv["proof_challenge_odd_dismissed_split"]["reviewers_pool"]);
    assert_eq!(b_odd.to_string(), dv["proof_challenge_odd_dismissed_split"]["burn"]);
    assert_eq!(calc_storage_rate_per_kib(10_000_000, &params).to_string(), dv["ratchet_thresholds_by_ema"]["ema_0_01"]["storage_per_kib"]);
    assert_eq!(calc_min_goal_escrow(100_000_000).to_string(), dv["ratchet_thresholds_by_ema"]["ema_0_10"]["goal_min_escrow"]);
    assert_eq!(calc_decompose_sincerity(10_000_000).to_string(), dv["ratchet_thresholds_by_ema"]["ema_0_01"]["decompose_sincerity"]);

    // rc9 / rc10 vectors (0x65, 0x66, 0x56, case_id, window64, archive sampling, blind LIP tally, dynamic gate)
    let rc9 = &g["rc9_consensus_slimming_vectors"];
    let genesis_hash = hex32(&g["c02_genesis_state0_vector"]["genesis_hash"]);
    let wp = WantProposal { block_height: u64::MAX, round: u32::MAX, header_hash: b32(0x65) };
    assert_eq!(hex::encode(wp.encode_canonical()), rc9["want_proposal_0x65_cbor_hex"]);
    let dsr = DoubleSignReport {
        witness_id: b32(7),
        block_height: u64::MAX,
        round: u32::MAX,
        step: 2,
        vote_a: Vote { block_height: u64::MAX, round: u32::MAX, header_hash_opt: Some(b32(1)), witness_id: b32(7), sig: mldsa_sig() },
        vote_b: Vote { block_height: u64::MAX, round: u32::MAX, header_hash_opt: Some(b32(2)), witness_id: b32(7), sig: mldsa_sig() },
        whistleblower_node_id: b32(9),
        whistleblower_sig: mldsa_sig(),
    };
    assert!(double_sign_header_lt(&dsr.vote_a.header_hash_opt, &dsr.vote_b.header_hash_opt));
    let dsr_cbor = dsr.encode_canonical();
    assert_eq!(1 + dsr_cbor.len(), rc9["double_sign_report_0x66_frame_bytes"].as_u64().unwrap() as usize);
    assert_eq!(hex::encode(sha256(&dsr_cbor)), rc9["double_sign_report_0x66_sha256"]);
    assert_eq!(hex::encode(dsr.whistleblower_digest(Network::Mainnet, &genesis_hash)), rc9["lmr_whistleblower_v1_digest"]);

    let rc56 = ReviewCert {
        ruling: ReviewRuling {
            case_id: b32(0x56),
            panel_height: u64::MAX,
            panel_epoch: u32::MAX,
            target_tx_cid: b32(0x57),
            verdict: 1,
            offending_nodes: vec![b32(1), b32(2)],
        },
        votes: (1..=7u8).map(|i| (b32(i), mldsa_sig())).collect(),
    };
    assert_eq!(1 + rc56.encode_canonical().len(), g["n05_nested_wire_budgets"]["review_cert_0x56_7sig_mldsa44_bytes"].as_u64().unwrap() as usize);

    assert_eq!(hex::encode(calc_case_id(&b32(0x15), 0)), rc9["lmr_case_v1_nonce0"]);
    assert_eq!(hex::encode(calc_case_id(&b32(0x15), 1)), rc9["lmr_case_v1_nonce1"]);

    let (mut wb, mut wbm) = consume_window64(0, 0, 64).unwrap();
    for s in 1..64u64 {
        (wb, wbm) = consume_window64(wb, wbm, s).unwrap();
    }
    (wb, wbm) = consume_window64(wb, wbm, 65).unwrap();
    assert_eq!((wb, wbm), (65, 0));

    // Archive DA Option C sampling top-3 exact hex match
    let arch_seed = sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_NEXT_SEED_V1"),
        CborValue::hash32(&[0u8; 32]),
        CborValue::hash32(&b32(0xAA)),
    ])));
    let arch_pool20: Vec<Hash32> = (1..=20u8).map(b32).collect();
    let rec20 = select_archive_reward_recipients(&arch_pool20, &arch_seed, 200, 16).unwrap();
    let exp_top3: Vec<String> = rc9["archive_da_capped_sampling_option_c"]["m20_k16_top3_node_ids_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(rec20[..3].iter().map(hex::encode).collect::<Vec<_>>(), exp_top3);
    assert_eq!(distribute_divmod(LEMMA_PER_QED + 7, 16)[0], 62_500_001);

    // Blind LIP tally
    let t_no = blind_tally_epoch_end(&[vec![42], vec![42], vec![42], vec![], vec![]], &BTreeMap::new(), 10, 8_000, 3);
    assert!(t_no.is_empty());
    let t_yes = blind_tally_epoch_end(&[vec![42], vec![42], vec![42], vec![42], vec![]], &BTreeMap::new(), 10, 8_000, 3);
    assert_eq!(t_yes.get(&42), Some(&(2, 14)));
    assert!(can_disburse_goal(24 * LEMMA_PER_QED, false, 0, 25 * LEMMA_PER_QED, 5));
    assert!(!can_disburse_goal(25 * LEMMA_PER_QED, false, 0, 25 * LEMMA_PER_QED, 5));
}

#[test]
fn golden_05_lean_canonicalizer_all_16_edge_cases_and_rejects() {
    let (_, g) = load_golden();
    let lv = &g["h10_l01_canonical_source_vectors"];

    let leg = &lv["legacy_combined"];
    let c_leg = canonicalize_lean_source(leg["raw"].as_str().unwrap()).unwrap();
    assert_eq!(c_leg, leg["canonical"].as_str().unwrap());
    assert_eq!(hex::encode(sha256(c_leg.as_bytes())), leg["canonical_sha256"]);
    verify_canonical_source(c_leg.as_bytes()).unwrap();

    for (name, case) in lv["lean436_edge_cases"].as_object().unwrap() {
        let out = canonicalize_lean_source(case["raw"].as_str().unwrap())
            .unwrap_or_else(|e| panic!("edge case {name} failed: {e}"));
        assert_eq!(out, case["canonical"].as_str().unwrap(), "canonical mismatch on {name}");
        assert_eq!(hex::encode(sha256(out.as_bytes())), case["sha256"], "sha256 mismatch on {name}");
        assert_eq!(canonicalize_lean_source(&out).unwrap(), out, "idempotency failed on {name}");
        verify_canonical_source(out.as_bytes()).unwrap();
    }

    let bad_sources = [
        "def y : Nat := 1 /- unfinished\n",
        "def s : String := \"unclosed\n",
        "def s : String := s!\"unclosed {1}\n",
        "def s : String := s!\"unclosed {1\"\n",
        "def s : String := r#\"unclosed\"\n",
        "def \u{00AB}A--B : Nat := 1\n",
        "\tdef x : Nat := 1\n",
    ];
    for bad in bad_sources {
        assert!(canonicalize_lean_source(bad).is_err(), "expected rejection for {bad:?}");
    }
}

#[test]
fn golden_06_rc12_rc13_s2d_and_rc14_block_header_body() {
    let (_, g) = load_golden();

    // rc12 LMR_STUB_IFACE_V3 empty baselines
    let r12 = &g["rc12_dual_profile_harness_vectors"];
    let iface_v3 = empty_stub_iface_v3_cbor(false);
    let iface_raw_v3 = empty_stub_iface_v3_cbor(true);
    assert_eq!(hex::encode(&iface_v3), r12["empty_stub_iface_v3_cbor_hex"]);
    assert_eq!(hex::encode(sha256(&iface_v3)), r12["empty_stub_iface_v3_sha256"]);
    assert_eq!(hex::encode(&iface_raw_v3), r12["empty_stub_iface_raw_v3_cbor_hex"]);
    assert_eq!(hex::encode(sha256(&iface_raw_v3)), r12["empty_stub_iface_raw_v3_sha256"]);

    // rc13 S2d TopicIds & FEC schedule
    let s2d = &g["rc13_s2d_global_wan_vectors"];
    let rc14 = &g["rc14_block_header_body_vectors"];
    let genesis_hash = hex32(&g["c02_genesis_state0_vector"]["genesis_hash"]);
    assert_eq!(hex::encode(gossip_tx_topic_id(Network::Mainnet, &genesis_hash)), s2d["topic_tx_id_sha256"]);
    assert_eq!(hex::encode(gossip_blk_topic_id(Network::Mainnet, &genesis_hash)), s2d["topic_blk_id_sha256"]);

    for (len_s, row) in s2d["fec_schedule_by_body_len"].as_object().unwrap() {
        let ln: usize = len_s.parse().unwrap();
        let p = s2d_fec_params(ln).unwrap();
        assert_eq!(p.fec_scheme as u64, row["fec_scheme"].as_u64().unwrap());
        assert_eq!(p.k as u64, row["k"].as_u64().unwrap());
        assert_eq!(p.r as u64, row["r"].as_u64().unwrap());
        assert_eq!(p.total_shards() as u64, row["total_shards"].as_u64().unwrap());
        assert_eq!(p.shard_size as u64, row["shard_size"].as_u64().unwrap());
        assert_eq!(p.pad_bytes(ln) as u64, row["pad_bytes"].as_u64().unwrap());
    }

    // Full 4,177,408 B (16+4, 0-pad) BlockBody RS-FEC encode, exact shard SHA-256s & 4-erasure decode!
    let full_body: Vec<u8> = (0..MAX_BLOCK_BODY_BYTES)
        .map(|i| ((i * 131 + (i >> 8) * 17 + 42) & 0xff) as u8)
        .collect();
    let full_body_hash = sha256(&full_body);
    assert_eq!(hex::encode(full_body_hash), s2d["rs_full_4177408b_body_sha256"]);

    let (params_full, shards) = s2d_rs_encode(&full_body).unwrap();
    assert_eq!((params_full.k, params_full.r, params_full.shard_size, shards.len()), (16, 4, 261_088, 20));
    let shard_hashes: Vec<Hash32> = shards.iter().map(|s| sha256(s)).collect();
    assert_eq!(hex::encode(shard_hashes[0]), s2d["rs_full_4177408b_data_shard0_sha256"]);
    for p in 0..4 {
        assert_eq!(
            hex::encode(shard_hashes[16 + p]),
            s2d["rs_full_4177408b_parity_shards_sha256"][p].as_str().unwrap()
        );
    }
    let subset: Vec<(u8, &[u8])> = shards
        .iter()
        .enumerate()
        .filter(|&(idx, _)| !matches!(idx, 0 | 5 | 11 | 15))
        .map(|(idx, s)| (idx as u8, s.as_slice()))
        .collect();
    let recovered = s2d_rs_decode(full_body.len(), &subset).unwrap();
    assert_eq!(recovered.len(), full_body.len());
    assert_eq!(sha256(&recovered), full_body_hash);

    // rc14 Empty 9-field BlockBody & 16-field BlockHeader (typical 433 B & worst 457 B)
    let empty_body_cbor = BlockBody::default().encode_canonical();
    assert_eq!(hex::encode(&empty_body_cbor), rc14["empty_block_body_cbor_hex"]);
    assert_eq!(hex::encode(sha256(&empty_body_cbor)), rc14["empty_block_body_sha256"]);

    let mut seed_ids: Vec<Hash32> = (1..=4usize).map(|i| derive_node_id(2, &mldsa_pk_bytes(i))).collect();
    seed_ids.sort();
    let bls_reveal = SeedReveal::new(1, vec![0xD1u8; 96]).unwrap();
    let roster_root_0 = hex32(&g["c02_genesis_state0_vector"]["roster_merkle_root_0"]);
    let stubs_root_0 = hex32(&g["c02_genesis_state0_vector"]["stubs_merkle_root_0"]);
    let goals_root_0 = hex32(&g["c02_genesis_state0_vector"]["goals_merkle_root_0"]);
    let gas_root_0 = hex32(&g["c02_genesis_state0_vector"]["gas_merkle_root_0"]);
    let genesis_state_hash = hex32(&g["c02_genesis_state0_vector"]["genesis_state_hash"]);

    let hdr_typical = BlockHeader {
        genesis_hash,
        block_height: 100_000,
        prev_block_hash: genesis_state_hash,
        orig_proposer_id: seed_ids[0],
        orig_round: 0,
        timestamp_utc: 1_770_000_000,
        body_hash: full_body_hash,
        proposer_bls_reveal: bls_reveal.clone(),
        roster_merkle_root: roster_root_0,
        stubs_merkle_root: stubs_root_0,
        goals_state_merkle_root: goals_root_0,
        gas_state_merkle_root: gas_root_0,
        next_block_seed: b32(0x55),
        next_base_rate: 1_000_000,
        next_ema_base_rate: 1_000_000,
        next_transfer_fee_lemma: 2_000_000,
    };
    let hdr_typ_cbor = hdr_typical.encode_canonical();
    assert_eq!(hdr_typ_cbor.len(), rc14["header_typical_cbor_bytes"].as_u64().unwrap() as usize);
    assert_eq!(hex::encode(hdr_typical.header_hash()), rc14["header_typical_sha256"]);

    let hdr_worst = BlockHeader {
        genesis_hash,
        block_height: u64::MAX,
        prev_block_hash: b32(0x11),
        orig_proposer_id: seed_ids[0],
        orig_round: u32::MAX,
        timestamp_utc: u64::MAX,
        body_hash: full_body_hash,
        proposer_bls_reveal: bls_reveal.clone(),
        roster_merkle_root: roster_root_0,
        stubs_merkle_root: stubs_root_0,
        goals_state_merkle_root: goals_root_0,
        gas_state_merkle_root: gas_root_0,
        next_block_seed: b32(0x55),
        next_base_rate: u64::MAX,
        next_ema_base_rate: u64::MAX,
        next_transfer_fee_lemma: u64::MAX,
    };
    let hdr_worst_cbor = hdr_worst.encode_canonical();
    assert_eq!(hdr_worst_cbor.len(), 457);
    assert_eq!(hex::encode(&hdr_worst_cbor), rc14["header_worst_cbor_hex"]);
    let hdr_worst_hash = hdr_worst.header_hash();
    assert_eq!(hex::encode(hdr_worst_hash), rc14["header_worst_sha256"]);
    assert_eq!(BlockHeader::decode_canonical(&hdr_worst_cbor).unwrap(), hdr_worst);

    // Consensus signing domain digests bound to header_hash
    assert_eq!(
        hex::encode(hdr_worst.propose_digest(Network::Mainnet, &genesis_hash, u32::MAX, &seed_ids[0], None)),
        rc14["lmr_block_propose_v1_digest"]
    );
    let vote_w = Vote {
        block_height: u64::MAX,
        round: u32::MAX,
        header_hash_opt: Some(hdr_worst_hash),
        witness_id: seed_ids[0],
        sig: mldsa_sig(),
    };
    assert_eq!(hex::encode(vote_w.prevote_digest(Network::Mainnet, &genesis_hash)), rc14["lmr_prevote_v1_digest"]);
    assert_eq!(hex::encode(vote_w.precommit_digest(Network::Mainnet, &genesis_hash)), rc14["lmr_precommit_v1_digest"]);

    // 8-field 0x82 BLOCK_FINALIZED_ANNOUNCE across W=5, 7, 10 (large 20-shard & 2 KiB inline)
    let small_inline: Vec<u8> = (0..2_048).map(|i| ((i * 73 + 9) & 0xff) as u8).collect();
    let small_inline_hash = sha256(&small_inline);
    let mut hdr_inline = hdr_worst.clone();
    hdr_inline.body_hash = small_inline_hash;
    assert_eq!(hex::encode(hdr_inline.header_hash()), rc14["header_inline_sha256"]);

    let mut ann_w5 = None;
    for w_cnt in [5usize, 7, 10] {
        let fc = FinalityCert {
            round: u32::MAX,
            precommits: (0..w_cnt as u8).map(|i| (b32(0xB0 + i), mldsa_sig())).collect(),
        };
        let fc_len = fc.encode_canonical().len();
        assert_eq!(fc_len, rc14["finality_cert_ml_dsa44_bytes_by_w"][w_cnt.to_string()].as_u64().unwrap() as usize);
        let full_block_len = 1 + hdr_worst_cbor.len() + MAX_BLOCK_BODY_BYTES + fc_len;
        assert_eq!(full_block_len, rc14["block_full_ml_dsa44_bytes_by_w"][w_cnt.to_string()].as_u64().unwrap() as usize);

        let ann_large = BlockFinalizedAnnounce {
            header: hdr_worst.clone(),
            body_cbor_len: MAX_BLOCK_BODY_BYTES as u32,
            fec_scheme: 1,
            shard_hashes: shard_hashes.clone(),
            finality_cert: fc.clone(),
            announce_signer_id: b32(0xA1),
            announce_sig: mldsa_sig(),
            inline_body_opt: None,
        };
        if w_cnt == 5 {
            assert_eq!(hex::encode(ann_large.announce_digest(Network::Mainnet, &genesis_hash)), s2d["lmr_block_announce_v1_digest"]);
            ann_w5 = Some(ann_large.clone());
        }
        let ann_large_cbor = ann_large.encode_canonical();
        assert_eq!(
            1 + ann_large_cbor.len(),
            s2d["announce_0x82_large_20shards_bytes_by_w"][w_cnt.to_string()].as_u64().unwrap() as usize
        );
        assert_eq!(BlockFinalizedAnnounce::decode_canonical(&ann_large_cbor).unwrap(), ann_large);

        let ann_inline = BlockFinalizedAnnounce {
            header: hdr_inline.clone(),
            body_cbor_len: 2_048,
            fec_scheme: 0,
            shard_hashes: vec![small_inline_hash],
            finality_cert: fc,
            announce_signer_id: b32(0xA1),
            announce_sig: mldsa_sig(),
            inline_body_opt: Some(small_inline.clone()),
        };
        let ann_inline_cbor = ann_inline.encode_canonical();
        assert_eq!(
            1 + ann_inline_cbor.len(),
            s2d["announce_0x82_inline_2kib_bytes_by_w"][w_cnt.to_string()].as_u64().unwrap() as usize
        );
    }

    // 0x79 BLOCK_SHARD_PUSH & 0x7A BLOCK_SHARD_SYNC exact wire bytes & hex
    let push_with_ann = BlockShardPush {
        block_height: u64::MAX,
        header_hash: hdr_worst_hash,
        shard_index: 19,
        shard_bytes: vec![0xEEu8; 256 * 1024],
        announce_opt: ann_w5,
    };
    let push_bare = BlockShardPush {
        block_height: u64::MAX,
        header_hash: hdr_worst_hash,
        shard_index: 19,
        shard_bytes: vec![0xEEu8; 256 * 1024],
        announce_opt: None,
    };
    assert_eq!(1 + push_with_ann.encode_canonical().len(), s2d["push_0x79_256k_with_w5_announce_bytes"].as_u64().unwrap() as usize);
    assert_eq!(1 + push_bare.encode_canonical().len(), s2d["push_0x79_256k_bare_bytes"].as_u64().unwrap() as usize);

    let have_cbor = BlockShardSync::Have {
        block_height: u64::MAX,
        header_hash: hdr_worst_hash,
        have_bitmask: (1 << 20) - 1,
    }
    .encode_canonical();
    let want_cbor = BlockShardSync::WantShard {
        block_height: u64::MAX,
        header_hash: hdr_worst_hash,
        shard_index: 19,
    }
    .encode_canonical();
    assert_eq!(hex::encode(&have_cbor), s2d["sync_0x7a_have_cbor_hex"]);
    assert_eq!(hex::encode(&want_cbor), s2d["sync_0x7a_want_cbor_hex"]);

    // 31-block StateSnapshotManifest certified_lookback_window.headers_sorted exact bytes
    let fc_q4 = FinalityCert {
        round: u32::MAX,
        precommits: (0..4u8).map(|i| (b32(0xB0 + i), mldsa_sig())).collect(),
    };
    let fc_w5 = FinalityCert {
        round: u32::MAX,
        precommits: (0..5u8).map(|i| (b32(0xB0 + i), mldsa_sig())).collect(),
    };
    let lb_q4 = encode_cbor(&CborValue::Array(
        (0..31).map(|_| CborValue::Array(vec![hdr_worst.to_cbor(), fc_q4.to_cbor()])).collect(),
    ));
    let lb_w5 = encode_cbor(&CborValue::Array(
        (0..31).map(|_| CborValue::Array(vec![hdr_worst.to_cbor(), fc_w5.to_cbor()])).collect(),
    ));
    assert_eq!(lb_q4.len(), rc14["snapshot_lookback_31_headers_q4_mldsa44_bytes"].as_u64().unwrap() as usize);
    assert_eq!(lb_w5.len(), rc14["snapshot_lookback_31_headers_w5_mldsa44_bytes"].as_u64().unwrap() as usize);
}

#[test]
fn golden_07_rc17_sector_drg_sloth_porep() {
    use lemmarium_protocol::seal::{
        compute_replica_super_root, drg_parents, seal_mask, seal_sector_raw, sloth256_decode,
        sloth256_encode, xor32,
    };
    use lemmarium_protocol::state_leaves::ArchiveSealLeaf;
    use lemmarium_protocol::types::{ArchiveAuditProof, SealAuditProof, TAG_ARCHIVE_AUDIT_PROOF, max_frame_bytes};

    let (_, g) = load_golden();
    let v = &g["rc17_archive_sector_seal_vectors"];
    assert_eq!(max_frame_bytes(TAG_ARCHIVE_AUDIT_PROOF), Some(16 * 1024));

    // 1. Sloth-256 4-round & 20-round exact parity across QR, NQR, zero, p-1, and >= p tail
    let mut p_minus_1 = [0xFFu8; 32];
    p_minus_1[31] = 0x42; // 2^256 - 190
    let mut one = [0u8; 32];
    one[31] = 1;
    let inputs = [
        [0u8; 32],
        one,
        sha256(b"lemmarium-rc17-qr-nqr-sample-1"),
        sha256(b"lemmarium-rc17-qr-nqr-sample-2"),
        p_minus_1,
        [0xFFu8; 32],
    ];
    let exp_r4 = v["sloth256_r4_outputs_hex"].as_array().unwrap();
    for (inp, exp_hex) in inputs.iter().zip(exp_r4.iter()) {
        let enc = sloth256_encode(inp, 4);
        assert_eq!(hex::encode(enc), exp_hex.as_str().unwrap());
        assert_eq!(sloth256_decode(&enc, 4), *inp);
    }
    let s20_in = sha256(b"lemmarium-rc17-mainnet-20r");
    let s20_enc = sloth256_encode(&s20_in, 20);
    assert_eq!(hex::encode(s20_enc), v["sloth256_r20_sample_hex"].as_str().unwrap());
    assert_eq!(sloth256_decode(&s20_enc, 20), s20_in);

    // 2. DRG parents exact parity
    let to_u32_vec = |arr: &Value| -> Vec<u32> {
        arr.as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u32).collect()
    };
    assert_eq!(drg_parents(0, 1), to_u32_vec(&v["drg_parents_s0_k1"]));
    assert_eq!(drg_parents(0, 7), to_u32_vec(&v["drg_parents_s0_k7"]));
    assert_eq!(drg_parents(0, 173), to_u32_vec(&v["drg_parents_s0_k173"]));
    assert_eq!(drg_parents(0, 100_000), to_u32_vec(&v["drg_parents_s0_k100000"]));

    // 3. Full 2-chunk (256-node) sealed sector root, super_root, 0x07 leaf, and anti-theft check
    let node_id = sha256(b"rc17-archive-node-0");
    let mut raw_sector = Vec::with_capacity(256 * 32);
    for k in 0..256 {
        raw_sector.extend_from_slice(&sha256(format!("rc17-raw-node-{k}").as_bytes()));
    }
    let (sealed, sector_root) = seal_sector_raw(&node_id, 0, &raw_sector, 4).unwrap();
    let super_root = compute_replica_super_root(&[sector_root]);
    assert_eq!(hex::encode(sector_root), v["sample_2chunk_sector0_root_hex"].as_str().unwrap());
    assert_eq!(hex::encode(super_root), v["sample_2chunk_super_root_hex"].as_str().unwrap());
    assert_eq!(hex::encode(sealed[173]), v["sample_2chunk_node173_sealed_hex"].as_str().unwrap());

    let leaf07 = ArchiveSealLeaf {
        sealed_sectors: 1,
        replica_super_root: super_root,
    };
    assert_eq!(hex::encode(leaf07.encode_canonical()), v["leaf_0x07_sample_cbor_hex"].as_str().unwrap());

    // Wrong node_id fails Sloth decode check
    let thief_id = sha256(b"rc17-thief-archive");
    let pvals: Vec<[u8; 32]> = drg_parents(0, 173).into_iter().map(|p| sealed[p as usize]).collect();
    let dec_honest = xor32(&sloth256_decode(&sealed[173], 4), &seal_mask(&node_id, 0, 173, &pvals));
    let dec_thief = xor32(&sloth256_decode(&sealed[173], 4), &seal_mask(&thief_id, 0, 173, &pvals));
    assert_eq!(dec_honest[..], raw_sector[173 * 32..174 * 32]);
    assert_ne!(dec_thief, dec_honest);

    // 4. Worst-case ML-DSA-44 0x76 Sealed ArchiveAuditProof byte parity (`<= 16 KiB`)
    let worst = ArchiveAuditProof {
        block_height: u64::MAX,
        archive_node_id: node_id,
        target_tx_cid: [0x22; 32],
        blob_index: 32,
        content_role: 1,
        chunk_index: 63,
        chunk_bytes: vec![0x33; 4096],
        merkle_proof: vec![[0x44; 32]; 6],
        seal_proof_opt: Some(SealAuditProof {
            sector_id: 65_535,
            node_index: (1 << 20) - 1,
            sector_root: [0xAA; 32],
            sector_super_proof: vec![[0xBB; 32]; 16],
            sealed_node: [0xCC; 32],
            sealed_node_proof: vec![[0xDD; 32]; 20],
            parent_nodes: (0..4).map(|_| ([0xEE; 32], vec![[0x11; 32]; 20])).collect(),
        }),
        sig: AuthSig {
            alg_id: lemmarium_crypto::SIG_ALG_ML_DSA_44,
            sig_bytes: vec![0x55; 2420],
        },
    };
    let worst_cbor = worst.encode_canonical();
    assert_eq!(1 + worst_cbor.len(), v["worst_0x76_mldsa44_sealed_frame_bytes"].as_u64().unwrap() as usize);
    assert_eq!(ArchiveAuditProof::decode_canonical(&worst_cbor).unwrap(), worst);
}
