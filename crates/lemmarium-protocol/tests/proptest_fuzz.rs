//! Comprehensive property-based, structured-decoder, `lean_canon`, `4 MiB` `16+4` RS-FEC,
//! and arithmetic boundary fuzzing suite.

use proptest::prelude::*;

use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::consensus::consume_window64;
use lemmarium_protocol::economics::{
    calc_min_goal_escrow, calc_required_challenge_bond, calc_required_commit_deposit,
    calc_transfer_fee_lemma, distribute_divmod, route_node_reward,
};
use lemmarium_protocol::executor::{
    BlockHistoryView, HistoricalBlockMeta, LipRegistry, bls_seed_reveal_digest,
    build_candidate_block,
};
use lemmarium_protocol::fec::{MAX_BLOCK_BODY_BYTES, s2d_rs_decode, s2d_rs_encode};
use lemmarium_protocol::lean_canon::{canonicalize_lean_source, verify_canonical_source};
use lemmarium_protocol::merkle::{
    JmtTree, SmtProof, jmt_prove, jmt_root, jmt_verify_inclusion, jmt_verify_non_existence,
    merkle_root,
};
use lemmarium_protocol::params::{GenesisConfig, GenesisSeed, ProtocolParams};
use lemmarium_protocol::settlement::{CompNode, cross_route_mode2, winning_layer_split};
use lemmarium_protocol::state_leaves::{MemStateStore, RosterNodeLeaf};
use lemmarium_protocol::state_view::BlockError;
use lemmarium_protocol::types::{
    ArchiveAuditProof, Block, BlockBody, BlockFinalizedAnnounce, BlockHeader, BlockPropose,
    BlockShardPush, BlockShardSync, CommitteeAttestation, CommitteeOutcome, CommitteeOutcomeCert,
    ContentBlobRef, DaReceipt, DoubleSignReport, GenesisReady, Network, NodeControlEnvelope,
    PeerHello, RecoveryTuple, ReviewCert, ReviewVote, TxExecutionRecord, TxHeader, TxPayloadHead,
    WireFrame,
};

fn arb_cbor_value(max_depth: u32) -> BoxedStrategy<CborValue> {
    let leaf = prop_oneof![
        Just(CborValue::Null),
        any::<bool>().prop_map(CborValue::Bool),
        any::<u64>().prop_map(CborValue::Uint),
        prop::collection::vec(any::<u8>(), 0..32).prop_map(CborValue::Bytes),
        "[a-zA-Z0-9_]{0,16}".prop_map(CborValue::Text),
    ];
    leaf.prop_recursive(max_depth, 32, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(CborValue::Array),
            prop::collection::btree_map("[a-z]{1,6}", inner, 0..5).prop_map(|m| {
                CborValue::Map(m.into_iter().map(|(k, v)| (CborValue::Text(k), v)).collect())
            }),
        ]
    })
    .boxed()
}

fn check_roundtrip_if_ok<T: CanonicalCbor>(raw: &[u8]) {
    if let Ok(decoded) = T::decode_canonical(raw) {
        assert_eq!(
            decoded.encode_canonical(),
            raw,
            "accepted canonical struct must re-encode byte-identically"
        );
    }
}

fn fuzz_all_protocol_struct_decoders(raw: &[u8]) {
    check_roundtrip_if_ok::<TxHeader>(raw);
    check_roundtrip_if_ok::<BlockHeader>(raw);
    check_roundtrip_if_ok::<BlockBody>(raw);
    check_roundtrip_if_ok::<Block>(raw);
    check_roundtrip_if_ok::<BlockPropose>(raw);
    check_roundtrip_if_ok::<BlockFinalizedAnnounce>(raw);
    check_roundtrip_if_ok::<BlockShardPush>(raw);
    check_roundtrip_if_ok::<BlockShardSync>(raw);
    check_roundtrip_if_ok::<TxExecutionRecord>(raw);
    check_roundtrip_if_ok::<CommitteeOutcome>(raw);
    check_roundtrip_if_ok::<ReviewVote>(raw);
    check_roundtrip_if_ok::<ReviewCert>(raw);
    check_roundtrip_if_ok::<GenesisReady>(raw);
    check_roundtrip_if_ok::<DoubleSignReport>(raw);
    check_roundtrip_if_ok::<ArchiveAuditProof>(raw);
    check_roundtrip_if_ok::<DaReceipt>(raw);
    check_roundtrip_if_ok::<RecoveryTuple>(raw);
    check_roundtrip_if_ok::<PeerHello>(raw);
    check_roundtrip_if_ok::<SmtProof>(raw);
    check_roundtrip_if_ok::<GenesisConfig>(raw);
    check_roundtrip_if_ok::<NodeControlEnvelope>(raw);
    let _ = WireFrame::decode(raw);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_cbor_canonical_roundtrip(val in arb_cbor_value(6)) {
        let encoded = encode_cbor(&val);
        let decoded = decode_strict_cbor(&encoded).expect("canonical encode must decode strictly");
        let re_encoded = encode_cbor(&decoded);
        prop_assert_eq!(encoded, re_encoded);
    }

    #[test]
    fn prop_cbor_arbitrary_bytes_bijective_or_rejected(raw in prop::collection::vec(any::<u8>(), 0..384)) {
        if let Ok(decoded) = decode_strict_cbor(&raw) {
            prop_assert_eq!(encode_cbor(&decoded), raw.as_slice());
        }
        fuzz_all_protocol_struct_decoders(&raw);
    }

    #[test]
    fn prop_structured_cbor_never_panics_all_protocol_decoders(val in arb_cbor_value(5)) {
        let raw = encode_cbor(&val);
        fuzz_all_protocol_struct_decoders(&raw);
    }

    #[test]
    fn prop_lean_canonicalizer_never_panics_and_is_idempotent(
        chunks in prop::collection::vec(
            prop_oneof![
                Just("public theorem t : True := trivial\n".to_string()),
                Just("-- line comment with \"quote\" and /- open\n".to_string()),
                Just("/- nested /- inner -/ outer -/".to_string()),
                Just("s!\"hello {1 + 2} world\"".to_string()),
                Just("  \t \r\n".to_string()),
                Just("\\\"escaped\\n\\\"".to_string()),
                "[a-zA-Z0-9_ \\t\\r\\n\"'/{}\\-\\\\!:@#]{0,24}",
            ],
            0..12
        )
    ) {
        let src = chunks.concat();
        if let Ok(canon1) = canonicalize_lean_source(&src) {
            prop_assert!(
                verify_canonical_source(canon1.as_bytes()).is_ok(),
                "canonicalized output must always pass verify_canonical_source"
            );
            let canon2 = canonicalize_lean_source(&canon1)
                .expect("re-canonicalizing canonical output must succeed");
            prop_assert_eq!(canon1, canon2, "canonicalize_lean_source must be idempotent");
        }
    }

    #[test]
    fn prop_jmt_permutation_invariance_and_proofs(
        entries in prop::collection::btree_map(
            prop::collection::vec(any::<u8>(), 1..16),
            prop::collection::vec(any::<u8>(), 1..16),
            0..16
        ),
        probe_key in prop::collection::vec(any::<u8>(), 1..16),
    ) {
        let items: Vec<(&[u8], &[u8])> = entries.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let mut reversed = items.clone();
        reversed.reverse();
        let root = jmt_root(&items).unwrap();
        prop_assert_eq!(root, jmt_root(&reversed).unwrap());

        for &(k, v) in &items {
            let p = jmt_prove(&items, k).unwrap();
            prop_assert!(jmt_verify_inclusion(&root, k, v, &p));
            prop_assert!(!jmt_verify_non_existence(&root, k, &p));
        }
        if !entries.contains_key(&probe_key) {
            let p = jmt_prove(&items, &probe_key).unwrap();
            prop_assert!(jmt_verify_non_existence(&root, &probe_key, &p));
            prop_assert!(!jmt_verify_inclusion(&root, &probe_key, b"x", &p));
        }
    }

    #[test]
    fn prop_rs_fec_random_erasure_recovery(
        extra in 1usize..=280_000usize,
        seed in any::<u8>(),
        drop_idx in 0usize..3usize,
    ) {
        let len = if (seed & 1) == 0 { extra } else { 262_144 + extra };
        let raw: Vec<u8> = (0..len).map(|i| seed.wrapping_add((i * 13) as u8)).collect();
        let (params, shards) = s2d_rs_encode(&raw).unwrap();
        let drop_pos = if params.r == 0 { usize::MAX } else { drop_idx % shards.len() };
        let subset: Vec<(u8, &[u8])> = shards
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != drop_pos)
            .map(|(i, s)| (i as u8, s.as_slice()))
            .collect();
        let recovered = s2d_rs_decode(raw.len(), &subset).unwrap();
        prop_assert_eq!(recovered, raw);
    }

    #[test]
    fn prop_window64_random_permutations_collapse_cleanly(
        mut seqs in prop::collection::btree_set(1u64..=64u64, 1..=64)
            .prop_map(|s| s.into_iter().collect::<Vec<_>>()),
        rot in 0usize..64usize,
    ) {
        let len = seqs.len();
        seqs.rotate_left(rot % len);
        let mut base = 0u64;
        let mut bm = 0u64;
        for &s in &seqs {
            let (nb, nbm) = consume_window64(base, bm, s).unwrap();
            prop_assert_eq!(nbm & 1, 0, "bitmap bit 0 must always normalize to 0");
            prop_assert!(consume_window64(nb, nbm, s).is_err());
            base = nb;
            bm = nbm;
        }
        if len == 64 {
            prop_assert_eq!((base, bm), (64, 0));
        }
    }

    #[test]
    fn prop_economics_and_settlement_1lemma_conservation(
        pool in 0u64..=u64::MAX,
        cur_bond in 0u64..=u64::MAX,
        cap in 0u64..=u64::MAX,
        ratio in 0u16..=10_000u16,
        n_recip in 1usize..=32usize,
        w1 in 0u16..=10_000u16,
        w2 in 0u16..=10_000u16,
    ) {
        let parts = distribute_divmod(pool, n_recip);
        prop_assert_eq!(parts.iter().map(|&x| x as u128).sum::<u128>(), pool as u128);

        let (tb, tq) = route_node_reward(cur_bond, pool, cap, ratio);
        prop_assert_eq!((tb as u128) + (tq as u128), pool as u128);
        prop_assert!(cur_bond.saturating_add(tb) <= cap.max(cur_bond));

        let w_rest = 10_000 - w1;
        let ws = winning_layer_split(pool, &[0, w1, w_rest]);
        prop_assert_eq!(ws[0], 0);
        prop_assert_eq!(ws.iter().map(|&x| x as u128).sum::<u128>(), pool as u128);

        let (_, payouts, rem) = cross_route_mode2(
            pool,
            &[
                CompNode { id: "A".into(), weight_bps: w1, matched_whole: true, route_id: [1u8; 32], children: vec![] },
                CompNode { id: "B".into(), weight_bps: w2, matched_whole: true, route_id: [2u8; 32], children: vec![] },
            ],
        );
        prop_assert_eq!(
            payouts.values().map(|&x| x as u128).sum::<u128>() + (rem as u128),
            pool as u128
        );

        // Extreme u64::MAX economic inputs must never panic or wrap around!
        let p = ProtocolParams::mainnet_v1();
        let _ = calc_transfer_fee_lemma(pool, 10_000_000);
        let _ = calc_min_goal_escrow(pool);
        let _ = calc_required_challenge_bond(300, pool, &p);
        let _ = calc_required_commit_deposit(pool, cap, p.goal_commit_window_blocks, &p);
    }
}

/// Anti-OOM length bombs & nesting depth bombs (`depth > 16`) must fail cleanly in microseconds.
#[test]
fn cbor_depth_and_length_bombs_rejected_safely() {
    // 1. Depth bomb: 18 nested 1-element arrays (`0x81 * 18 || 0x00`) -> MAX_CBOR_DEPTH = 16 rejects!
    let mut deep = vec![0x81u8; 18];
    deep.push(0x00);
    assert!(decode_strict_cbor(&deep).is_err());

    // 2. Anti-OOM huge byte string / array / map length headers
    let bombs: &[&[u8]] = &[
        &[0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // bstr len = u64::MAX
        &[0x7B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00], // tstr len = 4 GiB
        &[0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // array len = u64::MAX
        &[0xBB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // map len = u64::MAX
    ];
    for bomb in bombs {
        assert!(decode_strict_cbor(bomb).is_err());
        fuzz_all_protocol_struct_decoders(bomb);
    }

    // 3. `window64` near `u64::MAX` must never panic or overflow!
    let (b, bm) = consume_window64(u64::MAX - 2, 0, u64::MAX).unwrap();
    assert_eq!(b, u64::MAX - 2);
    assert_eq!(bm, 0b10);
    let (b2, bm2) = consume_window64(b, bm, u64::MAX - 1).unwrap();
    assert_eq!(b2, u64::MAX);
    assert_eq!(bm2, 0);
    assert!(consume_window64(b2, bm2, u64::MAX).is_err());
}

/// Full `4,177,408 B` (`16+4` Cauchy RS-FEC) + edge boundaries (`262,144`, `262,145`, `4,177,407`)
/// tested across multiple 4-shard erasure patterns & corrupted trailing zero-padding rejection.
#[test]
fn full_4mib_rs_fec_16_plus_4_and_edge_boundaries() {
    for &len in &[262_144usize, 262_145, 4_177_407, MAX_BLOCK_BODY_BYTES] {
        let raw: Vec<u8> = (0..len).map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8).collect();
        let (p, shards) = s2d_rs_encode(&raw).unwrap();
        if len == MAX_BLOCK_BODY_BYTES {
            assert_eq!((p.fec_scheme, p.k, p.r, p.shard_size, p.pad_bytes(len)), (1, 16, 4, 261_088, 0));
            // Drop 4 shards in 4 distinct adversarial patterns:
            // (all 4 parity, first 4 data, last 4 data, mixed 2 data + 2 parity)
            let drop_patterns: &[[usize; 4]] = &[
                [16, 17, 18, 19],
                [0, 1, 2, 3],
                [12, 13, 14, 15],
                [0, 7, 15, 18],
            ];
            for drops in drop_patterns {
                let subset: Vec<(u8, &[u8])> = shards
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| !drops.contains(i))
                    .map(|(i, s)| (i as u8, s.as_slice()))
                    .collect();
                assert_eq!(subset.len(), 16);
                let decoded = s2d_rs_decode(len, &subset).unwrap();
                assert_eq!(decoded, raw);
            }
        } else {
            // Drop maximum `p.r` data shards
            let subset: Vec<(u8, &[u8])> = shards
                .iter()
                .enumerate()
                .skip(p.r)
                .map(|(i, s)| (i as u8, s.as_slice()))
                .collect();
            let decoded = s2d_rs_decode(len, &subset).unwrap();
            assert_eq!(decoded, raw);
        }
    }

    // Corrupted non-zero trailing padding byte on `4_177_407` (`pad_bytes = 1`) MUST be rejected!
    let raw = vec![0xABu8; 4_177_407];
    let (_p, mut shards) = s2d_rs_encode(&raw).unwrap();
    // Corrupt last padding byte of data shard 15 (still valid length, non-zero pad!)
    *shards[15].last_mut().unwrap() = 0x01;
    let subset: Vec<(u8, &[u8])> = shards
        .iter()
        .take(16)
        .enumerate()
        .map(|(i, s)| (i as u8, s.as_slice()))
        .collect();
    assert!(s2d_rs_decode(4_177_407, &subset).is_err());
}

/// Regression test for the `u128 -> u64` fee overflow exploit caught during M2.5 audit:
/// `cu_declared = 2` and `priority_tip_lemma = (1u64 << 63) + 1` MUST return `Err`, NEVER wrap to `2 lemma`!
#[test]
fn compile_fee_tip_u128_overflow_never_wraps_to_tiny_fee() {
    struct TinyHist {
        net: Network,
        gh: [u8; 32],
        m0: HistoricalBlockMeta,
        r0: std::collections::BTreeMap<[u8; 32], RosterNodeLeaf>,
        params: ProtocolParams,
    }
    impl BlockHistoryView for TinyHist {
        fn network(&self) -> Network { self.net }
        fn genesis_hash(&self) -> [u8; 32] { self.gh }
        fn active_chain_hash(&self, _: u64) -> [u8; 32] { self.gh }
        fn block_meta(&self, h: u64) -> Option<HistoricalBlockMeta> {
            (h == 0).then(|| self.m0.clone())
        }
        fn roster_at(&self, h: u64) -> Option<std::collections::BTreeMap<[u8; 32], RosterNodeLeaf>> {
            (h == 0).then(|| self.r0.clone())
        }
        fn archivable_list_len(&self, _: u64) -> u64 { 0 }
        fn recovery_for_block(&self, _: u64) -> Option<&RecoveryTuple> { None }
        fn params_at(&self, _: u64) -> ProtocolParams { self.params.clone() }
        fn active_foundations_at(&self, _: u64) -> Vec<String> { vec!["mathlib-v4.36.0".into()] }
    }

    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x44; 32]).unwrap();
    let pk = kp.public_key();
    let nid = pk.derive_node_id();
    let bls = BlsSecretKey::keygen_ietf(&[0x55; 32], &[]).unwrap();
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x11; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x22; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: pk.clone(),
            seed_pubkey: bls.public_key(),
            reward_wallet: sha256(b"w0"),
            is_archive: true,
        }],
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };
    let (mut store, roots0) = MemStateStore::from_genesis(&genesis, &[], &params).unwrap();
    let gh = genesis.genesis_hash();

    // Give attacker wallet 10 QED (far less than 2^64, but > wrapped value 2 lemma!)
    let atk_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x99; 32]).unwrap();
    let atk_pk = atk_kp.public_key();
    let atk_wid = atk_pk.derive_wallet_id();
    let mut gas = lemmarium_protocol::state_leaves::GasSingletonLeaf::decode_canonical(
        &lemmarium_protocol::state_view::StateView::get_leaf(
            &store,
            lemmarium_protocol::state_view::StateTreeId::Gas,
            &lemmarium_protocol::state_leaves::key_gas_singleton(),
        )
        .unwrap(),
    )
    .unwrap();
    gas.total_supply += 10 * lemmarium_protocol::LEMMA_PER_QED;
    store.put(
        lemmarium_protocol::state_view::StateTreeId::Gas,
        lemmarium_protocol::state_leaves::key_gas_singleton(),
        gas.encode_canonical(),
    );
    store.put(
        lemmarium_protocol::state_view::StateTreeId::Gas,
        lemmarium_protocol::state_leaves::key_hash32(0x31, &atk_wid),
        lemmarium_protocol::state_leaves::WalletLeaf {
            balance: 10 * lemmarium_protocol::LEMMA_PER_QED,
            base_seq: 0,
            bitmap: 0,
            auth_pubkey_opt: Some(atk_pk.clone()),
        }
        .encode_canonical(),
    );

    // Craft malicious tx: cu = 2, priority_tip = (1 << 63) + 1 => u128 product = 2^64 + 2!
    let mut hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: gh,
        sender: atk_wid,
        sender_pubkey_opt: None,
        seq_num: 1,
        block_ref: 0,
        payload_head: TxPayloadHead::ProofSubmit {
            module_name: "Atk.Wrap".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 2,
            priority_tip_lemma: (1u64 << 63) + 1,
            deps_lock: std::collections::BTreeMap::new(),
            tags: vec![],
            goal_close: None,
            content_manifest: vec![ContentBlobRef {
                role: 1,
                cid: sha256(b"src"),
                raw_bytes: 3,
                chunk_root: sha256(b"src"),
            }],
        },
        sig: atk_kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let tx_cid = hdr.tx_cid();
    hdr.sig = atk_kp.sign_deterministic(&tx_cid).unwrap();

    let mut outcome = CommitteeOutcome {
        tx_cid,
        block_ref: 0,
        verdict_kind: 1,
        reject_kind: 0,
        verdict_hash: [0u8; 32],
        stub_cid: Some(sha256(b"stub")),
        goal_match: 0,
        matched_decl: None,
        used_dep_cids: vec![],
        transitive_axioms: vec![],
        exported_decls: vec![lemmarium_protocol::types::ExportedDecl {
            name: "overflow_thm".into(),
            kind: 1,
            type_hash: [0x11; 32],
        }],
    };
    outcome.verdict_hash = outcome.calc_verdict_hash(Network::Devnet, &gh, "mathlib-v4.36.0");
    let oh = outcome.outcome_hash();
    let mut att = CommitteeAttestation {
        checker_node_id: nid,
        nonce: [0x77; 32],
        heartbeats_raw: 1_000,
        sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let rdig = att.reveal_digest(Network::Devnet, &gh, &tx_cid, 0, &oh);
    att.sig = kp.sign_deterministic(&rdig).unwrap();
    let cert = CommitteeOutcomeCert {
        attempt: 0,
        outcome,
        attestations: vec![att],
    };
    let cert_hash = cert.cert_hash();
    let rec = TxExecutionRecord {
        tx_header: hdr,
        outcome_cert: cert,
        stub_lean_zstd: Some(b"stub".to_vec()),
        goal_statements_zstd: vec![],
    };
    let mut recs = std::collections::BTreeMap::new();
    recs.insert(tx_cid, rec);

    let mut r0 = std::collections::BTreeMap::new();
    r0.insert(
        nid,
        RosterNodeLeaf::decode_canonical(
            &lemmarium_protocol::state_view::StateView::get_leaf(
                &store,
                lemmarium_protocol::state_view::StateTreeId::Roster,
                &lemmarium_protocol::state_leaves::key_hash32(0x01, &nid),
            )
            .unwrap(),
        )
        .unwrap(),
    );
    let hist = TinyHist {
        net: Network::Devnet,
        gh,
        m0: HistoricalBlockMeta {
            header_hash: roots0.genesis_state_hash,
            timestamp_utc: 0,
            next_block_seed: [0x11; 32],
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        },
        r0,
        params,
    };
    let reveal = bls.sign_pop(&bls_seed_reveal_digest(Network::Devnet, &gh, 1, &[0x11; 32]));
    let mut body = BlockBody::default();
    body.executed_tx_refs.push((tx_cid, cert_hash));
    let res = build_candidate_block(&store, &hist, &LipRegistry::new(), 1, nid, 0, 1_700_000_060, reveal, body, &recs, false);
    assert_eq!(res, Err(BlockError::ProtocolRule("compile f_tip overflow")));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Differential fuzz: incremental `JmtTree` (insert, overwrite, delete, preview_root_with_mutations,
    /// `prove`) MUST match stateless `jmt_root` & `jmt_prove` bit-for-bit across 256 random mutation traces!
    #[test]
    fn incremental_jmt_tree_matches_stateless_jmt_root_and_prove(
        ops in prop::collection::vec((0u8..48u8, prop::option::of(prop::collection::vec(any::<u8>(), 0..32))), 1..120),
        preview_ops in prop::collection::vec((0u8..48u8, prop::option::of(prop::collection::vec(any::<u8>(), 0..32))), 0..20),
        probe_keys in prop::collection::vec(0u8..64u8, 1..16),
    ) {
        let mut map = std::collections::BTreeMap::<Vec<u8>, Vec<u8>>::new();
        let mut tree = JmtTree::new();

        for (k_id, v_opt) in ops {
            let key = vec![0x31, k_id];
            match v_opt {
                Some(v) => {
                    map.insert(key.clone(), v.clone());
                    tree.insert_raw(&key, &v);
                }
                None => {
                    map.remove(&key);
                    tree.remove_raw(&key);
                }
            }
        }

        let refs: Vec<(&[u8], &[u8])> = map.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let expected_root = jmt_root(&refs).unwrap();
        prop_assert_eq!(tree.root(), expected_root);

        // Verify `preview_root_with_mutations` matches applying those mutations to `map` without mutating `tree`
        let mut preview_map = map.clone();
        let owned_muts: Vec<(Vec<u8>, Option<Vec<u8>>)> = preview_ops
            .into_iter()
            .map(|(k_id, v_opt)| (vec![0x31, k_id], v_opt))
            .collect();
        for (k, v_opt) in &owned_muts {
            match v_opt {
                Some(v) => { preview_map.insert(k.clone(), v.clone()); }
                None => { preview_map.remove(k); }
            }
        }
        let mut_refs: Vec<(&[u8], Option<&[u8]>)> = owned_muts
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_deref()))
            .collect();
        let prev_refs: Vec<(&[u8], &[u8])> = preview_map.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        prop_assert_eq!(tree.preview_root_with_mutations(&mut_refs), jmt_root(&prev_refs).unwrap());
        // Original tree must be completely untouched by preview!
        prop_assert_eq!(tree.root(), expected_root);

        // Verify `JmtTree::prove` == stateless `jmt_prove` for both present and absent keys!
        for pk_id in probe_keys {
            let pk = vec![0x31, pk_id];
            let inc_proof = tree.prove(&pk);
            let ref_proof = jmt_prove(&refs, &pk).unwrap();
            prop_assert_eq!(&inc_proof, &ref_proof);
            if let Some(val) = map.get(&pk) {
                prop_assert!(jmt_verify_inclusion(&expected_root, &pk, val, &inc_proof));
            } else {
                prop_assert!(jmt_verify_non_existence(&expected_root, &pk, &inc_proof));
            }
        }
    }
}
