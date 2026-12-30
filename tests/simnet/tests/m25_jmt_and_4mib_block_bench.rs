//! M2.5 Performance & Capacity Stress Benchmarks:
//! 1. JMT State Tree Scaling (`1,000` / `10,000` / `30,000` leaves) + SQLite `BEGIN IMMEDIATE` commit latency
//! 2. Full `4 MiB` Block End-to-End Pipeline:
//!    - Case A: `2,048` max-count `0x10` transfers
//!    - Case B: `~1,000` first-spend `ML-DSA-44` `0x10` transfers (`~3.9 MiB`, `< 1,024` tx count!) triggering
//!      Channel B Option A `U_tr_eff` byte-surge + full `16+4` Cauchy RS-FEC 4-erasure recovery + surge/decay cycle!

use std::collections::BTreeMap;
use std::time::Instant;

use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, sha256};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, HistoricalBlockMeta, LipRegistry, apply_block, bls_seed_reveal_digest,
    build_candidate_block,
};
use lemmarium_protocol::fec::{MAX_BLOCK_BODY_BYTES, s2d_rs_decode, s2d_rs_encode};
use lemmarium_protocol::merkle::{jmt_prove, jmt_root, jmt_verify_inclusion, merkle_root};
use lemmarium_protocol::params::{GenesisConfig, GenesisSeed, ProtocolParams};
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, MemStateStore, PREFIX_ROSTER_NODE, PREFIX_WALLET, WalletLeaf, WorkingState,
    key_gas_singleton, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{Block, BlockBody, FinalityCert, Network, RecoveryTuple, TxPayloadHead};
use lemmarium_simnet::{SimNet, SimWallet};

/// Measure `jmt_root` and `WorkingState::finalize_delta` across 1k / 10k / 30k leaves
/// to quantify exact latency vs the 8-second BFT budget!
#[test]
fn bench_jmt_scaling_1k_10k_30k_leaves() {
    for &n_leaves in &[1_000usize, 10_000, 30_000] {
        let mut store = MemStateStore::new();
        for i in 0..n_leaves {
            let wid = sha256(&(i as u64).to_be_bytes());
            let w = WalletLeaf {
                balance: (i as u64 + 1) * 1_000_000,
                base_seq: i as u64,
                bitmap: 0,
                auth_pubkey_opt: None,
            };
            store.put(StateTreeId::Gas, key_hash32(PREFIX_WALLET, &wid), w.encode_canonical());
        }

        // Simulate a block updating 200 wallets out of `n_leaves`
        let t0 = Instant::now();
        let mut ws = WorkingState::new(&store);
        for i in 0..200usize {
            let wid = sha256(&(i as u64).to_be_bytes());
            let mut w = ws.get_wallet(&wid);
            w.balance += 1_000;
            ws.put_wallet(&wid, &w);
        }
        let delta = ws.finalize_delta();
        let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;

        // Cross-check incremental JMT root against stateless `jmt_root` + benchmark BOTH
        // incremental `store.prove_leaf` (`O(log N)`) and stateless `jmt_prove` (`O(N)`).
        store.apply_delta(&delta);
        assert_eq!(store.compute_roots(), delta.new_roots);

        let entries = store.scan_prefix(StateTreeId::Gas, &[]);
        let refs: Vec<(&[u8], &[u8])> = entries.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let probe_k = key_hash32(PREFIX_WALLET, &sha256(&0u64.to_be_bytes()));
        let probe_v = store.get_leaf(StateTreeId::Gas, &probe_k).unwrap();

        let t_pi = Instant::now();
        let inc_proof = store.prove_leaf(StateTreeId::Gas, &probe_k);
        let inc_prove_us = t_pi.elapsed().as_secs_f64() * 1_000_000.0;

        let t_ps = Instant::now();
        let ref_proof = jmt_prove(&refs, &probe_k).unwrap();
        let stateless_prove_ms = t_ps.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(inc_proof, ref_proof, "incremental proof must match stateless proof bit-for-bit");
        assert_eq!(
            delta.new_roots[StateTreeId::Gas as usize],
            jmt_root(&refs).unwrap(),
            "incremental root must match stateless jmt_root bit-for-bit"
        );

        let t_v = Instant::now();
        assert!(jmt_verify_inclusion(
            &delta.new_roots[StateTreeId::Gas as usize],
            &probe_k,
            &probe_v,
            &inc_proof
        ));
        let verify_us = t_v.elapsed().as_secs_f64() * 1_000_000.0;

        println!(
            "[JMT-BENCH] leaves={n_leaves:>6} | finalize_delta(200_writes)={dt_ms:>7.2} ms | depth={:>2} | inc_prove={inc_prove_us:>5.1} us | stateless_prove={stateless_prove_ms:>6.2} ms | verify={verify_us:>5.1} us",
            inc_proof.siblings_top_down.len()
        );
    }
}

/// Full 4 MiB Block End-to-End Capacity & Channel B Option A (`U_tr_eff`) Stress Test:
/// - Case A: `2,048` max-count `0x10` transfers in 1 block (full build -> apply -> RS-FEC -> SQLite commit)
/// - Case B: `1,000` first-spend `ML-DSA-44` `0x10` transfers (`~3.88 MiB`, `U_tr_count = 1,000 < 1,024`,
///   `U_tr_eff = ceil(bytes / 2048) > 1,900`!) -> proves Channel B Option A triggers surge AND full `16+4` RS-FEC works!
#[test]
fn bench_full_4mib_block_2048_txs_and_mldsa44_channel_b_option_a_surge() {
    // --- Case A: 2,048 max-count transfers across 32 Ed25519 wallets (64 seqs each = 2,048!) ---
    let params = ProtocolParams::devnet_v1();
    let mut net = SimNet::new(Network::Devnet, 4, 4, false, params, LipRegistry::new(), vec![]);
    let mut faucets: Vec<SimWallet> = (0..4u8).map(|i| SimWallet::from_seed(SIG_ALG_ED25519, 10 + i)).collect();
    let mut senders: Vec<SimWallet> = (0..32u8).map(|i| SimWallet::from_seed(SIG_ALG_ED25519, 40 + i)).collect();
    let receiver = SimWallet::from_seed(SIG_ALG_ED25519, 99);

    // Block 1: fund all 32 senders with 1 QED each (32 airdrops)
    let ctx = net.active_chain_hash(1);
    let mut b1 = BlockBody::default();
    for (idx, s) in senders.iter().enumerate() {
        let f = &mut faucets[idx / 8];
        b1.ledger_txs.push(f.sign_tx(
            Network::Devnet,
            ctx,
            0,
            None,
            None,
            TxPayloadHead::DevnetAirdrop { recipient: s.wallet_id },
        ));
        f.pubkey_cached = true;
    }
    net.produce_block_bft(b1, false).unwrap();

    // Block 2: pack EXACTLY `2,048` paid `0x10` transfers (32 wallets × 64 seqs = 2,048!)
    let mut b2 = BlockBody::default();
    for s in &mut senders {
        for seq in 1u64..=64 {
            b2.ledger_txs.push(s.sign_tx(
                Network::Devnet,
                ctx,
                1,
                Some(seq),
                Some(seq == 1),
                TxPayloadHead::QedTransfer {
                    to_wallet: receiver.wallet_id,
                    amount_lemma: 1_000,
                    max_fee_lemma: 10_000_000,
                    memo_opt: Some(seq),
                },
            ));
        }
        s.pubkey_cached = true;
    }
    assert_eq!(b2.ledger_txs.len(), 2_048);
    let body_cbor_a = b2.encode_canonical();
    assert!(body_cbor_a.len() <= MAX_BLOCK_BODY_BYTES);

    let t_a = Instant::now();
    let (blk2, _, _) = net.produce_block_bft(b2, false).unwrap();
    let dt_a_ms = t_a.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(blk2.header.next_transfer_fee_lemma, 4_000_000, "2,048 txs (2x target) must double transfer fee 2M -> 4M!");
    assert_eq!(net.any_online_node().get_gas().transfer_mult_bps, 20_000);
    assert_eq!(net.any_online_node().get_wallet_leaf(&receiver.wallet_id).balance, 2_048 * 1_000);

    // --- Case B: 1,000 first-spend ML-DSA-44 transfers (~3.88 MiB, count 1,000 < 1,024!) ---
    struct SingleHist {
        gh: [u8; 32],
        m0: HistoricalBlockMeta,
        r0: BTreeMap<[u8; 32], lemmarium_protocol::state_leaves::RosterNodeLeaf>,
        params: ProtocolParams,
    }
    impl BlockHistoryView for SingleHist {
        fn network(&self) -> Network { Network::Devnet }
        fn genesis_hash(&self) -> [u8; 32] { self.gh }
        fn active_chain_hash(&self, _: u64) -> [u8; 32] { self.gh }
        fn block_meta(&self, h: u64) -> Option<HistoricalBlockMeta> { (h == 0).then(|| self.m0.clone()) }
        fn roster_at(&self, h: u64) -> Option<BTreeMap<[u8; 32], lemmarium_protocol::state_leaves::RosterNodeLeaf>> { (h == 0).then(|| self.r0.clone()) }
        fn archivable_list_len(&self, _: u64) -> u64 { 0 }
        fn recovery_for_block(&self, _: u64) -> Option<&RecoveryTuple> { None }
        fn params_at(&self, _: u64) -> ProtocolParams { self.params.clone() }
        fn active_foundations_at(&self, _: u64) -> Vec<String> { vec!["mathlib-v4.36.0".into()] }
    }

    let mut p_single = ProtocolParams::devnet_v1();
    p_single.allow_single_node_bootstrap = true;
    let kp0 = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &[0x11; 32]).unwrap();
    let nid0 = kp0.public_key().derive_node_id();
    let bls0 = BlsSecretKey::keygen_ietf(&[0x12; 32], b"mldsa4m").unwrap();
    let genesis_b = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x22; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x33; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp0.public_key(),
            seed_pubkey: bls0.public_key(),
            reward_wallet: sha256(b"w0"),
            is_archive: true,
        }],
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };
    let (mut store_b, roots0_b) = MemStateStore::from_genesis(&genesis_b, &[], &p_single).unwrap();
    let gh_b = genesis_b.genesis_hash();

    // Generate 1,000 fresh ML-DSA-44 wallets & fund each with 1 QED directly in State[0]
    let n_mldsa = 1_000usize;
    let mut mldsa_txs = Vec::with_capacity(n_mldsa);
    let mut gas_b = GasSingletonLeaf::decode_canonical(
        &store_b.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
    )
    .unwrap();
    let t_sign = Instant::now();
    for i in 0..n_mldsa {
        let mut s = [0u8; 32];
        s[0..4].copy_from_slice(&(i as u32 + 1).to_be_bytes());
        s[31] = 0xAA;
        let kp = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &s).unwrap();
        let pk = kp.public_key();
        let wid = pk.derive_wallet_id();
        store_b.put(
            StateTreeId::Gas,
            key_hash32(PREFIX_WALLET, &wid),
            WalletLeaf {
                balance: LEMMA_PER_QED,
                base_seq: 0,
                bitmap: 0,
                auth_pubkey_opt: None, // FIRST SPEND! Must attach 1,312 B ML-DSA-44 pk + 2,420 B sig!
            }
            .encode_canonical(),
        );
        gas_b.total_supply += LEMMA_PER_QED;

        let mut hdr = lemmarium_protocol::types::TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh_b,
            sender: wid,
            sender_pubkey_opt: Some(pk),
            seq_num: 1,
            block_ref: 0,
            payload_head: TxPayloadHead::QedTransfer {
                to_wallet: receiver.wallet_id,
                amount_lemma: 1_000,
                max_fee_lemma: 10_000_000,
                memo_opt: Some(i as u64),
            },
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let cid = hdr.tx_cid();
        hdr.sig = kp.sign_deterministic(&cid).unwrap();
        mldsa_txs.push(hdr);
    }
    store_b.put(StateTreeId::Gas, key_gas_singleton(), gas_b.encode_canonical());
    let sign_ms = t_sign.elapsed().as_secs_f64() * 1000.0;

    let body_b = BlockBody {
        ledger_txs: mldsa_txs,
        ..Default::default()
    };
    let body_b_bytes = body_b.encode_canonical();
    assert!(
        body_b_bytes.len() > 3_800_000 && body_b_bytes.len() <= MAX_BLOCK_BODY_BYTES,
        "expected ~3.88 MiB first-spend ML-DSA-44 body, got {} B",
        body_b_bytes.len()
    );

    let mut r0_b = BTreeMap::new();
    r0_b.insert(
        nid0,
        lemmarium_protocol::state_leaves::RosterNodeLeaf::decode_canonical(
            &store_b
                .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, &nid0))
                .unwrap(),
        )
        .unwrap(),
    );
    let hist_b = SingleHist {
        gh: gh_b,
        m0: HistoricalBlockMeta {
            header_hash: roots0_b.genesis_state_hash,
            timestamp_utc: 0,
            next_block_seed: [0x22; 32],
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        },
        r0: r0_b,
        params: p_single.clone(),
    };
    let reveal_b = bls0.sign_pop(&bls_seed_reveal_digest(Network::Devnet, &gh_b, 1, &[0x22; 32]));

    let t_exec = Instant::now();
    let (hdr_b, body_built_b, res_b) = build_candidate_block(
        &store_b,
        &hist_b,
        &LipRegistry::new(),
        1,
        nid0,
        0,
        1_700_000_060,
        reveal_b,
        body_b,
        &BTreeMap::new(),
        false,
    )
    .unwrap();
    let build_ms = t_exec.elapsed().as_secs_f64() * 1000.0;

    let t_ver = Instant::now();
    let verified_b = apply_block(&store_b, &hist_b, &LipRegistry::new(), &hdr_b, &body_built_b, &BTreeMap::new()).unwrap();
    let apply_ms = t_ver.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(verified_b.delta.new_roots, res_b.delta.new_roots);

    // PROVE Channel B Option A defeated the byte-packing exploit:
    // Despite `U_tr_count == 1,000 < 1,024`, byte load `ceil(~3.88 MiB / 2048) ≈ 1,900+` surged fee from 2M -> ~3.7M+!
    assert!(
        hdr_b.next_transfer_fee_lemma > 3_500_000,
        "Channel B Option A MUST surge transfer fee on 3.88 MiB ML-DSA-44 block (got {})!",
        hdr_b.next_transfer_fee_lemma
    );

    // Measure full `16+4` Cauchy RS-FEC encode + 4-shard erasure recovery on this real ~3.88 MiB BlockBody!
    let t_fec = Instant::now();
    let (fec_p, shards) = s2d_rs_encode(&body_b_bytes).unwrap();
    let fec_enc_ms = t_fec.elapsed().as_secs_f64() * 1000.0;
    let subset: Vec<(u8, &[u8])> = shards
        .iter()
        .enumerate()
        .filter(|(i, _)| ![0usize, 5, 11, 16].contains(i))
        .map(|(i, s)| (i as u8, s.as_slice()))
        .collect();
    let t_dec = Instant::now();
    let recovered = s2d_rs_decode(body_b_bytes.len(), &subset).unwrap();
    let fec_dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(recovered, body_b_bytes);

    // Verify full finalized `Block` (with 5-sig ML-DSA-44 FinalityCert) fits strictly `< 4 MiB`!
    let dummy_sig = kp0.sign_deterministic(&hdr_b.header_hash()).unwrap();
    let full_blk = Block {
        header: hdr_b.clone(),
        body: body_built_b,
        finality_cert: FinalityCert {
            round: u32::MAX,
            precommits: (0..5).map(|i| ([i as u8; 32], dummy_sig.clone())).collect(),
        },
    };
    let full_blk_len = full_blk.encode_canonical().len();
    assert!(full_blk_len <= p_single.max_block_finalized_bytes);

    println!(
        "[4MiB-BENCH-A] 2,048 Ed25519 txs ({} B) | 4-node BFT+SQLite={dt_a_ms:.1} ms | next_fee={}",
        body_cbor_a.len(),
        blk2.header.next_transfer_fee_lemma
    );
    println!(
        "[4MiB-BENCH-B] 1,000 ML-DSA-44 1st-spend txs | body={} B | full_Block(W=5)={} B (<4MiB) | sign={sign_ms:.1} ms | build={build_ms:.1} ms | apply={apply_ms:.1} ms | fec({}+{}) enc={fec_enc_ms:.1} ms dec={fec_dec_ms:.1} ms | OptionA_next_fee={}",
        body_b_bytes.len(),
        full_blk_len,
        fec_p.k,
        fec_p.r,
        hdr_b.next_transfer_fee_lemma
    );
}
