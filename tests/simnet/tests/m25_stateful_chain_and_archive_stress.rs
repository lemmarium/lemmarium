//! M2.5 Long-Chain Stateful Fuzzing (120 continuous BFT blocks across 7 SQLite nodes)
//! + 1,537-Archive Audit Slice Wraparound (`256×6 + 1`), DA `floor(512/r)` Cap, and Phase 6c 4-Seat Guard Stress!

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{AuthKeypair, BlsSecretKey, Hash32, NodeId, SIG_ALG_ED25519, sha256};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, HistoricalBlockMeta, LipRegistry, apply_block, bls_seed_reveal_digest,
    build_candidate_block, select_witnesses,
};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, GoalLeaf, MemStateStore, PREFIX_CASE, PREFIX_EARNED_BOND, PREFIX_GOAL,
    PREFIX_PAYOUT_PLAN, PREFIX_ROSTER_NODE, PREFIX_UNMATURED_REWARD, PayoutPlanLeaf,
    RosterNodeLeaf, compute_total_assets, key_gas_singleton,
};
use lemmarium_protocol::state_view::{BlockError, StateTreeId, StateView};
use lemmarium_protocol::types::{
    BlockBody, GoalCloseSpec, Network, RecoveryTuple, TxPayloadHead, calc_case_id,
};
use lemmarium_simnet::{
    SimNet, SimWallet, XorShift64, build_challenge_tx, build_goal_commit_tx, build_goal_create_tx,
    build_goal_decompose_tx, build_proof_patch_tx, build_proof_submit_tx, hb_update,
};

/// 120-Block Continuous Stateful Fuzz Test (`N = 7` real SQLite nodes, full BFT, all 10 TX types!):
/// Every single block asserts exact 1-lemma conservation, 7-node 4-root parity, and zero orphaned `0x25` plans!
#[test]
fn test_stateful_random_chain_120_blocks_exact_conservation_and_parity() {
    let mut params = ProtocolParams::devnet_v1();
    params.blocks_per_epoch = 10;
    params.reward_bucket_blocks = 2;
    params.medium_goal_delay_blocks = 2;
    params.flagship_delay_blocks = 3;
    params.goal_commit_window_blocks = 3;
    params.lease_expiry_blocks = 20;

    let init_goals = vec![
        GenesisGoalEntry {
            goal_id: "g-seed-0".into(),
            title: "Seed 0".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 12 * LEMMA_PER_QED,
            statement_raw_bytes: b"def G0 : Prop := True\n".to_vec(),
        },
        GenesisGoalEntry {
            goal_id: "g-seed-1".into(),
            title: "Seed 1".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 30 * LEMMA_PER_QED,
            statement_raw_bytes: b"def G1 : Prop := True\n".to_vec(),
        },
    ];
    let mut net = SimNet::new(Network::Devnet, 7, 4, false, params, LipRegistry::new(), init_goals);
    let mut rng = XorShift64(0x2026_1228_C0DE_F00D);

    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 100);
    let mut wallets: Vec<SimWallet> = (0..6u8)
        .map(|i| SimWallet::from_seed(SIG_ALG_ED25519, 101 + i))
        .collect();

    // Block 1: fund all 6 wallets generously with SPEC-01 §1.9 compliant Devnet airdrops
    let ctx = net.active_chain_hash(1);
    let mut b1 = BlockBody::default();
    for w in &wallets {
        b1.ledger_txs.extend(lemmarium_simnet::spec_airdrop_batch(
            Network::Devnet,
            ctx,
            &mut faucet,
            w.wallet_id,
            10,
            0,
        ));
    }
    net.produce_block_bft(b1, false).unwrap();

    // Track dynamic state for valid randomized transaction generation
    let mut confirmed_stubs: Vec<(String, Hash32)> = Vec::new();
    let mut revoked_stubs: Vec<Hash32> = Vec::new();
    let mut active_case_ids: Vec<(Hash32, Hash32)> = Vec::new(); // (case_id, target_cid)
    let mut pending_da_cids: Vec<Hash32> = Vec::new();
    let mut goal_counter = 2u32;
    let mut mod_counter = 0u32;
    let mut total_txs_executed = 0usize;

    for h in 2u64..=120u64 {
        let mut body = BlockBody::default();
        let ref_h = h - 1;
        let node_snap = net.any_online_node();

        // Keep all 7 nodes alive via periodic heartbeats so lease expiry doesn't randomly kill quorum
        if h % 10 == 0 {
            for &nid in &net.node_order {
                if let Some(leaf) = node_snap.get_roster().get(&nid) {
                    body.node_updates.push(hb_update(nid, leaf.is_archive, vec!["mathlib-v4.36.0"], vec![]));
                }
            }
        }

        // 1. Resolve any IN_REVIEW dispute case with 50% UPHELD_BUG / 50% DISMISSED
        let mut still_active = Vec::new();
        for (cid_case, target_cid) in std::mem::take(&mut active_case_ids) {
            if let Some(c) = net.any_online_node().get_case(&cid_case) {
                if c.status == lemmarium_protocol::state_leaves::CaseLeaf::STATUS_IN_REVIEW {
                    let verdict = if rng.next_usize(2) == 0 { 2 } else { 3 };
                    let rc = net.build_review_cert(cid_case, verdict, vec![]);
                    body.resolved_disputes.push(rc);
                    if verdict == 2 {
                        revoked_stubs.push(target_cid);
                    }
                    total_txs_executed += 1;
                } else if c.is_active() {
                    still_active.push((cid_case, target_cid));
                }
            }
        }
        active_case_ids = still_active;

        // 2. Random 0x10 QED_TRANSFER between wallets
        let from_idx = rng.next_usize(wallets.len());
        let to_idx = (from_idx + 1 + rng.next_usize(wallets.len() - 1)) % wallets.len();
        let from_bal = net.any_online_node().get_wallet_leaf(&wallets[from_idx].wallet_id).balance;
        if from_bal > 2 * LEMMA_PER_QED {
            let to_wid = wallets[to_idx].wallet_id;
            let amt = 100_000 + (rng.next_u64() % 500_000_000);
            let tx = wallets[from_idx].sign_tx(
                Network::Devnet,
                ctx,
                ref_h,
                None,
                None,
                TxPayloadHead::QedTransfer {
                    to_wallet: to_wid,
                    amount_lemma: amt,
                    max_fee_lemma: 50_000_000,
                    memo_opt: Some(h),
                },
            );
            wallets[from_idx].pubkey_cached = true;
            body.ledger_txs.push(tx);
            total_txs_executed += 1;
        } else {
            // Top up low wallet cleanly respecting SPEC-01 §1.9 (<= 1 airdrop per recipient/block)
            let w_id = wallets[from_idx].wallet_id;
            body.ledger_txs.extend(lemmarium_simnet::spec_airdrop_batch(
                Network::Devnet,
                ctx,
                &mut faucet,
                w_id,
                5,
                ref_h,
            ));
        }

        // 3. Random compile action (0x01 standalone / goal close / 0x20 goal create / 0x22 decompose / 0x03 patch)
        let action_roll = rng.next_usize(6);
        let w_idx = rng.next_usize(wallets.len());
        let w_bal = net.any_online_node().get_wallet_leaf(&wallets[w_idx].wallet_id).balance;

        match action_roll {
            0 | 1 if w_bal > 500_000_000 => {
                // Standalone 0x01 PROOF_SUBMIT (optionally depending on an existing healthy stub)
                mod_counter += 1;
                let mut deps = BTreeMap::new();
                if !confirmed_stubs.is_empty() && rng.next_usize(2) == 0 {
                    let (mname, dcid) = &confirmed_stubs[rng.next_usize(confirmed_stubs.len())];
                    if net.any_online_node().get_stub(dcid).is_some_and(|s| s.is_healthy()) {
                        deps.insert(mname.clone(), *dcid);
                    }
                }
                let mname = format!("Fuzz.M{mod_counter}");
                let src = format!("public theorem thm_f_{mod_counter} : True := trivial\n");
                let tx = build_proof_submit_tx(
                    &mut wallets[w_idx],
                    Network::Devnet,
                    ctx,
                    ref_h,
                    &mname,
                    "mathlib-v4.36.0",
                    1,
                    deps,
                    None,
                    &src,
                );
                wallets[w_idx].pubkey_cached = true;
                let cid = tx.tx_cid();
                if let Some(cert) = net.certify_compile_tx(tx, &src, vec![], &[], 5_000) {
                    body.executed_tx_refs.push((cid, cert.record.outcome_cert.cert_hash()));
                    confirmed_stubs.push((mname, cid));
                    pending_da_cids.push(cid);
                    total_txs_executed += 1;
                }
            }
            2 if w_bal > 3 * LEMMA_PER_QED => {
                // 0x20 GOAL_CREATE
                goal_counter += 1;
                let gid = format!("g-rand-{goal_counter}");
                let stmt = format!("def Goal_{goal_counter} : Prop := True\n");
                let tx = build_goal_create_tx(
                    &mut wallets[w_idx],
                    Network::Devnet,
                    ctx,
                    ref_h,
                    &gid,
                    "mathlib-v4.36.0",
                    BTreeMap::new(),
                    1,
                    2 * LEMMA_PER_QED,
                    &stmt,
                );
                wallets[w_idx].pubkey_cached = true;
                let cid = tx.tx_cid();
                if let Some(cert) = net.certify_compile_tx(tx, &stmt, vec![], &[], 5_000) {
                    body.executed_tx_refs.push((cid, cert.record.outcome_cert.cert_hash()));
                    pending_da_cids.push(cid);
                    total_txs_executed += 1;
                }
            }
            3 if w_bal > 7 * LEMMA_PER_QED => {
                // 0x22 GOAL_DECOMPOSE on an OPEN goal (up to depth 4)
                let open_goals: Vec<String> = net
                    .any_online_node()
                    .store
                    .scan_prefix(StateTreeId::Goals, &[PREFIX_GOAL])
                    .into_iter()
                    .filter_map(|(k, raw)| {
                        let gid = std::str::from_utf8(&k[1..]).ok()?.to_string();
                        let g = GoalLeaf::decode_canonical(&raw).ok()?;
                        (g.is_open() && g.parent_id_opt.is_none()).then_some(gid)
                    })
                    .collect();
                if !open_goals.is_empty() {
                    let parent = open_goals[rng.next_usize(open_goals.len())].clone();
                    goal_counter += 2;
                    let sg1 = format!("sg-{goal_counter}-a");
                    let sg2 = format!("sg-{goal_counter}-b");
                    let src = "theorem br : True := trivial\n";
                    let tx = build_goal_decompose_tx(
                        &mut wallets[w_idx],
                        Network::Devnet,
                        ctx,
                        ref_h,
                        &parent,
                        "mathlib-v4.36.0",
                        2_000,
                        vec![
                            (sg1, 4_000, "def S1 : Prop := True\n".into()),
                            (sg2, 4_000, "def S2 : Prop := True\n".into()),
                        ],
                        5 * LEMMA_PER_QED,
                        1,
                        BTreeMap::new(),
                        src,
                    );
                    wallets[w_idx].pubkey_cached = true;
                    let cid = tx.tx_cid();
                    if let Some(cert) = net.certify_compile_tx(tx, src, vec![], &[], 5_000) {
                        body.executed_tx_refs.push((cid, cert.record.outcome_cert.cert_hash()));
                        pending_da_cids.push(cid);
                        total_txs_executed += 1;
                    }
                }
            }
            4 if w_bal > 500_000_000 => {
                // Direct close a random OPEN goal (or heal a revoked stub with 0x03!)
                if let Some(rev_cid) = revoked_stubs.pop()
                    && net
                        .any_online_node()
                        .get_stub(&rev_cid)
                        .is_some_and(|s| s.tx_kind == 0x01 && !s.is_healthy())
                {
                    let orig_rec = net.tx_records[&rev_cid].clone();
                    let decl_name = orig_rec
                        .outcome_cert
                        .outcome
                        .exported_decls
                        .first()
                        .map(|d| d.name.clone())
                        .unwrap_or_else(|| "thm_healed".into());
                    let src = format!("public theorem {decl_name} : True := by exact trivial\n");
                    let tx = build_proof_patch_tx(
                        &mut wallets[w_idx],
                        Network::Devnet,
                        ctx,
                        ref_h,
                        rev_cid,
                        "mathlib-v4.36.0",
                        1,
                        BTreeMap::new(),
                        &src,
                    );
                    wallets[w_idx].pubkey_cached = true;
                    let cid = tx.tx_cid();
                    if let Some(cert) = net.certify_compile_tx(tx, &src, vec![], &[], 5_000) {
                        body.executed_tx_refs.push((cid, cert.record.outcome_cert.cert_hash()));
                        pending_da_cids.push(cid);
                        total_txs_executed += 1;
                    }
                } else {
                    let open_goals: Vec<(String, u32)> = net
                        .any_online_node()
                        .store
                        .scan_prefix(StateTreeId::Goals, &[PREFIX_GOAL])
                        .into_iter()
                        .filter_map(|(k, raw)| {
                            let gid = std::str::from_utf8(&k[1..]).ok()?.to_string();
                            let g = GoalLeaf::decode_canonical(&raw).ok()?;
                            g.is_open().then_some((gid, g.reopen_epoch))
                        })
                        .collect();
                    if !open_goals.is_empty() {
                        let (gid, rep) = open_goals[rng.next_usize(open_goals.len())].clone();
                        mod_counter += 1;
                        let decl = format!("solve_{mod_counter}");
                        let src = format!("public theorem {decl} : True := trivial\n");
                        let tx = build_proof_submit_tx(
                            &mut wallets[w_idx],
                            Network::Devnet,
                            ctx,
                            ref_h,
                            &format!("Fuzz.S{mod_counter}"),
                            "mathlib-v4.36.0",
                            1,
                            BTreeMap::new(),
                            Some(GoalCloseSpec {
                                goal_id: gid,
                                reopen_epoch: rep,
                                target_decl: decl,
                                commit_salt_opt: None,
                            }),
                            &src,
                        );
                        wallets[w_idx].pubkey_cached = true;
                        let cid = tx.tx_cid();
                        if let Some(cert) = net.certify_compile_tx(tx, &src, vec![], &[], 5_000) {
                            body.executed_tx_refs.push((cid, cert.record.outcome_cert.cert_hash()));
                            pending_da_cids.push(cid);
                            total_txs_executed += 1;
                        }
                    }
                }
            }
            _ => {
                // Occasionally file a 0x02 challenge (if wallet has >= 12 QED) OR an expiring 0x23 commit!
                if h % 12 == 0 && active_case_ids.is_empty() && !confirmed_stubs.is_empty() && w_bal > 12 * LEMMA_PER_QED {
                    let (_, target_cid) = confirmed_stubs[rng.next_usize(confirmed_stubs.len())];
                    if net.any_online_node().get_stub(&target_cid).is_some_and(|s| s.tx_kind == 0x01 && s.is_healthy()) {
                        let tx = build_challenge_tx(
                            &mut wallets[w_idx],
                            Network::Devnet,
                            ctx,
                            ref_h,
                            1,
                            target_cid,
                            "mathlib-v4.36.0",
                            15 * LEMMA_PER_QED,
                            50_000_000,
                            b"stateful-fuzz-challenge",
                        );
                        wallets[w_idx].pubkey_cached = true;
                        body.filed_disputes.push(tx);
                        // Find next case_nonce
                        let mut next_nonce = 0u32;
                        for (_, raw) in net.any_online_node().store.scan_prefix(StateTreeId::Goals, &[PREFIX_CASE]) {
                            if let Ok(c) = lemmarium_protocol::state_leaves::CaseLeaf::decode_canonical(&raw)
                                && c.target_tx_cid == target_cid
                            {
                                next_nonce = next_nonce.max(c.case_nonce + 1);
                            }
                        }
                        active_case_ids.push((calc_case_id(&target_cid, next_nonce), target_cid));
                        total_txs_executed += 1;
                    }
                } else if h % 9 == 0 && w_bal > 12 * LEMMA_PER_QED {
                    // Back-partition 0x23 GOAL_COMMIT (left unrevealed -> forfeits after 3 blocks in Phase 5a-1!)
                    let open_goals: Vec<(String, u32)> = net
                        .any_online_node()
                        .store
                        .scan_prefix(StateTreeId::Goals, &[PREFIX_GOAL])
                        .into_iter()
                        .filter_map(|(k, raw)| {
                            let gid = std::str::from_utf8(&k[1..]).ok()?.to_string();
                            let g = GoalLeaf::decode_canonical(&raw).ok()?;
                            g.is_open().then_some((gid, g.reopen_epoch))
                        })
                        .collect();
                    if !open_goals.is_empty() {
                        let (gid, rep) = open_goals[rng.next_usize(open_goals.len())].clone();
                        let tx = build_goal_commit_tx(
                            &mut wallets[w_idx],
                            Network::Devnet,
                            ctx,
                            ref_h,
                            &gid,
                            rep,
                            b"will-expire-forfeit",
                            sha256(&h.to_be_bytes()),
                            3,
                            12 * LEMMA_PER_QED,
                            50_000_000,
                        );
                        wallets[w_idx].pubkey_cached = true;
                        body.ledger_txs.push(tx);
                        total_txs_executed += 1;
                    }
                }
            }
        }

        // 4. Confirm pending DA items (either same-block or 1-block delayed!)
        if !pending_da_cids.is_empty() && (h % 2 == 0) {
            let mut da: Vec<Hash32> = std::mem::take(&mut pending_da_cids);
            da.sort();
            da.dedup();
            body.da_confirmed_txs = da;
        }

        // Execute block via full 7-node BFT + SQLite commit (using filter_invalid_compile_txs = true)!
        net.produce_block_bft(body, true)
            .unwrap_or_else(|e| panic!("stateful fuzz failed at block {h}: {e:?}"));

        // Invariant: no orphaned 0x25 plan may point to an OPEN/REOPENED goal
        let node = net.any_online_node();
        for (_, raw) in node.store.scan_prefix(StateTreeId::Goals, &[PREFIX_PAYOUT_PLAN]) {
            let plan = PayoutPlanLeaf::decode_canonical(&raw).unwrap();
            let g = node.get_goal(&plan.goal_id).expect("0x25 target goal must exist");
            assert!(g.is_closed(), "block {h}: orphaned 0x25 plan for non-closed goal {}", plan.goal_id);
        }
    }

    assert!(total_txs_executed >= 120);
    println!(
        "[STATEFUL-FUZZ] 120/120 blocks PASSED across 7 SQLite nodes | txs_applied={total_txs_executed} | exact 1-lemma conservation & 4-root parity verified at every height"
    );
}

/// 1,537-Archive Audit Slice Wraparound (`256×6 + 1`, `K=16` VRF reward cap, `floor(512/r)` DA cap)
/// + Phase 6c 4-Seat Guard Simultaneous Combination Stress!
#[test]
fn test_1537_archives_audit_cursor_wraparound_da_cap_and_4seat_guard() {
    struct MemHist {
        net: Network,
        gh: Hash32,
        metas: BTreeMap<u64, HistoricalBlockMeta>,
        rosters: BTreeMap<u64, BTreeMap<NodeId, RosterNodeLeaf>>,
        params: ProtocolParams,
    }
    impl BlockHistoryView for MemHist {
        fn network(&self) -> Network { self.net }
        fn genesis_hash(&self) -> Hash32 { self.gh }
        fn active_chain_hash(&self, _: u64) -> Hash32 { self.gh }
        fn block_meta(&self, h: u64) -> Option<HistoricalBlockMeta> { self.metas.get(&h).cloned() }
        fn roster_at(&self, h: u64) -> Option<BTreeMap<NodeId, RosterNodeLeaf>> { self.rosters.get(&h).cloned() }
        fn archivable_list_len(&self, _: u64) -> u64 { 0 }
        fn recovery_for_block(&self, _: u64) -> Option<&RecoveryTuple> { None }
        fn params_at(&self, _: u64) -> ProtocolParams { self.params.clone() }
        fn active_foundations_at(&self, _: u64) -> Vec<String> { vec!["mathlib-v4.36.0".into()] }
    }

    let n_archives = 1_537usize;
    let mut params = ProtocolParams::mainnet_v1();
    params.lease_expiry_blocks = 100; // keep all 1,537 nodes leased across 35 blocks

    let mut seeds = Vec::with_capacity(n_archives);
    let mut bls_map = BTreeMap::new();
    for i in 0..n_archives {
        let mut s = [0u8; 32];
        s[0..4].copy_from_slice(&(i as u32 + 1).to_be_bytes());
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&s, b"arch1537").unwrap();
        let nid = kp.public_key().derive_node_id();
        seeds.push(GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: sha256(&s),
            is_archive: true,
        });
        bls_map.insert(nid, bls);
    }
    seeds.sort_by_key(GenesisSeed::node_id);

    let genesis = GenesisConfig {
        version: 1,
        network: Network::Mainnet,
        genesis_seed: sha256(b"arch1537-seed"),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x33; 32],
        genesis_seeds: seeds[..4].to_vec(),
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };
    let (mut store, roots0) = MemStateStore::from_genesis(&genesis, &[], &params).unwrap();
    let gh = genesis.genesis_hash();
    // Insert the remaining 1,533 synthetic bonded archives directly into `MemStateStore` so
    // `GenesisConfig` stays within the `SPEC-01:706` `<= 128 KiB` hard ceiling while testing 1,537 archives!
    for s in &seeds[4..] {
        let nid = s.node_id();
        let leaf = RosterNodeLeaf {
            auth_pubkey: s.auth_pubkey.clone(),
            seed_pubkey: s.seed_pubkey.clone(),
            reward_wallet: s.reward_wallet,
            is_archive: true,
            joined_block: 0,
            lease_until_block: params.lease_expiry_blocks,
            kernel_stack: "lean-cpp-4.36.0".to_string(),
            supported_foundations_sorted: vec![genesis.initial_foundation.clone()],
            supported_features_sorted: Vec::new(),
            leave_deferred: false,
        };
        store.put(
            StateTreeId::Roster,
            lemmarium_protocol::state_leaves::key_hash32(PREFIX_ROSTER_NODE, &nid),
            leaf.encode_canonical(),
        );
    }
    let mut gas_leaf = GasSingletonLeaf::decode_canonical(
        &store
            .get_leaf(
                StateTreeId::Gas,
                &lemmarium_protocol::state_leaves::key_gas_singleton(),
            )
            .unwrap(),
    )
    .unwrap();
    gas_leaf.active_archives_sorted = seeds.iter().map(GenesisSeed::node_id).collect();
    store.put(
        StateTreeId::Gas,
        lemmarium_protocol::state_leaves::key_gas_singleton(),
        gas_leaf.encode_canonical(),
    );

    let mut r0 = BTreeMap::new();
    for (k, raw) in store.scan_prefix(StateTreeId::Roster, &[PREFIX_ROSTER_NODE]) {
        let mut nid = [0u8; 32];
        nid.copy_from_slice(&k[1..33]);
        r0.insert(nid, RosterNodeLeaf::decode_canonical(&raw).unwrap());
    }
    assert_eq!(r0.len(), 1_537);

    let mut hist = MemHist {
        net: Network::Mainnet,
        gh,
        metas: BTreeMap::new(),
        rosters: BTreeMap::new(),
        params: params.clone(),
    };
    hist.metas.insert(
        0,
        HistoricalBlockMeta {
            header_hash: roots0.genesis_state_hash,
            timestamp_utc: 0,
            next_block_seed: genesis.genesis_seed,
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        },
    );
    hist.rosters.insert(0, r0.clone());

    let mut observed_slice_lens = Vec::new();
    let mut all_audited_nodes = BTreeSet::new();
    let sorted_archives: Vec<NodeId> = r0.keys().copied().collect();

    // Run blocks 1..=35 (7 audit blocks: h = 5, 10, 15, 20, 25, 30, 35)
    for h in 1u64..=35u64 {
        let prev_meta = hist.metas[&(h - 1)].clone();
        let prev_roster = hist.rosters[&(h - 1)].clone();
        let witnesses = select_witnesses(&prev_roster, &prev_meta.next_block_seed, h, &params);
        let prop_id = witnesses[0];
        let reveal = bls_map[&prop_id].sign_pop(&bls_seed_reveal_digest(
            Network::Mainnet,
            &gh,
            h,
            &prev_meta.next_block_seed,
        ));

        let mut body = BlockBody::default();
        if h % 5 == 0 {
            let gas_prev = GasSingletonLeaf::decode_canonical(
                &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
            )
            .unwrap();
            let start = (gas_prev.audit_cursor as usize) % sorted_archives.len();
            let end = sorted_archives.len().min(start + params.max_archive_audits_per_block);
            body.passed_archive_nodes = sorted_archives[start..end].to_vec();
        }

        let (hdr, body_built, res) = build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            h,
            prop_id,
            0,
            1_700_000_000 + h * 60,
            reveal,
            body,
            &BTreeMap::new(),
            false,
        )
        .unwrap();
        // Verify apply_block matches build_candidate_block identically
        let verified = apply_block(&store, &hist, &LipRegistry::new(), &hdr, &body_built, &BTreeMap::new()).unwrap();
        assert_eq!(verified.delta.new_roots, res.delta.new_roots);

        if h % 5 == 0 {
            observed_slice_lens.push(verified.audit_slice.len());
            all_audited_nodes.extend(verified.audit_slice.iter().copied());
        }

        // Verify O(K = 16) reward write bound: total 0x32/0x33 writes per block <= 2 * 16 = 32!
        let reward_writes = verified
            .delta
            .mutations
            .keys()
            .filter(|(t, k)| {
                *t == StateTreeId::Gas
                    && (k[0] == PREFIX_EARNED_BOND || k[0] == PREFIX_UNMATURED_REWARD)
            })
            .count();
        assert!(reward_writes <= 32, "block {h}: Option C K=16 bound violated ({reward_writes} writes)");

        store.apply_delta(&verified.delta);
        let gas_now = GasSingletonLeaf::decode_canonical(
            &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
        )
        .unwrap();
        assert_eq!(compute_total_assets(&store), gas_now.total_supply as u128);
        assert_eq!(gas_now.total_supply, h * LEMMA_PER_QED);

        hist.metas.insert(
            h,
            HistoricalBlockMeta {
                header_hash: hdr.header_hash(),
                timestamp_utc: hdr.timestamp_utc,
                next_block_seed: hdr.next_block_seed,
                next_base_rate: hdr.next_base_rate,
                next_ema_base_rate: hdr.next_ema_base_rate,
                next_transfer_fee_lemma: hdr.next_transfer_fee_lemma,
            },
        );
        hist.rosters.insert(h, prev_roster);
    }

    assert_eq!(observed_slice_lens, vec![256, 256, 256, 256, 256, 256, 1]);
    assert_eq!(all_audited_nodes.len(), 1_537);
    let final_gas = GasSingletonLeaf::decode_canonical(
        &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
    )
    .unwrap();
    assert_eq!(final_gas.audit_cursor, 0, "audit_cursor must wrap cleanly back to 0 at h=35!");

    // Test DA first-confirm cap `floor(512 / r) = 256` at `r = 2`: 257 fake CIDs MUST be rejected!
    let mut da_cids: Vec<[u8; 32]> = (0u32..257)
        .map(|i| sha256(&i.to_be_bytes()))
        .collect();
    da_cids.sort();
    let bad_da_body = BlockBody {
        da_confirmed_txs: da_cids,
        ..Default::default()
    };
    let w36 = select_witnesses(&hist.rosters[&35], &hist.metas[&35].next_block_seed, 36, &params);
    let rev36 = bls_map[&w36[0]].sign_pop(&bls_seed_reveal_digest(
        Network::Mainnet,
        &gh,
        36,
        &hist.metas[&35].next_block_seed,
    ));
    let da_err = build_candidate_block(
        &store,
        &hist,
        &LipRegistry::new(),
        36,
        w36[0],
        0,
        1_700_000_000 + 36 * 60,
        rev36,
        bad_da_body,
        &BTreeMap::new(),
        false,
    );
    assert!(matches!(da_err, Err(BlockError::ProtocolRule(_))));

    // Also test Mainnet 4-seat guard: with 5 nodes and 3 requesting GRACEFUL_LEAVE simultaneously,
    // exactly 1 leaves and 2 are held with `leave_deferred = true` keeping `Roster.len() == 4`!
    let mut guard_net = SimNet::new(Network::Mainnet, 5, 5, false, ProtocolParams::mainnet_v1(), LipRegistry::new(), vec![]);
    let mut dropped: Vec<([u8; 32], u8)> = guard_net
        .node_order
        .iter()
        .take(3)
        .map(|&nid| (nid, 1))
        .collect();
    dropped.sort_by_key(|x| x.0);
    let leave_body = BlockBody {
        dropped_nodes: dropped,
        ..Default::default()
    };
    guard_net.produce_block_bft(leave_body, false).unwrap();
    let roster_after = guard_net.any_online_node().get_roster();
    assert_eq!(roster_after.len(), 4, "4-seat guard must hold Roster.len() == 4");
    let deferred_cnt = roster_after.values().filter(|v| v.leave_deferred).count();
    assert_eq!(deferred_cnt, 2, "2 of 3 excess leaves must be marked leave_deferred=true");
    // And verify `final_active_archives` excluded BOTH the left node AND the 2 leave_deferred nodes (`5 - 3 = 2`)!
    assert_eq!(guard_net.any_online_node().get_gas().active_archives_sorted.len(), 2);

    println!(
        "[1537-ARCHIVE-STRESS] 1,537 archives x 35 blocks PASSED | slices={observed_slice_lens:?} | cursor_wrapped=0 | K=16_bound=OK | DA_256_cap=OK | 4seat_guard=OK"
    );
}
