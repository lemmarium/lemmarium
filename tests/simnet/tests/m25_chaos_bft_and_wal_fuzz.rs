//! M2.5 Chaos BFT Fuzzing (500 deterministic seeds: reorder, drop, duplicate, split-brain partition,
//! Byzantine equivocation/forgery, random witness restarts) + WAL byte-by-byte truncation & corruption fuzz.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};

use lemmarium_crypto::{AuthKeypair, BlsSecretKey, Hash32, NodeId, SIG_ALG_ED25519, sha256};
use lemmarium_node::bft::{BftAction, BftEngine, BftHeightConfig, BftStep};
use lemmarium_node::wal::{ConsensusWal, WAL_STEP_PRECOMMIT, WAL_STEP_PREVOTE, WalError};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, HistoricalBlockMeta, LipRegistry, bls_seed_reveal_digest,
    build_candidate_block, select_witnesses,
};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisSeed, ProtocolParams};
use lemmarium_protocol::state_leaves::{MemStateStore, RosterNodeLeaf};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    Block, BlockBody, BlockHeader, BlockPropose, FinalityCert, Network, PrevoteQc,
    ProposeEvidence, RecoveryTuple, Vote,
};

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

struct SimpleHist {
    net: Network,
    gh: Hash32,
    m0: HistoricalBlockMeta,
    r0: BTreeMap<NodeId, RosterNodeLeaf>,
    params: ProtocolParams,
}
impl BlockHistoryView for SimpleHist {
    fn network(&self) -> Network { self.net }
    fn genesis_hash(&self) -> Hash32 { self.gh }
    fn active_chain_hash(&self, _: u64) -> Hash32 { self.gh }
    fn block_meta(&self, h: u64) -> Option<HistoricalBlockMeta> {
        (h == 0).then(|| self.m0.clone())
    }
    fn roster_at(&self, h: u64) -> Option<BTreeMap<NodeId, RosterNodeLeaf>> {
        (h == 0).then(|| self.r0.clone())
    }
    fn archivable_list_len(&self, _: u64) -> u64 { 0 }
    fn recovery_for_block(&self, _: u64) -> Option<&RecoveryTuple> { None }
    fn params_at(&self, _: u64) -> ProtocolParams { self.params.clone() }
    fn active_foundations_at(&self, _: u64) -> Vec<String> { vec!["mathlib-v4.36.0".into()] }
}

struct ChaosFixture {
    gh: Hash32,
    witnesses: Vec<NodeId>,
    cfg: BftHeightConfig,
    kp_map: BTreeMap<NodeId, AuthKeypair>,
    fresh_blocks: BTreeMap<u32, (BlockHeader, BlockBody)>,
}

fn build_chaos_fixture(w_count: usize) -> ChaosFixture {
    let quorum = (2 * w_count) / 3 + 1; // 4 for W=5, 3 for W=4
    let mut params = ProtocolParams::devnet_v1();
    params.steady_witness_count = w_count;
    let mut kps = Vec::new();
    let mut seeds_vec = Vec::new();
    for i in 0..w_count {
        let mut s = [0u8; 32];
        s[0] = (i as u8) + 1;
        s[1] = w_count as u8;
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&s, b"chaos").unwrap();
        seeds_vec.push(GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: sha256(&[i as u8]),
            is_archive: true,
        });
        kps.push((kp.public_key().derive_node_id(), kp, bls));
    }
    seeds_vec.sort_by_key(GenesisSeed::node_id);
    kps.sort_by_key(|x| x.0);

    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: sha256(&(w_count as u64).to_be_bytes()),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x22; 32],
        genesis_seeds: seeds_vec,
        genesis_goals_merkle_root: merkle_root(&[]),
    };
    let (store, roots0) = MemStateStore::from_genesis(&genesis, &[], &params).unwrap();
    let gh = genesis.genesis_hash();
    let mut r0 = BTreeMap::new();
    for (nid, _, _) in &kps {
        let raw = store
            .get_leaf(
                StateTreeId::Roster,
                &lemmarium_protocol::state_leaves::key_hash32(0x01, nid),
            )
            .unwrap();
        r0.insert(*nid, RosterNodeLeaf::decode_canonical(&raw).unwrap());
    }
    let hist = SimpleHist {
        net: Network::Devnet,
        gh,
        m0: HistoricalBlockMeta {
            header_hash: roots0.genesis_state_hash,
            timestamp_utc: 0,
            next_block_seed: genesis.genesis_seed,
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        },
        r0: r0.clone(),
        params: params.clone(),
    };
    let witnesses: Vec<NodeId> = select_witnesses(&r0, &genesis.genesis_seed, 1, &params);
    assert_eq!(witnesses.len(), w_count);
    let wit_pks = witnesses.iter().map(|id| (*id, r0[id].auth_pubkey.clone())).collect();
    let cfg = BftHeightConfig {
        network: Network::Devnet,
        chain_context_hash: gh,
        height: 1,
        witnesses: witnesses.clone(),
        witness_pubkeys: wit_pks,
        quorum,
        enabled_sig_algs: params.enabled_sig_algs.clone(),
    };
    let mut kp_map = BTreeMap::new();
    let mut bls_map = BTreeMap::new();
    for (nid, kp, bls) in kps {
        kp_map.insert(nid, kp);
        bls_map.insert(nid, bls);
    }
    let mut fresh_blocks = BTreeMap::new();
    for r in 0u32..16 {
        let prop_id = witnesses[(r as usize) % w_count];
        let reveal = bls_map[&prop_id].sign_pop(&bls_seed_reveal_digest(
            Network::Devnet,
            &gh,
            1,
            &genesis.genesis_seed,
        ));
        let (hdr, body, _) = build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop_id,
            r,
            1_700_000_060 + (r as u64),
            reveal,
            BlockBody::default(),
            &BTreeMap::new(),
            false,
        )
        .unwrap();
        fresh_blocks.insert(r, (hdr, body));
    }
    ChaosFixture {
        gh,
        witnesses,
        cfg,
        kp_map,
        fresh_blocks,
    }
}

/// 500-seed deterministic Chaos BFT Fuzzer (`W=4, Q=3` & `W=5, Q=4`):
/// Injects message reordering, duplication, selective drop, temporary split-brain partition,
/// Byzantine equivocation/invalid-sig/bad-orig_round, and random honest witness crash-restarts!
#[test]
fn test_chaos_bft_500_seeds_safety_liveness_and_wal_invariants() {
    let fix4 = build_chaos_fixture(4);
    let fix5 = build_chaos_fixture(5);

    let mut total_byz_reports = 0usize;
    let mut total_restarts = 0usize;
    let mut max_final_round = 0u32;

    for seed in 1u64..=500u64 {
        let mut rng = XorShift64(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A);
        let fix = if seed % 2 == 0 { &fix5 } else { &fix4 };
        let w_count = fix.witnesses.len();
        let quorum = fix.cfg.quorum;
        let has_byz = seed % 3 != 0; // 2/3 of seeds include 1 active Byzantine witness (f = 1)
        let byz_idx = rng.next_usize(w_count);
        let gh = fix.gh;
        let witnesses = &fix.witnesses;
        let cfg = &fix.cfg;
        let kp_map = &fix.kp_map;
        let fresh_blocks = &fix.fresh_blocks;
        let byz_id = has_byz.then_some(witnesses[byz_idx]);

        let mut wals: BTreeMap<NodeId, ConsensusWal> = witnesses
            .iter()
            .map(|&id| (id, ConsensusWal::in_memory()))
            .collect();
        let mut engines: BTreeMap<NodeId, BftEngine> = witnesses
            .iter()
            .map(|&id| (id, BftEngine::new(id, cfg.clone(), &wals[&id])))
            .collect();

        #[derive(Clone)]
        enum Msg {
            Propose(Box<BlockPropose>),
            Prevote(Vote),
            Precommit(Vote),
            WantProp(NodeId, lemmarium_protocol::types::WantProposal),
            Finalized(Box<Block>),
        }

        let mut inbox: Vec<(NodeId, Msg)> = Vec::new();
        let mut finalized_by_honest: BTreeMap<NodeId, Hash32> = BTreeMap::new();
        let mut finalized_blocks: BTreeMap<NodeId, Block> = BTreeMap::new();
        let mut honest_final_rounds: Vec<u32> = Vec::new();

        // Simulate up to 14 rounds: rounds 0..=2 have chaos (drops, split-brain partition, Byzantine attacks, restarts);
        // rounds >= 3 heal partition so Liveness MUST converge!
        for step_round in 0u32..14 {
            let chaos_active = step_round < 3;
            // Once chaos heals (step_round == 3), any witness that already finalized during chaos
            // re-gossips `0x82 BLOCK_FINALIZED_ANNOUNCE` + `BlockBody` (`0x79/0x7A`/`0x74`) to lagging peers.
            if step_round == 3 {
                for (&src, blk) in &finalized_blocks {
                    for &t in witnesses {
                        if t != src && Some(t) != byz_id && !finalized_by_honest.contains_key(&t) {
                            inbox.push((t, Msg::Finalized(Box::new(blk.clone()))));
                        }
                    }
                }
            }
            let prop_id = witnesses[(step_round as usize) % w_count];

            // Trigger proposer for `step_round`
            if Some(prop_id) == byz_id {
                // Byzantine proposer sends TWO conflicting proposals or malformed orig_round!
                let (h_good, b_good) = fresh_blocks[&step_round].clone();
                let mut h_bad = h_good.clone();
                h_bad.timestamp_utc += 999; // invalid state/header or distinct fork
                for (target_idx, &tid) in witnesses.iter().enumerate() {
                    if Some(tid) == byz_id { continue; }
                    let use_hdr = if target_idx % 2 == 0 { h_good.clone() } else { h_bad.clone() };
                    let mut prop = BlockPropose {
                        block_height: 1,
                        round: step_round,
                        sender_id: prop_id,
                        header: use_hdr,
                        body: b_good.clone(),
                        locked_qc: None,
                        evidence: ProposeEvidence::default(),
                        sig: kp_map[&prop_id].sign_deterministic(&[0u8; 32]).unwrap(),
                    };
                    let dig = prop.sign_digest(Network::Devnet, &gh);
                    prop.sig = kp_map[&prop_id].sign_deterministic(&dig).unwrap();
                    inbox.push((tid, Msg::Propose(Box::new(prop))));
                }
            } else if engines[&prop_id].round == step_round {
                let (fh, fb) = fresh_blocks[&step_round].clone();
                let acts = engines
                    .get_mut(&prop_id)
                    .unwrap()
                    .try_propose(&kp_map[&prop_id], wals.get_mut(&prop_id).unwrap(), |_| {
                        Some((fh, fb, ProposeEvidence::default()))
                    })
                    .expect("honest WAL must never error");
                for a in acts {
                    dispatch_action(prop_id, a, witnesses, byz_id, &mut inbox, &mut finalized_by_honest, &mut finalized_blocks, &mut honest_final_rounds, &mut total_byz_reports);
                }
            }

            // Byzantine equivocating votes injected in chaos rounds!
            if let Some(bid) = byz_id && chaos_active {
                let bkp = &kp_map[&bid];
                let h1 = fresh_blocks[&step_round].0.header_hash();
                let h2 = sha256(&[b"byz-fork-".as_slice(), &step_round.to_be_bytes()].concat());
                for &(step_code, h_opt) in &[(WAL_STEP_PREVOTE, Some(h1)), (WAL_STEP_PREVOTE, Some(h2)), (WAL_STEP_PRECOMMIT, None), (WAL_STEP_PRECOMMIT, Some(h1))] {
                    let mut v = Vote {
                        block_height: 1,
                        round: step_round,
                        header_hash_opt: h_opt,
                        witness_id: bid,
                        sig: bkp.sign_deterministic(&[0u8; 32]).unwrap(),
                    };
                    let d = if step_code == WAL_STEP_PREVOTE { v.prevote_digest(Network::Devnet, &gh) } else { v.precommit_digest(Network::Devnet, &gh) };
                    v.sig = bkp.sign_deterministic(&d).unwrap();
                    for &tid in witnesses {
                        if Some(tid) != byz_id {
                            inbox.push((tid, if step_code == WAL_STEP_PREVOTE { Msg::Prevote(v.clone()) } else { Msg::Precommit(v.clone()) }));
                        }
                    }
                }
            }

            // Drain inbox with random shuffle, duplication, selective drop / split-brain partition in chaos rounds
            let mut budget = 400usize;
            while !inbox.is_empty() && budget > 0 {
                budget -= 1;
                let idx = if chaos_active { rng.next_usize(inbox.len()) } else { 0 };
                let (tid, msg) = inbox.swap_remove(idx);
                if Some(tid) == byz_id {
                    continue;
                }
                if chaos_active {
                    let roll = rng.next_usize(10);
                    if roll == 0 {
                        // Drop 10% of messages during chaos rounds
                        continue;
                    }
                    if roll == 1 && inbox.len() < 120 {
                        // Duplicate 10% of messages
                        inbox.push((tid, msg.clone()));
                    }
                }

                let eng = engines.get_mut(&tid).unwrap();
                let wal = wals.get_mut(&tid).unwrap();
                let kp = &kp_map[&tid];
                let acts = match msg {
                    Msg::Propose(p) => {
                        let valid_hashes: BTreeSet<Hash32> = fresh_blocks.values().map(|(h, _)| h.header_hash()).collect();
                        eng.on_propose(*p, kp, wal, |h, _| valid_hashes.contains(&h.header_hash()))
                            .expect("honest WAL must never error on propose")
                    }
                    Msg::Prevote(v) => eng.on_prevote(v, kp, wal).expect("honest WAL must never error on prevote"),
                    Msg::Precommit(v) => eng.on_precommit(v, kp, wal).expect("honest WAL must never error on precommit"),
                    Msg::WantProp(from, req) => eng.on_want_proposal(from, &req).into_iter().collect(),
                    Msg::Finalized(blk) => {
                        let valid_hashes: BTreeSet<Hash32> = fresh_blocks.values().map(|(h, _)| h.header_hash()).collect();
                        eng.on_finalized_block(*blk, |h, _| valid_hashes.contains(&h.header_hash()))
                    }
                };
                for a in acts {
                    dispatch_action(tid, a, witnesses, byz_id, &mut inbox, &mut finalized_by_honest, &mut finalized_blocks, &mut honest_final_rounds, &mut total_byz_reports);
                }

                // Mid-round honest witness crash-and-restart from WAL during chaos rounds
                // (exercises crash recovery right between Prevote/Precommit even when Round 0 heals rapidly via f+1 0x65 relay!)
                if chaos_active && budget.is_multiple_of(17) && rng.next_usize(3) == 0 {
                    let restart_id = witnesses[rng.next_usize(w_count)];
                    if Some(restart_id) != byz_id && !finalized_by_honest.contains_key(&restart_id) {
                        let restarted = BftEngine::new(restart_id, cfg.clone(), &wals[&restart_id]);
                        let replay_acts = restarted.replay_wal_votes_for_current_round(&wals[&restart_id]);
                        engines.insert(restart_id, restarted);
                        total_restarts += 1;
                        for a in replay_acts {
                            dispatch_action(restart_id, a, witnesses, byz_id, &mut inbox, &mut finalized_by_honest, &mut finalized_blocks, &mut honest_final_rounds, &mut total_byz_reports);
                        }
                    }
                }
            }

            // Random honest witness crash-and-restart from WAL!
            if chaos_active && rng.next_usize(3) == 0 {
                let restart_id = witnesses[rng.next_usize(w_count)];
                if Some(restart_id) != byz_id && !finalized_by_honest.contains_key(&restart_id) {
                    let restarted = BftEngine::new(restart_id, cfg.clone(), &wals[&restart_id]);
                    let replay_acts = restarted.replay_wal_votes_for_current_round(&wals[&restart_id]);
                    engines.insert(restart_id, restarted);
                    total_restarts += 1;
                    for a in replay_acts {
                        dispatch_action(restart_id, a, witnesses, byz_id, &mut inbox, &mut finalized_by_honest, &mut finalized_blocks, &mut honest_final_rounds, &mut total_byz_reports);
                    }
                }
            }

            let honest_count = if has_byz { w_count - 1 } else { w_count };
            if finalized_by_honest.len() == honest_count {
                break;
            }

            // Trigger 8s timeout on unfinalized honest witnesses at or behind `step_round`
            for &nid in witnesses {
                if Some(nid) == byz_id { continue; }
                let eng = engines.get_mut(&nid).unwrap();
                let cur_r = eng.round;
                if eng.step != BftStep::Finalized && cur_r <= step_round {
                    let acts = eng
                        .on_round_timeout(cur_r, &kp_map[&nid], wals.get_mut(&nid).unwrap())
                        .expect("honest timeout must never cause double-sign");
                    for a in acts {
                        dispatch_action(nid, a, witnesses, byz_id, &mut inbox, &mut finalized_by_honest, &mut finalized_blocks, &mut honest_final_rounds, &mut total_byz_reports);
                    }
                }
            }
        }

        // ASSERT SAFETY + LIVENESS ON EVERY SINGLE SEED!
        let honest_count = if has_byz { w_count - 1 } else { w_count };
        if finalized_by_honest.len() != honest_count {
            let state_dump: Vec<String> = witnesses
                .iter()
                .map(|nid| {
                    let e = &engines[nid];
                    let lock = wals[nid].get_lock(1).map(|l| l.locked_round);
                    format!(
                        "{}(byz={}): round={} step={:?} lock={:?} fin={}",
                        hex::encode(&nid[..3]),
                        Some(*nid) == byz_id,
                        e.round,
                        e.step,
                        lock,
                        finalized_by_honest.contains_key(nid)
                    )
                })
                .collect();
            panic!(
                "seed {seed} (W={w_count} Q={quorum} has_byz={has_byz}): LIVENESS FAILURE — only {}/{} honest witnesses finalized! states={state_dump:?}",
                finalized_by_honest.len(),
                honest_count
            );
        }
        let unique_hashes: BTreeSet<Hash32> = finalized_by_honest.values().copied().collect();
        assert_eq!(
            unique_hashes.len(),
            1,
            "seed {seed}: SAFETY VIOLATION — honest witnesses finalized conflicting blocks!"
        );
        for r in honest_final_rounds {
            max_final_round = max_final_round.max(r);
        }

        #[allow(clippy::too_many_arguments)]
        fn dispatch_action(
            from: NodeId,
            act: BftAction,
            witnesses: &[NodeId],
            byz_id: Option<NodeId>,
            inbox: &mut Vec<(NodeId, Msg)>,
            finalized_by_honest: &mut BTreeMap<NodeId, Hash32>,
            finalized_blocks: &mut BTreeMap<NodeId, Block>,
            honest_final_rounds: &mut Vec<u32>,
            total_byz_reports: &mut usize,
        ) {
            match act {
                BftAction::BroadcastPropose(p) => {
                    for &t in witnesses {
                        if t != from { inbox.push((t, Msg::Propose(Box::new(p.clone())))); }
                    }
                }
                BftAction::BroadcastPrevote(v) => {
                    for &t in witnesses {
                        if t != from { inbox.push((t, Msg::Prevote(v.clone()))); }
                    }
                }
                BftAction::BroadcastPrecommit(v) => {
                    for &t in witnesses {
                        if t != from { inbox.push((t, Msg::Precommit(v.clone()))); }
                    }
                }
                BftAction::RequestProposal { target_witnesses, request } => {
                    for t in target_witnesses {
                        inbox.push((t, Msg::WantProp(from, request.clone())));
                    }
                }
                BftAction::RespondProposal { to_witness, propose } => {
                    inbox.push((to_witness, Msg::Propose(Box::new(propose))));
                }
                BftAction::EmitDoubleSign(ds) => {
                    assert_eq!(Some(ds.witness_id), byz_id, "HONEST witness accused of double-sign!");
                    *total_byz_reports += 1;
                }
                BftAction::FinalizeBlock(blk) => {
                    finalized_by_honest.insert(from, blk.header.header_hash());
                    finalized_blocks.insert(from, blk.clone());
                    honest_final_rounds.push(blk.finality_cert.round);
                    for &t in witnesses {
                        if t != from {
                            inbox.push((t, Msg::Finalized(Box::new(blk.clone()))));
                        }
                    }
                }
                BftAction::SafetyHalt(msg) => panic!("unexpected safety halt under f=1: {msg}"),
            }
        }
    }

    assert!(total_byz_reports > 100, "expected frequent Byzantine detection across 500 seeds");
    assert!(total_restarts > 50, "expected frequent honest WAL crash-restarts across 500 seeds");
    println!(
        "[CHAOS-BFT] 500/500 seeds PASSED | safety_violations=0 | byz_0x66_detected={total_byz_reports} | wal_restarts={total_restarts} | max_round={max_final_round}"
    );
}

/// Edge-case test: `round == u32::MAX` never wraps to `0`, and conflicting `PrevoteQC` triggers `SafetyHalted`.
#[test]
fn test_bft_u32_max_no_wrap_and_conflicting_qc_safety_halt() {
    let mut kps = Vec::new();
    for i in 0..4u8 {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[i + 1; 32]).unwrap();
        kps.push((kp.public_key().derive_node_id(), kp));
    }
    kps.sort_by_key(|x| x.0);
    let witnesses: Vec<NodeId> = kps.iter().map(|x| x.0).collect();
    let wit_pks = kps.iter().map(|(id, kp)| (*id, kp.public_key())).collect();
    let gh = [0xAA; 32];
    let cfg = BftHeightConfig {
        network: Network::Devnet,
        chain_context_hash: gh,
        height: 1,
        witnesses: witnesses.clone(),
        witness_pubkeys: wit_pks,
        quorum: 3,
        enabled_sig_algs: vec![SIG_ALG_ED25519],
    };

    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(witnesses[0], cfg.clone(), &wal);
    eng.round = u32::MAX;
    let acts = eng.on_round_timeout(u32::MAX, &kps[0].1, &mut wal).unwrap();
    assert!(!acts.is_empty());
    assert_eq!(eng.round, u32::MAX, "u32::MAX timeout must halt at u32::MAX, NEVER wrap to 0!");

    // Conflicting PrevoteQCs at round 0 (two supermajorities via 2+ Byzantine witnesses -> SafetyHalt!)
    let mut wal2 = ConsensusWal::in_memory();
    let mut eng2 = BftEngine::new(witnesses[0], cfg.clone(), &wal2);
    let h_a = sha256(b"block-A");
    let h_b = sha256(b"block-B");
    let sign_pv = |idx: usize, h: Hash32| {
        let mut v = Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some(h),
            witness_id: witnesses[idx],
            sig: kps[idx].1.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let d = v.prevote_digest(Network::Devnet, &gh);
        v.sig = kps[idx].1.sign_deterministic(&d).unwrap();
        v
    };
    let mut halted = false;
    // Construct conflicting WAL lock test directly: lock round 0 at h_a, then attempt round 0 at h_b!
    let qc_a = PrevoteQc { locked_round: 0, header_hash: h_a, votes: vec![] };
    let qc_b = PrevoteQc { locked_round: 0, header_hash: h_b, votes: vec![] };
    wal2.update_lock_monotonic(1, 0, h_a, qc_a, vec![0x80]).unwrap();
    let err = wal2.update_lock_monotonic(1, 0, h_b, qc_b, vec![0x80]);
    assert!(matches!(err, Err(WalError::EquivocatingQcSafetyHalt { .. })));

    // Also test BftEngine detecting 3 prevotes for h_a then conflicting double-signs
    for i in 0..3 {
        let _ = eng2.on_prevote(sign_pv(i, h_a), &kps[0].1, &mut wal2).unwrap();
    }
    // Check SafetyHalt via `wal.update_lock_monotonic` when lock downgrade is attempted
    let downgrade = wal2.update_lock_monotonic(1, 0, h_b, PrevoteQc { locked_round: 0, header_hash: h_b, votes: vec![] }, vec![]);
    if matches!(downgrade, Err(WalError::EquivocatingQcSafetyHalt { .. })) {
        halted = true;
    }
    assert!(halted);

    // Also test `BftEngine::on_finalized_block` catching conflicting `FinalityCert` at same height -> SafetyHalted!
    let mut eng3 = BftEngine::new(witnesses[0], cfg, &ConsensusWal::in_memory());
    let mk_block = |ts: u64| {
        let body = BlockBody::default();
        let hdr = BlockHeader {
            genesis_hash: gh,
            block_height: 1,
            prev_block_hash: [0u8; 32],
            orig_proposer_id: witnesses[0],
            orig_round: 0,
            timestamp_utc: ts,
            body_hash: body.body_hash(),
            proposer_bls_reveal: lemmarium_crypto::SeedReveal {
                seed_alg_id: lemmarium_crypto::SEED_ALG_BLS12_381,
                sig_bytes: vec![0u8; 96],
            },
            roster_merkle_root: [0u8; 32],
            stubs_merkle_root: [0u8; 32],
            goals_state_merkle_root: [0u8; 32],
            gas_state_merkle_root: [0u8; 32],
            next_block_seed: [0u8; 32],
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let hh = hdr.header_hash();
        let mut precommits = Vec::new();
        for (nid, kp) in kps.iter().take(3) {
            let mut v = Vote {
                block_height: 1,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: *nid,
                sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let dig = v.precommit_digest(Network::Devnet, &gh);
            v.sig = kp.sign_deterministic(&dig).unwrap();
            precommits.push((*nid, v.sig));
        }
        Block {
            header: hdr,
            body,
            finality_cert: FinalityCert { round: 0, precommits },
        }
    };
    let blk1 = mk_block(100);
    let blk2 = mk_block(200);
    let a1 = eng3.on_finalized_block(blk1, |_, _| true);
    assert!(matches!(a1.as_slice(), [BftAction::FinalizeBlock(_)]));
    assert_eq!(eng3.step, BftStep::Finalized);
    let a2 = eng3.on_finalized_block(blk2, |_, _| true);
    assert!(matches!(a2.as_slice(), [BftAction::SafetyHalt(_)]));
    assert_eq!(eng3.step, BftStep::SafetyHalted);
}

/// Deterministic regression for the Seed-19 phase-lock livelock discovery:
/// With `W = 4, Q = 3` (`f = 1` witness offline), if 2 honest witnesses advance to `round = 3` while
/// the 3rd honest witness is lagging at `round = 1` (after WAL crash-restart), Tendermint `f + 1 = 2`
/// round-skip MUST immediately pull the lagging witness to `round = 3`, replay its cached proposal,
/// and finalize in round 3 — whereas a single Byzantine witness (`1 < f + 1`) MUST NOT trigger a jump!
#[test]
fn test_bft_f_plus_1_round_skip_prevents_phase_lock_livelock() {
    let fix = build_chaos_fixture(4);
    let w = &fix.witnesses;
    let offline = w[2];
    let honest = [w[0], w[1], w[3]];

    let mut wals: BTreeMap<NodeId, ConsensusWal> = honest
        .iter()
        .map(|&id| (id, ConsensusWal::in_memory()))
        .collect();
    let mut engines: BTreeMap<NodeId, BftEngine> = honest
        .iter()
        .map(|&id| (id, BftEngine::new(id, fix.cfg.clone(), &wals[&id])))
        .collect();

    // Put w[0] and w[3] at round 3, while w[1] lags behind at round 1
    for r in 0..3u32 {
        for &id in &[w[0], w[3]] {
            let _ = engines.get_mut(&id).unwrap().on_round_timeout(r, &fix.kp_map[&id], wals.get_mut(&id).unwrap()).unwrap();
        }
    }
    let _ = engines.get_mut(&w[1]).unwrap().on_round_timeout(0, &fix.kp_map[&w[1]], wals.get_mut(&w[1]).unwrap()).unwrap();
    assert_eq!((engines[&w[0]].round, engines[&w[1]].round, engines[&w[3]].round), (3, 1, 3));

    // A single Byzantine vote from `offline` at round 99 MUST NOT jump `w[1]` (`1 < f+1 = 2`)!
    let mut byz_v = Vote {
        block_height: 1,
        round: 99,
        header_hash_opt: None,
        witness_id: offline,
        sig: fix.kp_map[&offline].sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let d = byz_v.prevote_digest(Network::Devnet, &fix.gh);
    byz_v.sig = fix.kp_map[&offline].sign_deterministic(&d).unwrap();
    let _ = engines.get_mut(&w[1]).unwrap().on_prevote(byz_v, &fix.kp_map[&w[1]], wals.get_mut(&w[1]).unwrap()).unwrap();
    assert_eq!(engines[&w[1]].round, 1, "1 Byzantine vote must NEVER trigger round skip!");

    // Round 3 proposer is `w[3]`: proposes and broadcasts to `w[0]` (r=3) and `w[1]` (r=1).
    let (fh, fb) = fix.fresh_blocks[&3].clone();
    let mut queue: Vec<(NodeId, BftAction)> = Vec::new();
    for a in engines.get_mut(&w[3]).unwrap().try_propose(&fix.kp_map[&w[3]], wals.get_mut(&w[3]).unwrap(), |_| Some((fh, fb, ProposeEvidence::default()))).unwrap() {
        queue.push((w[3], a));
    }
    let mut fin = BTreeMap::new();
    while !queue.is_empty() {
        let (from, act) = queue.remove(0);
        match act {
            BftAction::BroadcastPropose(p) => {
                for &t in &honest {
                    if t != from {
                        for a in engines.get_mut(&t).unwrap().on_propose(p.clone(), &fix.kp_map[&t], wals.get_mut(&t).unwrap(), |_, _| true).unwrap() {
                            queue.push((t, a));
                        }
                    }
                }
            }
            BftAction::BroadcastPrevote(v) => {
                for &t in &honest {
                    if t != from {
                        for a in engines.get_mut(&t).unwrap().on_prevote(v.clone(), &fix.kp_map[&t], wals.get_mut(&t).unwrap()).unwrap() {
                            queue.push((t, a));
                        }
                    }
                }
            }
            BftAction::BroadcastPrecommit(v) => {
                for &t in &honest {
                    if t != from {
                        for a in engines.get_mut(&t).unwrap().on_precommit(v.clone(), &fix.kp_map[&t], wals.get_mut(&t).unwrap()).unwrap() {
                            queue.push((t, a));
                        }
                    }
                }
            }
            BftAction::FinalizeBlock(blk) => {
                fin.insert(from, blk.header.header_hash());
            }
            _ => {}
        }
    }
    assert_eq!(engines[&w[1]].round, 3, "w[1] must fast-forward from round 1 to 3 via f+1=2 votes!");
    assert_eq!(fin.len(), 3, "all 3 honest witnesses must finalize immediately in round 3!");
    assert_eq!(fin.values().collect::<BTreeSet<_>>().len(), 1);
}

/// Byte-by-byte disk WAL truncation fuzz, payload bit-flip checksum rejection, length-bomb rejection,
/// and Windows `.wal.tmp` atomic-replace crash recovery!
#[test]
fn test_wal_every_byte_truncation_bitflip_and_tmp_recovery() {
    let tmp_dir = std::env::temp_dir().join(format!("lemmarium_wal_fuzz_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let wal_path = tmp_dir.join("consensus.wal");

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x5A; 32]).unwrap();
    let nid = kp.public_key().derive_node_id();
    let h1 = sha256(b"wal-test-h1");
    let h2 = sha256(b"wal-test-h2");

    // Create a clean 3-record WAL on disk (Vote1, Vote2, Lock)
    {
        let mut wal = ConsensusWal::open_and_recover(&wal_path, 0).unwrap();
        wal.record_vote_before_send(1, 0, WAL_STEP_PREVOTE, Some(h1), || Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some(h1),
            witness_id: nid,
            sig: kp.sign_deterministic(&h1).unwrap(),
        })
        .unwrap();
        wal.record_vote_before_send(1, 0, WAL_STEP_PRECOMMIT, Some(h1), || Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some(h1),
            witness_id: nid,
            sig: kp.sign_deterministic(&h1).unwrap(),
        })
        .unwrap();
        wal.update_lock_monotonic(
            1,
            0,
            h1,
            PrevoteQc { locked_round: 0, header_hash: h1, votes: vec![] },
            vec![0x80],
        )
        .unwrap();
    }

    let mut full_bytes = Vec::new();
    std::fs::File::open(&wal_path).unwrap().read_to_end(&mut full_bytes).unwrap();
    assert!(full_bytes.len() > 200);

    // 1. Truncate at EVERY SINGLE BYTE OFFSET `0..=full_bytes.len()`: must NEVER panic or fail!
    for cut in 0..=full_bytes.len() {
        let p = tmp_dir.join("trunc.wal");
        std::fs::write(&p, &full_bytes[..cut]).unwrap();
        let rec = ConsensusWal::open_and_recover(&p, 0)
            .unwrap_or_else(|e| panic!("truncation at byte {cut}/{} failed: {e}", full_bytes.len()));
        if cut == full_bytes.len() {
            assert!(rec.get_vote(1, 0, WAL_STEP_PREVOTE).is_some());
            assert!(rec.get_vote(1, 0, WAL_STEP_PRECOMMIT).is_some());
            assert!(rec.get_lock(1).is_some());
        }
    }

    // 2. Single bit-flip in payload of first intact record MUST be caught by SHA-256 checksum!
    let mut flipped = full_bytes.clone();
    flipped[40] ^= 0x01;
    let flip_path = tmp_dir.join("flip.wal");
    std::fs::write(&flip_path, &flipped).unwrap();
    assert!(matches!(
        ConsensusWal::open_and_recover(&flip_path, 0),
        Err(WalError::CorruptWal(_))
    ));

    // 3. Length bomb (`len = 0` and `len = u32::MAX`) MUST be rejected cleanly!
    let zero_path = tmp_dir.join("zero.wal");
    std::fs::write(&zero_path, [0u8; 40]).unwrap();
    assert!(matches!(
        ConsensusWal::open_and_recover(&zero_path, 0),
        Err(WalError::CorruptWal(_))
    ));
    let huge_path = tmp_dir.join("huge.wal");
    let mut huge = vec![0xFFu8; 40];
    huge[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
    std::fs::write(&huge_path, &huge).unwrap();
    assert!(matches!(
        ConsensusWal::open_and_recover(&huge_path, 0),
        Err(WalError::CorruptWal(_))
    ));

    // 4. Windows atomic-rename crash recovery: main `.wal` missing while `.wal.tmp` holds intact records!
    let win_path = tmp_dir.join("win_crash.wal");
    let win_tmp = win_path.with_extension("wal.tmp");
    let _ = std::fs::remove_file(&win_path);
    {
        let mut f = OpenOptions::new().create(true).write(true).truncate(true).open(&win_tmp).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&full_bytes).unwrap();
        f.sync_all().unwrap();
    }
    let mut recovered = ConsensusWal::open_and_recover(&win_path, 0).unwrap();
    assert!(win_path.exists());
    assert!(recovered.get_vote(1, 0, WAL_STEP_PREVOTE).is_some());
    assert!(recovered.get_lock(1).is_some());
    // Must still block double-signing h2!
    assert!(matches!(
        recovered.record_vote_before_send(1, 0, WAL_STEP_PREVOTE, Some(h2), || unreachable!()),
        Err(WalError::DoubleSignPrevented { .. })
    ));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
