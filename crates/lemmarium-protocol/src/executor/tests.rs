use super::*;
use alloc::string::ToString;
use alloc::vec;
use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, sha256};

use crate::merkle::merkle_root;
use crate::params::{EXPORT_PROFILE_PROP_ONLY, GenesisConfig, GenesisSeed};
use crate::settlement::{calc_close_route_event_id, calc_plan_id, calc_route_id};
use crate::state_leaves::{
    CaseLeaf, CommitLeaf, DirectCloseRef, MemStateStore, PREFIX_CASE, PREFIX_COMMIT,
    PREFIX_PAYOUT_PLAN, PREFIX_REJECT, PREFIX_ROUTE, PREFIX_WALLET, PayoutPlanLeaf,
    RejectLeaf, RouteLeaf, StubLeaf,
};
use crate::types::{
    ArchiveAuditProof, ArchiveSealCommitment, CommitteeAttestation, CommitteeOutcomeCert,
    ContentBlobRef, DaReceipt, DoubleSignReport, ExportedDecl, GoalCloseSpec, ProposeEvidence,
    ReviewCert, ReviewRuling, SubgoalHeadSpec, TAG_TX_GOAL_DECOMPOSE,
    TAG_TX_PROOF_SUBMIT, Vote, calc_case_id, calc_exported_decls_hash, calc_goal_commit_hash,
};

struct TestHistory {
    net: Network,
    gh: Hash32,
    chain_hashes: BTreeMap<u64, Hash32>,
    metas: BTreeMap<u64, HistoricalBlockMeta>,
    rosters: BTreeMap<u64, BTreeMap<NodeId, RosterNodeLeaf>>,
    recoveries: BTreeMap<u64, RecoveryTuple>,
    params: ProtocolParams,
    foundations: Vec<String>,
}

impl BlockHistoryView for TestHistory {
    fn network(&self) -> Network {
        self.net
    }
    fn genesis_hash(&self) -> Hash32 {
        self.gh
    }
    fn active_chain_hash(&self, height: u64) -> Hash32 {
        self.chain_hashes.get(&height).copied().unwrap_or(self.gh)
    }
    fn block_meta(&self, height: u64) -> Option<HistoricalBlockMeta> {
        self.metas.get(&height).cloned()
    }
    fn roster_at(&self, height: u64) -> Option<BTreeMap<NodeId, RosterNodeLeaf>> {
        self.rosters.get(&height).cloned()
    }
    fn archivable_list_len(&self, _height: u64) -> u64 {
        0
    }
    fn recovery_for_block(&self, height: u64) -> Option<&RecoveryTuple> {
        self.recoveries.get(&height)
    }
    fn params_at(&self, _height: u64) -> ProtocolParams {
        self.params.clone()
    }
    fn active_foundations_at(&self, _height: u64) -> Vec<String> {
        self.foundations.clone()
    }
}

struct NodeCreds {
    kp: AuthKeypair,
    bls: BlsSecretKey,
    nid: NodeId,
    wallet: WalletId,
}

fn setup_cluster(
    n: usize,
    net: Network,
) -> (Vec<NodeCreds>, MemStateStore, TestHistory, ProtocolParams) {
    let mut params = if net == Network::Devnet {
        ProtocolParams::devnet_v1()
    } else {
        ProtocolParams::mainnet_v1()
    };
    if n < 4 && net == Network::Devnet {
        params.allow_single_node_bootstrap = true;
    }
    let mut creds = Vec::new();
    let mut seeds = Vec::new();
    for i in 0..n {
        let mut s1 = [0u8; 32];
        s1[0] = (i + 1) as u8;
        s1[1] = 0xA5;
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s1).unwrap();
        let mut s2 = [0u8; 32];
        s2[0] = (i + 1) as u8;
        s2[1] = 0x5A;
        let bls = BlsSecretKey::keygen_ietf(&s2, b"").unwrap();
        let nid = kp.public_key().derive_node_id();
        let wallet = sha256(&[0xEE, i as u8]);
        seeds.push(GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: wallet,
            is_archive: true,
        });
        creds.push(NodeCreds {
            kp,
            bls,
            nid,
            wallet,
        });
    }
    seeds.sort_by_key(GenesisSeed::node_id);
    creds.sort_by_key(|c| c.nid);

    let genesis = GenesisConfig {
        version: 1,
        network: net,
        genesis_seed: [0x11; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x22; 32],
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };
    let (store, roots0) = MemStateStore::from_genesis(&genesis, &[], &params).unwrap();
    let gh = genesis.genesis_hash();
    let r0 = load_roster_map(&store);
    let mut metas = BTreeMap::new();
    metas.insert(
        0,
        HistoricalBlockMeta {
            header_hash: roots0.genesis_state_hash,
            timestamp_utc: 0,
            next_block_seed: [0x11; 32],
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        },
    );
    let mut rosters = BTreeMap::new();
    rosters.insert(0, r0);
    let hist = TestHistory {
        net,
        gh,
        chain_hashes: BTreeMap::new(),
        metas,
        rosters,
        recoveries: BTreeMap::new(),
        params: params.clone(),
        foundations: vec!["mathlib-v4.36.0".into()],
    };
    (creds, store, hist, params)
}

fn fund_wallet(store: &mut MemStateStore, kp: &AuthKeypair, balance: Lemma) -> WalletId {
    let pk = kp.public_key();
    let wid = pk.derive_wallet_id();
    let mut gas = GasSingletonLeaf::decode_canonical(
        &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
    )
    .unwrap();
    gas.total_supply += balance;
    store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());
    store.put(
        StateTreeId::Gas,
        key_hash32(crate::state_leaves::PREFIX_WALLET, &wid),
        WalletLeaf {
            balance,
            base_seq: 0,
            bitmap: 0,
            auth_pubkey_opt: Some(pk),
        }
        .encode_canonical(),
    );
    wid
}

fn sign_tx(
    kp: &AuthKeypair,
    net: Network,
    ctx: Hash32,
    seq: u64,
    block_ref: u64,
    payload_head: TxPayloadHead,
) -> TxHeader {
    let mut hdr = TxHeader {
        version: 1,
        network: net,
        chain_context_hash: ctx,
        sender: kp.wallet_id(),
        sender_pubkey_opt: None,
        seq_num: seq,
        block_ref,
        payload_head,
        sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let cid = hdr.tx_cid();
    hdr.sig = kp.sign_deterministic(&cid).unwrap();
    hdr
}

fn proposer_for_h1<'a>(
    creds: &'a [NodeCreds],
    hist: &TestHistory,
    params: &ProtocolParams,
) -> &'a NodeCreds {
    let w = select_witnesses(&hist.rosters[&0], &[0x11; 32], 1, params);
    creds.iter().find(|c| c.nid == w[0]).unwrap()
}

fn make_compile_record(
    hdr: TxHeader,
    outcome: CommitteeOutcome,
    hb_raw: u64,
    creds: &[NodeCreds],
    hist: &TestHistory,
    params: &ProtocolParams,
) -> (Hash32, Hash32, TxExecutionRecord) {
    let tx_cid = hdr.tx_cid();
    let foundation = hdr.payload_head.foundation_opt().unwrap();
    let (pool, req) = select_committee(
        &hist.rosters[&hdr.block_ref],
        &hist.metas[&hdr.block_ref].next_block_seed,
        hdr.block_ref,
        &hdr.sender,
        hdr.seq_num,
        foundation,
        0,
        hist.net,
        params,
    )
    .unwrap();
    let mut chosen: Vec<NodeId> = pool.into_iter().take(req).collect();
    chosen.sort();
    let oh = outcome.outcome_hash();
    let ctx = hist.active_chain_hash(hdr.block_ref);
    let mut atts = Vec::new();
    for nid in chosen {
        let c = creds.iter().find(|x| x.nid == nid).unwrap();
        let mut att = CommitteeAttestation {
            checker_node_id: nid,
            nonce: sha256(&nid),
            heartbeats_raw: hb_raw,
            sig: c.kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let dig = att.reveal_digest(hist.net, &ctx, &tx_cid, 0, &oh);
        att.sig = c.kp.sign_deterministic(&dig).unwrap();
        atts.push(att);
    }
    let cert = CommitteeOutcomeCert {
        attempt: 0,
        outcome,
        attestations: atts,
    };
    let cert_hash = cert.cert_hash();
    let rec = TxExecutionRecord {
        tx_header: hdr,
        outcome_cert: cert,
        stub_lean_zstd: None,
        goal_statements_zstd: vec![],
    };
    (tx_cid, cert_hash, rec)
}

#[test]
fn critical_01_dropped_nodes_validates_reason_and_lease_expiry_after_phase6b() {
    let (creds, mut store, hist, params) = setup_cluster(5, Network::Devnet);
    let prop = proposer_for_h1(&creds, &hist, &params);
    let victim = creds.iter().find(|c| c.nid != prop.nid).unwrap();
    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));

    // 1. Bogus reason = 99 MUST be rejected!
    let mut body_bad_reason = BlockBody::default();
    body_bad_reason.dropped_nodes.push((victim.nid, 99));
    assert!(
        build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            body_bad_reason.clone(),
            &BTreeMap::new(),
            false,
        )
        .is_err()
    );

    // Mirror in verify_propose_evidence also rejects reason = 99!
    let (ok_hdr, _, _) = build_candidate_block(
        &store,
        &hist,
        &LipRegistry::new(),
        1,
        prop.nid,
        0,
        1_700_000_060,
        reveal.clone(),
        BlockBody::default(),
        &BTreeMap::new(),
        false,
    )
    .unwrap();
    assert!(
        verify_propose_evidence(
            &store,
            &hist,
            &ok_hdr,
            &body_bad_reason,
            &ProposeEvidence::default(),
            |_| None,
        )
        .is_err()
    );

    // 2. reason = 2 (LEASE_EXPIRED) on non-expired victim (lease_until_block = 30 >= 1) MUST be rejected!
    let mut body_fake_exp = BlockBody::default();
    body_fake_exp.dropped_nodes.push((victim.nid, 2));
    assert!(
        build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            body_fake_exp.clone(),
            &BTreeMap::new(),
            false,
        )
        .is_err()
    );

    // 3. Expire victim's lease to 0 (< h=1): if victim sends a heartbeat in node_updates,
    //    Phase 6b renews lease BEFORE checking LEASE_EXPIRED -> reason=2 MUST be rejected!
    let mut v_leaf = RosterNodeLeaf::decode_canonical(
        &store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, &victim.nid))
            .unwrap(),
    )
    .unwrap();
    v_leaf.lease_until_block = 0;
    store.put(
        StateTreeId::Roster,
        key_hash32(PREFIX_ROSTER_NODE, &victim.nid),
        v_leaf.encode_canonical(),
    );
    let mut body_renewed_exp = body_fake_exp.clone();
    body_renewed_exp.node_updates.push(NodeHeartbeatUpdate {
        node_id: victim.nid,
        is_archive: true,
        supported_foundations: vec!["mathlib-v4.36.0".into()],
        supported_features: vec![],
        seal_commitment_opt: None,
    });
    assert!(
        build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            body_renewed_exp,
            &BTreeMap::new(),
            false,
        )
        .is_err()
    );

    // 4. Without renewal, expired victim with reason=2 IS cleanly accepted!
    assert!(
        build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal,
            body_fake_exp,
            &BTreeMap::new(),
            false,
        )
        .is_ok()
    );
}

#[test]
fn critical_02_03_and_high_08_proof_challenge_foundation_manifest_and_orig_revoked() {
    let (creds, mut store, hist, params) = setup_cluster(5, Network::Devnet);
    let prop = proposer_for_h1(&creds, &hist, &params);
    let challenger = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x77; 32]).unwrap();
    fund_wallet(&mut store, &challenger, 50 * LEMMA_PER_QED);

    let target_cid = sha256(b"stub-target");
    let stub = StubLeaf {
        tx_kind: TAG_TX_PROOF_SUBMIT,
        status: StubLeaf::STATUS_CONFIRMED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(b"stub")),
        exported_decls_hash: sha256(b"d"),
        used_dep_cids_sorted: vec![],
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: None,
        orig_revoked: false,
        sender: [0x12; 32],
        cu_declared: 1,
        signers_sorted: vec![creds[0].nid],
    };
    store.put(
        StateTreeId::Stubs,
        key_hash32(PREFIX_STUB, &target_cid),
        stub.encode_canonical(),
    );

    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));
    let try_dispute = |store: &MemStateStore, kind: u8, found: &str, manifest: Vec<ContentBlobRef>| {
        let tx = sign_tx(
            &challenger,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::ProofChallenge {
                challenge_kind: kind,
                target_tx_cid: target_cid,
                foundation: found.into(),
                max_bond_lemma: 20 * LEMMA_PER_QED,
                max_fee_lemma: 10_000_000,
                content_manifest: manifest,
            },
        );
        let mut body = BlockBody::default();
        body.filed_disputes.push(tx);
        build_candidate_block(
            store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            body,
            &BTreeMap::new(),
            false,
        )
    };

    // CRITICAL-02: Kind 1 with bogus foundation rejected
    assert!(try_dispute(&store, 1, "bogus-foundation", vec![]).is_err());
    // CRITICAL-03: Kind 1 with non-empty manifest rejected
    assert!(
        try_dispute(
            &store,
            1,
            "mathlib-v4.36.0",
            vec![ContentBlobRef {
                role: 5,
                cid: [1u8; 32],
                raw_bytes: 10,
                chunk_root: [2u8; 32],
            }]
        )
        .is_err()
    );
    // CRITICAL-03: Kind 3 with raw_bytes = u32::MAX rejected
    assert!(
        try_dispute(
            &store,
            3,
            "mathlib-v4.36.0",
            vec![ContentBlobRef {
                role: 5,
                cid: [1u8; 32],
                raw_bytes: u32::MAX,
                chunk_root: [2u8; 32],
            }]
        )
        .is_err()
    );
    // CRITICAL-02: Kind 3 with inactive foundation rejected
    assert!(
        try_dispute(
            &store,
            3,
            "inactive-v9",
            vec![ContentBlobRef {
                role: 5,
                cid: [1u8; 32],
                raw_bytes: 128,
                chunk_root: [2u8; 32],
            }]
        )
        .is_err()
    );
    // Valid Kind 1 passes!
    assert!(try_dispute(&store, 1, "mathlib-v4.36.0", vec![]).is_ok());

    // HIGH-08 part 1: HEALED root with `orig_revoked = true` MUST reject re-challenge!
    let mut healed_stub = stub;
    healed_stub.status = StubLeaf::STATUS_HEALED;
    healed_stub.orig_revoked = true;
    healed_stub.active_patch_cid_opt = Some(sha256(b"patch1"));
    store.put(
        StateTreeId::Stubs,
        key_hash32(PREFIX_STUB, &target_cid),
        healed_stub.encode_canonical(),
    );
    assert!(try_dispute(&store, 1, "mathlib-v4.36.0", vec![]).is_err());

    // CRITICAL-02/03: Kind 5 on 0x15 rejects inactive foundation & > 384 KiB manifest, accepts valid!
    let rej_cid = sha256(b"rej-target");
    store.put(
        StateTreeId::Stubs,
        key_hash32(PREFIX_REJECT, &rej_cid),
        RejectLeaf {
            included_block: 1,
            reject_kind: 2,
            cu_declared: 1,
            signers_sorted: vec![creds[0].nid],
        }
        .encode_canonical(),
    );
    let mk_k5 = |found: &str, blobs: Vec<ContentBlobRef>| {
        let tx = sign_tx(
            &challenger,
            Network::Devnet,
            hist.gh,
            1,
            0,
            TxPayloadHead::ProofChallenge {
                challenge_kind: 5,
                target_tx_cid: rej_cid,
                foundation: found.into(),
                max_bond_lemma: 20 * LEMMA_PER_QED,
                max_fee_lemma: 10_000_000,
                content_manifest: blobs,
            },
        );
        let mut body = BlockBody::default();
        body.filed_disputes.push(tx);
        build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            body,
            &BTreeMap::new(),
            false,
        )
    };
    assert!(
        mk_k5(
            "bogus-found",
            vec![ContentBlobRef {
                role: 5,
                cid: [1u8; 32],
                raw_bytes: 100,
                chunk_root: [2u8; 32],
            }]
        )
        .is_err()
    );
    assert!(
        mk_k5(
            "mathlib-v4.36.0",
            vec![
                ContentBlobRef {
                    role: 5,
                    cid: [1u8; 32],
                    raw_bytes: 262_144,
                    chunk_root: [2u8; 32],
                },
                ContentBlobRef {
                    role: 5,
                    cid: [3u8; 32],
                    raw_bytes: 262_144,
                    chunk_root: [4u8; 32],
                },
            ]
        )
        .is_err()
    );
    assert!(
        mk_k5(
            "mathlib-v4.36.0",
            vec![ContentBlobRef {
                role: 5,
                cid: [1u8; 32],
                raw_bytes: 100,
                chunk_root: [2u8; 32],
            }]
        )
        .is_ok()
    );
}

#[test]
fn critical_04_and_high_08_revocation_reopens_parent_after_child_and_clears_blocking_cases() {
    let mut store = MemStateStore::new();
    let bad_stub_cid = sha256(b"bad-child-proof");
    let bridge_cid = sha256(b"bridge-tx");
    let route_id = calc_route_id(&bridge_cid);
    let case_id = sha256(b"case-1");
    let other_case_id = sha256(b"case-stale");

    store.put(
        StateTreeId::Stubs,
        key_hash32(PREFIX_STUB, &bad_stub_cid),
        StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_REVOKED_UNSOUND,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(b"s")),
            exported_decls_hash: sha256(b"d"),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![bad_stub_cid],
            active_patch_cid_opt: None,
            orig_revoked: true,
            sender: [0x11; 32],
            cu_declared: 1,
            signers_sorted: vec![[0x22; 32]],
        }
        .encode_canonical(),
    );
    store.put(
        StateTreeId::Stubs,
        key_hash32(PREFIX_STUB, &bridge_cid),
        StubLeaf {
            tx_kind: TAG_TX_GOAL_DECOMPOSE,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: None,
            exported_decls_hash: calc_exported_decls_hash(&[]),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender: [0x33; 32],
            cu_declared: 1,
            signers_sorted: vec![[0x22; 32]],
        }
        .encode_canonical(),
    );

    // Child "A_child" sorts alphabetically BEFORE parent "Z_parent"!
    let child_leaf = GoalLeaf {
        parent_id_opt: Some("Z_parent".into()),
        foundation: "mathlib-v4.36.0".into(),
        statement_cid: [1u8; 32],
        deps_lock: BTreeMap::new(),
        status: GoalLeaf::STATUS_PROVED,
        reopen_epoch: 0,
        escrow_lemma: 0,
        winning_route_opt: None,
        closed_by_tx_opt: Some(bad_stub_cid),
        blocking_case_ids_sorted: vec![other_case_id],
        deferred_direct_closes_sorted: vec![],
    };
    let parent_leaf = GoalLeaf {
        parent_id_opt: None,
        foundation: "mathlib-v4.36.0".into(),
        statement_cid: [2u8; 32],
        deps_lock: BTreeMap::new(),
        status: GoalLeaf::STATUS_PROVED,
        reopen_epoch: 0,
        escrow_lemma: 5 * LEMMA_PER_QED,
        winning_route_opt: Some(route_id),
        closed_by_tx_opt: None,
        blocking_case_ids_sorted: vec![case_id, other_case_id],
        deferred_direct_closes_sorted: vec![],
    };
    let route_leaf = RouteLeaf {
        parent_id: "Z_parent".into(),
        bridge_tx_cid: bridge_cid,
        bridge_author: [0x33; 32],
        bridge_weight_bps: 2_000,
        subgoals: vec![("A_child".into(), 8_000)],
        status: RouteLeaf::STATUS_WON,
        first_ready_block_opt: None,
    };
    let close_ev = calc_close_route_event_id(&route_id);
    let plan_id = calc_plan_id("Z_parent", 0, &close_ev);
    let plan_leaf = PayoutPlanLeaf {
        goal_id: "Z_parent".into(),
        reopen_epoch: 0,
        close_event_id: close_ev,
        closed_block: 10,
        delay_blocks: 10,
        unlock_block_opt: Some(20),
        combined_escrow_lemma: 5 * LEMMA_PER_QED,
        core_tx_cids_sorted: vec![bridge_cid],
        roll_up_subgoals_sorted: vec![],
        payout_tier: PayoutPlanLeaf::TIER_MEDIUM,
    };

    store.put(
        StateTreeId::Goals,
        key_str(PREFIX_GOAL, "A_child"),
        child_leaf.encode_canonical(),
    );
    store.put(
        StateTreeId::Goals,
        key_str(PREFIX_GOAL, "Z_parent"),
        parent_leaf.encode_canonical(),
    );
    store.put(
        StateTreeId::Goals,
        key_hash32(PREFIX_ROUTE, &route_id),
        route_leaf.encode_canonical(),
    );
    store.put(
        StateTreeId::Goals,
        key_hash32(PREFIX_PAYOUT_PLAN, &plan_id),
        plan_leaf.encode_canonical(),
    );

    let mut ws = WorkingState::new(&store);
    let mut bad = BTreeSet::new();
    bad.insert(bad_stub_cid);
    goals::apply_upheld_revocation_to_goals(&mut ws, &bad_stub_cid, &bad, &case_id);

    // BOTH "A_child" AND "Z_parent" must be reopened/cancelled and have empty blocking_case_ids_sorted!
    let post_child = ws
        .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, "A_child"))
        .unwrap();
    let post_parent = ws
        .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, "Z_parent"))
        .unwrap();
    assert_eq!(post_child.status, GoalLeaf::STATUS_REOPENED);
    assert!(post_child.blocking_case_ids_sorted.is_empty());
    assert_eq!(post_parent.status, GoalLeaf::STATUS_OPEN);
    assert!(post_parent.winning_route_opt.is_none());
    assert!(post_parent.blocking_case_ids_sorted.is_empty());
    assert!(
        ws.get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_PAYOUT_PLAN, &plan_id))
            .is_none()
    );

    // CRITICAL-04 part 2: if a non-zero payout plan ever encounters an unclosed leaf (neither
    // `closed_by_tx_opt` nor `winning_route_opt`), `distribute_winner_only` MUST fail explicitly
    // with `Err(BlockError::ProtocolRule(_))` instead of silently dropping escrow and halting later.
    let mut corrupt_store = MemStateStore::default();
    corrupt_store.put(
        StateTreeId::Goals,
        key_str(PREFIX_GOAL, "BrokenGoal"),
        GoalLeaf {
            parent_id_opt: None,
            foundation: "mathlib-v4.36.0".into(),
            statement_cid: [9u8; 32],
            deps_lock: BTreeMap::new(),
            status: GoalLeaf::STATUS_PROVED,
            reopen_epoch: 0,
            escrow_lemma: 5 * LEMMA_PER_QED,
            winning_route_opt: None,
            closed_by_tx_opt: None,
            blocking_case_ids_sorted: vec![],
            deferred_direct_closes_sorted: vec![],
        }
        .encode_canonical(),
    );
    let broken_ev = sha256(b"broken_ev");
    let broken_plan_id = calc_plan_id("BrokenGoal", 0, &broken_ev);
    corrupt_store.put(
        StateTreeId::Goals,
        key_hash32(PREFIX_PAYOUT_PLAN, &broken_plan_id),
        PayoutPlanLeaf {
            goal_id: "BrokenGoal".into(),
            reopen_epoch: 0,
            close_event_id: broken_ev,
            closed_block: 1,
            delay_blocks: 0,
            unlock_block_opt: Some(1),
            combined_escrow_lemma: 5 * LEMMA_PER_QED,
            core_tx_cids_sorted: vec![],
            roll_up_subgoals_sorted: vec![],
            payout_tier: PayoutPlanLeaf::TIER_INSTANT,
        }
        .encode_canonical(),
    );
    let mut corrupt_ws = WorkingState::new(&corrupt_store);
    let err = goals::execute_phase5a(
        &mut corrupt_ws,
        &BTreeMap::new(),
        &BTreeMap::new(),
        1,
        &ProtocolParams::devnet_v1(),
    )
    .unwrap_err();
    assert!(matches!(err, BlockError::ProtocolRule(_)), "got {err:?}");
}

#[test]
fn critical_05_compile_tx_preconditions_enforced() {
    let (creds, mut store, hist, params) = setup_cluster(4, Network::Devnet);
    let prop = proposer_for_h1(&creds, &hist, &params);
    let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x66; 32]).unwrap();
    fund_wallet(&mut store, &author, 50 * LEMMA_PER_QED);

    // Insert a healthy goal "G1" so we can test goal_close preconditions
    store.put(
        StateTreeId::Goals,
        key_str(PREFIX_GOAL, "G1"),
        GoalLeaf {
            parent_id_opt: None,
            foundation: "mathlib-v4.36.0".into(),
            statement_cid: sha256(b"stmt"),
            deps_lock: BTreeMap::new(),
            status: GoalLeaf::STATUS_OPEN,
            reopen_epoch: 0,
            escrow_lemma: 2 * LEMMA_PER_QED,
            winning_route_opt: None,
            closed_by_tx_opt: None,
            blocking_case_ids_sorted: vec![],
            deferred_direct_closes_sorted: vec![],
        }
        .encode_canonical(),
    );
    let mut gas = GasSingletonLeaf::decode_canonical(
        &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
    )
    .unwrap();
    gas.total_supply += 2 * LEMMA_PER_QED;
    store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());

    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));
    let run_one = |store: &MemStateStore,
                   hdr: TxHeader,
                   mut outcome: CommitteeOutcome,
                   hb_raw: u64| {
        let found = hdr.payload_head.foundation_opt().unwrap().to_string();
        outcome.tx_cid = hdr.tx_cid();
        outcome.verdict_hash = outcome.calc_verdict_hash(Network::Devnet, &hist.gh, &found);
        let (cid, ch, rec) = make_compile_record(hdr, outcome, hb_raw, &creds, &hist, &params);
        let mut recs = BTreeMap::new();
        recs.insert(cid, rec);
        let mut body = BlockBody::default();
        body.executed_tx_refs.push((cid, ch));
        build_candidate_block(
            store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            body,
            &recs,
            false,
        )
    };

    let ok_manifest = vec![ContentBlobRef {
        role: 1,
        cid: sha256(b"src"),
        raw_bytes: 16,
        chunk_root: sha256(b"src"),
    }];
    let base_hdr = sign_tx(
        &author,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::ProofSubmit {
            module_name: "Demo.Thm".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: Some(GoalCloseSpec {
                goal_id: "G1".into(),
                reopen_epoch: 0,
                target_decl: "Demo.thm1".into(),
                commit_salt_opt: None,
            }),
            content_manifest: ok_manifest.clone(),
        },
    );
    let ok_outcome = CommitteeOutcome {
        tx_cid: [0u8; 32],
        block_ref: 0,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: 0,
        verdict_hash: [0u8; 32],
        stub_cid: Some(sha256(b"stub")),
        goal_match: CommitteeOutcome::GOAL_MATCH_PROVED,
        matched_decl: Some("Demo.thm1".into()),
        used_dep_cids: vec![],
        transitive_axioms: vec!["propext".into()],
        exported_decls: vec![ExportedDecl {
            name: "Demo.thm1".into(),
            kind: 1,
            type_hash: [9u8; 32],
        }],
    };

    // 1. Valid goal_close passes!
    assert!(run_one(&store, base_hdr.clone(), ok_outcome.clone(), 1_000).is_ok());

    // 2. Exceeding heartbeats_raw budget on PASS rejected!
    assert!(
        run_one(
            &store,
            base_hdr.clone(),
            ok_outcome.clone(),
            params.heartbeats_raw_per_cu + 1
        )
        .is_err()
    );

    // 3. used_dep_cids not in deps_lock rejected!
    let mut bad_used = ok_outcome.clone();
    bad_used.used_dep_cids = vec![sha256(b"unlisted-dep")];
    assert!(run_one(&store, base_hdr.clone(), bad_used, 1_000).is_err());

    // 4. goal_close target_decl has kind=2 (def, not theorem kind=1) -> rejected (P3D-04)!
    let mut bad_kind = ok_outcome.clone();
    bad_kind.exported_decls[0].kind = 2;
    assert!(run_one(&store, base_hdr.clone(), bad_kind, 1_000).is_err());

    // 5. Non-whitelisted axiom on PASS -> rejected!
    let mut bad_ax = ok_outcome.clone();
    bad_ax.transitive_axioms = vec!["sorryAx".into()];
    assert!(run_one(&store, base_hdr.clone(), bad_ax, 1_000).is_err());

    // 6. Exported decl stealing another wallet's U_* prefix -> rejected!
    let mut steal_decl = ok_outcome;
    steal_decl.exported_decls.push(ExportedDecl {
        name: "U_0000000000000000.Stolen".into(),
        kind: 1,
        type_hash: [8u8; 32],
    });
    assert!(run_one(&store, base_hdr, steal_decl, 1_000).is_err());

    // 7. 0x20 GoalCreate with cu=11 (> 10) or non-null stub_cid -> rejected (P3D-10)!
    let gc_hdr_bad_cu = sign_tx(
        &author,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::GoalCreate {
            goal_id: "G2".into(),
            title: "Title".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            compute_units: 11,
            priority_tip_lemma: 0,
            initial_escrow_lemma: 2 * LEMMA_PER_QED,
            content_manifest: vec![ContentBlobRef {
                role: 2,
                cid: sha256(b"g2"),
                raw_bytes: 32,
                chunk_root: sha256(b"g2"),
            }],
        },
    );
    let gc_outcome = CommitteeOutcome {
        tx_cid: [0u8; 32],
        block_ref: 0,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: 0,
        verdict_hash: [0u8; 32],
        stub_cid: None,
        goal_match: 0,
        matched_decl: None,
        used_dep_cids: vec![],
        transitive_axioms: vec![],
        exported_decls: vec![],
    };
    assert!(run_one(&store, gc_hdr_bad_cu, gc_outcome.clone(), 1_000).is_err());

    // 8. 0x22 GoalDecompose with 1 subgoal (< 2) rejected!
    let dec_1sub = sign_tx(
        &author,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::GoalDecompose {
            parent_goal_id: "G1".into(),
            foundation: "mathlib-v4.36.0".into(),
            bridge_weight_bps: 5_000,
            subgoals: vec![SubgoalHeadSpec {
                goal_id: "G1_a".into(),
                weight_bps: 5_000,
            }],
            sincerity_deposit_lemma: 5 * LEMMA_PER_QED,
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            content_manifest: vec![
                ContentBlobRef {
                    role: 3,
                    cid: sha256(b"br"),
                    raw_bytes: 16,
                    chunk_root: sha256(b"br"),
                },
                ContentBlobRef {
                    role: 4,
                    cid: sha256(b"s1"),
                    raw_bytes: 16,
                    chunk_root: sha256(b"s1"),
                },
            ],
        },
    );
    assert!(run_one(&store, dec_1sub, gc_outcome, 1_000).is_err());
}

#[test]
fn high_01_recovery_boundary_and_phase0_seal_cleanup() {
    let (creds, mut store, mut hist, params) = setup_cluster(5, Network::Devnet);
    let old_node = &creds[4];
    let demoted_node = &creds[0];
    // Write 0x07 ArchiveSealLeaf for both old_node (will disappear) and demoted_node (is_archive -> false)
    let seal_leaf = ArchiveSealLeaf {
        sealed_sectors: 1,
        replica_super_root: [0xAB; 32],
    };
    store.put(
        StateTreeId::Roster,
        key_hash32(PREFIX_ARCHIVE_SEAL, &old_node.nid),
        seal_leaf.encode_canonical(),
    );
    store.put(
        StateTreeId::Roster,
        key_hash32(PREFIX_ARCHIVE_SEAL, &demoted_node.nid),
        seal_leaf.encode_canonical(),
    );

    let rec_seeds: Vec<GenesisSeed> = creds[0..4]
        .iter()
        .enumerate()
        .map(|(i, c)| GenesisSeed {
            auth_pubkey: c.kp.public_key(),
            seed_pubkey: c.bls.public_key(),
            reward_wallet: c.wallet,
            is_archive: i != 0, // demote creds[0] from archive to non-archive
        })
        .collect();
    let rec = RecoveryTuple {
        version: 1,
        network: Network::Devnet,
        prev_chain_hash: hist.gh,
        halt_block: 0,
        halt_block_hash: hist.metas[&0].header_hash,
        recovery_seeds: rec_seeds,
    };
    let rec_hash = rec.recovery_hash();

    // Hijacked reward_wallet for an existing 0x01 node MUST be rejected by build_recovery_view!
    let mut hijacked = rec.clone();
    hijacked.recovery_seeds[1].reward_wallet = [0xFF; 32];
    assert!(
        build_recovery_view(
            &store,
            &hijacked,
            &hist.rosters[&0],
            &hist.foundations,
            &params,
        )
        .is_err()
    );

    // Apply valid Phase 0 recovery at h = 1
    hist.recoveries.insert(1, rec.clone());
    hist.chain_hashes.insert(0, hist.gh);
    hist.chain_hashes.insert(1, rec_hash);
    let rec_view =
        build_recovery_view(&store, &rec, &hist.rosters[&0], &hist.foundations, &params)
            .unwrap();
    let w = select_witnesses(&rec_view, &[0x11; 32], 1, &params);
    let prop = creds.iter().find(|c| c.nid == w[0]).unwrap();
    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &rec_hash, 1, &[0x11; 32]));
    let (_, _, res) = build_candidate_block(
        &store,
        &hist,
        &LipRegistry::new(),
        1,
        prop.nid,
        0,
        1_700_000_060,
        reveal,
        BlockBody::default(),
        &BTreeMap::new(),
        false,
    )
    .unwrap();
    store.apply_delta(&res.delta);
    // Both stale 0x07 leaves MUST be deleted!
    assert!(
        store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ARCHIVE_SEAL, &old_node.nid))
            .is_none()
    );
    assert!(
        store
            .get_leaf(
                StateTreeId::Roster,
                &key_hash32(PREFIX_ARCHIVE_SEAL, &demoted_node.nid)
            )
            .is_none()
    );

    // Tx anchored at block_ref=0 (pre-recovery chain_hash) MUST be rejected at h=1 (post-recovery)!
    let sender = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x88; 32]).unwrap();
    fund_wallet(&mut store, &sender, 10 * LEMMA_PER_QED);
    let stale_tx = sign_tx(
        &sender,
        Network::Devnet,
        rec_hash,
        1,
        0,
        TxPayloadHead::QedTransfer {
            to_wallet: [0x99; 32],
            amount_lemma: LEMMA_PER_QED,
            max_fee_lemma: 10_000_000,
            memo_opt: None,
        },
    );
    assert!(verify_ledger_tx_header_for_pool(&store, &hist, &stale_tx, 1).is_err());
}

#[test]
fn high_02_unhealthy_earlier_revealed_commit_does_not_block_phase4_goal_close() {
    let (creds, mut store, hist, params) = setup_cluster(4, Network::Devnet);
    let prop = proposer_for_h1(&creds, &hist, &params);
    let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x51; 32]).unwrap();
    fund_wallet(&mut store, &author, 50 * LEMMA_PER_QED);

    let revoked_stub_cid = sha256(b"earlier-revoked-reveal");
    store.put(
        StateTreeId::Stubs,
        key_hash32(PREFIX_STUB, &revoked_stub_cid),
        StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_REVOKED_UNSOUND,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(b"bad")),
            exported_decls_hash: sha256(b"d"),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![revoked_stub_cid],
            active_patch_cid_opt: None,
            orig_revoked: true,
            sender: [0x44; 32],
            cu_declared: 1,
            signers_sorted: vec![creds[0].nid],
        }
        .encode_canonical(),
    );
    store.put(
        StateTreeId::Goals,
        key_str(PREFIX_GOAL, "G_race"),
        GoalLeaf {
            parent_id_opt: None,
            foundation: "mathlib-v4.36.0".into(),
            statement_cid: sha256(b"s"),
            deps_lock: BTreeMap::new(),
            status: GoalLeaf::STATUS_OPEN,
            reopen_epoch: 0,
            escrow_lemma: 2 * LEMMA_PER_QED,
            winning_route_opt: None,
            closed_by_tx_opt: None,
            blocking_case_ids_sorted: vec![],
            deferred_direct_closes_sorted: vec![],
        }
        .encode_canonical(),
    );
    let mut gas = GasSingletonLeaf::decode_canonical(
        &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
    )
    .unwrap();
    gas.total_supply += 2 * LEMMA_PER_QED;
    store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());

    // Earlier commit at block 0, ALREADY revealed by `revoked_stub_cid` (now REVOKED_UNSOUND!)
    let commit_cid = sha256(b"commit-0");
    store.put(
        StateTreeId::Goals,
        key_hash32(PREFIX_COMMIT, &commit_cid),
        CommitLeaf {
            goal_id: "G_race".into(),
            reopen_epoch: 0,
            sender: [0x44; 32],
            commit_hash: sha256(b"ch"),
            deposit_lemma: 0,
            committed_block: 0,
            block_ledger_index: 0,
            expires_block: 10,
            revealed_by_opt: Some(DirectCloseRef {
                included_block: 0,
                exec_idx: 0,
                tx_cid: revoked_stub_cid,
                goal_match: CommitteeOutcome::GOAL_MATCH_PROVED,
            }),
        }
        .encode_canonical(),
    );

    let hdr = sign_tx(
        &author,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::ProofSubmit {
            module_name: "Clean.Win".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: Some(GoalCloseSpec {
                goal_id: "G_race".into(),
                reopen_epoch: 0,
                target_decl: "Clean.win".into(),
                commit_salt_opt: None,
            }),
            content_manifest: vec![ContentBlobRef {
                role: 1,
                cid: sha256(b"src"),
                raw_bytes: 12,
                chunk_root: sha256(b"src"),
            }],
        },
    );
    let mut outcome = CommitteeOutcome {
        tx_cid: hdr.tx_cid(),
        block_ref: 0,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: 0,
        verdict_hash: [0u8; 32],
        stub_cid: Some(sha256(b"stub")),
        goal_match: CommitteeOutcome::GOAL_MATCH_PROVED,
        matched_decl: Some("Clean.win".into()),
        used_dep_cids: vec![],
        transitive_axioms: vec![],
        exported_decls: vec![ExportedDecl {
            name: "Clean.win".into(),
            kind: 1,
            type_hash: [7u8; 32],
        }],
    };
    outcome.verdict_hash =
        outcome.calc_verdict_hash(Network::Devnet, &hist.gh, "mathlib-v4.36.0");
    let (cid, ch, rec) = make_compile_record(hdr, outcome, 1_000, &creds, &hist, &params);
    let mut recs = BTreeMap::new();
    recs.insert(cid, rec);
    let mut body = BlockBody::default();
    body.executed_tx_refs.push((cid, ch));
    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));
    let (_, _, res) = build_candidate_block(
        &store,
        &hist,
        &LipRegistry::new(),
        1,
        prop.nid,
        0,
        1_700_000_060,
        reveal,
        body,
        &recs,
        false,
    )
    .unwrap();
    store.apply_delta(&res.delta);
    let g = GoalLeaf::decode_canonical(
        &store
            .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, "G_race"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(g.status, GoalLeaf::STATUS_PROVED);
    assert_eq!(g.closed_by_tx_opt, Some(cid));
}

#[test]
fn high_06_and_medium_01_02_03_05_and_low_01_hardening_regressions() {
    let (creds, mut store, hist, params) = setup_cluster(5, Network::Devnet);
    let prop = proposer_for_h1(&creds, &hist, &params);
    let broke = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x31; 32]).unwrap();
    let rich = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x32; 32]).unwrap();
    fund_wallet(&mut store, &rich, 50 * LEMMA_PER_QED);

    // F-01 / HIGH-06: zero-balance 0x10 rejected by verify_ledger_tx_header_for_pool
    let mut zero_bal_tx = sign_tx(
        &broke,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::QedTransfer {
            to_wallet: rich.wallet_id(),
            amount_lemma: 1_000,
            max_fee_lemma: 10_000_000,
            memo_opt: None,
        },
    );
    zero_bal_tx.sender_pubkey_opt = Some(broke.public_key());
    let cid = zero_bal_tx.tx_cid();
    zero_bal_tx.sig = broke.sign_deterministic(&cid).unwrap();
    assert!(verify_ledger_tx_header_for_pool(&store, &hist, &zero_bal_tx, 1).is_err());

    // Self-transfer / low max_fee rejected; funded valid 0x10 accepted!
    let self_tx = sign_tx(
        &rich,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::QedTransfer {
            to_wallet: rich.wallet_id(),
            amount_lemma: 1_000,
            max_fee_lemma: 10_000_000,
            memo_opt: None,
        },
    );
    assert!(verify_ledger_tx_header_for_pool(&store, &hist, &self_tx, 1).is_err());
    let ok_tx = sign_tx(
        &rich,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::QedTransfer {
            to_wallet: [0x99; 32],
            amount_lemma: 1_000,
            max_fee_lemma: 10_000_000,
            memo_opt: None,
        },
    );
    assert!(verify_ledger_tx_header_for_pool(&store, &hist, &ok_tx, 1).is_ok());

    // HIGH-06: verify_propose_evidence rejects DA receipt from node slashed via resolved_disputes (verdict=1)
    // AND fails closed when manifest_hash_lookup returns None!
    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));
    let (ok_hdr, _, _) = build_candidate_block(
        &store,
        &hist,
        &LipRegistry::new(),
        1,
        prop.nid,
        0,
        1_700_000_060,
        reveal.clone(),
        BlockBody::default(),
        &BTreeMap::new(),
        false,
    )
    .unwrap();
    let da_tx = sha256(b"da-tx");
    let mh = sha256(b"mh");
    let mut da_body = BlockBody::default();
    da_body.da_confirmed_txs.push(da_tx);
    da_body.resolved_disputes.push(ReviewCert {
        ruling: ReviewRuling {
            case_id: [1u8; 32],
            panel_height: 0,
            panel_epoch: 0,
            target_tx_cid: [2u8; 32],
            verdict: 1,
            offending_nodes: vec![creds[0].nid],
        },
        votes: vec![],
    });
    let mk_rcpt = |c: &NodeCreds| {
        let mut r = DaReceipt {
            tx_cid: da_tx,
            manifest_hash: mh,
            archive_node_id: c.nid,
            sig: c.kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let d = r.sign_digest(Network::Devnet, &hist.gh);
        r.sig = c.kp.sign_deterministic(&d).unwrap();
        r
    };
    let ev_slashed = ProposeEvidence {
        node_controls: vec![],
        archive_audits: vec![],
        da_receipts: vec![mk_rcpt(&creds[0]), mk_rcpt(&creds[1])],
    };
    // creds[0] is slashed by verdict=1 ruling -> only 1 valid receipt (< 2 required)!
    assert!(
        verify_propose_evidence(&store, &hist, &ok_hdr, &da_body, &ev_slashed, |_| Some(mh))
            .is_err()
    );
    // Even with 2 healthy archives, manifest_hash_lookup returning None MUST fail closed!
    let ev_ok = ProposeEvidence {
        node_controls: vec![],
        archive_audits: vec![],
        da_receipts: vec![mk_rcpt(&creds[1]), mk_rcpt(&creds[2])],
    };
    assert!(verify_propose_evidence(&store, &hist, &ok_hdr, &da_body, &ev_ok, |_| None).is_err());
    assert!(
        verify_propose_evidence(&store, &hist, &ok_hdr, &da_body, &ev_ok, |_| Some(mh)).is_ok()
    );

    // MEDIUM-01: unsorted supported_foundations in body.node_updates rejected!
    let mut unsort_body = BlockBody::default();
    unsort_body.node_updates.push(NodeHeartbeatUpdate {
        node_id: creds[1].nid,
        is_archive: true,
        supported_foundations: vec!["z-found".into(), "a-found".into()],
        supported_features: vec![],
        seal_commitment_opt: None,
    });
    assert!(
        build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            unsort_body,
            &BTreeMap::new(),
            false,
        )
        .is_err()
    );

    // MEDIUM-02: ReviewCert verdict=2/3 with non-empty offending_nodes rejected!
    let case_id = calc_case_id(&sha256(b"t"), 0);
    store.put(
        StateTreeId::Goals,
        key_hash32(PREFIX_CASE, &case_id),
        CaseLeaf {
            target_tx_cid: sha256(b"t"),
            case_nonce: 0,
            filed_block: 0,
            panel_height: 0,
            panel_epoch: 0,
            review_foundation: "mathlib-v4.36.0".into(),
            challenger: [0x11; 32],
            payout_wallet: [0x11; 32],
            at_risk_nodes_sorted: vec![],
            excluded_nodes_sorted: vec![],
            excluded_wallets_sorted: vec![],
            bond_lemma: 10 * LEMMA_PER_QED,
            status: CaseLeaf::STATUS_IN_REVIEW,
        }
        .encode_canonical(),
    );
    let ruling_bad = ReviewRuling {
        case_id,
        panel_height: 0,
        panel_epoch: 0,
        target_tx_cid: sha256(b"t"),
        verdict: 3,
        offending_nodes: vec![creds[0].nid],
    };
    let panel = select_reviewers(
        &hist.rosters[&0],
        &[0x11; 32],
        0,
        &case_id,
        0,
        "mathlib-v4.36.0",
        &[],
        &[],
        &params,
    );
    let mut votes = Vec::new();
    let mut voters = panel;
    voters.sort();
    for nid in voters.into_iter().take(params.review_quorum) {
        let c = creds.iter().find(|x| x.nid == nid).unwrap();
        let dig = ruling_bad.vote_digest(Network::Devnet, &hist.gh, &nid);
        votes.push((nid, c.kp.sign_deterministic(&dig).unwrap()));
    }
    let cert_bad = ReviewCert {
        ruling: ruling_bad,
        votes,
    };
    assert!(verify_review_cert_for_pool(&store, &hist, &cert_bad, 1).is_err());

    // MEDIUM-03: self-whistleblower rejected in 0x66!
    let self_ds = DoubleSignReport {
        witness_id: creds[0].nid,
        block_height: 1,
        round: 0,
        step: 1,
        vote_a: Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some([1u8; 32]),
            witness_id: creds[0].nid,
            sig: creds[0].kp.sign_deterministic(&[0u8; 32]).unwrap(),
        },
        vote_b: Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some([2u8; 32]),
            witness_id: creds[0].nid,
            sig: creds[0].kp.sign_deterministic(&[0u8; 32]).unwrap(),
        },
        whistleblower_node_id: creds[0].nid,
        whistleblower_sig: creds[0].kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    assert!(verify_double_sign_report_for_pool(&store, &hist, &self_ds, 1).is_err());

    // MEDIUM-05: oversized chunk_bytes (> 4096) in ArchiveAuditProof fails cleanly without panic!
    let oversized_audit = ArchiveAuditProof {
        block_height: 1,
        archive_node_id: creds[0].nid,
        target_tx_cid: [1u8; 32],
        blob_index: 0,
        content_role: 1,
        chunk_index: 0,
        chunk_bytes: vec![0xAA; 5_000],
        merkle_proof: vec![],
        seal_proof_opt: None,
        sig: creds[0].kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    assert!(
        verify_archive_audit_proof(&store, &hist, &oversized_audit, 1, &[creds[0].nid])
            .is_err()
    );
    // sealed_sectors > 2^24 in node_updates rejected!
    let mut bad_seal_body = BlockBody::default();
    bad_seal_body.node_updates.push(NodeHeartbeatUpdate {
        node_id: creds[1].nid,
        is_archive: true,
        supported_foundations: vec!["mathlib-v4.36.0".into()],
        supported_features: vec![],
        seal_commitment_opt: Some(ArchiveSealCommitment {
            sealed_sectors: MAX_SEALED_SECTORS + 1,
            replica_super_root: [0x11; 32],
        }),
    });
    assert!(
        build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            bad_seal_body,
            &BTreeMap::new(),
            false,
        )
        .is_err()
    );

    // LOW-01: duplicate DevnetAirdrop for same recipient in same block rejected!
    let a1 = sign_tx(
        &rich,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::DevnetAirdrop {
            recipient: [0xAB; 32],
        },
    );
    let a2 = sign_tx(
        &rich,
        Network::Devnet,
        hist.gh,
        2,
        0,
        TxPayloadHead::DevnetAirdrop {
            recipient: [0xAB; 32],
        },
    );
    let mut dup_air_body = BlockBody::default();
    dup_air_body.ledger_txs.push(a1);
    dup_air_body.ledger_txs.push(a2);
    assert!(
        build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal,
            dup_air_body,
            &BTreeMap::new(),
            false,
        )
        .is_err()
    );
}

#[test]
fn r2a_01_timestamp_utc_exceeding_i64_max_rejected() {
    let (creds, store, hist, params) = setup_cluster(4, Network::Devnet);
    let prop = proposer_for_h1(&creds, &hist, &params);
    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));

    for bad_ts in [u64::MAX, (i64::MAX as u64) + 1] {
        assert_eq!(
            build_candidate_block(
                &store,
                &hist,
                &LipRegistry::new(),
                1,
                prop.nid,
                0,
                bad_ts,
                reveal.clone(),
                BlockBody::default(),
                &BTreeMap::new(),
                false,
            ),
            Err(BlockError::ProtocolRule("timestamp_utc exceeds i64::MAX"))
        );
    }

    // Exact i64::MAX boundary is accepted
    assert!(
        build_candidate_block(
            &store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            i64::MAX as u64,
            reveal,
            BlockBody::default(),
            &BTreeMap::new(),
            false,
        )
        .is_ok()
    );
}

#[test]
fn r2b_02_build_candidate_block_keeps_goal_closing_0x01_and_evicts_conflicting_0x23() {
    let (creds, mut store, hist, params) = setup_cluster(4, Network::Devnet);
    let prop = proposer_for_h1(&creds, &hist, &params);
    let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xA1; 32]).unwrap();
    let committer = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xA2; 32]).unwrap();
    fund_wallet(&mut store, &author, 50 * LEMMA_PER_QED);
    let committer_wid = fund_wallet(&mut store, &committer, 50 * LEMMA_PER_QED);

    for gid in ["G_r2b02", "G_other"] {
        store.put(
            StateTreeId::Goals,
            key_str(PREFIX_GOAL, gid),
            GoalLeaf {
                parent_id_opt: None,
                foundation: "mathlib-v4.36.0".into(),
                statement_cid: sha256(gid.as_bytes()),
                deps_lock: BTreeMap::new(),
                status: GoalLeaf::STATUS_OPEN,
                reopen_epoch: 0,
                escrow_lemma: 2 * LEMMA_PER_QED,
                winning_route_opt: None,
                closed_by_tx_opt: None,
                blocking_case_ids_sorted: vec![],
                deferred_direct_closes_sorted: vec![],
            }
            .encode_canonical(),
        );
    }
    let mut gas = GasSingletonLeaf::decode_canonical(
        &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
    )
    .unwrap();
    gas.total_supply += 4 * LEMMA_PER_QED;
    store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());

    // Phase 4 0x01 closing G_r2b02
    let proof_hdr = sign_tx(
        &author,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::ProofSubmit {
            module_name: "Demo.CloseG".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: Some(GoalCloseSpec {
                goal_id: "G_r2b02".into(),
                reopen_epoch: 0,
                target_decl: "Demo.close_g".into(),
                commit_salt_opt: None,
            }),
            content_manifest: vec![ContentBlobRef {
                role: 1,
                cid: sha256(b"proof-src"),
                raw_bytes: 32,
                chunk_root: sha256(b"proof-src"),
            }],
        },
    );
    let mut proof_out = CommitteeOutcome {
        tx_cid: proof_hdr.tx_cid(),
        block_ref: 0,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: 0,
        verdict_hash: [0u8; 32],
        stub_cid: Some(sha256(b"proof-stub")),
        goal_match: CommitteeOutcome::GOAL_MATCH_PROVED,
        matched_decl: Some("Demo.close_g".into()),
        used_dep_cids: vec![],
        transitive_axioms: vec!["propext".into()],
        exported_decls: vec![ExportedDecl {
            name: "Demo.close_g".into(),
            kind: 1,
            type_hash: [7u8; 32],
        }],
    };
    proof_out.verdict_hash =
        proof_out.calc_verdict_hash(Network::Devnet, &hist.gh, "mathlib-v4.36.0");
    let (proof_cid, proof_ch, proof_rec) =
        make_compile_record(proof_hdr, proof_out, 1_000, &creds, &hist, &params);

    // Also include a REJECT compile tx whose CID must be stripped from da_confirmed_txs
    let rej_hdr = sign_tx(
        &author,
        Network::Devnet,
        hist.gh,
        2,
        0,
        TxPayloadHead::ProofSubmit {
            module_name: "Demo.RejG".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: None,
            content_manifest: vec![ContentBlobRef {
                role: 1,
                cid: sha256(b"rej-src"),
                raw_bytes: 32,
                chunk_root: sha256(b"rej-src"),
            }],
        },
    );
    let mut rej_out = CommitteeOutcome {
        tx_cid: rej_hdr.tx_cid(),
        block_ref: 0,
        verdict_kind: CommitteeOutcome::VERDICT_REJECT,
        reject_kind: CommitteeOutcome::REJECT_TYPE_ERROR,
        verdict_hash: [0u8; 32],
        stub_cid: None,
        goal_match: 0,
        matched_decl: None,
        used_dep_cids: vec![],
        transitive_axioms: vec![],
        exported_decls: vec![],
    };
    rej_out.verdict_hash =
        rej_out.calc_verdict_hash(Network::Devnet, &hist.gh, "mathlib-v4.36.0");
    let (rej_cid, rej_ch, rej_rec) =
        make_compile_record(rej_hdr, rej_out, 1_000, &creds, &hist, &params);

    // Conflicting 0x23 targeting G_r2b02 (MUST be evicted) + compatible 0x23 targeting G_other (MUST stay)
    let commit_conflict = sign_tx(
        &committer,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::GoalCommit {
            goal_id: "G_r2b02".into(),
            reopen_epoch: 0,
            commit_hash: sha256(b"c-conflict"),
            window_blocks: params.goal_commit_window_blocks,
            max_deposit_lemma: 20 * LEMMA_PER_QED,
            max_fee_lemma: 10_000_000,
        },
    );
    let commit_ok = sign_tx(
        &committer,
        Network::Devnet,
        hist.gh,
        2,
        0,
        TxPayloadHead::GoalCommit {
            goal_id: "G_other".into(),
            reopen_epoch: 0,
            commit_hash: sha256(b"c-ok"),
            window_blocks: params.goal_commit_window_blocks,
            max_deposit_lemma: 20 * LEMMA_PER_QED,
            max_fee_lemma: 10_000_000,
        },
    );

    let mut recs = BTreeMap::new();
    recs.insert(proof_cid, proof_rec);
    recs.insert(rej_cid, rej_rec);

    let mut da_list = vec![proof_cid, rej_cid];
    da_list.sort();

    let mut body = BlockBody::default();
    body.ledger_txs.push(commit_conflict);
    body.ledger_txs.push(commit_ok.clone());
    body.executed_tx_refs.push((proof_cid, proof_ch));
    body.executed_tx_refs.push((rej_cid, rej_ch));
    body.da_confirmed_txs = da_list;

    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));
    let (hdr, built_body, res) = build_candidate_block(
        &store,
        &hist,
        &LipRegistry::new(),
        1,
        prop.nid,
        0,
        1_700_000_060,
        reveal,
        body,
        &recs,
        true,
    )
    .unwrap();

    // Must KEEP both executed_tx_refs (including goal-closing 0x01), retain ONLY PASS cid in da_confirmed_txs,
    // EVICT conflicting 0x23 on G_r2b02, and KEEP valid 0x23 on G_other!
    assert_eq!(
        built_body.executed_tx_refs,
        vec![(proof_cid, proof_ch), (rej_cid, rej_ch)]
    );
    assert_eq!(built_body.da_confirmed_txs, vec![proof_cid]);
    assert_eq!(built_body.ledger_txs, vec![commit_ok]);
    apply_block(&store, &hist, &LipRegistry::new(), &hdr, &built_body, &recs).unwrap();

    store.apply_delta(&res.delta);
    let g_closed = GoalLeaf::decode_canonical(
        &store
            .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, "G_r2b02"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(g_closed.status, GoalLeaf::STATUS_PROVED);
    assert_eq!(g_closed.closed_by_tx_opt, Some(proof_cid));

    // Evicted 0x23 (seq=1) must NOT consume committer's seq=1 slot (only seq=2 bit is set!)
    let comm_w = WalletLeaf::decode_canonical(
        &store
            .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &committer_wid))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(comm_w.base_seq, 0);
    assert_eq!(comm_w.bitmap, 0b10);
}

#[test]
fn r2b_03_same_height_double_sign_uses_phase1_activated_params_h() {
    let (creds, mut store, mut hist, mut params) = setup_cluster(5, Network::Devnet);
    params.steady_witness_count = 4;
    params.blocks_per_epoch = 10;
    params.reward_bucket_blocks = 10;
    params.archive_audit_interval_blocks = 7; // keep h=10 non-audit
    hist.params = params.clone();

    let seed9 = sha256(b"seed-at-9");
    hist.metas.insert(
        9,
        HistoricalBlockMeta {
            header_hash: sha256(b"hdr-9"),
            timestamp_utc: 1_700_000_540,
            next_block_seed: seed9,
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        },
    );
    hist.rosters.insert(9, hist.rosters[&0].clone());

    // Lock in LIP 42 activating at epoch 1 (h = 10), raising steady_witness_count from 4 -> 5.
    // `hist.params_at(10)` still returns stale pre-LIP steady_witness_count = 4!
    store.put(
        StateTreeId::Roster,
        key_lip(42),
        LipStateLeaf {
            status: LipStateLeaf::STATUS_LOCKED_IN,
            activate_at_epoch: 1,
        }
        .encode_canonical(),
    );
    let mut lips = LipRegistry::new();
    lips.register(
        42,
        LipParamOverride {
            steady_witness_count: Some(5),
            ..Default::default()
        },
    );

    let pre_w = select_witnesses(&hist.rosters[&9], &seed9, 10, &params);
    let mut post_params = params.clone();
    post_params.steady_witness_count = 5;
    let post_w = select_witnesses(&hist.rosters[&9], &seed9, 10, &post_params);
    assert_eq!(pre_w.len(), 4);
    assert_eq!(post_w.len(), 5);

    let w5_nid = post_w
        .iter()
        .copied()
        .find(|n| !pre_w.contains(n))
        .expect("5th witness newly added by LIP 42");
    let w5 = creds.iter().find(|c| c.nid == w5_nid).unwrap();
    let prop = creds.iter().find(|c| c.nid == post_w[0]).unwrap();
    let wb = creds.iter().find(|c| c.nid == post_w[1]).unwrap();

    let mut vote_a = Vote {
        block_height: 10,
        round: 0,
        header_hash_opt: Some([0x11; 32]),
        witness_id: w5.nid,
        sig: w5.kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let dig_a = vote_a.prevote_digest(Network::Devnet, &hist.gh);
    vote_a.sig = w5.kp.sign_deterministic(&dig_a).unwrap();

    let mut vote_b = Vote {
        block_height: 10,
        round: 0,
        header_hash_opt: Some([0x22; 32]),
        witness_id: w5.nid,
        sig: w5.kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let dig_b = vote_b.prevote_digest(Network::Devnet, &hist.gh);
    vote_b.sig = w5.kp.sign_deterministic(&dig_b).unwrap();

    let mut report = DoubleSignReport {
        witness_id: w5.nid,
        block_height: 10,
        round: 0,
        step: 1,
        vote_a,
        vote_b,
        whistleblower_node_id: wb.nid,
        whistleblower_sig: wb.kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let wb_dig = report.whistleblower_digest(Network::Devnet, &hist.gh);
    report.whistleblower_sig = wb.kp.sign_deterministic(&wb_dig).unwrap();

    let mut body = BlockBody::default();
    body.double_sign_slashes.push(report);
    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 10, &seed9));

    let (_, _, res) = build_candidate_block(
        &store,
        &hist,
        &lips,
        10,
        prop.nid,
        0,
        1_700_000_600,
        reveal,
        body,
        &BTreeMap::new(),
        false,
    )
    .unwrap();
    store.apply_delta(&res.delta);
    assert!(
        store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, &w5.nid))
            .is_some()
    );
}

#[test]
fn r2b_05_goal_close_reveal_matches_pre_recovery_commit_using_genesis_hash() {
    let (creds, mut store, mut hist, params) = setup_cluster(4, Network::Devnet);
    let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xB5; 32]).unwrap();
    let author_wid = fund_wallet(&mut store, &author, 50 * LEMMA_PER_QED);

    // Social recovery changed active_chain_hash at h >= 1 to rec_hash != genesis_hash!
    let rec_hash = sha256(b"post-recovery-chain-hash");
    let seed1 = sha256(b"seed-post-rec-1");
    hist.chain_hashes.insert(0, hist.gh);
    hist.chain_hashes.insert(1, rec_hash);
    hist.chain_hashes.insert(2, rec_hash);
    hist.metas.insert(
        1,
        HistoricalBlockMeta {
            header_hash: sha256(b"hdr-1"),
            timestamp_utc: 1_700_000_060,
            next_block_seed: seed1,
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        },
    );
    hist.rosters.insert(1, hist.rosters[&0].clone());

    let src_cid = sha256(b"reveal-src-bytes");
    let salt = sha256(b"commit-salt-r2b05");
    let commit_hash = calc_goal_commit_hash(
        Network::Devnet,
        &hist.gh,
        &author_wid,
        "G_rec",
        0,
        &src_cid,
        &salt,
    );
    let commit_cid = sha256(b"pre-recovery-commit-tx");

    store.put(
        StateTreeId::Goals,
        key_str(PREFIX_GOAL, "G_rec"),
        GoalLeaf {
            parent_id_opt: None,
            foundation: "mathlib-v4.36.0".into(),
            statement_cid: sha256(b"stmt-rec"),
            deps_lock: BTreeMap::new(),
            status: GoalLeaf::STATUS_OPEN,
            reopen_epoch: 0,
            escrow_lemma: 2 * LEMMA_PER_QED,
            winning_route_opt: None,
            closed_by_tx_opt: None,
            blocking_case_ids_sorted: vec![],
            deferred_direct_closes_sorted: vec![],
        }
        .encode_canonical(),
    );
    store.put(
        StateTreeId::Goals,
        key_hash32(PREFIX_COMMIT, &commit_cid),
        CommitLeaf {
            goal_id: "G_rec".into(),
            reopen_epoch: 0,
            sender: author_wid,
            commit_hash,
            deposit_lemma: 10 * LEMMA_PER_QED,
            committed_block: 0,
            block_ledger_index: 0,
            expires_block: 20,
            revealed_by_opt: None,
        }
        .encode_canonical(),
    );
    let mut gas = GasSingletonLeaf::decode_canonical(
        &store.get_leaf(StateTreeId::Gas, &key_gas_singleton()).unwrap(),
    )
    .unwrap();
    gas.total_supply += 12 * LEMMA_PER_QED;
    store.put(StateTreeId::Gas, key_gas_singleton(), gas.encode_canonical());

    // Reveal 0x01 post-recovery (chain_context_hash = rec_hash, block_ref = 1)
    let hdr = sign_tx(
        &author,
        Network::Devnet,
        rec_hash,
        1,
        1,
        TxPayloadHead::ProofSubmit {
            module_name: "Demo.RecReveal".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: Some(GoalCloseSpec {
                goal_id: "G_rec".into(),
                reopen_epoch: 0,
                target_decl: "Demo.rec_thm".into(),
                commit_salt_opt: Some(salt),
            }),
            content_manifest: vec![ContentBlobRef {
                role: 1,
                cid: src_cid,
                raw_bytes: 32,
                chunk_root: src_cid,
            }],
        },
    );
    let mut outcome = CommitteeOutcome {
        tx_cid: hdr.tx_cid(),
        block_ref: 1,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: 0,
        verdict_hash: [0u8; 32],
        stub_cid: Some(sha256(b"rec-stub")),
        goal_match: CommitteeOutcome::GOAL_MATCH_PROVED,
        matched_decl: Some("Demo.rec_thm".into()),
        used_dep_cids: vec![],
        transitive_axioms: vec!["propext".into()],
        exported_decls: vec![ExportedDecl {
            name: "Demo.rec_thm".into(),
            kind: 1,
            type_hash: [5u8; 32],
        }],
    };
    outcome.verdict_hash =
        outcome.calc_verdict_hash(Network::Devnet, &hist.gh, "mathlib-v4.36.0");
    let (tx_cid, ch, rec) = make_compile_record(hdr, outcome, 1_000, &creds, &hist, &params);
    let mut recs = BTreeMap::new();
    recs.insert(tx_cid, rec);

    let w2 = select_witnesses(&hist.rosters[&1], &seed1, 2, &params);
    let prop = creds.iter().find(|c| c.nid == w2[0]).unwrap();
    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &rec_hash, 2, &seed1));
    let mut body = BlockBody::default();
    body.executed_tx_refs.push((tx_cid, ch));

    let (_, _, res) = build_candidate_block(
        &store,
        &hist,
        &LipRegistry::new(),
        2,
        prop.nid,
        0,
        1_700_000_120,
        reveal,
        body,
        &recs,
        false,
    )
    .unwrap();
    store.apply_delta(&res.delta);

    // Goal MUST close immediately (commit matched!) and 10 QED commit deposit refunded to author!
    let g = GoalLeaf::decode_canonical(
        &store
            .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, "G_rec"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(g.status, GoalLeaf::STATUS_PROVED);
    assert_eq!(g.closed_by_tx_opt, Some(tx_cid));
    assert!(
        store
            .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_COMMIT, &commit_cid))
            .is_none()
    );
    let post_w = WalletLeaf::decode_canonical(
        &store
            .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &author_wid))
            .unwrap(),
    )
    .unwrap();
    // Initial 50 QED + 10 QED commit deposit refund + 2 QED instant payout - tiny compile fee > 60 QED!
    assert!(post_w.balance > 60 * LEMMA_PER_QED);
}

#[test]
fn r2b_06_prop_only_reserved_decl_and_reject_heartbeat_exceeded() {
    let (creds, mut store, mut hist, mut params) = setup_cluster(4, Network::Devnet);
    params.export_profile = EXPORT_PROFILE_PROP_ONLY;
    hist.params = params.clone();
    let prop = proposer_for_h1(&creds, &hist, &params);
    let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xC6; 32]).unwrap();
    fund_wallet(&mut store, &author, 50 * LEMMA_PER_QED);
    let reveal = prop
        .bls
        .sign_pop(&bls_seed_reveal_digest(Network::Devnet, &hist.gh, 1, &[0x11; 32]));

    let run_one = |store: &MemStateStore,
                   hdr: TxHeader,
                   mut outcome: CommitteeOutcome,
                   hb_raw: u64| {
        let found = hdr.payload_head.foundation_opt().unwrap().to_string();
        outcome.tx_cid = hdr.tx_cid();
        outcome.verdict_hash = outcome.calc_verdict_hash(Network::Devnet, &hist.gh, &found);
        let (cid, ch, rec) = make_compile_record(hdr, outcome, hb_raw, &creds, &hist, &params);
        let pool_res = verify_tx_execution_record_for_pool(store, &hist, &rec, 1);
        let mut recs = BTreeMap::new();
        recs.insert(cid, rec);
        let mut body = BlockBody::default();
        body.executed_tx_refs.push((cid, ch));
        let blk_res = build_candidate_block(
            store,
            &hist,
            &LipRegistry::new(),
            1,
            prop.nid,
            0,
            1_700_000_060,
            reveal.clone(),
            body,
            &recs,
            false,
        );
        (pool_res, blk_res)
    };

    let ok_manifest = vec![ContentBlobRef {
        role: 1,
        cid: sha256(b"src-r2b06"),
        raw_bytes: 16,
        chunk_root: sha256(b"src-r2b06"),
    }];
    let base_hdr = sign_tx(
        &author,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::ProofSubmit {
            module_name: "Demo.PropOnly".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: None,
            content_manifest: ok_manifest.clone(),
        },
    );
    let thm_decl = ExportedDecl {
        name: "Demo.thm_ok".into(),
        kind: 1,
        type_hash: [3u8; 32],
    };
    let base_pass = CommitteeOutcome {
        tx_cid: [0u8; 32],
        block_ref: 0,
        verdict_kind: CommitteeOutcome::VERDICT_PASS,
        reject_kind: 0,
        verdict_hash: [0u8; 32],
        stub_cid: Some(sha256(b"stub-r2b06")),
        goal_match: 0,
        matched_decl: None,
        used_dep_cids: vec![],
        transitive_axioms: vec!["propext".into()],
        exported_decls: vec![thm_decl.clone()],
    };

    // 1. PROP_ONLY accepts non-empty theorem-only (kind=1) exported_decls
    let (pr, br) = run_one(&store, base_hdr.clone(), base_pass.clone(), 1_000);
    assert!(pr.is_ok() && br.is_ok());

    // 2. PROP_ONLY rejects empty exported_decls on 0x01 PASS
    let mut empty_decls = base_pass.clone();
    empty_decls.exported_decls.clear();
    let (pr, br) = run_one(&store, base_hdr.clone(), empty_decls, 1_000);
    assert!(pr.is_err() && br.is_err());

    // 3. PROP_ONLY rejects non-theorem (kind=2) exported_decls on 0x01 PASS
    let mut def_decl = base_pass.clone();
    def_decl.exported_decls[0].kind = 2;
    let (pr, br) = run_one(&store, base_hdr.clone(), def_decl, 1_000);
    assert!(pr.is_err() && br.is_err());

    // 4. Case-insensitive reserved root namespaces in 0x01 exported_decls rejected!
    for bad_name in ["lean.Sneak", "IO.Sneak", "system.Leak", "MATHLIB.Fake"] {
        let mut bad_decl = base_pass.clone();
        bad_decl.exported_decls[0].name = bad_name.into();
        let (pr, br) = run_one(&store, base_hdr.clone(), bad_decl, 1_000);
        assert!(pr.is_err() && br.is_err(), "expected rejection for {bad_name}");
    }

    // 5. Case-insensitive reserved root in deps_lock rejected!
    let mut bad_deps = BTreeMap::new();
    bad_deps.insert("lean.Dep".into(), sha256(b"dep"));
    let bad_dep_hdr = sign_tx(
        &author,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::ProofSubmit {
            module_name: "Demo.BadDep".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: bad_deps,
            tags: vec![],
            goal_close: None,
            content_manifest: ok_manifest,
        },
    );
    let (pr, br) = run_one(&store, bad_dep_hdr, base_pass.clone(), 1_000);
    assert!(pr.is_err() && br.is_err());

    // 6. PROP_ONLY also enforced on 0x03 ProofPatch (rejects empty / kind=2, accepts kind=1)
    let target_cid = sha256(b"revoked-root-r2b06");
    store.put(
        StateTreeId::Stubs,
        key_hash32(PREFIX_STUB, &target_cid),
        StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_REVOKED_UNSOUND,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(b"old-stub")),
            exported_decls_hash: calc_exported_decls_hash(&[thm_decl]),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![target_cid],
            active_patch_cid_opt: None,
            orig_revoked: true,
            sender: author.wallet_id(),
            cu_declared: 1,
            signers_sorted: vec![creds[0].nid],
        }
        .encode_canonical(),
    );
    let patch_hdr = sign_tx(
        &author,
        Network::Devnet,
        hist.gh,
        1,
        0,
        TxPayloadHead::ProofPatch {
            target_tx_cid: target_cid,
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            content_manifest: vec![ContentBlobRef {
                role: 6,
                cid: sha256(b"patch-src"),
                raw_bytes: 16,
                chunk_root: sha256(b"patch-src"),
            }],
        },
    );
    let (pr, br) = run_one(&store, patch_hdr.clone(), base_pass.clone(), 1_000);
    assert!(pr.is_ok() && br.is_ok());
    let mut patch_def = base_pass;
    patch_def.exported_decls[0].kind = 2;
    let (pr, br) = run_one(&store, patch_hdr, patch_def, 1_000);
    assert!(pr.is_err() && br.is_err());

    // 7. REJECT_HEARTBEAT_EXCEEDED requires att.heartbeats_raw > max_hb_raw in BOTH pool_verify & compile_tx!
    let hb_rej = CommitteeOutcome {
        tx_cid: [0u8; 32],
        block_ref: 0,
        verdict_kind: CommitteeOutcome::VERDICT_REJECT,
        reject_kind: CommitteeOutcome::REJECT_HEARTBEAT_EXCEEDED,
        verdict_hash: [0u8; 32],
        stub_cid: None,
        goal_match: 0,
        matched_decl: None,
        used_dep_cids: vec![],
        transitive_axioms: vec![],
        exported_decls: vec![],
    };
    let (pr0, br0) = run_one(&store, base_hdr.clone(), hb_rej.clone(), 0);
    assert!(pr0.is_err() && br0.is_err());
    let (preq, breq) = run_one(
        &store,
        base_hdr.clone(),
        hb_rej.clone(),
        params.heartbeats_raw_per_cu,
    );
    assert!(preq.is_err() && breq.is_err());
    let (prok, brok) = run_one(
        &store,
        base_hdr,
        hb_rej,
        params.heartbeats_raw_per_cu + 1,
    );
    assert!(prok.is_ok() && brok.is_ok());
}
