use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, LipRegistry, apply_block, bls_seed_reveal_digest, build_candidate_block,
    compute_archive_audit_slice,
};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::types::{
    Block, BlockBody, FinalityCert, Network, TAG_TX_DEVNET_AIRDROP, TxHeader, TxPayloadHead, Vote,
};

use crate::snapshot::{export_checkpoint_snapshot, import_checkpoint_snapshot};
use crate::storage::SqliteChainStore;

fn produce_single_node_block(
    store: &mut SqliteChainStore,
    kp: &AuthKeypair,
    bls: &BlsSecretKey,
    lips: &LipRegistry,
    mut body: BlockBody,
) {
    let h = store.latest_height() + 1;
    let params_h = store.params_at(h);
    if h.is_multiple_of(params_h.archive_audit_interval_blocks)
        && store.archivable_list_len(h - 1) == 0
        && body.passed_archive_nodes.is_empty()
    {
        body.passed_archive_nodes = compute_archive_audit_slice(store, store, h, &BTreeSet::new());
    }
    let nid = kp.public_key().derive_node_id();
    let prev_meta = store.block_meta(h - 1).unwrap();
    let ctx = store.active_chain_hash(h);
    let reveal = bls.sign_pop(&bls_seed_reveal_digest(
        Network::Devnet,
        &ctx,
        h,
        &prev_meta.next_block_seed,
    ));
    let empty_recs = BTreeMap::new();
    let ts = 1_700_000_000 + h * 60;
    let (hdr, built_body, _) = build_candidate_block(
        store,
        store,
        lips,
        h,
        nid,
        0,
        ts,
        reveal,
        body,
        &empty_recs,
        false,
    )
    .unwrap();
    let apply_res = apply_block(store, store, lips, &hdr, &built_body, &empty_recs).unwrap();
    let hh = hdr.header_hash();
    let vote = Vote {
        block_height: h,
        round: 0,
        header_hash_opt: Some(hh),
        witness_id: nid,
        sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let sig = kp
        .sign_deterministic(&vote.precommit_digest(Network::Devnet, &ctx))
        .unwrap();
    let block = Block {
        header: hdr,
        body: built_body,
        finality_cert: FinalityCert {
            round: 0,
            precommits: vec![(nid, sig)],
        },
    };
    store
        .commit_block_atomic(&block, &empty_recs, &apply_res)
        .unwrap();
}

#[test]
fn snapshot_export_import_cleans_stale_tables_anchors_rosters_and_handles_header_only_blocks() {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x61; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x62; 32], b"snap-p3d18").unwrap();
    let sender_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x63; 32]).unwrap();
    let sender_wallet = sender_kp.public_key().derive_wallet_id();

    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    params.lease_expiry_blocks = 200;
    let lips = LipRegistry::new();

    let g_entry = GenesisGoalEntry {
        goal_id: "g-snap-0".into(),
        title: "Snapshot Goal 0".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 1_000_000_000,
        statement_raw_bytes: b"def SnapGoal0 : Prop := True\n".to_vec(),
    };
    let enc = g_entry.encode_canonical();
    let groot = merkle_root(&[(b"g-snap-0".as_slice(), enc.as_slice())]);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x17; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x27; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x37; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: groot,
        devnet_overrides: None,
    };

    let mut src = SqliteChainStore::open_in_memory(
        &genesis,
        std::slice::from_ref(&g_entry),
        params.clone(),
        lips.clone(),
    )
    .unwrap();

    // 1. Genesis H_cp = 0 roundtrip verifies with `genesis_roster_root`
    let (man0, chunks0) = export_checkpoint_snapshot(&src, None, 65_536).unwrap();
    let msha0 = man0.manifest_sha256();
    let mut dst0 = SqliteChainStore::open_in_memory(
        &genesis,
        std::slice::from_ref(&g_entry),
        params.clone(),
        lips.clone(),
    )
    .unwrap();
    import_checkpoint_snapshot(&mut dst0, &man0, &msha0, &chunks0).unwrap();
    assert_eq!(dst0.latest_height(), 0);

    // 2. Advance `src` to H_cp = 35 (> DEFAULT_LOOKBACK_BLOCKS = 30 so `from_h = 5 >= 2`),
    //    proving `export_checkpoint_snapshot` emits ONLY anchored heights in `rosters_sorted`!
    for _ in 1..=35 {
        produce_single_node_block(&mut src, &kp, &bls, &lips, BlockBody::default());
    }
    let (man35, chunks35) = export_checkpoint_snapshot(&src, None, 65_536).unwrap();
    let msha35 = man35.manifest_sha256();

    // 3. Seed `dst` with prior local block 1 containing a ledger tx (`tx_index` + `block_state_deltas`!)
    let mut dst =
        SqliteChainStore::open_in_memory(&genesis, &[g_entry], params, lips.clone()).unwrap();
    let mut airdrop_tx = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: dst.genesis_hash(),
        sender: sender_wallet,
        sender_pubkey_opt: Some(sender_kp.public_key()),
        seq_num: 1,
        block_ref: 0,
        payload_head: TxPayloadHead::DevnetAirdrop {
            recipient: sender_wallet,
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: Vec::new(),
        },
    };
    let airdrop_cid = airdrop_tx.tx_cid();
    airdrop_tx.sig = sender_kp.sign_deterministic(&airdrop_cid).unwrap();
    let mut b1 = BlockBody::default();
    b1.ledger_txs.push(airdrop_tx);
    produce_single_node_block(&mut dst, &kp, &bls, &lips, b1);
    assert_eq!(
        dst.get_tx_index(&airdrop_cid).unwrap(),
        Some((1, TAG_TX_DEVNET_AIRDROP))
    );
    assert!(!dst.get_block_state_deltas(1).unwrap().is_empty());

    // 4. Import H_cp = 35 snapshot into `dst` -> MUST succeed, clear stale tables, and return
    //    `Ok(None)` cleanly from `get_block(h)` on lookback header-only rows!
    import_checkpoint_snapshot(&mut dst, &man35, &msha35, &chunks35).unwrap();
    assert_eq!(dst.latest_height(), 35);
    assert_eq!(dst.current_roots(), src.current_roots());
    assert_eq!(dst.genesis_roster_root(), src.genesis_roster_root());
    assert_eq!(
        dst.get_tx_index(&airdrop_cid).unwrap(),
        None,
        "stale tx_index rows MUST be cleared on snapshot import!"
    );
    assert!(
        dst.get_block_state_deltas(1).unwrap().is_empty(),
        "stale block_state_deltas MUST be cleared on snapshot import!"
    );
    assert_eq!(
        dst.get_block(35).unwrap(),
        None,
        "header-only lookback row MUST return Ok(None) from get_block(h), NOT a CBOR decode Err!"
    );
    assert!(
        dst.get_header_and_cert(35).unwrap().is_some(),
        "header-only lookback row MUST still be readable via get_header_and_cert(h)!"
    );
}

#[test]
fn snapshot_exports_active_case_evidence_and_panel_height_lookback_and_seeds_archive() {
    use lemmarium_crypto::sha256;
    use lemmarium_protocol::merkle::chunk_root;
    use lemmarium_protocol::state_leaves::{CaseLeaf, PREFIX_CASE, key_hash32};
    use lemmarium_protocol::state_view::{StateTreeId, StateView};
    use lemmarium_protocol::types::ArchivableItem;

    use crate::archive::{ArchiveDaStore, DEFAULT_HOT_CACHE_MAX_BYTES};
    use crate::snapshot::import_checkpoint_snapshot_with_archive;

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x71; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x72; 32], b"snap-r2d08-case").unwrap();
    let nid = kp.public_key().derive_node_id();

    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    params.lease_expiry_blocks = 300;
    params.archive_audit_interval_blocks = 100;
    params.panel_timeout_blocks = 100;
    let lips = LipRegistry::new();

    let g_entry = GenesisGoalEntry {
        goal_id: "g-case-0".into(),
        title: "Case Goal 0".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 1_000_000_000,
        statement_raw_bytes: b"def CaseGoal0 : Prop := True\n".to_vec(),
    };
    let enc = g_entry.encode_canonical();
    let groot = merkle_root(&[(b"g-case-0".as_slice(), enc.as_slice())]);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x18; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x28; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x38; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: groot,
        devnet_overrides: None,
    };

    let mut src = SqliteChainStore::open_in_memory(
        &genesis,
        std::slice::from_ref(&g_entry),
        params.clone(),
        lips.clone(),
    )
    .unwrap();
    let mut src_arch = ArchiveDaStore::open_in_memory(true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();

    // Advance to block 2 and commit an active STATUS_IN_REVIEW 0x24 case at filed_block = 2,
    // panel_height = 2, with a role=5 ArchivableItem stored in `src_arch`!
    produce_single_node_block(&mut src, &kp, &bls, &lips, BlockBody::default());

    let challenge_tx_cid = sha256(b"challenge-tx-r2d08");
    let case_id = sha256(b"case-id-r2d08");
    let ev_raw = b"theorem counterexample : False := by sorry\n".to_vec();
    let ev_item = ArchivableItem {
        tx_cid: challenge_tx_cid,
        blob_index: 0,
        content_role: 5,
        raw_bytes: ev_raw.len() as u32,
        chunk_root: chunk_root(&ev_raw).unwrap(),
    };
    src_arch
        .store_verified_archivable_blob(&ev_item, &ev_raw)
        .unwrap();

    let case_leaf = CaseLeaf {
        target_tx_cid: sha256(b"target-stub-tx"),
        case_nonce: 0,
        filed_block: 2,
        panel_height: 2,
        panel_epoch: 0,
        review_foundation: "mathlib-v4.36.0".into(),
        challenger: [0xAA; 32],
        payout_wallet: [0xAA; 32],
        at_risk_nodes_sorted: vec![nid],
        excluded_nodes_sorted: vec![],
        excluded_wallets_sorted: vec![],
        bond_lemma: 0,
        status: CaseLeaf::STATUS_IN_REVIEW,
    };

    // Commit block 2 with the synthetic 0x24 case + role=5 archivable item
    {
        let h = 2u64;
        let prev_meta = src.block_meta(h - 1).unwrap();
        let ctx = src.active_chain_hash(h);
        let reveal = bls.sign_pop(&bls_seed_reveal_digest(
            Network::Devnet,
            &ctx,
            h,
            &prev_meta.next_block_seed,
        ));
        let empty_recs = BTreeMap::new();
        let (mut hdr, built_body, _) = build_candidate_block(
            &src,
            &src,
            &lips,
            h,
            nid,
            0,
            1_700_000_000 + h * 60,
            reveal,
            BlockBody::default(),
            &empty_recs,
            false,
        )
        .unwrap();
        let mut apply_res = apply_block(&src, &src, &lips, &hdr, &built_body, &empty_recs).unwrap();
        apply_res.delta.mutations.insert(
            (StateTreeId::Goals, key_hash32(PREFIX_CASE, &case_id)),
            Some(case_leaf.encode_canonical()),
        );
        apply_res.new_archivable_items.push(ev_item);
        let mut goals_muts: Vec<(&[u8], Option<&[u8]>)> = Vec::new();
        for ((t, k), v) in &apply_res.delta.mutations {
            if *t == StateTreeId::Goals {
                goals_muts.push((k.as_slice(), v.as_deref()));
            }
        }
        let new_goals_root = src
            .compute_updated_root(StateTreeId::Goals, &goals_muts)
            .unwrap();
        apply_res.delta.new_roots[2] = new_goals_root;
        hdr.goals_state_merkle_root = new_goals_root;
        let hh = hdr.header_hash();
        let vote = Vote {
            block_height: h,
            round: 0,
            header_hash_opt: Some(hh),
            witness_id: nid,
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let sig = kp
            .sign_deterministic(&vote.precommit_digest(Network::Devnet, &ctx))
            .unwrap();
        let block = Block {
            header: hdr,
            body: built_body,
            finality_cert: FinalityCert {
                round: 0,
                precommits: vec![(nid, sig)],
            },
        };
        src.commit_block_atomic(&block, &empty_recs, &apply_res)
            .unwrap();
    }

    // Advance to block 36 (> DEFAULT_LOOKBACK_BLOCKS = 30!) so `panel_height = 2` forces
    // extended lookback window inclusion down to height 2!
    for _ in 3..=36 {
        produce_single_node_block(&mut src, &kp, &bls, &lips, BlockBody::default());
    }

    let (man, chunks) = export_checkpoint_snapshot(&src, Some(&src_arch), 65_536).unwrap();
    let msha = man.manifest_sha256();

    let mut dst = SqliteChainStore::open_in_memory(&genesis, &[g_entry], params, lips).unwrap();
    let mut dst_arch = ArchiveDaStore::open_in_memory(false, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
    import_checkpoint_snapshot_with_archive(&mut dst, Some(&mut dst_arch), &man, &msha, &chunks)
        .expect("snapshot with active_case_evidence + extended panel_height lookback MUST verify!");

    assert_eq!(dst.latest_height(), 36);
    assert!(
        dst.roster_at(2).is_some(),
        "panel_height = 2 roster MUST be present after snapshot import"
    );
    assert_eq!(
        dst_arch.read_raw_blob_any_tier(&challenge_tx_cid, 0).unwrap(),
        Some(ev_raw),
        "active_case_evidence role=5 blob MUST be seeded into destination archive/hot cache!"
    );
}

#[test]
fn seed_verified_case_evidence_rejects_unknown_non_role5_and_tampered_blobs() {
    use lemmarium_crypto::sha256;
    use lemmarium_protocol::merkle::chunk_root;
    use lemmarium_protocol::types::ArchivableItem;

    use crate::archive::{ArchiveDaStore, DEFAULT_HOT_CACHE_MAX_BYTES};
    use crate::snapshot::seed_verified_case_evidence;

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x81; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x82; 32], b"snap-r3b02-seed").unwrap();
    let nid = kp.public_key().derive_node_id();

    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    params.lease_expiry_blocks = 300;
    let lips = LipRegistry::new();

    let g_entry = GenesisGoalEntry {
        goal_id: "g-r3b02-0".into(),
        title: "R3B02 Goal 0".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 1_000_000_000,
        statement_raw_bytes: b"def R3B02Goal : Prop := True\n".to_vec(),
    };
    let enc = g_entry.encode_canonical();
    let groot = merkle_root(&[(b"g-r3b02-0".as_slice(), enc.as_slice())]);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x19; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x29; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x39; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: groot,
        devnet_overrides: None,
    };

    let mut store = SqliteChainStore::open_in_memory(
        &genesis,
        std::slice::from_ref(&g_entry),
        params,
        lips.clone(),
    )
    .unwrap();

    let role5_tx_cid = sha256(b"r3b02-role5-tx");
    let role5_raw = b"theorem valid_counterexample : False := by sorry\n".to_vec();
    let role5_item = ArchivableItem {
        tx_cid: role5_tx_cid,
        blob_index: 0,
        content_role: 5,
        raw_bytes: role5_raw.len() as u32,
        chunk_root: chunk_root(&role5_raw).unwrap(),
    };

    let role1_tx_cid = sha256(b"r3b02-role1-tx");
    let role1_raw = b"theorem regular_proof : True := trivial\n".to_vec();
    let role1_item = ArchivableItem {
        tx_cid: role1_tx_cid,
        blob_index: 0,
        content_role: 1,
        raw_bytes: role1_raw.len() as u32,
        chunk_root: chunk_root(&role1_raw).unwrap(),
    };

    // Commit block 1 registering both `role5_item` (role == 5) and `role1_item` (role == 1)
    {
        let h = 1u64;
        let prev_meta = store.block_meta(0).unwrap();
        let ctx = store.active_chain_hash(h);
        let reveal = bls.sign_pop(&bls_seed_reveal_digest(
            Network::Devnet,
            &ctx,
            h,
            &prev_meta.next_block_seed,
        ));
        let empty_recs = BTreeMap::new();
        let (hdr, built_body, _) = build_candidate_block(
            &store,
            &store,
            &lips,
            h,
            nid,
            0,
            1_700_000_000 + h * 60,
            reveal,
            BlockBody::default(),
            &empty_recs,
            false,
        )
        .unwrap();
        let mut apply_res = apply_block(&store, &store, &lips, &hdr, &built_body, &empty_recs).unwrap();
        apply_res.new_archivable_items.push(role5_item);
        apply_res.new_archivable_items.push(role1_item);
        let hh = hdr.header_hash();
        let vote = Vote {
            block_height: h,
            round: 0,
            header_hash_opt: Some(hh),
            witness_id: nid,
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let sig = kp
            .sign_deterministic(&vote.precommit_digest(Network::Devnet, &ctx))
            .unwrap();
        let block = Block {
            header: hdr,
            body: built_body,
            finality_cert: FinalityCert {
                round: 0,
                precommits: vec![(nid, sig)],
            },
        };
        store
            .commit_block_atomic(&block, &empty_recs, &apply_res)
            .unwrap();
    }

    let unknown_tx_cid = sha256(b"r3b02-unknown-tx");
    let unknown_raw = b"uncommitted garbage bytes".to_vec();
    let mut tampered_same_len = role5_raw.clone();
    tampered_same_len[0] ^= 0x01;
    let wrong_len = b"short".to_vec();

    let bad_evidence = vec![
        (unknown_tx_cid, vec![(0u16, unknown_raw)]),
        (role1_tx_cid, vec![(0u16, role1_raw)]),
        (role5_tx_cid, vec![(0u16, tampered_same_len)]),
        (role5_tx_cid, vec![(0u16, wrong_len)]),
    ];

    // 1. Non-archive hot cache MUST reject ALL 4 unverified/non-role5/tampered entries!
    let mut non_archive =
        ArchiveDaStore::open_in_memory(false, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
    seed_verified_case_evidence(&store, &mut non_archive, &bad_evidence);
    assert_eq!(
        non_archive.hot_cache_bytes(),
        0,
        "hot cache MUST NOT accept unknown, non-role5, or tampered evidence blobs!"
    );
    assert_eq!(
        non_archive
            .read_raw_blob_any_tier(&unknown_tx_cid, 0)
            .unwrap(),
        None
    );
    assert_eq!(
        non_archive
            .read_raw_blob_any_tier(&role1_tx_cid, 0)
            .unwrap(),
        None
    );
    assert_eq!(
        non_archive
            .read_raw_blob_any_tier(&role5_tx_cid, 0)
            .unwrap(),
        None
    );

    // 2. Archive node MUST also reject ALL 4 bad entries (neither tail nor hot cache seeded)!
    let mut archive = ArchiveDaStore::open_in_memory(true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
    seed_verified_case_evidence(&store, &mut archive, &bad_evidence);
    assert_eq!(archive.archived_blob_count(), 0);
    assert_eq!(archive.hot_cache_bytes(), 0);

    // 3. Valid committed `role == 5` entry with exact `raw_bytes` and `chunk_root` MUST seed
    //    both non-archive hot cache AND archive permanent store!
    let good_evidence = vec![(role5_tx_cid, vec![(0u16, role5_raw.clone())])];
    seed_verified_case_evidence(&store, &mut non_archive, &good_evidence);
    assert_eq!(non_archive.hot_cache_bytes(), role5_raw.len());
    assert_eq!(
        non_archive
            .read_raw_blob_any_tier(&role5_tx_cid, 0)
            .unwrap(),
        Some(role5_raw.clone())
    );

    seed_verified_case_evidence(&store, &mut archive, &good_evidence);
    assert!(archive.has_archived_blob(&role5_tx_cid, 0));
    assert_eq!(archive.hot_cache_bytes(), 0);
    assert_eq!(
        archive.read_archived_blob(&role5_tx_cid, 0).unwrap(),
        Some(role5_raw)
    );
}

#[test]
fn snapshot_import_enforces_monotonic_floor_equal_height_idempotency_and_hash_conflict() {
    use crate::snapshot::import_checkpoint_snapshot_with_floor;
    use crate::storage::StorageError;

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x91; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x92; 32], b"snap-audit15").unwrap();
    let sender_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x93; 32]).unwrap();
    let sender_wallet = sender_kp.public_key().derive_wallet_id();

    let mut params = ProtocolParams::devnet_v1();
    params.allow_single_node_bootstrap = true;
    params.lease_expiry_blocks = 200;
    params.archive_audit_interval_blocks = 100;
    let lips = LipRegistry::new();

    let g_entry = GenesisGoalEntry {
        goal_id: "g-audit15-0".into(),
        title: "Audit 15 Goal 0".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 1_000_000_000,
        statement_raw_bytes: b"def Audit15Goal : Prop := True\n".to_vec(),
    };
    let enc = g_entry.encode_canonical();
    let groot = merkle_root(&[(b"g-audit15-0".as_slice(), enc.as_slice())]);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x45; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x46; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x47; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: groot,
        devnet_overrides: None,
    };

    let mut src = SqliteChainStore::open_in_memory(
        &genesis,
        std::slice::from_ref(&g_entry),
        params.clone(),
        lips.clone(),
    )
    .unwrap();

    // Advance `src` to height 3 and export snapshot at H_cp = 3
    for _ in 1..=3 {
        produce_single_node_block(&mut src, &kp, &bls, &lips, BlockBody::default());
    }
    let (man3, chunks3) = export_checkpoint_snapshot(&src, None, 65_536).unwrap();
    let msha3 = man3.manifest_sha256();

    // Advance `src` to height 5 with an airdrop tx in block 5 so full `body_cbor`, `tx_index`,
    // and `block_state_deltas` are committed locally at height 5!
    produce_single_node_block(&mut src, &kp, &bls, &lips, BlockBody::default());
    let mut airdrop_tx = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: src.genesis_hash(),
        sender: sender_wallet,
        sender_pubkey_opt: Some(sender_kp.public_key()),
        seq_num: 1,
        block_ref: 4,
        payload_head: TxPayloadHead::DevnetAirdrop {
            recipient: sender_wallet,
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: Vec::new(),
        },
    };
    let airdrop_cid = airdrop_tx.tx_cid();
    airdrop_tx.sig = sender_kp.sign_deterministic(&airdrop_cid).unwrap();
    let mut b5_body = BlockBody::default();
    b5_body.ledger_txs.push(airdrop_tx);
    produce_single_node_block(&mut src, &kp, &bls, &lips, b5_body);
    assert_eq!(src.latest_height(), 5);
    assert!(src.get_block(5).unwrap().is_some());
    assert_eq!(
        src.get_tx_index(&airdrop_cid).unwrap(),
        Some((5, TAG_TX_DEVNET_AIRDROP))
    );
    assert!(!src.get_block_state_deltas(5).unwrap().is_empty());

    let (man5, chunks5) = export_checkpoint_snapshot(&src, None, 65_536).unwrap();
    let msha5 = man5.manifest_sha256();

    // 1. Height downgrade against committed `h_db = 5` MUST be rejected!
    let err_down = import_checkpoint_snapshot(&mut src, &man3, &msha3, &chunks3).unwrap_err();
    assert!(
        matches!(&err_down, StorageError::Protocol(msg) if msg.contains("downgrade")),
        "expected downgrade rejection, got {err_down:?}"
    );
    assert_eq!(src.latest_height(), 5);
    assert!(src.get_block(5).unwrap().is_some());

    // 2. Height downgrade against explicit `min_floor_height` MUST be rejected even when `h_db = 0`!
    let mut dst = SqliteChainStore::open_in_memory(
        &genesis,
        std::slice::from_ref(&g_entry),
        params.clone(),
        lips.clone(),
    )
    .unwrap();
    let err_floor =
        import_checkpoint_snapshot_with_floor(&mut dst, None, &man3, &msha3, &chunks3, 4)
            .unwrap_err();
    assert!(
        matches!(&err_floor, StorageError::Protocol(msg) if msg.contains("downgrade")),
        "expected floor downgrade rejection, got {err_floor:?}"
    );
    assert_eq!(dst.latest_height(), 0);
    // Snapshot at height 5 >= floor 4 succeeds!
    import_checkpoint_snapshot_with_floor(&mut dst, None, &man5, &msha5, &chunks5, 4).unwrap();
    assert_eq!(dst.latest_height(), 5);

    // 3. Equal-height idempotent no-op: re-importing matching height-5 snapshot onto `src`
    //    MUST succeed AND preserve full `body_cbor`, `tx_index`, and `block_state_deltas`!
    import_checkpoint_snapshot(&mut src, &man5, &msha5, &chunks5).unwrap();
    assert_eq!(src.latest_height(), 5);
    assert!(
        src.get_block(5).unwrap().is_some(),
        "equal-height idempotent import MUST NOT wipe full block body_cbor!"
    );
    assert_eq!(
        src.get_tx_index(&airdrop_cid).unwrap(),
        Some((5, TAG_TX_DEVNET_AIRDROP)),
        "equal-height idempotent import MUST NOT wipe tx_index!"
    );
    assert!(
        !src.get_block_state_deltas(5).unwrap().is_empty(),
        "equal-height idempotent import MUST NOT wipe block_state_deltas!"
    );

    // 4. Equal-height snapshot when explicit `min_floor_height > h_db` MUST still be rejected!
    let err_eq_below_floor =
        import_checkpoint_snapshot_with_floor(&mut src, None, &man5, &msha5, &chunks5, 6)
            .unwrap_err();
    assert!(
        matches!(&err_eq_below_floor, StorageError::Protocol(msg) if msg.contains("downgrade")),
        "expected downgrade rejection when min_floor_height > h_db, got {err_eq_below_floor:?}"
    );

    // 5. Conflicting header hash at equal committed height 5 MUST be strictly rejected!
    //    Build an alternate valid chain `alt` from the same genesis with an empty block 5
    //    (different body & state roots -> different valid `block_header_hash` at height 5!).
    let mut alt = SqliteChainStore::open_in_memory(
        &genesis,
        &[g_entry],
        params,
        lips.clone(),
    )
    .unwrap();
    for _ in 1..=5 {
        produce_single_node_block(&mut alt, &kp, &bls, &lips, BlockBody::default());
    }
    let (man5_alt, chunks5_alt) = export_checkpoint_snapshot(&alt, None, 65_536).unwrap();
    let msha5_alt = man5_alt.manifest_sha256();
    assert_ne!(man5_alt.block_header_hash, man5.block_header_hash);

    let err_conflict =
        import_checkpoint_snapshot(&mut src, &man5_alt, &msha5_alt, &chunks5_alt).unwrap_err();
    assert!(
        matches!(&err_conflict, StorageError::Protocol(msg) if msg.contains("conflicting snapshot header hash")),
        "expected conflicting header hash error, got {err_conflict:?}"
    );
    assert_eq!(
        src.block_meta(5).unwrap().header_hash,
        man5.block_header_hash
    );
    assert!(src.get_block(5).unwrap().is_some());
}

#[test]
fn snapshot_export_at_recovery_tip_height_filters_halt_block_ge_h_cp_i19() {
    use lemmarium_crypto::sha256;
    use lemmarium_protocol::executor::{build_recovery_view, select_witnesses};
    use lemmarium_protocol::snapshot::{SnapshotAnchorHeader, verify_snapshot_payload};
    use lemmarium_protocol::types::RecoveryTuple;

    struct NodeCred {
        nid: lemmarium_crypto::NodeId,
        kp: AuthKeypair,
        bls: BlsSecretKey,
        reward_wallet: lemmarium_crypto::WalletId,
    }

    let mut nodes: Vec<NodeCred> = (0..4u8)
        .map(|i| {
            let s = 0x51u8.wrapping_add(i);
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[s; 32]).unwrap();
            let bls = BlsSecretKey::keygen_ietf(&[s.wrapping_add(30); 32], b"snap-i19").unwrap();
            let nid = kp.public_key().derive_node_id();
            let reward_wallet = sha256(&[b"wallet-i19-".as_slice(), &[s][..]].concat());
            NodeCred {
                nid,
                kp,
                bls,
                reward_wallet,
            }
        })
        .collect();
    nodes.sort_by_key(|n| n.nid);

    let genesis_seeds: Vec<GenesisSeed> = nodes
        .iter()
        .map(|n| GenesisSeed {
            auth_pubkey: n.kp.public_key(),
            seed_pubkey: n.bls.public_key(),
            reward_wallet: n.reward_wallet,
            is_archive: true,
        })
        .collect();

    let mut params = ProtocolParams::devnet_v1();
    params.blocks_per_epoch = 4;
    params.reward_bucket_blocks = 1;
    params.archive_audit_interval_blocks = 100;
    let lips = LipRegistry::new();

    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x61; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x62; 32],
        genesis_seeds: genesis_seeds.clone(),
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };

    let produce_block = |store: &mut SqliteChainStore| -> Block {
        let h = store.latest_height() + 1;
        let params_h = store.params_at(h);
        let prev_meta = store.block_meta(h - 1).unwrap();
        let prev_roster = store.roster_at(h - 1).unwrap();
        let effective_pre_roster = if let Some(rec) = store.recovery_for_block(h) {
            let foundations = store.active_foundations_at(rec.halt_block);
            build_recovery_view(store, rec, &prev_roster, &foundations, &params_h).unwrap()
        } else {
            prev_roster
        };
        let witnesses =
            select_witnesses(&effective_pre_roster, &prev_meta.next_block_seed, h, &params_h);
        let proposer_nid = witnesses[0];
        let proposer = nodes.iter().find(|n| n.nid == proposer_nid).unwrap();
        let ctx = store.active_chain_hash(h);
        let reveal = proposer.bls.sign_pop(&bls_seed_reveal_digest(
            store.network(),
            &ctx,
            h,
            &prev_meta.next_block_seed,
        ));
        let empty_recs = BTreeMap::new();
        let (hdr, built_body, _) = build_candidate_block(
            store,
            store,
            &lips,
            h,
            proposer_nid,
            0,
            1_700_000_000 + h * 60,
            reveal,
            BlockBody::default(),
            &empty_recs,
            false,
        )
        .unwrap();
        let apply_res = apply_block(store, store, &lips, &hdr, &built_body, &empty_recs).unwrap();
        let hh = hdr.header_hash();
        let mut precommits = Vec::new();
        for &wid in &witnesses {
            let wnode = nodes.iter().find(|n| n.nid == wid).unwrap();
            let vote = Vote {
                block_height: h,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: wid,
                sig: wnode.kp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let sig = wnode
                .kp
                .sign_deterministic(&vote.precommit_digest(store.network(), &ctx))
                .unwrap();
            precommits.push((wid, sig));
        }
        precommits.sort_by_key(|(nid, _)| *nid);
        let block = Block {
            header: hdr,
            body: built_body,
            finality_cert: FinalityCert {
                round: 0,
                precommits,
            },
        };
        store
            .commit_block_atomic(&block, &empty_recs, &apply_res)
            .unwrap();
        block
    };

    let mut src =
        SqliteChainStore::open_in_memory(&genesis, &[], params.clone(), lips.clone()).unwrap();
    let _blk1 = produce_block(&mut src);
    let blk2 = produce_block(&mut src);
    assert_eq!(src.latest_height(), 2);

    // Register a social recovery anchored at tip `halt_block == 2`.
    let rec2 = RecoveryTuple {
        version: 1,
        network: Network::Devnet,
        prev_chain_hash: src.genesis_hash(),
        halt_block: 2,
        halt_block_hash: blk2.header.header_hash(),
        recovery_seeds: genesis_seeds,
    };
    src.register_recovery(rec2.clone()).unwrap();

    // Exporting at `h_cp == 2` MUST omit `halt_block == 2` so `verify_snapshot_payload` passes!
    let (man2, chunks2) = export_checkpoint_snapshot(&src, None, 65_536).unwrap();
    let msha2 = man2.manifest_sha256();
    let payload2 = verify_snapshot_payload(
        &man2,
        &msha2,
        src.network(),
        &src.genesis_hash(),
        &src.genesis_seed(),
        &src.genesis_roster_root(),
        &chunks2,
        src.base_params(),
        src.lips(),
    )
    .expect("snapshot exported at recovery tip h_cp=2 must verify cleanly");
    match payload2.anchor_header {
        SnapshotAnchorHeader::Block {
            recovery_bundle, ..
        } => {
            assert!(
                recovery_bundle.is_empty(),
                "recovery with halt_block == h_cp must be filtered out"
            );
        }
        SnapshotAnchorHeader::Genesis { .. } => panic!("expected Block anchor at h_cp=2"),
    }

    let mut dst2 =
        SqliteChainStore::open_in_memory(&genesis, &[], params.clone(), lips.clone()).unwrap();
    import_checkpoint_snapshot(&mut dst2, &man2, &msha2, &chunks2)
        .expect("import at recovery tip h_cp=2 must succeed");
    assert_eq!(dst2.latest_height(), 2);

    // Advancing to post-recovery height `h_cp == 3` MUST include `halt_block == 2` and verify!
    let _blk3 = produce_block(&mut src);
    let (man3, chunks3) = export_checkpoint_snapshot(&src, None, 65_536).unwrap();
    let msha3 = man3.manifest_sha256();
    let payload3 = verify_snapshot_payload(
        &man3,
        &msha3,
        src.network(),
        &src.genesis_hash(),
        &src.genesis_seed(),
        &src.genesis_roster_root(),
        &chunks3,
        src.base_params(),
        src.lips(),
    )
    .expect("snapshot exported at post-recovery height h_cp=3 must verify cleanly");
    match payload3.anchor_header {
        SnapshotAnchorHeader::Block {
            recovery_bundle, ..
        } => {
            assert_eq!(recovery_bundle, vec![rec2]);
        }
        SnapshotAnchorHeader::Genesis { .. } => panic!("expected Block anchor at h_cp=3"),
    }

    let mut dst3 = SqliteChainStore::open_in_memory(&genesis, &[], params, lips).unwrap();
    import_checkpoint_snapshot(&mut dst3, &man3, &msha3, &chunks3)
        .expect("import at post-recovery height h_cp=3 must succeed");
    assert_eq!(dst3.latest_height(), 3);
    assert_eq!(dst3.current_roots(), src.current_roots());
}
