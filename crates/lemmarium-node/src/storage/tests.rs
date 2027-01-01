use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, LipParamOverride, LipRegistry, apply_block, bls_seed_reveal_digest,
    build_candidate_block, compute_archive_audit_slice,
};
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::types::{
    Block, BlockBody, FinalityCert, Network, NodeHeartbeatUpdate, Vote,
};

use super::SqliteChainStore;

#[test]
fn params_at_h_next_reflects_track2_lip_overrides_and_genesis_roster_root() {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x21; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x22; 32], b"p3d17-lip").unwrap();
    let nid = kp.public_key().derive_node_id();

    let mut base_params = ProtocolParams::devnet_v1();
    base_params.allow_single_node_bootstrap = true;
    base_params.blocks_per_epoch = 4;
    base_params.feature_grace_epochs = 1;
    base_params.reward_bucket_blocks = 2;
    base_params.lease_expiry_blocks = 100;
    let orig_fee = base_params.transfer_base_fee_lemma;
    let orig_win = base_params.tx_inclusion_window_blocks;

    let mut lips = LipRegistry::new();
    lips.register(
        42,
        LipParamOverride {
            transfer_base_fee_lemma: Some(orig_fee + 3_000_000),
            tx_inclusion_window_blocks: Some(orig_win + 17),
            ..Default::default()
        },
    );

    let g_entry = GenesisGoalEntry {
        goal_id: "g0".into(),
        title: "Goal 0".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 1_000_000_000,
        statement_raw_bytes: b"def Goal0 : Prop := True\n".to_vec(),
    };
    let enc = lemmarium_protocol::cbor::CanonicalCbor::encode_canonical(&g_entry);
    let groot = merkle_root(&[(b"g0".as_slice(), enc.as_slice())]);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x11; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x33; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x44; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: groot,
        devnet_overrides: None,
    };

    let mut store =
        SqliteChainStore::open_in_memory(&genesis, &[g_entry], base_params.clone(), lips.clone())
            .unwrap();
    assert_eq!(store.genesis_roster_root(), store.current_roots()[0]);
    assert_eq!(store.params_at(0).transfer_base_fee_lemma, orig_fee);
    assert_eq!(store.params_at(1).transfer_base_fee_lemma, orig_fee);

    let empty_recs = BTreeMap::new();
    for h in 1..=8u64 {
        let prev_meta = store.block_meta(h - 1).unwrap();
        let ctx = store.active_chain_hash(h);
        let reveal = bls.sign_pop(&bls_seed_reveal_digest(
            Network::Devnet,
            &ctx,
            h,
            &prev_meta.next_block_seed,
        ));
        let mut body = BlockBody::default();
        if h == 1 {
            body.node_updates.push(NodeHeartbeatUpdate {
                node_id: nid,
                is_archive: true,
                supported_foundations: vec!["mathlib-v4.36.0".into()],
                supported_features: vec![42],
                seal_commitment_opt: None,
            });
        }
        let params_h = store.params_at(h);
        if h.is_multiple_of(params_h.archive_audit_interval_blocks)
            && store.archivable_list_len(h - 1) == 0
        {
            body.passed_archive_nodes =
                compute_archive_audit_slice(&store, &store, h, &BTreeSet::new());
        }
        let ts = 1_700_000_000 + h * 60;
        let (hdr, built_body, _) = build_candidate_block(
            &store,
            &store,
            &lips,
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
        let apply_res =
            apply_block(&store, &store, &lips, &hdr, &built_body, &empty_recs).unwrap();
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

        if h == 7 {
            // Before block 8 commits: h=7 still has orig_fee, while uncommitted h_next=8
            // projects the activating STATUS_LOCKED_IN LIP 42 at epoch 2!
            assert_eq!(store.params_at(7).transfer_base_fee_lemma, orig_fee);
            assert_eq!(
                store.params_at(8).transfer_base_fee_lemma,
                orig_fee + 3_000_000
            );
        }
    }

    // After block 8 commits LIP 42 as STATUS_ACTIVE:
    // - Historical heights 0 and 7 MUST still return base params
    // - Committed height 8 MUST return LIP 42 override
    // - Uncommitted h_next = 9 MUST return LIP 42 override (`P3D-17`)!
    assert_eq!(store.params_at(0).transfer_base_fee_lemma, orig_fee);
    assert_eq!(store.params_at(7).transfer_base_fee_lemma, orig_fee);
    assert_eq!(
        store.params_at(8).transfer_base_fee_lemma,
        orig_fee + 3_000_000
    );
    assert_eq!(
        store.params_at(9).transfer_base_fee_lemma,
        orig_fee + 3_000_000
    );
    assert_eq!(store.params_at(9).tx_inclusion_window_blocks, orig_win + 17);
}

#[test]
fn snapshot_import_clears_all_four_aux_tables_and_active_stub_axioms_roundtrip() {
    use rusqlite::params;

    use crate::snapshot::{export_checkpoint_snapshot, import_checkpoint_snapshot};

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x81; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x82; 32], b"aux4-clean").unwrap();
    let mut params_cfg = ProtocolParams::devnet_v1();
    params_cfg.allow_single_node_bootstrap = true;
    let lips = LipRegistry::new();

    let g_entry = GenesisGoalEntry {
        goal_id: "g-aux-0".into(),
        title: "Aux Goal 0".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 1_000_000_000,
        statement_raw_bytes: b"def AuxGoal0 : Prop := True\n".to_vec(),
    };
    let enc = lemmarium_protocol::cbor::CanonicalCbor::encode_canonical(&g_entry);
    let groot = merkle_root(&[(b"g-aux-0".as_slice(), enc.as_slice())]);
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

    let mut src = SqliteChainStore::open_in_memory(
        &genesis,
        std::slice::from_ref(&g_entry),
        params_cfg.clone(),
        lips.clone(),
    )
    .unwrap();
    let (blk1, res1) = build_single_node_block(&src, &kp, &bls, &lips, BlockBody::default());
    src.commit_block_atomic(&blk1, &BTreeMap::new(), &res1)
        .unwrap();

    // Export clean H_cp = 1 snapshot (> destination height 0 so import advances and clears aux tables!)
    let (man1, chunks1) = export_checkpoint_snapshot(&src, None, 65_536).unwrap();
    let msha1 = man1.manifest_sha256();

    let mut store =
        SqliteChainStore::open_in_memory(&genesis, &[g_entry], params_cfg, lips).unwrap();

    // Populate all 4 auxiliary tables (including `active_stubs.transitive_axioms_json`)
    let fake_cid = [0xAAu8; 32];
    let fake_cert = [0xBBu8; 32];
    store
        .conn
        .execute(
            "INSERT INTO tx_records (tx_cid, cert_hash, included_height, record_cbor) VALUES (?1, ?2, 1, ?3)",
            params![fake_cid.as_slice(), fake_cert.as_slice(), b"dummy".as_slice()],
        )
        .unwrap();
    store
        .conn
        .execute(
            "INSERT INTO block_state_deltas (height, tree_id, key_bytes, val_cbor) VALUES (1, 1, ?1, ?2)",
            params![fake_cid.as_slice(), b"delta".as_slice()],
        )
        .unwrap();
    store
        .conn
        .execute(
            "INSERT INTO active_stubs (tx_cid, stub_lean_zstd, transitive_axioms_json) VALUES (?1, ?2, ?3)",
            params![
                fake_cid.as_slice(),
                b"zstd".as_slice(),
                "[\"Classical.choice\",\"propext\"]"
            ],
        )
        .unwrap();
    store
        .conn
        .execute(
            "INSERT INTO tx_index (tx_cid, included_height, tx_kind) VALUES (?1, 1, 1)",
            params![fake_cid.as_slice()],
        )
        .unwrap();

    assert_eq!(
        store.get_active_stub_axioms(&fake_cid),
        Some(vec!["Classical.choice".to_string(), "propext".to_string()])
    );

    // Import H_cp = 1 snapshot -> ALL 4 stale auxiliary tables MUST be empty!
    import_checkpoint_snapshot(&mut store, &man1, &msha1, &chunks1).unwrap();
    assert_eq!(store.latest_height(), 1);
    for table in ["tx_records", "block_state_deltas", "active_stubs", "tx_index"] {
        let sql = format!("SELECT COUNT(*) FROM {table}");
        let cnt: i64 = store.conn.query_row(&sql, [], |r| r.get(0)).unwrap();
        assert_eq!(cnt, 0, "table {table} MUST be cleared on snapshot import!");
    }
    assert_eq!(store.get_active_stub_axioms(&fake_cid), None);
}

#[test]
fn ignition_persistence_and_tx_record_raw_cbor_roundtrip() {
    use rusqlite::params;

    let tmp = std::env::temp_dir().join(format!(
        "lemmarium_storage_r2a10_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("state.sqlite");

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x91; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x92; 32], b"r2a10-ign").unwrap();
    let mut params_cfg = ProtocolParams::devnet_v1();
    params_cfg.allow_single_node_bootstrap = true;
    let lips = LipRegistry::new();
    let g_entry = GenesisGoalEntry {
        goal_id: "g-ign-0".into(),
        title: "Ign Goal 0".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 1_000_000_000,
        statement_raw_bytes: b"def IgnGoal0 : Prop := True\n".to_vec(),
    };
    let enc = lemmarium_protocol::cbor::CanonicalCbor::encode_canonical(&g_entry);
    let groot = merkle_root(&[(b"g-ign-0".as_slice(), enc.as_slice())]);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x21; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x22; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x23; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: groot,
        devnet_overrides: None,
    };

    let ctx_a = genesis.genesis_hash();
    let ctx_b = [0xEEu8; 32];
    {
        let store = SqliteChainStore::open(
            &db_path,
            &genesis,
            std::slice::from_ref(&g_entry),
            params_cfg.clone(),
            lips.clone(),
        )
        .unwrap();
        assert!(!store.is_ignition_persisted(&ctx_a));
        assert!(!store.is_ignition_persisted(&ctx_b));
        store.persist_ignition(&ctx_a).unwrap();
        assert!(store.is_ignition_persisted(&ctx_a));
        assert!(!store.is_ignition_persisted(&ctx_b));

        // Test raw CBOR lookup helper (`R2D-05`)
        let cid = [0x55u8; 32];
        let ch = [0x66u8; 32];
        let raw_payload = b"raw-cbor-record-bytes".to_vec();
        store
            .conn
            .execute(
                "INSERT INTO tx_records (tx_cid, cert_hash, included_height, record_cbor) VALUES (?1, ?2, 1, ?3)",
                params![cid.as_slice(), ch.as_slice(), raw_payload.as_slice()],
            )
            .unwrap();
        assert_eq!(
            store.get_tx_record_raw_cbor(&cid).unwrap(),
            Some((ch, raw_payload))
        );
        assert_eq!(store.get_tx_record_raw_cbor(&[0x77; 32]).unwrap(), None);
    }

    // Reopen from disk -> ignition flag MUST survive restart!
    let reopened =
        SqliteChainStore::open(&db_path, &genesis, &[g_entry], params_cfg, lips).unwrap();
    assert!(reopened.is_ignition_persisted(&ctx_a));
    assert!(!reopened.is_ignition_persisted(&ctx_b));
    drop(reopened);
    let _ = std::fs::remove_dir_all(&tmp);
}

fn unique_storage_tmp_dir(tag: &str) -> std::path::PathBuf {
    let mut rnd = [0u8; 8];
    let _ = getrandom::fill(&mut rnd);
    let dir = std::env::temp_dir().join(format!("lemmarium_storage_{tag}_{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_single_node_block(
    store: &SqliteChainStore,
    kp: &AuthKeypair,
    bls: &BlsSecretKey,
    lips: &LipRegistry,
    mut body: BlockBody,
) -> (Block, lemmarium_protocol::executor::BlockApplyResult) {
    let h = store.latest_height() + 1;
    let params_h = store.params_at(h);
    if h.is_multiple_of(params_h.archive_audit_interval_blocks)
        && store.archivable_list_len(h - 1) == 0
        && body.passed_archive_nodes.is_empty()
    {
        body.passed_archive_nodes =
            compute_archive_audit_slice(store, store, h, &BTreeSet::new());
    }
    let nid = kp.public_key().derive_node_id();
    let prev_meta = store.block_meta(h - 1).unwrap();
    let ctx = store.active_chain_hash(h);
    let reveal = bls.sign_pop(&bls_seed_reveal_digest(
        store.network(),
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
        .sign_deterministic(&vote.precommit_digest(store.network(), &ctx))
        .unwrap();
    let block = Block {
        header: hdr,
        body: built_body,
        finality_cert: FinalityCert {
            round: 0,
            precommits: vec![(nid, sig)],
        },
    };
    (block, apply_res)
}

struct TestNodeCred {
    nid: lemmarium_crypto::NodeId,
    kp: AuthKeypair,
    bls: BlsSecretKey,
    reward_wallet: lemmarium_crypto::WalletId,
}

fn make_test_nodes(count: usize, seed_base: u8) -> Vec<TestNodeCred> {
    let mut nodes: Vec<TestNodeCred> = (0..count)
        .map(|i| {
            let s = seed_base.wrapping_add(i as u8);
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[s; 32]).unwrap();
            let bls = BlsSecretKey::keygen_ietf(&[s.wrapping_add(50); 32], b"storage-test")
                .unwrap();
            let nid = kp.public_key().derive_node_id();
            let reward_wallet =
                lemmarium_crypto::sha256(&[b"wallet".as_slice(), &[s][..]].concat());
            TestNodeCred {
                nid,
                kp,
                bls,
                reward_wallet,
            }
        })
        .collect();
    nodes.sort_by_key(|n| n.nid);
    nodes
}

fn produce_multi_node_block(
    store: &mut SqliteChainStore,
    nodes: &[TestNodeCred],
    lips: &LipRegistry,
    mut body: BlockBody,
) -> Block {
    use lemmarium_protocol::executor::{build_recovery_view, select_witnesses};

    let h = store.latest_height() + 1;
    let params_h = store.params_at(h);
    if h.is_multiple_of(params_h.archive_audit_interval_blocks)
        && store.archivable_list_len(h - 1) == 0
        && body.passed_archive_nodes.is_empty()
    {
        body.passed_archive_nodes =
            compute_archive_audit_slice(store, store, h, &BTreeSet::new());
    }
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
    let ts = 1_700_000_000 + h * 60;
    let (hdr, built_body, _) = build_candidate_block(
        store,
        store,
        lips,
        h,
        proposer_nid,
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
}

#[test]
fn commit_block_then_clean_wal_distinguishes_sqlite_commit_from_wal_cleanup_err() {
    use crate::storage::{CommitBlockOutcome, StorageError};
    use crate::wal::{ConsensusWal, WAL_STEP_PREVOTE, WalError};

    let tmp = unique_storage_tmp_dir("audit16_wal");
    let db_path = tmp.join("state.sqlite");
    let wal_path = tmp.join("consensus.wal");

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xA1; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0xA2; 32], b"audit16").unwrap();
    let nid = kp.public_key().derive_node_id();
    let mut params_cfg = ProtocolParams::devnet_v1();
    params_cfg.allow_single_node_bootstrap = true;
    params_cfg.archive_audit_interval_blocks = 100;
    let lips = LipRegistry::new();
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x31; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x32; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x33; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };

    let mut store =
        SqliteChainStore::open(&db_path, &genesis, &[], params_cfg, lips.clone()).unwrap();
    let mut wal = ConsensusWal::open_and_recover(&wal_path, 0).unwrap();
    let empty_recs = BTreeMap::new();

    // 1. Happy path: SQLite commits height 1 and WAL cleans cleanly (`wal_cleanup_err == None`)
    let (blk1, res1) = build_single_node_block(&store, &kp, &bls, &lips, BlockBody::default());
    let h1_hash = blk1.header.header_hash();
    let _ = wal
        .record_vote_before_send(1, 0, WAL_STEP_PREVOTE, Some(h1_hash), || Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some(h1_hash),
            witness_id: nid,
            sig: kp.sign_deterministic(&h1_hash).unwrap(),
        })
        .unwrap();
    let out1 = store
        .commit_block_then_clean_wal(&mut wal, &blk1, &empty_recs, &res1)
        .unwrap();
    assert_eq!(
        out1,
        CommitBlockOutcome {
            committed_height: 1,
            wal_cleanup_err: None,
        }
    );
    assert_eq!(store.latest_height(), 1);
    assert!(wal.get_vote(1, 0, WAL_STEP_PREVOTE).is_none());

    // 2. Pre-commit SQLite failure (non-contiguous height) returns `Err` and does NOT touch WAL!
    let (blk2, res2) = build_single_node_block(&store, &kp, &bls, &lips, BlockBody::default());
    let h2_hash = blk2.header.header_hash();
    let _ = wal
        .record_vote_before_send(2, 0, WAL_STEP_PREVOTE, Some(h2_hash), || Vote {
            block_height: 2,
            round: 0,
            header_hash_opt: Some(h2_hash),
            witness_id: nid,
            sig: kp.sign_deterministic(&h2_hash).unwrap(),
        })
        .unwrap();
    let mut bad_blk = blk2.clone();
    bad_blk.header.block_height = 9;
    assert!(matches!(
        store.commit_block_then_clean_wal(&mut wal, &bad_blk, &empty_recs, &res2),
        Err(StorageError::Protocol(_))
    ));
    assert_eq!(store.latest_height(), 1);
    assert!(wal.get_vote(2, 0, WAL_STEP_PREVOTE).is_some());

    // 3. Post-commit WAL cleanup failure: block `<wal>.tmp` with a directory so `atomic_write_file`
    //    fails deterministically -> `commit_block_then_clean_wal` MUST return `Ok(CommitBlockOutcome)`
    //    with `committed_height == 2` and `wal_cleanup_err == Some(WalError::Io(_))`!
    let mut tmp_os = wal_path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let blocking_tmp_dir = std::path::PathBuf::from(tmp_os);
    std::fs::create_dir_all(&blocking_tmp_dir).unwrap();

    let out2 = store
        .commit_block_then_clean_wal(&mut wal, &blk2, &empty_recs, &res2)
        .expect("SQLite committed height 2; WAL cleanup failure must NOT return Err!");
    assert_eq!(out2.committed_height, 2);
    assert!(
        matches!(out2.wal_cleanup_err, Some(WalError::Io(_))),
        "expected WalError::Io in CommitBlockOutcome, got {:?}",
        out2.wal_cleanup_err
    );
    assert_eq!(store.latest_height(), 2);
    assert!(store.get_block(2).unwrap().is_some());
    assert!(
        wal.get_vote(2, 0, WAL_STEP_PREVOTE).is_some(),
        "failed WAL truncate must keep in-memory WAL entries intact"
    );

    // Unblock `.tmp` and confirm WAL cleanly truncates through height 2
    std::fs::remove_dir_all(&blocking_tmp_dir).unwrap();
    wal.truncate_committed_through(2).unwrap();
    assert!(wal.get_vote(2, 0, WAL_STEP_PREVOTE).is_none());

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn register_recovery_enforces_strict_monotonic_non_retroactive_and_state_checks() {
    use lemmarium_crypto::sha256;
    use lemmarium_protocol::state_leaves::{PREFIX_REVOKED, PREFIX_UNBOND, UnbondLeaf, key_hash32};
    use lemmarium_protocol::state_view::{StateTreeId, StateView};
    use lemmarium_protocol::types::{DoubleSignReport, RecoveryTuple};

    let tmp = unique_storage_tmp_dir("audit22_rec");
    let db_path = tmp.join("state.sqlite");

    let nodes = make_test_nodes(6, 0x41);
    let mut params_cfg = ProtocolParams::devnet_v1();
    params_cfg.blocks_per_epoch = 4;
    params_cfg.reward_bucket_blocks = 1;
    params_cfg.archive_audit_interval_blocks = 100;
    let lips = LipRegistry::new();

    let genesis_seeds: Vec<GenesisSeed> = nodes
        .iter()
        .map(|n| GenesisSeed {
            auth_pubkey: n.kp.public_key(),
            seed_pubkey: n.bls.public_key(),
            reward_wallet: n.reward_wallet,
            is_archive: true,
        })
        .collect();
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x51; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x52; 32],
        genesis_seeds: genesis_seeds.clone(),
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };

    let mut store = SqliteChainStore::open(
        &db_path,
        &genesis,
        &[],
        params_cfg.clone(),
        lips.clone(),
    )
    .unwrap();

    // Block 1: all 6 archive nodes earn `0x32` bond from archive stipend
    let blk1 = produce_multi_node_block(&mut store, &nodes, &lips, BlockBody::default());

    // Block 2: gracefully drop `nodes[0]` (creates `0x02` unbond leaf!) and double-sign slash
    // `nodes[1]` (creates `0x03` slash-ban leaf!), leaving 4 active nodes `nodes[2..6]`!
    let n_ret = &nodes[0];
    let n_ban = &nodes[1];
    let wb = &nodes[2];
    let ctx1 = store.active_chain_hash(1);
    let mut v_a = Vote {
        block_height: 1,
        round: 0,
        header_hash_opt: Some([0x11; 32]),
        witness_id: n_ban.nid,
        sig: n_ban.kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    v_a.sig = n_ban
        .kp
        .sign_deterministic(&v_a.prevote_digest(Network::Devnet, &ctx1))
        .unwrap();
    let mut v_b = Vote {
        block_height: 1,
        round: 0,
        header_hash_opt: Some([0x22; 32]),
        witness_id: n_ban.nid,
        sig: n_ban.kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    v_b.sig = n_ban
        .kp
        .sign_deterministic(&v_b.prevote_digest(Network::Devnet, &ctx1))
        .unwrap();
    let mut ds = DoubleSignReport {
        witness_id: n_ban.nid,
        block_height: 1,
        round: 0,
        step: 1,
        vote_a: v_a,
        vote_b: v_b,
        whistleblower_node_id: wb.nid,
        whistleblower_sig: wb.kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    ds.whistleblower_sig = wb
        .kp
        .sign_deterministic(&ds.whistleblower_digest(Network::Devnet, &ctx1))
        .unwrap();

    let mut b2_body = BlockBody::default();
    b2_body.dropped_nodes.push((n_ret.nid, 1));
    b2_body.double_sign_slashes.push(ds);
    let blk2 = produce_multi_node_block(&mut store, &nodes, &lips, b2_body);
    assert_eq!(store.latest_height(), 2);

    // Verify `0x02` unbonding and `0x03` slash-ban leaves exist in State[2]
    assert!(
        store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, &n_ban.nid))
            .is_some()
    );
    let raw_ub = store
        .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_UNBOND, &n_ret.nid))
        .expect("n_ret must have 0x02 unbonding leaf");
    let ub = UnbondLeaf::decode_canonical(&raw_ub).unwrap();
    assert_eq!(ub.reward_wallet, n_ret.reward_wallet);

    // Valid 4-seed set: returning `nodes[0]` + active `nodes[2], nodes[3], nodes[4]`
    let make_valid_seeds = || -> Vec<GenesisSeed> {
        let mut s: Vec<GenesisSeed> = [&nodes[0], &nodes[2], &nodes[3], &nodes[4]]
            .into_iter()
            .map(|n| GenesisSeed {
                auth_pubkey: n.kp.public_key(),
                seed_pubkey: n.bls.public_key(),
                reward_wallet: n.reward_wallet,
                is_archive: true,
            })
            .collect();
        s.sort_by_key(GenesisSeed::node_id);
        s
    };
    let valid_rec2 = RecoveryTuple {
        version: 1,
        network: Network::Devnet,
        prev_chain_hash: store.genesis_hash(),
        halt_block: 2,
        halt_block_hash: blk2.header.header_hash(),
        recovery_seeds: make_valid_seeds(),
    };

    // 1. Invalid version / network / empty seeds / unsorted / duplicate seed_pubkey rejected
    let mut bad_ver = valid_rec2.clone();
    bad_ver.version = 2;
    assert!(store.register_recovery(bad_ver).is_err());

    let mut bad_net = valid_rec2.clone();
    bad_net.network = Network::Mainnet;
    assert!(store.register_recovery(bad_net).is_err());

    let mut empty_seeds = valid_rec2.clone();
    empty_seeds.recovery_seeds.clear();
    assert!(store.register_recovery(empty_seeds).is_err());

    let mut unsorted_seeds = valid_rec2.clone();
    unsorted_seeds.recovery_seeds.swap(0, 1);
    assert!(store.register_recovery(unsorted_seeds).is_err());

    let mut dup_seed_pk = valid_rec2.clone();
    dup_seed_pk.recovery_seeds[1].seed_pubkey = dup_seed_pk.recovery_seeds[0].seed_pubkey.clone();
    assert!(store.register_recovery(dup_seed_pk).is_err());

    // 2. Retroactive recovery (`halt_block = 1 < tip = 2`) & future (`halt_block = 3 > tip = 2`) rejected
    let mut retro = valid_rec2.clone();
    retro.halt_block = 1;
    retro.halt_block_hash = blk1.header.header_hash();
    assert!(store.register_recovery(retro).is_err());

    let mut future = valid_rec2.clone();
    future.halt_block = 3;
    assert!(store.register_recovery(future).is_err());

    // 3. Bad halt_block_hash & bad prev_chain_hash rejected
    let mut bad_hash = valid_rec2.clone();
    bad_hash.halt_block_hash[0] ^= 0x01;
    assert!(store.register_recovery(bad_hash).is_err());

    let mut bad_prev = valid_rec2.clone();
    bad_prev.prev_chain_hash[0] ^= 0x01;
    assert!(store.register_recovery(bad_prev).is_err());

    // 4. Returning seed with `0x03` slash-ban rejected
    let mut with_banned = valid_rec2.clone();
    with_banned.recovery_seeds = [&nodes[1], &nodes[2], &nodes[3], &nodes[4]]
        .into_iter()
        .map(|n| GenesisSeed {
            auth_pubkey: n.kp.public_key(),
            seed_pubkey: n.bls.public_key(),
            reward_wallet: n.reward_wallet,
            is_archive: true,
        })
        .collect();
    with_banned.recovery_seeds.sort_by_key(GenesisSeed::node_id);
    assert!(store.register_recovery(with_banned).is_err());

    // 5. Returning seed with `0x02` unbond mismatched `reward_wallet` rejected (`SPEC-01:396`)
    let mut hijack_0x02 = valid_rec2.clone();
    for s in &mut hijack_0x02.recovery_seeds {
        if s.node_id() == n_ret.nid {
            s.reward_wallet = sha256(b"hijacked-0x02-wallet");
        }
    }
    assert!(store.register_recovery(hijack_0x02).is_err());

    // 6. Active `0x01` seed with mismatched `reward_wallet` rejected
    let mut hijack_0x01 = valid_rec2.clone();
    for s in &mut hijack_0x01.recovery_seeds {
        if s.node_id() == nodes[2].nid {
            s.reward_wallet = sha256(b"hijacked-0x01-wallet");
        }
    }
    assert!(store.register_recovery(hijack_0x01).is_err());

    // 7. Valid recovery at `halt_block == tip == 2` is accepted & idempotent, while conflict is rejected!
    store.register_recovery(valid_rec2.clone()).unwrap();
    store.register_recovery(valid_rec2.clone()).unwrap(); // idempotent

    let mut conflicting_rec2 = valid_rec2.clone();
    conflicting_rec2.recovery_seeds = [&nodes[2], &nodes[3], &nodes[4], &nodes[5]]
        .into_iter()
        .map(|n| GenesisSeed {
            auth_pubkey: n.kp.public_key(),
            seed_pubkey: n.bls.public_key(),
            reward_wallet: n.reward_wallet,
            is_archive: true,
        })
        .collect();
    conflicting_rec2
        .recovery_seeds
        .sort_by_key(GenesisSeed::node_id);
    assert!(store.register_recovery(conflicting_rec2.clone()).is_err());

    // 8. Commit block 3 under `valid_rec2.recovery_hash()` -> idempotent re-register of `valid_rec2`
    //    STILL succeeds, conflicting re-register fails, retroactive `halt_block=1` fails,
    //    and next recovery at `halt_block=3` MUST chain from `valid_rec2.recovery_hash()`!
    let blk3 = produce_multi_node_block(&mut store, &nodes, &lips, BlockBody::default());
    assert_eq!(store.latest_height(), 3);
    store.register_recovery(valid_rec2.clone()).unwrap();
    assert!(store.register_recovery(conflicting_rec2).is_err());

    let mut rec3_bad_prev = RecoveryTuple {
        version: 1,
        network: Network::Devnet,
        prev_chain_hash: store.genesis_hash(), // WRONG: must be valid_rec2.recovery_hash()!
        halt_block: 3,
        halt_block_hash: blk3.header.header_hash(),
        recovery_seeds: make_valid_seeds(),
    };
    assert!(store.register_recovery(rec3_bad_prev.clone()).is_err());

    rec3_bad_prev.prev_chain_hash = valid_rec2.recovery_hash();
    store.register_recovery(rec3_bad_prev).unwrap();

    // 9. Production network (`Mainnet`) strictly requires `>= 4` recovery seeds!
    let mainnet_params = ProtocolParams::mainnet_v1();
    let mainnet_genesis = GenesisConfig {
        version: 1,
        network: Network::Mainnet,
        genesis_seed: [0x61; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x62; 32],
        genesis_seeds: genesis_seeds.clone(),
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };
    let mut mainnet_store =
        SqliteChainStore::open_in_memory(&mainnet_genesis, &[], mainnet_params, lips.clone())
            .unwrap();
    let mainnet_rec_3seeds = RecoveryTuple {
        version: 1,
        network: Network::Mainnet,
        prev_chain_hash: mainnet_store.genesis_hash(),
        halt_block: 0,
        halt_block_hash: mainnet_store.block_meta(0).unwrap().header_hash,
        recovery_seeds: genesis_seeds[..3].to_vec(),
    };
    assert!(mainnet_store.register_recovery(mainnet_rec_3seeds).is_err());

    // Reopen persisted DB from disk -> passes #23 startup verification with multi-recovery chain!
    drop(store);
    let reopened =
        SqliteChainStore::open(&db_path, &genesis, &[], params_cfg, lips).unwrap();
    assert_eq!(reopened.latest_height(), 3);
    assert_eq!(reopened.get_recoveries_sorted().len(), 2);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn startup_integrity_verification_detects_corrupt_meta_state_rosters_headers_and_recoveries() {
    use rusqlite::{Connection, params};

    use crate::storage::StorageError;

    let tmp = unique_storage_tmp_dir("audit23_open");

    let nodes = make_test_nodes(4, 0x71);
    let mut params_cfg = ProtocolParams::devnet_v1();
    params_cfg.archive_audit_interval_blocks = 100;
    let lips = LipRegistry::new();
    let g_entry = GenesisGoalEntry {
        goal_id: "g-open-0".into(),
        title: "Open Goal 0".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 1_000_000_000,
        statement_raw_bytes: b"def OpenGoal0 : Prop := True\n".to_vec(),
    };
    let enc = lemmarium_protocol::cbor::CanonicalCbor::encode_canonical(&g_entry);
    let groot = merkle_root(&[(b"g-open-0".as_slice(), enc.as_slice())]);
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x77; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x78; 32],
        genesis_seeds: nodes
            .iter()
            .map(|n| GenesisSeed {
                auth_pubkey: n.kp.public_key(),
                seed_pubkey: n.bls.public_key(),
                reward_wallet: n.reward_wallet,
                is_archive: true,
            })
            .collect(),
        genesis_goals_merkle_root: groot,
        devnet_overrides: None,
    };

    let assert_corrupt = |path: &std::path::Path, label: &str| {
        let res = SqliteChainStore::open(
            path,
            &genesis,
            std::slice::from_ref(&g_entry),
            params_cfg.clone(),
            lips.clone(),
        );
        match res {
            Err(StorageError::Protocol(msg)) => {
                assert!(
                    msg.contains("CORRUPT_DB_INTEGRITY"),
                    "{label}: expected CORRUPT_DB_INTEGRITY error, got: {msg}"
                );
            }
            other => panic!("{label}: expected Err(StorageError::Protocol), got {:?}", other.err()),
        }
    };

    // --- Part A: Height 0 DB corruption checks ---
    let base_h0 = tmp.join("base_h0.sqlite");
    {
        let _ = SqliteChainStore::open(
            &base_h0,
            &genesis,
            std::slice::from_ref(&g_entry),
            params_cfg.clone(),
            lips.clone(),
        )
        .unwrap();
    }
    // Clean height-0 DB reopens cleanly
    assert!(
        SqliteChainStore::open(
            &base_h0,
            &genesis,
            std::slice::from_ref(&g_entry),
            params_cfg.clone(),
            lips.clone(),
        )
        .is_ok()
    );

    let clone_and_tamper = |src: &std::path::Path, name: &str, f: &dyn Fn(&Connection)| {
        let dst = tmp.join(format!("{name}.sqlite"));
        std::fs::copy(src, &dst).unwrap();
        {
            let conn = Connection::open(&dst).unwrap();
            f(&conn);
        }
        dst
    };

    // A1: Missing latest_height in meta (must return Err, NOT panic!)
    let p = clone_and_tamper(&base_h0, "h0_no_lh", &|c| {
        c.execute("DELETE FROM meta WHERE k = 'latest_height'", [])
            .unwrap();
    });
    assert_corrupt(&p, "h0 missing latest_height");

    // A2: Non-8-byte latest_height in meta (must return Err, NOT panic!)
    let p = clone_and_tamper(&base_h0, "h0_bad_lh", &|c| {
        c.execute(
            "UPDATE meta SET v = ?1 WHERE k = 'latest_height'",
            params![&[0u8; 4][..]],
        )
        .unwrap();
    });
    assert_corrupt(&p, "h0 non-8-byte latest_height");

    // A3: Missing Tree 0 leaf at height 0
    let p = clone_and_tamper(&base_h0, "h0_missing_t0", &|c| {
        c.execute(
            "DELETE FROM state_leaves WHERE rowid = (SELECT rowid FROM state_leaves WHERE tree_id = 0 LIMIT 1)",
            [],
        )
        .unwrap();
    });
    assert_corrupt(&p, "h0 missing Tree 0 leaf");

    // A4: Missing historical_rosters[0]
    let p = clone_and_tamper(&base_h0, "h0_missing_hr", &|c| {
        c.execute("DELETE FROM historical_rosters WHERE height = 0", [])
            .unwrap();
    });
    assert_corrupt(&p, "h0 missing historical_rosters[0]");

    // A5: Corrupted blocks[0].header_hash
    let p = clone_and_tamper(&base_h0, "h0_bad_b0_hash", &|c| {
        c.execute(
            "UPDATE blocks SET header_hash = ?1 WHERE height = 0",
            params![&[0xFFu8; 32][..]],
        )
        .unwrap();
    });
    assert_corrupt(&p, "h0 corrupted blocks[0].header_hash");

    // --- Part B: Height > 0 DB (with recovery + post-recovery block) corruption checks ---
    let base_h3 = tmp.join("base_h3.sqlite");
    {
        let mut store = SqliteChainStore::open(
            &base_h3,
            &genesis,
            std::slice::from_ref(&g_entry),
            params_cfg.clone(),
            lips.clone(),
        )
        .unwrap();
        let _ = produce_multi_node_block(&mut store, &nodes, &lips, BlockBody::default());
        let blk2 = produce_multi_node_block(&mut store, &nodes, &lips, BlockBody::default());
        let rec2 = lemmarium_protocol::types::RecoveryTuple {
            version: 1,
            network: Network::Devnet,
            prev_chain_hash: store.genesis_hash(),
            halt_block: 2,
            halt_block_hash: blk2.header.header_hash(),
            recovery_seeds: genesis.genesis_seeds.clone(),
        };
        store.register_recovery(rec2).unwrap();
        let _ = produce_multi_node_block(&mut store, &nodes, &lips, BlockBody::default());
        assert_eq!(store.latest_height(), 3);
    }
    // Clean height-3 DB with recovery reopens cleanly!
    let reopened_ok = SqliteChainStore::open(
        &base_h3,
        &genesis,
        std::slice::from_ref(&g_entry),
        params_cfg.clone(),
        lips.clone(),
    )
    .unwrap();
    assert_eq!(reopened_ok.latest_height(), 3);
    drop(reopened_ok);

    // B1: Missing Tree 0 leaf at height 3
    let p = clone_and_tamper(&base_h3, "h3_missing_t0", &|c| {
        c.execute(
            "DELETE FROM state_leaves WHERE rowid = (SELECT rowid FROM state_leaves WHERE tree_id = 0 LIMIT 1)",
            [],
        )
        .unwrap();
    });
    assert_corrupt(&p, "h3 missing Tree 0 leaf");

    // B2: Tampered Tree 3 (Gas) leaf -> 4-tree JMT root mismatch
    let p = clone_and_tamper(&base_h3, "h3_bad_t3", &|c| {
        c.execute(
            "UPDATE state_leaves SET val_cbor = ?1 WHERE tree_id = 3",
            params![b"corrupt-gas".as_slice()],
        )
        .unwrap();
    });
    assert_corrupt(&p, "h3 tampered Tree 3 leaf");

    // B3: Missing historical_rosters[3]
    let p = clone_and_tamper(&base_h3, "h3_missing_hr", &|c| {
        c.execute("DELETE FROM historical_rosters WHERE height = 3", [])
            .unwrap();
    });
    assert_corrupt(&p, "h3 missing historical_rosters[3]");

    // B4: Tampered historical_rosters[3] leaves
    let p = clone_and_tamper(&base_h3, "h3_bad_hr", &|c| {
        let empty_roster = super::encode_roster_snapshot(&[]);
        c.execute(
            "UPDATE historical_rosters SET roster_cbor = ?1 WHERE height = 3",
            params![empty_roster.as_slice()],
        )
        .unwrap();
    });
    assert_corrupt(&p, "h3 tampered historical_rosters[3]");

    // B5: Corrupted blocks[3].header_hash
    let p = clone_and_tamper(&base_h3, "h3_bad_hdr_hash", &|c| {
        c.execute(
            "UPDATE blocks SET header_hash = ?1 WHERE height = 3",
            params![&[0xEEu8; 32][..]],
        )
        .unwrap();
    });
    assert_corrupt(&p, "h3 corrupted header_hash");

    // B6: Corrupted blocks[3].header_cbor
    let p = clone_and_tamper(&base_h3, "h3_bad_hdr_cbor", &|c| {
        c.execute(
            "UPDATE blocks SET header_cbor = ?1 WHERE height = 3",
            params![b"not-cbor".as_slice()],
        )
        .unwrap();
    });
    assert_corrupt(&p, "h3 corrupted header_cbor");

    // B7: Mismatched blocks[3].active_chain_hash (does not match recovery_hash!)
    let p = clone_and_tamper(&base_h3, "h3_bad_ctx", &|c| {
        c.execute(
            "UPDATE blocks SET active_chain_hash = ?1 WHERE height = 3",
            params![genesis.genesis_hash().as_slice()],
        )
        .unwrap();
    });
    assert_corrupt(&p, "h3 mismatched blocks[3].active_chain_hash");

    // B8: Corrupted recovery chain linkage (`prev_chain_hash` tampered in `recoveries` table)
    let p = clone_and_tamper(&base_h3, "h3_bad_rec_prev", &|c| {
        let raw: Vec<u8> = c
            .query_row(
                "SELECT recovery_cbor FROM recoveries WHERE halt_block = 2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut rec = lemmarium_protocol::types::RecoveryTuple::decode_canonical(&raw).unwrap();
        rec.prev_chain_hash[0] ^= 0xFF;
        let tampered = rec.encode_canonical();
        c.execute(
            "UPDATE recoveries SET recovery_cbor = ?1 WHERE halt_block = 2",
            params![tampered.as_slice()],
        )
        .unwrap();
    });
    assert_corrupt(&p, "h3 corrupted recovery prev_chain_hash");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn meta_u64_persists_big_endian_across_reopen_and_ignores_malformed() {
    use rusqlite::params;

    let tmp = std::env::temp_dir().join(format!(
        "lemmarium_storage_meta_u64_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("state.sqlite");

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x71; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x72; 32], b"meta-u64-test").unwrap();
    let mut params_cfg = ProtocolParams::devnet_v1();
    params_cfg.allow_single_node_bootstrap = true;
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x73; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x74; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x75; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };
    let key = "dir_seq_test_node";
    let val = 0x0123_4567_89AB_CDEF_u64;

    {
        let store = SqliteChainStore::open(
            &db_path,
            &genesis,
            &[],
            params_cfg.clone(),
            LipRegistry::new(),
        )
        .unwrap();
        assert_eq!(store.get_meta_u64(key), None);
        store.set_meta_u64(key, val).unwrap();
        assert_eq!(store.get_meta_u64(key), Some(val));
        store.set_meta_u64(key, val + 1).unwrap();
        assert_eq!(store.get_meta_u64(key), Some(val + 1));
        // Non-8-byte blob in meta must return None cleanly (no panic).
        store
            .conn
            .execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES ('bad_u64', ?1)",
                params![b"short".as_slice()],
            )
            .unwrap();
        assert_eq!(store.get_meta_u64("bad_u64"), None);
    }

    let reopened = SqliteChainStore::open(
        &db_path,
        &genesis,
        &[],
        params_cfg,
        LipRegistry::new(),
    )
    .unwrap();
    assert_eq!(reopened.get_meta_u64(key), Some(val + 1));
    assert_eq!(reopened.get_meta_u64("bad_u64"), None);

    drop(reopened);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn audit_24_persisted_genesis_goals_survive_reopen_without_flag_and_reject_mismatch() {
    use lemmarium_protocol::LEMMA_PER_QED;
    use lemmarium_protocol::cbor::decode_strict_cbor;
    use lemmarium_protocol::params::validate_genesis_goals;

    use crate::archive::decode_genesis_goals_zstd;

    let tmp = std::env::temp_dir().join(format!(
        "lemmarium_storage_audit24_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("state.sqlite");

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x81; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x82; 32], b"audit24-test").unwrap();
    let mut params_cfg = ProtocolParams::devnet_v1();
    params_cfg.allow_single_node_bootstrap = true;

    let goals = vec![
        GenesisGoalEntry {
            goal_id: "seed/alpha".into(),
            title: "Alpha".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 5 * LEMMA_PER_QED,
            statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := True\n"
                .to_vec(),
        },
        GenesisGoalEntry {
            goal_id: "seed/beta".into(),
            title: "Beta".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 2 * LEMMA_PER_QED,
            statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := 1 = 1\n"
                .to_vec(),
        },
    ];
    let encoded_goals: Vec<(Vec<u8>, Vec<u8>)> = goals
        .iter()
        .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
        .collect();
    let goal_refs: Vec<(&[u8], &[u8])> = encoded_goals
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let goals_root = merkle_root(&goal_refs);

    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x83; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x84; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x85; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: goals_root,
        devnet_overrides: None,
    };

    let initial_zstd = {
        let store = SqliteChainStore::open(
            &db_path,
            &genesis,
            &goals,
            params_cfg.clone(),
            LipRegistry::new(),
        )
        .unwrap();
        store
            .genesis_goals_zstd()
            .expect("genesis_goals_zstd must be persisted on creation")
    };

    // Reopen omitting `goals` (`&[]`): persisted immutable copy is verified and retained!
    {
        let reopened = SqliteChainStore::open(
            &db_path,
            &genesis,
            &[],
            params_cfg.clone(),
            LipRegistry::new(),
        )
        .unwrap();
        let persisted = reopened
            .genesis_goals_zstd()
            .expect("persisted genesis_goals_zstd must remain intact");
        assert_eq!(persisted, initial_zstd);
        let raw = decode_genesis_goals_zstd(&persisted).unwrap();
        let cv = decode_strict_cbor(&raw).unwrap();
        let decoded: Vec<GenesisGoalEntry> = cv
            .as_array()
            .unwrap()
            .iter()
            .map(|x| GenesisGoalEntry::from_cbor(x).unwrap())
            .collect();
        validate_genesis_goals(&decoded, &goals_root).unwrap();
        assert_eq!(decoded, goals);
    }

    // Reopen passing mismatched `goals` MUST fail closed!
    let bad_goals = vec![GenesisGoalEntry {
        goal_id: "seed/wrong".into(),
        title: "Wrong".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: LEMMA_PER_QED,
        statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := True\n"
            .to_vec(),
    }];
    let err = SqliteChainStore::open(
        &db_path,
        &genesis,
        &bad_goals,
        params_cfg,
        LipRegistry::new(),
    )
    .err()
    .expect("mismatched goals on reopen must fail closed");
    assert!(err.to_string().contains("genesis goals mismatch"), "{err}");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn audit_25_hot_node_prunes_block_bodies_and_deduplicates_historical_rosters_while_staying_valid() {
    use lemmarium_crypto::{NodeId, sha256};
    use lemmarium_protocol::executor::{
        apply_block, bls_seed_reveal_digest, build_candidate_block, select_witnesses,
    };
    use lemmarium_protocol::snapshot::verify_snapshot_payload;
    use lemmarium_protocol::types::{Block, BlockBody, FinalityCert, Vote};

    use crate::snapshot::export_checkpoint_snapshot;
    use crate::wal::ConsensusWal;

    // Build a realistic 16-node roster so 1 proposer lease renewal per block exercises
    // compact `[0xFE || base_h || delta]` encoding + periodic `[0xFF || hash]` checkpoints!
    let mut key_table: BTreeMap<NodeId, (AuthKeypair, BlsSecretKey)> = BTreeMap::new();
    let mut seeds = Vec::with_capacity(16);
    for i in 0u8..16 {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x90 + i; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0xB0 + i; 32], b"audit25-test").unwrap();
        let nid = kp.public_key().derive_node_id();
        seeds.push(GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [i + 1; 32],
            is_archive: false,
        });
        key_table.insert(nid, (kp, bls));
    }
    seeds.sort_by_key(GenesisSeed::node_id);

    let mut params_cfg = ProtocolParams::devnet_v1();
    params_cfg.lease_expiry_blocks = 200;

    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x93; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x94; 32],
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };

    let mut store = SqliteChainStore::open_in_memory(
        &genesis,
        &[],
        params_cfg.clone(),
        LipRegistry::new(),
    )
    .unwrap();
    // Enforce a tight 1,024-byte hot-node budget across 42 blocks!
    store.set_hot_storage_policy(false, 1_024).unwrap();
    let mut wal = ConsensusWal::in_memory();

    let commit_one = |store: &mut SqliteChainStore, wal: &mut ConsensusWal, h: u64| {
        let prev_meta = store.block_meta(h - 1).unwrap();
        let prev_roster = store.roster_at(h - 1).unwrap();
        let params_h = store.params_at(h);
        let witnesses = select_witnesses(&prev_roster, &prev_meta.next_block_seed, h, &params_h);
        let proposer_id = witnesses[0];
        let (_, ref bls) = key_table[&proposer_id];
        let ctx = store.active_chain_hash(h);
        let dig = bls_seed_reveal_digest(Network::Devnet, &ctx, h, &prev_meta.next_block_seed);
        let reveal = bls.sign_pop(&dig);
        let body = BlockBody::default();
        let (header, built_body, apply_res) = build_candidate_block(
            store,
            store,
            &LipRegistry::new(),
            h,
            proposer_id,
            0,
            1_700_000_000 + h * 10,
            reveal,
            body,
            &BTreeMap::new(),
            false,
        )
        .unwrap();
        let hh = header.header_hash();
        let mut precommits = Vec::with_capacity(witnesses.len());
        for &wid in &witnesses {
            let (ref wkp, _) = key_table[&wid];
            let vote = Vote {
                block_height: h,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: wid,
                sig: wkp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let sig = wkp
                .sign_deterministic(&vote.precommit_digest(Network::Devnet, &ctx))
                .unwrap();
            precommits.push((wid, sig));
        }
        precommits.sort_by_key(|(id, _)| *id);
        let blk = Block {
            header: header.clone(),
            body: built_body,
            finality_cert: FinalityCert {
                round: 0,
                precommits,
            },
        };
        // Verify apply_block succeeds against the pruned store before commit!
        let _ = apply_block(
            store,
            store,
            &LipRegistry::new(),
            &header,
            &blk.body,
            &BTreeMap::new(),
        )
        .unwrap();
        let outcome = store
            .commit_block_then_clean_wal(wal, &blk, &BTreeMap::new(), &apply_res)
            .unwrap();
        assert!(outcome.wal_cleanup_err.is_none());
    };

    for h in 1..=40 {
        commit_one(&mut store, &mut wal, h);
    }

    // 1. Evictable hot bytes MUST plateau near the 1,024 B budget (only tip block remains full)!
    let evictable_40 = store.evictable_hot_bytes().unwrap();
    assert!(
        evictable_40 <= 2_048,
        "hot node evictable SQLite bytes must stay bounded near 1 KiB cap, got {evictable_40}"
    );
    // Oldest block bodies were evicted while headers remain intact!
    assert!(store.get_block(1).unwrap().is_none(), "h=1 body should be evicted");
    assert!(
        store.get_header_and_cert(1).unwrap().is_some(),
        "h=1 header + FinalityCert must remain preserved"
    );
    assert!(
        store.get_block(40).unwrap().is_some(),
        "tip block body h=40 must always remain preserved"
    );
    assert!(
        store.earliest_block_body_height().unwrap() > 1,
        "earliest_block_body_height must advance past evicted blocks"
    );

    // 2. Historical rosters outside `{0} U [tip - 32 ..= tip]` are pruned AND delta-compacted!
    assert!(store.roster_at(0).is_some(), "height-0 roster must remain preserved");
    assert!(store.roster_at(3).is_none(), "non-lookback height-3 roster should be pruned");
    for h in 8..=40 {
        assert!(
            store.roster_at(h).is_some(),
            "lookback roster at h={h} must remain resolvable"
        );
    }
    let (ref_rows, unique_blobs, _total_bytes) =
        store.historical_roster_storage_stats().unwrap();
    assert!(
        ref_rows <= 35,
        "expected lookback + h=0 roster refs <= 35, got {ref_rows}"
    );
    assert!(
        unique_blobs <= 4,
        "delta-compacted roster_blobs should stay tiny (<= 4 checkpoints), got {unique_blobs}"
    );

    // 3. Committing block 41 AND exporting a full valid StateSnapshot MUST succeed after pruning!
    commit_one(&mut store, &mut wal, 41);
    assert_eq!(store.latest_height(), 41);
    let (manifest, chunks) = export_checkpoint_snapshot(&store, None, 256 * 1024).unwrap();
    let manifest_sha = sha256(&manifest.encode_canonical());
    verify_snapshot_payload(
        &manifest,
        &manifest_sha,
        Network::Devnet,
        &genesis.genesis_hash(),
        &store.genesis_seed(),
        &store.genesis_roster_root(),
        &chunks,
        &params_cfg,
        &LipRegistry::new(),
    )
    .expect("checkpoint snapshot exported from pruned hot node must verify cleanly");
}

#[cfg(unix)]
#[test]
fn sqlite_store_open_restricts_parent_dir_0700_and_db_files_0600_n8() {
    use std::os::unix::fs::PermissionsExt;

    let base_tmp = unique_storage_tmp_dir("n8_perms");
    let data_dir = base_tmp.join("private_data");
    let db_path = data_dir.join("state.sqlite");

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xB1; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0xB2; 32], b"n8-perms").unwrap();
    let mut params_cfg = ProtocolParams::devnet_v1();
    params_cfg.allow_single_node_bootstrap = true;
    let lips = LipRegistry::new();
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x61; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x62; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x63; 32],
            is_archive: true,
        }],
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };

    let store = SqliteChainStore::open(&db_path, &genesis, &[], params_cfg, lips).unwrap();

    let dir_mode = std::fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "created data dir must have mode 0700");

    let db_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(db_mode, 0o600, "state.sqlite must have mode 0600");

    for suffix in ["-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let sidecar = std::path::PathBuf::from(os);
        if sidecar.is_file() {
            let m = std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o600, "SQLite sidecar {suffix} must have mode 0600");
        }
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&base_tmp);
}

#[test]
fn batched_block_commit_matches_single_block_and_unwinds_jmt_on_rollback() {
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xC1; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0xC2; 32], b"batch-commit-test").unwrap();
    let mut params_cfg = ProtocolParams::devnet_v1();
    params_cfg.allow_single_node_bootstrap = true;
    params_cfg.blocks_per_epoch = 60;
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: [0x71; 32],
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: [0x72; 32],
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x73; 32],
            is_archive: false,
        }],
        genesis_goals_merkle_root: merkle_root(&[]),
        devnet_overrides: None,
    };

    let mut store_ref =
        SqliteChainStore::open_in_memory(&genesis, &[], params_cfg.clone(), LipRegistry::new())
            .unwrap();
    let mut store_batch =
        SqliteChainStore::open_in_memory(&genesis, &[], params_cfg.clone(), LipRegistry::new())
            .unwrap();
    store_batch.set_hot_storage_policy(false, 4 * 1024).unwrap();
    let mut wal_ref = crate::wal::ConsensusWal::in_memory();
    let mut wal_batch = crate::wal::ConsensusWal::in_memory();

    let nid = kp.public_key().derive_node_id();
    let mut produced: Vec<Block> = Vec::new();
    for h in 1..=12u64 {
        let prev_meta = store_ref.block_meta(h - 1).unwrap();
        let ctx = store_ref.active_chain_hash(h);
        let reveal = bls.sign_pop(&bls_seed_reveal_digest(
            Network::Devnet,
            &ctx,
            h,
            &prev_meta.next_block_seed,
        ));
        let (header, built_body, apply_res) = build_candidate_block(
            &store_ref,
            &store_ref,
            &LipRegistry::new(),
            h,
            nid,
            0,
            1_700_000_000 + h * 60,
            reveal,
            BlockBody::default(),
            &BTreeMap::new(),
            false,
        )
        .unwrap();
        let hh = header.header_hash();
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
        let blk = Block {
            header,
            body: built_body,
            finality_cert: FinalityCert {
                round: 0,
                precommits: vec![(nid, sig)],
            },
        };
        store_ref
            .commit_block_then_clean_wal(&mut wal_ref, &blk, &BTreeMap::new(), &apply_res)
            .unwrap();
        produced.push(blk);
    }

    // 1. Stage blocks 1..=8 in ONE SQLite transaction, verify mid-batch savepoint error does NOT
    //    corrupt prior staged blocks, then commit all 8 atomically and verify exact parity!
    store_batch.begin_block_batch().unwrap();
    for blk in &produced[..8] {
        let apply_res = apply_block(
            &store_batch,
            &store_batch,
            &LipRegistry::new(),
            &blk.header,
            &blk.body,
            &BTreeMap::new(),
        )
        .unwrap();
        store_batch
            .stage_block_in_batch(blk, &BTreeMap::new(), &apply_res)
            .unwrap();
    }
    // Attempt non-contiguous stage (height 12 instead of 9) -> must fail cleanly without losing 1..=8
    let dummy_res = apply_block(
        &store_batch,
        &store_batch,
        &LipRegistry::new(),
        &produced[8].header,
        &produced[8].body,
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(
        store_batch
            .stage_block_in_batch(&produced[11], &BTreeMap::new(), &dummy_res)
            .is_err()
    );
    let outcome = store_batch
        .commit_block_batch_then_clean_wal(&mut wal_batch)
        .unwrap();
    assert_eq!(outcome.committed_height, 8);
    assert!(outcome.wal_cleanup_err.is_none());
    assert!(!store_batch.in_block_batch());
    assert_eq!(store_batch.latest_height(), 8);

    let roots_at_8 = store_batch.current_roots();

    // 2. Stage blocks 9..=12 and explicitly ROLLBACK -> both SQLite height AND in-memory JMT roots
    //    must unwind 100% identically back to height 8!
    store_batch.begin_block_batch().unwrap();
    for blk in &produced[8..12] {
        let apply_res = apply_block(
            &store_batch,
            &store_batch,
            &LipRegistry::new(),
            &blk.header,
            &blk.body,
            &BTreeMap::new(),
        )
        .unwrap();
        store_batch
            .stage_block_in_batch(blk, &BTreeMap::new(), &apply_res)
            .unwrap();
    }
    assert_eq!(store_batch.latest_height(), 12);
    store_batch.rollback_block_batch();
    assert!(!store_batch.in_block_batch());
    assert_eq!(store_batch.latest_height(), 8);
    assert_eq!(
        store_batch.current_roots(),
        roots_at_8,
        "rollback_block_batch must unwind all staged JMT mutations identically"
    );

    // 3. Now stage & commit 9..=12 cleanly and assert exact root parity with single-block store_ref!
    store_batch.begin_block_batch().unwrap();
    for blk in &produced[8..12] {
        let apply_res = apply_block(
            &store_batch,
            &store_batch,
            &LipRegistry::new(),
            &blk.header,
            &blk.body,
            &BTreeMap::new(),
        )
        .unwrap();
        store_batch
            .stage_block_in_batch(blk, &BTreeMap::new(), &apply_res)
            .unwrap();
    }
    let outcome2 = store_batch
        .commit_block_batch_then_clean_wal(&mut wal_batch)
        .unwrap();
    assert_eq!(outcome2.committed_height, 12);
    assert_eq!(store_batch.current_roots(), store_ref.current_roots());
    assert_eq!(
        store_batch.block_meta(12).unwrap().header_hash,
        store_ref.block_meta(12).unwrap().header_hash
    );
}
