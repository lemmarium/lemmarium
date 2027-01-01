use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use lemmarium_common::fs_utils::atomic_tmp_path;
use lemmarium_crypto::{
    AuthKeypair, AuthSig, BLS12_381_SIG_LEN, Hash32, SEED_ALG_BLS12_381, SIG_ALG_ED25519,
    SeedReveal, sha256,
};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::{
    BlockBody, BlockHeader, BlockPropose, FinalityCert, Network, PrevoteQc, ProposeEvidence, Vote,
};

use super::frame_io::hwm_path;
use super::{
    ConsensusWal, WAL_BODY_MAC_LEN, WAL_HDR_LEN, WAL_STEP_PRECOMMIT, WAL_STEP_PREVOTE,
    WAL_STEP_PROPOSE, WalContext, WalError, WalLockEntry, WalRecord, WalVoteEntry,
};

fn make_vote(kp: &AuthKeypair, h: u64, r: u32, hh: Option<Hash32>) -> Vote {
    let nid = kp.public_key().derive_node_id();
    Vote {
        block_height: h,
        round: r,
        header_hash_opt: hh,
        witness_id: nid,
        sig: kp.sign_deterministic(&[r as u8; 32]).unwrap(),
    }
}

fn make_propose(kp: &AuthKeypair, h: u64, r: u32, ts: u64) -> BlockPropose {
    let nid = kp.public_key().derive_node_id();
    let body = BlockBody::default();
    let header = BlockHeader {
        genesis_hash: sha256(b"wal-gen"),
        block_height: h,
        prev_block_hash: sha256(b"wal-prev"),
        orig_proposer_id: nid,
        orig_round: r,
        timestamp_utc: ts,
        body_hash: body.body_hash(),
        proposer_bls_reveal: SeedReveal {
            seed_alg_id: SEED_ALG_BLS12_381,
            sig_bytes: vec![0u8; BLS12_381_SIG_LEN],
        },
        roster_merkle_root: [0u8; 32],
        stubs_merkle_root: [0u8; 32],
        goals_state_merkle_root: [0u8; 32],
        gas_state_merkle_root: [0u8; 32],
        next_block_seed: sha256(&ts.to_be_bytes()),
        next_base_rate: 1,
        next_ema_base_rate: 1,
        next_transfer_fee_lemma: 1,
    };
    let mut prop = BlockPropose {
        block_height: h,
        round: r,
        sender_id: nid,
        header,
        body,
        locked_qc: None,
        evidence: ProposeEvidence::default(),
        sig: AuthSig {
            alg_id: kp.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let dig = prop.sign_digest(Network::Devnet, &sha256(b"wal-ctx"));
    prop.sig = kp.sign_deterministic(&dig).unwrap();
    prop
}

fn append_raw_record(path: &Path, seq: u64, rec: &WalRecord) {
    let mut frame = Vec::new();
    ConsensusWal::write_framed_record(&mut frame, seq, rec).unwrap();
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    f.write_all(&frame).unwrap();
    f.sync_all().unwrap();
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let mut rand_b = [0u8; 8];
    let _ = getrandom::fill(&mut rand_b);
    let dir = std::env::temp_dir().join(format!("lmr_wal_{tag}_{}", hex::encode(rand_b)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn wal_replay_rejects_invalid_step_conflicting_votes_and_lock_downgrade() {
    let dir = unique_tmp_dir("replay_inv");
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x31; 32]).unwrap();
    let h1 = sha256(b"h1");
    let h2 = sha256(b"h2");

    // 1. Invalid step (3) -> CorruptWal
    let p_step = dir.join("bad_step.wal");
    let v1 = make_vote(&kp, 2, 0, Some(h1));
    append_raw_record(
        &p_step,
        1,
        &WalRecord::Vote(WalVoteEntry {
            height: 2,
            round: 0,
            step: 3,
            voted_hash_opt: Some(h1),
            vote_cbor: v1.encode_canonical(),
        }),
    );
    assert!(matches!(
        ConsensusWal::open_and_recover(&p_step, 1),
        Err(WalError::CorruptWal(_))
    ));

    // 2. Conflicting votes for same (h, r, step) -> CorruptWal
    let p_conf = dir.join("conf_vote.wal");
    let v2 = make_vote(&kp, 2, 0, Some(h2));
    append_raw_record(
        &p_conf,
        1,
        &WalRecord::Vote(WalVoteEntry {
            height: 2,
            round: 0,
            step: WAL_STEP_PREVOTE,
            voted_hash_opt: Some(h1),
            vote_cbor: v1.encode_canonical(),
        }),
    );
    append_raw_record(
        &p_conf,
        2,
        &WalRecord::Vote(WalVoteEntry {
            height: 2,
            round: 0,
            step: WAL_STEP_PREVOTE,
            voted_hash_opt: Some(h2),
            vote_cbor: v2.encode_canonical(),
        }),
    );
    assert!(matches!(
        ConsensusWal::open_and_recover(&p_conf, 1),
        Err(WalError::CorruptWal(_))
    ));

    // 3. Lock round downgrade on replay -> CorruptWal
    let p_lock = dir.join("lock_down.wal");
    append_raw_record(
        &p_lock,
        1,
        &WalRecord::Lock(WalLockEntry {
            height: 2,
            locked_round: 2,
            locked_hash: h1,
            locked_qc: PrevoteQc {
                locked_round: 2,
                header_hash: h1,
                votes: vec![],
            },
            locked_propose_cbor: vec![0x80],
        }),
    );
    append_raw_record(
        &p_lock,
        2,
        &WalRecord::Lock(WalLockEntry {
            height: 2,
            locked_round: 1,
            locked_hash: h2,
            locked_qc: PrevoteQc {
                locked_round: 1,
                header_hash: h2,
                votes: vec![],
            },
            locked_propose_cbor: vec![0x80],
        }),
    );
    assert!(matches!(
        ConsensusWal::open_and_recover(&p_lock, 1),
        Err(WalError::CorruptWal(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_tmp_recovery_matches_non_wal_filename_and_truncate_is_atomic() {
    let dir = unique_tmp_dir("tmp_match");
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x32; 32]).unwrap();
    let h1 = sha256(b"h1");
    let p = dir.join("consensus.dat");
    let tmp = atomic_tmp_path(&p);
    let v1 = make_vote(&kp, 3, 0, Some(h1));
    append_raw_record(
        &tmp,
        1,
        &WalRecord::Vote(WalVoteEntry {
            height: 3,
            round: 0,
            step: WAL_STEP_PREVOTE,
            voted_hash_opt: Some(h1),
            vote_cbor: v1.encode_canonical(),
        }),
    );
    assert!(!p.exists() && tmp.exists());
    let mut wal = ConsensusWal::open_and_recover(&p, 0).unwrap();
    assert!(p.exists());
    assert!(wal.get_vote(3, 0, WAL_STEP_PREVOTE).is_some());

    // Simulate failed truncate rewrite by pointing WAL path to a directory: in-memory state must remain intact!
    let bad_dir = dir.join("blocked_dir");
    fs::create_dir_all(&bad_dir).unwrap();
    wal.path = Some(bad_dir);
    assert!(wal.truncate_committed_through(3).is_err());
    assert!(
        wal.get_vote(3, 0, WAL_STEP_PREVOTE).is_some(),
        "failed WAL truncate must NOT drop in-memory votes"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Audit #05: Full single-bit flip sweep across EVERY single bit of EVERY byte of a
/// persisted single-vote WAL file (magic, seq, len, hdr_tag, payload, body_mac) MUST return
/// `Err(WalError::CorruptWal)` — even without `.hwm`! Plus HWM must reject truncation below
/// already-fsynced records while permitting genuine torn tails past HWM.
#[test]
fn wal_v2_full_bitflip_sweep_and_hwm_truncation_guard_audit_05() {
    let dir = unique_tmp_dir("audit05_bitflip");
    let wal_path = dir.join("single_vote.wal");
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x41; 32]).unwrap();
    let h1 = sha256(b"audit05-h1");

    {
        let mut wal = ConsensusWal::open_and_recover(&wal_path, 0).unwrap();
        let v = make_vote(&kp, 7, 1, Some(h1));
        wal.record_vote_before_send(7, 1, WAL_STEP_PREVOTE, Some(h1), || v)
            .unwrap();
    }
    let raw = fs::read(&wal_path).unwrap();
    assert!(raw.len() > WAL_HDR_LEN + WAL_BODY_MAC_LEN);
    assert!(hwm_path(&wal_path).exists());

    // 1. Flip EVERY single bit of EVERY single byte (WITHOUT `.hwm`!) -> MUST be CorruptWal!
    let flip_path = dir.join("flip_probe.wal");
    for byte_idx in 0..raw.len() {
        for bit in 0..8u8 {
            let mut mutated = raw.clone();
            mutated[byte_idx] ^= 1u8 << bit;
            fs::write(&flip_path, &mutated).unwrap();
            let res = ConsensusWal::open_and_recover(&flip_path, 0);
            assert!(
                matches!(res, Err(WalError::CorruptWal(_))),
                "single-bit flip at byte {byte_idx}/{} bit {bit} was NOT rejected as CorruptWal: {res:?}",
                raw.len()
            );
        }
    }

    // 2. With `.hwm` intact, ANY truncation below committed HWM (including to 0 bytes or mid-body)
    // MUST fail closed with `CorruptWal` instead of silently forgetting the fsynced vote!
    for cut in [0usize, 1, 4, 16, 24, 30, raw.len() - 1] {
        let cut_wal = dir.join(format!("hwm_cut_{cut}.wal"));
        fs::write(&cut_wal, &raw[..cut]).unwrap();
        fs::copy(hwm_path(&wal_path), hwm_path(&cut_wal)).unwrap();
        assert!(
            matches!(
                ConsensusWal::open_and_recover(&cut_wal, 0),
                Err(WalError::CorruptWal(_))
            ),
            "truncation to {cut} below HWM {} must return CorruptWal",
            raw.len()
        );
    }

    // 3. Genuine torn tail strictly PAST committed HWM (e.g. crash mid-write of 2nd vote)
    // MUST recover record 1 cleanly!
    let mut two_rec = raw.clone();
    let v2 = make_vote(&kp, 7, 1, Some(h1));
    let mut frame2 = Vec::new();
    ConsensusWal::write_framed_record(
        &mut frame2,
        2,
        &WalRecord::Vote(WalVoteEntry {
            height: 7,
            round: 1,
            step: WAL_STEP_PRECOMMIT,
            voted_hash_opt: Some(h1),
            vote_cbor: v2.encode_canonical(),
        }),
    )
    .unwrap();
    // Append partial prefix of frame 2 (both < 24 header tear and > 24 body tear)
    for partial in [1usize, 3, 10, 24, 32, frame2.len() - 1] {
        let tail_wal = dir.join(format!("tail_{partial}.wal"));
        let mut bytes = two_rec.clone();
        bytes.extend_from_slice(&frame2[..partial]);
        fs::write(&tail_wal, &bytes).unwrap();
        fs::copy(hwm_path(&wal_path), hwm_path(&tail_wal)).unwrap();
        let rec = ConsensusWal::open_and_recover(&tail_wal, 0)
            .unwrap_or_else(|e| panic!("torn tail {partial} past HWM failed: {e}"));
        assert!(rec.get_vote(7, 1, WAL_STEP_PREVOTE).is_some());
        assert!(rec.get_vote(7, 1, WAL_STEP_PRECOMMIT).is_none());
    }

    // 4. `max_signed_height` MUST survive `truncate_committed_through` and reopen from disk!
    {
        let mut wal = ConsensusWal::open_and_recover(&wal_path, 0).unwrap();
        assert_eq!(wal.max_signed_height(), 7);
        wal.truncate_committed_through(7).unwrap();
        assert_eq!(wal.max_signed_height(), 7);
        assert!(wal.get_vote(7, 1, WAL_STEP_PREVOTE).is_none());
    }
    let reopened = ConsensusWal::open_and_recover(&wal_path, 7).unwrap();
    assert_eq!(reopened.max_signed_height(), 7);

    two_rec.clear();
    let _ = fs::remove_dir_all(&dir);
}

/// Audit #21: WAL domain & node identity binding + authorized social-recovery domain rotation.
#[test]
fn wal_context_binding_mismatch_and_recovery_rotation_audit_21() {
    let dir = unique_tmp_dir("audit21_ctx");
    let wal_path = dir.join("bound.wal");
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x42; 32]).unwrap();
    let nid = kp.public_key().derive_node_id();
    let ctx_a = WalContext {
        network: Network::Mainnet,
        genesis_hash: sha256(b"gen-a"),
        chain_context_hash: sha256(b"ctx-a"),
        node_id: nid,
    };
    let ctx_wrong_net = WalContext {
        network: Network::Testnet,
        ..ctx_a
    };
    let ctx_wrong_node = WalContext {
        node_id: [0xEE; 32],
        ..ctx_a
    };
    let ctx_recovery = WalContext {
        chain_context_hash: sha256(b"ctx-recovery-1"),
        ..ctx_a
    };

    {
        let mut wal = ConsensusWal::open_and_recover_bound(&wal_path, 0, ctx_a).unwrap();
        assert_eq!(wal.context(), Some(&ctx_a));
        let h1 = sha256(b"b10");
        wal.record_vote_before_send(10, 0, WAL_STEP_PREVOTE, Some(h1), || {
            make_vote(&kp, 10, 0, Some(h1))
        })
        .unwrap();
        // Truncating all heights preserves bound context + max_signed_height
        wal.truncate_committed_through(10).unwrap();
        assert_eq!(wal.context(), Some(&ctx_a));
        assert_eq!(wal.max_signed_height(), 10);
    }

    // Reopening with wrong network or wrong node_id MUST fail with ContextMismatch!
    assert!(matches!(
        ConsensusWal::open_and_recover_bound(&wal_path, 10, ctx_wrong_net),
        Err(WalError::ContextMismatch { .. })
    ));
    assert!(matches!(
        ConsensusWal::open_and_recover_bound(&wal_path, 10, ctx_wrong_node),
        Err(WalError::ContextMismatch { .. })
    ));

    // Authorized social recovery rotation cleanly archives old WAL and binds new domain!
    let mut wal = ConsensusWal::open_and_recover_bound(&wal_path, 10, ctx_a).unwrap();
    let h11 = sha256(b"b11-old-domain");
    wal.record_vote_before_send(11, 0, WAL_STEP_PREVOTE, Some(h11), || {
        make_vote(&kp, 11, 0, Some(h11))
    })
    .unwrap();
    wal.rotate_domain_for_recovery(ctx_recovery, 10).unwrap();
    assert_eq!(wal.context(), Some(&ctx_recovery));
    assert_eq!(wal.max_signed_height(), 10);
    assert!(wal.get_vote(11, 0, WAL_STEP_PREVOTE).is_none());

    // Reopening under new recovery context succeeds while old context is rejected!
    assert!(matches!(
        ConsensusWal::open_and_recover_bound(&wal_path, 10, ctx_a),
        Err(WalError::ContextMismatch { .. })
    ));
    let reopened = ConsensusWal::open_and_recover_bound(&wal_path, 10, ctx_recovery).unwrap();
    assert_eq!(reopened.context(), Some(&ctx_recovery));
    assert_eq!(reopened.max_signed_height(), 10);

    let _ = fs::remove_dir_all(&dir);
}

/// Audit #35 & #36: Own-proposal persistence (no conflicting 2nd proposal) and pending finality persistence.
#[test]
fn wal_persists_own_proposal_and_pending_finality_across_restart_audit_35_36() {
    let dir = unique_tmp_dir("audit35_36");
    let wal_path = dir.join("prop_pf.wal");
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x43; 32]).unwrap();
    let prop1 = make_propose(&kp, 12, 0, 1_700_000_000);
    let prop2 = make_propose(&kp, 12, 0, 1_700_000_005);
    assert_ne!(prop1.header.header_hash(), prop2.header.header_hash());

    let hh_pf = sha256(b"pending-fin-h");
    let fc = FinalityCert {
        round: 2,
        precommits: vec![(
            kp.public_key().derive_node_id(),
            kp.sign_deterministic(&hh_pf).unwrap(),
        )],
    };

    {
        let mut wal = ConsensusWal::open_and_recover(&wal_path, 11).unwrap();
        let saved = wal.record_proposal(&prop1).unwrap();
        assert_eq!(saved.header.header_hash(), prop1.header.header_hash());
        // Idempotent re-record of same proposal succeeds
        assert!(wal.record_proposal(&prop1).is_ok());
        // Conflicting 2nd proposal at same (h, r) rejected!
        assert!(matches!(
            wal.record_proposal(&prop2),
            Err(WalError::DoubleSignPrevented {
                height: 12,
                round: 0,
                step: WAL_STEP_PROPOSE,
                ..
            })
        ));

        assert!(wal.record_pending_finality(12, 2, hh_pf, fc.clone()).unwrap());
        // Idempotent re-record returns Ok(false)
        assert!(!wal.record_pending_finality(12, 2, hh_pf, fc.clone()).unwrap());
        // Conflicting pending finality hash triggers EquivocatingQcSafetyHalt!
        assert!(matches!(
            wal.record_pending_finality(12, 2, sha256(b"other-fin"), fc.clone()),
            Err(WalError::EquivocatingQcSafetyHalt { .. })
        ));
    }

    // Reopen from disk and verify both proposal and pending finality survived!
    let mut reopened = ConsensusWal::open_and_recover(&wal_path, 11).unwrap();
    let p_rec = reopened.get_proposal(12, 0).expect("proposal persisted");
    assert_eq!(p_rec.proposal_hash, prop1.header.header_hash());
    assert_eq!(
        p_rec.decode_propose().unwrap().header.timestamp_utc,
        1_700_000_000
    );
    let pf_rec = reopened
        .get_pending_finality(12)
        .expect("pending finality persisted");
    assert_eq!(pf_rec.round, 2);
    assert_eq!(pf_rec.header_hash, hh_pf);
    assert_eq!(pf_rec.finality_cert, fc);
    assert_eq!(reopened.max_signed_height(), 12);

    // Truncation through 12 cleans records while preserving max_signed_height == 12
    reopened.truncate_committed_through(12).unwrap();
    assert!(reopened.get_proposal(12, 0).is_none());
    assert!(reopened.get_pending_finality(12).is_none());
    assert_eq!(reopened.max_signed_height(), 12);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_truncated_or_corrupt_hwm_tmp_recovers_cleanly_and_valid_tmp_promotes_n2() {
    let dir = unique_tmp_dir("n2_hwm_tmp");
    let wal_path = dir.join("consensus.wal");
    let hp = hwm_path(&wal_path);
    let hp_tmp = atomic_tmp_path(&hp);
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x55; 32]).unwrap();
    let h1 = sha256(b"n2-hwm-h1");

    {
        let mut wal = ConsensusWal::open_and_recover(&wal_path, 0).unwrap();
        let v = make_vote(&kp, 9, 0, Some(h1));
        wal.record_vote_before_send(9, 0, WAL_STEP_PREVOTE, Some(h1), || v)
            .unwrap();
    }
    let valid_hwm = fs::read(&hp).unwrap();

    // 1. Truncated / corrupt `.hwm.tmp` with missing `.hwm` MUST be discarded and fall back to WAL replay!
    let mut bad_mac = valid_hwm.clone();
    bad_mac[30] ^= 0xFF;
    let corrupt_cases: [&[u8]; 4] = [&[], &valid_hwm[..10], b"XXXXtruncated", &bad_mac];
    for bad in corrupt_cases {
        let _ = fs::remove_file(&hp);
        fs::write(&hp_tmp, bad).unwrap();
        let recovered = ConsensusWal::open_and_recover(&wal_path, 0)
            .expect("truncated/corrupt .hwm.tmp must NOT brick startup");
        assert!(recovered.get_vote(9, 0, WAL_STEP_PREVOTE).is_some());
        assert!(!hp_tmp.exists(), "invalid .hwm.tmp must be cleaned up");
        assert!(hp.exists(), "WAL replay must recreate a valid .hwm");
    }

    // 2. Intact valid `.hwm.tmp` with missing `.hwm` MUST promote cleanly!
    fs::remove_file(&hp).unwrap();
    fs::write(&hp_tmp, &valid_hwm).unwrap();
    let promoted = ConsensusWal::open_and_recover(&wal_path, 0).unwrap();
    assert!(promoted.get_vote(9, 0, WAL_STEP_PREVOTE).is_some());
    assert!(hp.exists());
    assert!(!hp_tmp.exists());

    // 3. Truncated `.wal.tmp` with missing `.wal` and NO `.hwm` cleans up cleanly!
    let fresh_wal = dir.join("fresh.wal");
    let fresh_tmp = atomic_tmp_path(&fresh_wal);
    fs::write(&fresh_tmp, b"LWAL\x00\x00truncated").unwrap();
    let opened = ConsensusWal::open_and_recover(&fresh_wal, 0)
        .expect("torn .wal.tmp without HWM must be cleaned up");
    assert!(!fresh_tmp.exists());
    assert_eq!(opened.max_signed_height(), 0);

    // 4. Truncated `.wal.tmp` with missing `.wal` AND non-zero `.hwm` MUST fail closed!
    let lost_wal = dir.join("lost.wal");
    let lost_tmp = atomic_tmp_path(&lost_wal);
    fs::write(hwm_path(&lost_wal), &valid_hwm).unwrap();
    fs::write(&lost_tmp, b"LWAL\x00\x00truncated").unwrap();
    assert!(matches!(
        ConsensusWal::open_and_recover(&lost_wal, 0),
        Err(WalError::CorruptWal(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_compacts_superseded_nil_votes_and_enforces_hard_capacity_cap_i5() {
    use super::MAX_WAL_TOTAL_BYTES;

    let dir = unique_tmp_dir("i5_compact");
    let wal_path = dir.join("stalled.wal");
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x56; 32]).unwrap();
    let h_non_nil = sha256(b"i5-non-nil");
    let h_lock = sha256(b"i5-lock");

    {
        let mut wal = ConsensusWal::open_and_recover(&wal_path, 4).unwrap();
        // Round 1: non-NIL vote (equivocation-relevant -> MUST survive compaction!)
        wal.record_vote_before_send(5, 1, WAL_STEP_PREVOTE, Some(h_non_nil), || {
            make_vote(&kp, 5, 1, Some(h_non_nil))
        })
        .unwrap();
        // Round 2: WAL lock + NIL precommit (locked round -> MUST survive compaction!)
        let prop2 = make_propose(&kp, 5, 2, 1_700_000_010);
        let qc2 = PrevoteQc {
            locked_round: 2,
            header_hash: h_lock,
            votes: vec![],
        };
        wal.update_lock_monotonic(5, 2, h_lock, qc2, prop2.encode_canonical())
            .unwrap();
        wal.record_vote_before_send(5, 2, WAL_STEP_PRECOMMIT, None, || {
            make_vote(&kp, 5, 2, None)
        })
        .unwrap();

        // Rounds 3..=40: stalled timeout NIL prevotes + NIL precommits
        for r in 3..=40u32 {
            wal.record_vote_before_send(5, r, WAL_STEP_PREVOTE, None, || {
                make_vote(&kp, 5, r, None)
            })
            .unwrap();
            wal.record_vote_before_send(5, r, WAL_STEP_PRECOMMIT, None, || {
                make_vote(&kp, 5, r, None)
            })
            .unwrap();
        }
        let bytes_before = wal.committed_bytes();
        let removed = wal.compact_superseded_nil_votes(5, 30).unwrap();
        // Rounds 3..=29 => 27 rounds * 2 steps = 54 superseded NIL votes removed!
        assert_eq!(removed, 54);
        assert!(wal.committed_bytes() < bytes_before);

        // Non-NIL vote (r=1), locked round vote & lock (r=2), and recent/highest rounds (30..=40) MUST remain!
        assert!(wal.get_vote(5, 1, WAL_STEP_PREVOTE).is_some());
        assert!(wal.get_lock(5).is_some());
        assert!(wal.get_vote(5, 2, WAL_STEP_PRECOMMIT).is_some());
        assert!(wal.get_vote(5, 3, WAL_STEP_PREVOTE).is_none());
        assert!(wal.get_vote(5, 29, WAL_STEP_PRECOMMIT).is_none());
        assert!(wal.get_vote(5, 30, WAL_STEP_PREVOTE).is_some());
        assert!(wal.get_vote(5, 40, WAL_STEP_PRECOMMIT).is_some());
    }

    // Reopening from disk preserves compacted records cleanly
    let reopened = ConsensusWal::open_and_recover(&wal_path, 4).unwrap();
    assert!(reopened.get_vote(5, 1, WAL_STEP_PREVOTE).is_some());
    assert!(reopened.get_lock(5).is_some());
    assert!(reopened.get_vote(5, 40, WAL_STEP_PRECOMMIT).is_some());
    assert!(reopened.get_vote(5, 10, WAL_STEP_PREVOTE).is_none());

    // Hard capacity cap fails closed with `WalError::CapacityExceeded`
    let mut mem_wal = ConsensusWal::in_memory();
    mem_wal.committed_bytes = MAX_WAL_TOTAL_BYTES;
    let err = mem_wal.record_vote_before_send(6, 0, WAL_STEP_PREVOTE, None, || {
        make_vote(&kp, 6, 0, None)
    });
    assert!(matches!(err, Err(WalError::CapacityExceeded { .. })));

    let _ = fs::remove_dir_all(&dir);
}
