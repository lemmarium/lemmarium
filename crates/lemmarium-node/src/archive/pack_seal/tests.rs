use std::fs;

use lemmarium_crypto::{AuthKeypair, Hash32, SIG_ALG_ED25519, sha256};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::types::{ArchivableItem, Network};

use crate::archive::{
    ArchiveDaStore, DEFAULT_HOT_CACHE_MAX_BYTES, SourceLookupOutcome, decode_wire_zstd,
};

#[test]
fn single_copy_pack_sealing_tail_compaction_0x72_decode_and_bitrot() {
    let tmp = std::env::temp_dir().join(format!(
        "lemmarium_archive_rc17_unit_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&tmp).unwrap();

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x42; 32]).unwrap();
    let nid = kp.public_key().derive_node_id();
    let mut store = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();

    // Insert 2 blobs of 3 chunks + 5 chunks = 8 chunks = exact 2 Sectors (seal_sector_chunks = 4)!
    let raw_a = vec![0x61u8; 9_500]; // 3 chunks
    let raw_b = vec![0x62u8; 18_000]; // 5 chunks (crosses Sector 0 -> Sector 1 boundary!)
    let item_a = ArchivableItem {
        tx_cid: sha256(b"tx-a"),
        blob_index: 0,
        content_role: 1,
        raw_bytes: raw_a.len() as u32,
        chunk_root: chunk_root(&raw_a).unwrap(),
    };
    let item_b = ArchivableItem {
        tx_cid: sha256(b"tx-b"),
        blob_index: 0,
        content_role: 1,
        raw_bytes: raw_b.len() as u32,
        chunk_root: chunk_root(&raw_b).unwrap(),
    };
    store.store_verified_archivable_blob(&item_a, &raw_a).unwrap();
    store.store_verified_archivable_blob(&item_b, &raw_b).unwrap();
    assert!(store.tail_zst_bytes() > 0);
    assert_eq!(store.sealed_sector_count(), 0);

    let lookup_chunk = |gc: u64| -> Option<(ArchivableItem, u32)> {
        if gc < 3 {
            Some((item_a.clone(), gc as u32))
        } else if gc < 8 {
            Some((item_b.clone(), (gc - 3) as u32))
        } else {
            None
        }
    };
    let lookup_span = |cid: &Hash32, bi: u16| -> Option<(u64, u64)> {
        if *cid == item_a.tx_cid && bi == 0 {
            Some((0, 3))
        } else if *cid == item_b.tx_cid && bi == 0 {
            Some((3, 8))
        } else {
            None
        }
    };

    // Seal Sector 0 first: item_a (0..3) moves to SealedOnly, item_b (3..8) stays in tail.zst!
    let (n1, comm1) = store
        .seal_available_sectors(nid, 4, 4, 1, lookup_chunk, lookup_span)
        .unwrap();
    assert_eq!(n1, 1);
    assert_eq!(comm1.unwrap().sealed_sectors, 1);
    assert!(store.tail_zst_bytes() > 0, "spanning blob item_b remains in tail.zst");
    assert_eq!(store.pack_file_count(), 1);

    // Seal Sector 1: item_b (3..8) now fully sealed -> tail.zst shrinks to LITERALLY 0 bytes!
    let (n2, comm2) = store
        .seal_available_sectors(nid, 4, 4, 2, lookup_chunk, lookup_span)
        .unwrap();
    assert_eq!(n2, 1);
    assert_eq!(comm2.unwrap().sealed_sectors, 2);
    assert_eq!(
        store.tail_zst_bytes(),
        0,
        "1x single-copy invariant: tail.zst MUST be 0 bytes once all blobs are sealed!"
    );
    assert_eq!(store.pack_file_count(), 1, "both sectors live in pack_000000.sealed");

    // Serve BOTH blobs via `0x72` on-the-fly Sloth-256 decode directly from `pack_000000.sealed`!
    for (item, orig) in [(&item_a, &raw_a), (&item_b, &raw_b)] {
        let SourceLookupOutcome::Hit(resp) =
            store.serve_want_source(&item.tx_cid, 0, true).unwrap()
        else {
            panic!("expected Hit from sealed pack");
        };
        let dec = decode_wire_zstd(resp.blob_zstd.as_deref().unwrap(), orig.len()).unwrap();
        assert_eq!(&dec, orig, "on-the-fly Sloth decode must be byte-exact");
    }

    // Build Mode 1 Sealed `0x76` audit proof bound to `committed_sealed_sectors = 2`!
    let seed = sha256(b"audit-seed");
    let ctx = sha256(b"chain-ctx");
    let proof = store
        .build_audit_proof(
            10,
            &seed,
            2,
            2,
            2,
            4,
            |_| None,
            lookup_chunk,
            Network::Devnet,
            &ctx,
            nid,
            &kp,
        )
        .unwrap()
        .expect("Mode 1 proof built");
    assert!(proof.seal_proof_opt.is_some());

    // Real disk bit-rot on `pack_000000.sealed` -> both read and audit proof immediately detect corruption!
    store.corrupt_all_sealed_sectors_for_test().unwrap();
    assert!(
        store
            .build_audit_proof(
                10,
                &seed,
                2,
                2,
                2,
                4,
                |_| None,
                lookup_chunk,
                Network::Devnet,
                &ctx,
                nid,
                &kp,
            )
            .is_err(),
        "1-bit corruption in pack_000000.sealed MUST fail audit proof generation!"
    );

    drop(store);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn crash_safe_tail_generations_startup_recovery_and_unpromoted_compaction() {
    use std::io::Write;

    let tmp = std::env::temp_dir().join(format!(
        "lemmarium_archive_p3d11_unit_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&tmp).unwrap();
    let arch_dir = tmp.join("archive");

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x53; 32]).unwrap();
    let nid = kp.public_key().derive_node_id();
    let mut store = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
    assert_eq!(store.tail_gen(), 0);

    let raw_a = vec![0x41u8; 9_500]; // 3 chunks
    let raw_b = vec![0x42u8; 18_000]; // 5 chunks (crosses Sector 0 -> Sector 1)
    let item_a = ArchivableItem {
        tx_cid: sha256(b"p3d11-a"),
        blob_index: 0,
        content_role: 1,
        raw_bytes: raw_a.len() as u32,
        chunk_root: chunk_root(&raw_a).unwrap(),
    };
    let item_b = ArchivableItem {
        tx_cid: sha256(b"p3d11-b"),
        blob_index: 0,
        content_role: 1,
        raw_bytes: raw_b.len() as u32,
        chunk_root: chunk_root(&raw_b).unwrap(),
    };
    store.store_verified_archivable_blob(&item_a, &raw_a).unwrap();
    store.store_verified_archivable_blob(&item_b, &raw_b).unwrap();
    assert!(arch_dir.join("tail_000000.zst").exists());

    let lookup_chunk = |gc: u64| -> Option<(ArchivableItem, u32)> {
        if gc < 3 {
            Some((item_a.clone(), gc as u32))
        } else if gc < 8 {
            Some((item_b.clone(), (gc - 3) as u32))
        } else {
            None
        }
    };
    let lookup_span = |cid: &Hash32, bi: u16| -> Option<(u64, u64)> {
        if *cid == item_a.tx_cid && bi == 0 {
            Some((0, 3))
        } else if *cid == item_b.tx_cid && bi == 0 {
            Some((3, 8))
        } else {
            None
        }
    };

    // Seal Sector 0 -> generation advances 0 -> 1, old tail_000000.zst removed!
    let (n1, _) = store
        .seal_available_sectors(nid, 4, 4, 1, lookup_chunk, lookup_span)
        .unwrap();
    assert_eq!(n1, 1);
    assert_eq!(store.tail_gen(), 1);
    assert!(!arch_dir.join("tail_000000.zst").exists());
    assert!(arch_dir.join("tail_000001.zst").exists());

    // Simulate mid-crash artifacts before restart:
    // (1) Uncommitted next-gen tail_000002.zst and leftover .tmp file
    // (2) Orphan partial sector bytes appended to pack_000000.sealed
    // (3) Empty/uncommitted orphan pack_000005.sealed
    // (4) Orphan partial bytes appended to active tail_000001.zst
    let committed_pack0_len = fs::metadata(arch_dir.join("pack_000000.sealed"))
        .unwrap()
        .len();
    let committed_tail1_len = fs::metadata(arch_dir.join("tail_000001.zst"))
        .unwrap()
        .len();
    drop(store);

    fs::write(arch_dir.join("tail_000002.zst"), b"uncommitted-next-gen").unwrap();
    fs::write(arch_dir.join("tail_000002.zst.tmp"), b"partial-tmp").unwrap();
    fs::write(arch_dir.join("pack_000005.sealed"), b"orphan-uncommitted-pack").unwrap();
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(arch_dir.join("pack_000000.sealed"))
            .unwrap();
        f.write_all(&[0xEE; 1234]).unwrap();
    }
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(arch_dir.join("tail_000001.zst"))
            .unwrap();
        f.write_all(&[0xDD; 777]).unwrap();
    }

    // Reopen -> deterministic startup recovery MUST clean all crash debris!
    let mut reopened = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
    assert_eq!(reopened.tail_gen(), 1);
    assert!(!arch_dir.join("tail_000002.zst").exists());
    assert!(!arch_dir.join("tail_000002.zst.tmp").exists());
    assert!(!arch_dir.join("pack_000005.sealed").exists());
    assert_eq!(
        fs::metadata(arch_dir.join("pack_000000.sealed"))
            .unwrap()
            .len(),
        committed_pack0_len
    );
    assert_eq!(
        fs::metadata(arch_dir.join("tail_000001.zst"))
            .unwrap()
            .len(),
        committed_tail1_len
    );
    assert_eq!(
        reopened
            .read_archived_blob(&item_a.tx_cid, 0)
            .unwrap()
            .unwrap(),
        raw_a
    );
    assert_eq!(
        reopened
            .read_archived_blob(&item_b.tx_cid, 0)
            .unwrap()
            .unwrap(),
        raw_b
    );

    // Simulate crash AFTER sealing Sector 1 BEFORE promoting item_b:
    // Seal Sector 1 first, then revert item_b in SQLite back to storage_kind = 0 in tail_000002.zst
    // and verify `seal_available_sectors(..., total_completed_sectors = 2)` with `sealed_now == 0`
    // STILL compacts & promotes item_b!
    let (n2, _) = reopened
        .seal_available_sectors(nid, 4, 4, 2, lookup_chunk, lookup_span)
        .unwrap();
    assert_eq!(n2, 1);
    assert_eq!(reopened.tail_gen(), 2);
    assert_eq!(reopened.tail_zst_bytes(), 0);
    // Re-insert an unpromoted tail row inside already-sealed frontier [0..8)
    let raw_c = [0x43u8; 4096]; // 1 chunk
    let item_c = ArchivableItem {
        tx_cid: sha256(b"p3d11-c"),
        blob_index: 0,
        content_role: 1,
        raw_bytes: raw_c.len() as u32,
        chunk_root: chunk_root(&raw_c).unwrap(),
    };
    reopened
        .store_verified_archivable_blob(&item_c, &raw_c)
        .unwrap();
    assert!(reopened.tail_zst_bytes() > 0);
    let lookup_span_with_c = |cid: &Hash32, bi: u16| -> Option<(u64, u64)> {
        if *cid == item_c.tx_cid && bi == 0 {
            Some((0, 1)) // inside already-sealed frontier 8!
        } else {
            lookup_span(cid, bi)
        }
    };
    let (n3, _) = reopened
        .seal_available_sectors(nid, 4, 4, 2, lookup_chunk, lookup_span_with_c)
        .unwrap();
    assert_eq!(n3, 0, "no new sectors sealed");
    assert_eq!(
        reopened.tail_zst_bytes(),
        0,
        "unpromoted tail row covered by already-sealed sectors MUST still be compacted when sealed_now == 0!"
    );
    assert_eq!(reopened.tail_gen(), 3);

    drop(reopened);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn compact_tail_reclaims_expired_unincluded_orphans_while_preserving_committed_blobs() {
    use std::collections::BTreeMap;
    use std::time::Instant;

    use lemmarium_crypto::AuthSig;
    use lemmarium_protocol::types::{ContentBlobRef, DaPushSource, TxHeader, TxPayloadHead};

    use crate::archive::{DaPushOutcome, encode_wire_zstd};

    let tmp = std::env::temp_dir().join(format!(
        "lemmarium_archive_r2d09_unit_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&tmp).unwrap();

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x64; 32]).unwrap();
    let nid = kp.public_key().derive_node_id();
    let ctx = [0x33; 32];

    let make_compile_push = |seq: u64, block_ref: u64, raw: &[u8]| -> DaPushSource {
        let z = encode_wire_zstd(raw).unwrap();
        let bref = ContentBlobRef {
            role: 1,
            cid: sha256(raw),
            raw_bytes: raw.len() as u32,
            chunk_root: chunk_root(raw).unwrap(),
        };
        let hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: ctx,
            sender: [0x44; 32],
            sender_pubkey_opt: None,
            seq_num: seq,
            block_ref,
            payload_head: TxPayloadHead::ProofSubmit {
                module_name: format!("U_1122334455667788.Mod{seq}"),
                foundation: "mathlib-v4.36.0".into(),
                deps_lock: BTreeMap::new(),
                compute_units: 1,
                priority_tip_lemma: 0,
                tags: vec![],
                goal_close: None,
                content_manifest: vec![bref],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        DaPushSource {
            tx_header: hdr,
            blobs: vec![(0, z)],
        }
    };

    let mut store = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
    store.set_chain_tip_params(10, 15);

    // 1. Expired unincluded orphan (`block_ref = 5`, `expire_after = 20`)
    let raw_expired_orphan: Vec<u8> = (0..12_000usize).map(|i| ((i * 31) & 0xFF) as u8).collect();
    let push_orphan = make_compile_push(1, 5, &raw_expired_orphan);
    let cid_orphan = push_orphan.tx_header.tx_cid();
    store.mark_confirmed(cid_orphan);
    assert!(matches!(
        store
            .ingest_da_push(&push_orphan, Network::Devnet, &ctx, nid, &kp, Instant::now())
            .unwrap(),
        DaPushOutcome::SignedReceipt(_)
    ));

    // 2. Committed unsealed blob (`block_ref = 5`, `expire_after = 20`, BUT in ArchivableList!)
    let raw_committed: Vec<u8> = (0..4_000usize).map(|i| ((i * 17 + 7) & 0xFF) as u8).collect();
    let push_committed = make_compile_push(2, 5, &raw_committed);
    let cid_committed = push_committed.tx_header.tx_cid();
    store.mark_confirmed(cid_committed);
    assert!(matches!(
        store
            .ingest_da_push(&push_committed, Network::Devnet, &ctx, nid, &kp, Instant::now())
            .unwrap(),
        DaPushOutcome::SignedReceipt(_)
    ));

    // 3. Unexpired unincluded blob (`block_ref = 15`, `expire_after = 30`)
    let raw_fresh_orphan: Vec<u8> = (0..5_000usize).map(|i| ((i * 13 + 3) & 0xFF) as u8).collect();
    let push_fresh = make_compile_push(3, 15, &raw_fresh_orphan);
    let cid_fresh = push_fresh.tx_header.tx_cid();
    store.mark_confirmed(cid_fresh);
    assert!(matches!(
        store
            .ingest_da_push(&push_fresh, Network::Devnet, &ctx, nid, &kp, Instant::now())
            .unwrap(),
        DaPushOutcome::SignedReceipt(_)
    ));

    let size_before = store.tail_zst_bytes();
    assert_eq!(store.archived_blob_count(), 3);

    // Advance chain tip to height 25 (`25 > 20`, `25 <= 30`) with 0 sealed sectors (`frontier = 0`)
    store.on_block_committed(25, 15, &[]).unwrap();
    let lookup_span = |cid: &Hash32, bi: u16| -> Option<(u64, u64)> {
        if *cid == cid_committed && bi == 0 {
            Some((0, 1))
        } else {
            None
        }
    };
    let (promoted, expired_dropped) = store.compact_tail_at_height(25, 0, lookup_span).unwrap();
    assert_eq!(promoted, 0);
    assert_eq!(
        expired_dropped, 1,
        "expired unincluded orphan MUST be reclaimed during compaction!"
    );
    assert!(
        store.tail_zst_bytes() < size_before,
        "tail_<gen>.zst MUST shrink after reclaiming expired unincluded orphan!"
    );
    assert_eq!(store.archived_blob_count(), 2);
    assert_eq!(store.read_archived_blob(&cid_orphan, 0).unwrap(), None);
    assert_eq!(
        store.read_archived_blob(&cid_committed, 0).unwrap(),
        Some(raw_committed.clone()),
        "committed unsealed blob MUST NEVER be dropped even when local_head > expire_after_height!"
    );
    assert_eq!(
        store.read_archived_blob(&cid_fresh, 0).unwrap(),
        Some(raw_fresh_orphan.clone()),
        "unexpired pre-committed blob MUST be preserved!"
    );

    // Reopen from disk -> compacted generation persists cleanly!
    drop(store);
    let reopened = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
    assert_eq!(reopened.read_archived_blob(&cid_orphan, 0).unwrap(), None);
    assert_eq!(
        reopened.read_archived_blob(&cid_committed, 0).unwrap(),
        Some(raw_committed)
    );
    assert_eq!(
        reopened.read_archived_blob(&cid_fresh, 0).unwrap(),
        Some(raw_fresh_orphan)
    );

    drop(reopened);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn split_off_mutex_seal_audit_and_0x72_plans_work_end_to_end() {
    let tmp = std::env::temp_dir().join(format!(
        "lemmarium_archive_r2d05_split_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&tmp).unwrap();

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x65; 32]).unwrap();
    let nid = kp.public_key().derive_node_id();
    let mut store = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();

    let raw_a = vec![0x71u8; 16_384]; // exact 4 chunks = 1 full sector!
    let item_a = ArchivableItem {
        tx_cid: sha256(b"split-tx-a"),
        blob_index: 0,
        content_role: 1,
        raw_bytes: raw_a.len() as u32,
        chunk_root: chunk_root(&raw_a).unwrap(),
    };
    store.store_verified_archivable_blob(&item_a, &raw_a).unwrap();

    let lookup_chunk = |gc: u64| -> Option<(ArchivableItem, u32)> {
        if gc < 4 {
            Some((item_a.clone(), gc as u32))
        } else {
            None
        }
    };
    let lookup_span = |cid: &Hash32, bi: u16| -> Option<(u64, u64)> {
        if *cid == item_a.tx_cid && bi == 0 {
            Some((0, 4))
        } else {
            None
        }
    };

    // 1. Split off-mutex sealing: prepare -> execute (no &store!) -> commit -> compact
    let seal_job = store
        .prepare_next_sector_seal_job(nid, 4, 4, 1, lookup_chunk)
        .unwrap()
        .expect("sector 0 ready");
    let completed = ArchiveDaStore::execute_sector_seal_job(seal_job).unwrap();
    store.commit_completed_sector_seal(completed).unwrap();
    let (promoted, _) = store.compact_tail_at_height(1, 4, lookup_span).unwrap();
    assert_eq!(promoted, 1);
    assert_eq!(store.tail_zst_bytes(), 0);
    assert_eq!(store.sealed_sector_count(), 1);

    // 2. Split off-mutex 0x72 WANT_SOURCE from SealedOnly pack
    let src_plan = store
        .prepare_source_lookup_plan(&item_a.tx_cid, 0, true)
        .unwrap();
    let SourceLookupOutcome::Hit(resp) =
        ArchiveDaStore::execute_source_lookup_plan(item_a.tx_cid, 0, src_plan).unwrap()
    else {
        panic!("expected Hit from split 0x72 plan");
    };
    let dec = decode_wire_zstd(resp.blob_zstd.as_deref().unwrap(), raw_a.len()).unwrap();
    assert_eq!(dec, raw_a);

    // 3. Split off-mutex Mode 1 audit proof
    let seed = sha256(b"split-audit-seed");
    let ctx = sha256(b"split-chain-ctx");
    let audit_job = store
        .prepare_audit_proof_job(
            10,
            &seed,
            1,
            1,
            1,
            4,
            |_| None,
            lookup_chunk,
            Network::Devnet,
            &ctx,
            nid,
        )
        .unwrap()
        .expect("audit job prepared");
    let proof = ArchiveDaStore::execute_audit_proof_job(audit_job, &kp).unwrap();
    assert!(proof.seal_proof_opt.is_some());

    drop(store);
    let _ = fs::remove_dir_all(&tmp);
}
