use std::collections::BTreeMap;
use std::time::Instant;

use lemmarium_crypto::{AuthKeypair, AuthSig, SIG_ALG_ED25519, sha256};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::types::{
    ArchivableItem, ContentBlobRef, DaPushSource, Network, TxHeader, TxPayloadHead,
};

use crate::archive::{
    ArchiveDaStore, ArchiveError, DEFAULT_HOT_CACHE_MAX_BYTES, MAX_CHALLENGE_POOL_ENTRIES,
    decode_wire_zstd, encode_wire_zstd,
};

fn dummy_challenge_push(block_ref: u64, tag: u64, raw: &[u8]) -> DaPushSource {
    let z = encode_wire_zstd(raw).unwrap();
    let bref = ContentBlobRef {
        role: 5,
        cid: sha256(raw),
        raw_bytes: raw.len() as u32,
        chunk_root: chunk_root(raw).unwrap(),
    };
    let hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: [0x11; 32],
        sender: [0x22; 32],
        sender_pubkey_opt: None,
        seq_num: tag,
        block_ref,
        payload_head: TxPayloadHead::ProofChallenge {
            challenge_kind: 3,
            target_tx_cid: sha256(&tag.to_be_bytes()),
            foundation: "mathlib-v4.36.0".into(),
            max_bond_lemma: 1_000_000_000,
            max_fee_lemma: 10_000_000,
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
}

#[test]
fn decode_wire_zstd_enforces_single_frame_exact_eof_and_size_caps() {
    let a = b"theorem foo : 1 + 1 = 2 := rfl\n";
    let b = b"theorem bar : True := trivial\n";
    let za = encode_wire_zstd(a).unwrap();
    let zb = encode_wire_zstd(b).unwrap();

    // Valid single frame succeeds
    assert_eq!(decode_wire_zstd(&za, a.len()).unwrap(), a);

    // Concatenated two-frame Zstd stream MUST fail (`P3D-16`)
    let mut concat = za.clone();
    concat.extend_from_slice(&zb);
    assert!(matches!(
        decode_wire_zstd(&concat, 4096),
        Err(lemmarium_common::zstd_codec::ZstdCodecError::Zstd(_))
    ));

    // Single valid frame with 1 trailing garbage byte MUST fail (`P3D-16`)
    let mut trailing = za.clone();
    trailing.push(0xFF);
    assert!(matches!(
        decode_wire_zstd(&trailing, 4096),
        Err(lemmarium_common::zstd_codec::ZstdCodecError::Zstd(_))
    ));

    // Oversized payload exceeding `max_raw_bytes` MUST return `PayloadTooLarge`
    assert!(matches!(
        decode_wire_zstd(&za, a.len() - 1),
        Err(lemmarium_common::zstd_codec::ZstdCodecError::PayloadTooLarge { .. })
    ));
}

#[test]
fn validate_da_push_blobs_rejects_oversized_role_claims_before_decompression() {
    let raw = b"def x := 1\n";
    let z = encode_wire_zstd(raw).unwrap();
    // Claim a 2 GiB zip-bomb `raw_bytes` on role=1 -> immediately rejected with PayloadTooLarge!
    let bad_push = DaPushSource {
        tx_header: TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: [0x11; 32],
            sender: [0x22; 32],
            sender_pubkey_opt: None,
            seq_num: 1,
            block_ref: 0,
            payload_head: TxPayloadHead::ProofSubmit {
                module_name: "U_1122334455667788.ZipBomb".into(),
                foundation: "mathlib-v4.36.0".into(),
                deps_lock: BTreeMap::new(),
                compute_units: 1,
                priority_tip_lemma: 0,
                tags: vec![],
                goal_close: None,
                content_manifest: vec![ContentBlobRef {
                    role: 1,
                    cid: sha256(raw),
                    raw_bytes: u32::MAX,
                    chunk_root: chunk_root(raw).unwrap(),
                }],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        },
        blobs: vec![(0, z.clone())],
    };
    assert!(matches!(
        ArchiveDaStore::validate_da_push_blobs(&bad_push),
        Err(ArchiveError::PayloadTooLarge { .. })
    ));

    // Role=2 (goal statement) strictly capped at 32 KiB (`32_768`)
    let bad_role2 = DaPushSource {
        tx_header: TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: [0x11; 32],
            sender: [0x22; 32],
            sender_pubkey_opt: None,
            seq_num: 2,
            block_ref: 0,
            payload_head: TxPayloadHead::GoalCreate {
                goal_id: "g-big".into(),
                title: "Big".into(),
                foundation: "mathlib-v4.36.0".into(),
                deps_lock: BTreeMap::new(),
                initial_escrow_lemma: 1_000_000_000,
                compute_units: 1,
                priority_tip_lemma: 0,
                content_manifest: vec![ContentBlobRef {
                    role: 2,
                    cid: sha256(raw),
                    raw_bytes: 32_769,
                    chunk_root: chunk_root(raw).unwrap(),
                }],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        },
        blobs: vec![(0, z)],
    };
    assert!(matches!(
        ArchiveDaStore::validate_da_push_blobs(&bad_role2),
        Err(ArchiveError::PayloadTooLarge { .. })
    ));
}

#[test]
fn serve_want_source_propagates_corruption_and_challenge_pool_caps_and_prunes() {
    // 1. Corrupt in-memory tail -> `serve_want_source` MUST return `Err(...)`, NOT `Evicted` (`P3D-16`)!
    let mut arch = ArchiveDaStore::open_in_memory(true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
    let raw = [0x55u8; 4096];
    let item = ArchivableItem {
        tx_cid: sha256(b"corrupt-me"),
        blob_index: 0,
        content_role: 1,
        raw_bytes: raw.len() as u32,
        chunk_root: chunk_root(&raw).unwrap(),
    };
    arch.store_verified_archivable_blob(&item, &raw).unwrap();
    // Corrupt the stored tail bytes directly
    arch.mem_tail[0] ^= 0xFF;
    assert!(
        arch.serve_want_source(&item.tx_cid, 0, true).is_err(),
        "disk/integrity error MUST propagate from serve_want_source instead of returning Evicted!"
    );

    // 2. Hard cap on `challenge_pool` + non-archive expiry pruning (`P3D-13`)
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x77; 32]).unwrap();
    let nid = kp.public_key().derive_node_id();
    let ctx = [0x11; 32];
    let mut witness = ArchiveDaStore::open_in_memory(false, 0).unwrap();
    let ev = b"counterexample evidence bytes";
    let oldest_push = dummy_challenge_push(1, 0, ev);
    let oldest_cid = oldest_push.tx_header.tx_cid();
    witness
        .ingest_da_push(&oldest_push, Network::Devnet, &ctx, nid, &kp, Instant::now())
        .unwrap();
    for i in 1..=(MAX_CHALLENGE_POOL_ENTRIES as u64 + 10) {
        let p = dummy_challenge_push(10 + i, i, ev);
        witness
            .ingest_da_push(&p, Network::Devnet, &ctx, nid, &kp, Instant::now())
            .unwrap();
    }
    assert!(
        witness.challenge_pool_len() <= MAX_CHALLENGE_POOL_ENTRIES,
        "challenge_pool MUST enforce MAX_CHALLENGE_POOL_ENTRIES cap"
    );
    assert!(
        witness.read_raw_blob_any_tier(&oldest_cid, 0).unwrap().is_none(),
        "oldest block_ref challenge must be evicted first on overflow"
    );

    // Mark one challenge filed on a non-archive node, then advance past `block_ref + window`:
    // it MUST be pruned regardless of `is_archive == false`!
    let sample_cid = *witness.challenge_pool.keys().next().unwrap();
    let sample_ref = witness.challenge_pool[&sample_cid].tx_header.block_ref;
    witness
        .on_block_committed(sample_ref + 1, 10, &[sample_cid])
        .unwrap();
    witness
        .on_block_committed(sample_ref + 1000, 10, &[])
        .unwrap();
    assert_eq!(
        witness.challenge_pool_len(),
        0,
        "expired challenges MUST be pruned on non-archive nodes too!"
    );
    assert_eq!(witness.challenge_pool_bytes(), 0);
}

#[test]
fn challenge_0x02_survives_disk_reopen_and_resists_eviction_dos() {
    use crate::archive::{DaPushOutcome, MAX_RAW_BLOB_BYTES};

    let tmp = std::env::temp_dir().join(format!(
        "lemmarium_archive_r2d02_unit_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x88; 32]).unwrap();
    let nid = kp.public_key().derive_node_id();
    let ctx = [0x11; 32];

    let make_push = |sender: [u8; 32],
                     block_ref: u64,
                     seq_num: u64,
                     target: [u8; 32],
                     raw: &[u8]|
     -> DaPushSource {
        let z = encode_wire_zstd(raw).unwrap();
        let bref = ContentBlobRef {
            role: 5,
            cid: sha256(raw),
            raw_bytes: raw.len() as u32,
            chunk_root: chunk_root(raw).unwrap(),
        };
        let hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: ctx,
            sender,
            sender_pubkey_opt: None,
            seq_num,
            block_ref,
            payload_head: TxPayloadHead::ProofChallenge {
                challenge_kind: 3,
                target_tx_cid: target,
                foundation: "mathlib-v4.36.0".into(),
                max_bond_lemma: 1_000_000_000,
                max_fee_lemma: 10_000_000,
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

    let honest_sender = [0x01; 32];
    let honest_target = sha256(b"honest-target");
    let honest_raw = vec![0xABu8; 64 * 1024];
    let honest_push = make_push(honest_sender, 10, 1, honest_target, &honest_raw);
    let honest_cid = honest_push.tx_header.tx_cid();

    // (a) Push honest 0x02 to disk-backed archive -> signs 0x78 -> drop & reopen -> MUST survive!
    {
        let mut arch =
            ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
        let out = arch
            .ingest_da_push(&honest_push, Network::Devnet, &ctx, nid, &kp, Instant::now())
            .unwrap();
        assert!(matches!(out, DaPushOutcome::SignedReceipt(_)));
        assert!(
            tmp.join("archive")
                .join("challenge_staging")
                .join(format!("{}.cbor", hex::encode(honest_cid)))
                .exists(),
            "0x02 challenge MUST be durably persisted in challenge_staging/ before signing 0x78"
        );
    }

    let mut arch = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
    assert_eq!(
        arch.read_raw_blob_any_tier(&honest_cid, 0).unwrap(),
        Some(honest_raw.clone()),
        "signed 0x02 MUST survive ArchiveDaStore restart/reopen from disk!"
    );

    // Per-sender duplicate `(sender, seq_num)` and `(sender, target_tx_cid)` MUST be rejected!
    let dup_seq = make_push(honest_sender, 10, 1, sha256(b"other-target"), b"other-ev");
    assert!(matches!(
        arch.ingest_da_push(&dup_seq, Network::Devnet, &ctx, nid, &kp, Instant::now()),
        Err(ArchiveError::ChallengePoolRejected(_))
    ));
    let dup_target = make_push(honest_sender, 10, 2, honest_target, b"other-ev-2");
    assert!(matches!(
        arch.ingest_da_push(&dup_target, Network::Devnet, &ctx, nid, &kp, Instant::now()),
        Err(ArchiveError::ChallengePoolRejected(_))
    ));

    // (b) 129 attacker 0x02 pushes (256 KiB each) from ONE wallet hit the 2 MiB per-sender cap
    //     and CANNOT evict the honest signed 0x02!
    let attacker_wallet = [0xEE; 32];
    let mut big_blob = vec![0x5Au8; MAX_RAW_BLOB_BYTES];
    let mut single_wallet_accepted = 0usize;
    let mut single_wallet_rejected = 0usize;
    for i in 1..=129u64 {
        big_blob[0..8].copy_from_slice(&i.to_be_bytes());
        let p = make_push(
            attacker_wallet,
            11,
            i,
            sha256(&[b"att-1-".as_slice(), &i.to_be_bytes()].concat()),
            &big_blob,
        );
        match arch.ingest_da_push(&p, Network::Devnet, &ctx, nid, &kp, Instant::now()) {
            Ok(DaPushOutcome::SignedReceipt(_)) => single_wallet_accepted += 1,
            Err(ArchiveError::ChallengePoolFull) => single_wallet_rejected += 1,
            other => panic!("unexpected result on single-wallet flood: {other:?}"),
        }
    }
    assert_eq!(single_wallet_accepted, 8, "2 MiB / 256 KiB = 8 per-sender cap");
    assert_eq!(single_wallet_rejected, 121);
    assert_eq!(
        arch.read_raw_blob_any_tier(&honest_cid, 0).unwrap(),
        Some(honest_raw.clone()),
        "129 attacker pushes from one wallet MUST NOT evict honest signed 0x02!"
    );

    // (c) Even 129 attacker 0x02 pushes from 129 DISTINCT wallets (> 32 MiB global cap)
    //     MUST reject with ChallengePoolFull and NEVER evict the honest signed 0x02!
    let mut multi_wallet_rejected = 0usize;
    for i in 1..=129u64 {
        let mut sybil_wallet = [0u8; 32];
        sybil_wallet[0..8].copy_from_slice(&i.to_be_bytes());
        sybil_wallet[8] = 0xCC;
        big_blob[0..8].copy_from_slice(&(1000 + i).to_be_bytes());
        let p = make_push(
            sybil_wallet,
            12,
            1,
            sha256(&[b"sybil-".as_slice(), &i.to_be_bytes()].concat()),
            &big_blob,
        );
        if matches!(
            arch.ingest_da_push(&p, Network::Devnet, &ctx, nid, &kp, Instant::now()),
            Err(ArchiveError::ChallengePoolFull)
        ) {
            multi_wallet_rejected += 1;
        }
    }
    assert!(
        multi_wallet_rejected > 0,
        "32 MiB global cap MUST reject overflow instead of evicting signed 0x02!"
    );
    assert_eq!(
        arch.read_raw_blob_any_tier(&honest_cid, 0).unwrap(),
        Some(honest_raw),
        "honest signed 0x02 MUST NEVER be evicted before expiry!"
    );

    // (d) Once local_head > block_ref + window, expired 0x02 entries are GC'd from RAM & disk!
    arch.on_block_committed(50, 15, &[]).unwrap();
    assert_eq!(arch.challenge_pool_len(), 0);
    assert_eq!(arch.challenge_pool_bytes(), 0);
    assert!(
        !tmp.join("archive")
            .join("challenge_staging")
            .join(format!("{}.cbor", hex::encode(honest_cid)))
            .exists(),
        "expired 0x02 staging file MUST be deleted from disk on GC!"
    );

    drop(arch);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn gossip_converged_uncommitted_blob_expires_while_committed_and_promoted_survive() {
    let mut arch = ArchiveDaStore::open_in_memory(true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();

    let make_item = |label: &[u8], fill: u8, len: usize| -> (ArchivableItem, Vec<u8>) {
        let mut raw = vec![fill; len];
        raw[..label.len().min(len)].copy_from_slice(&label[..label.len().min(len)]);
        let item = ArchivableItem {
            tx_cid: sha256(label),
            blob_index: 0,
            content_role: 1,
            raw_bytes: raw.len() as u32,
            chunk_root: chunk_root(&raw).unwrap(),
        };
        (item, raw)
    };

    let (orphan_item, orphan_raw) = make_item(b"r3d04-uncommitted-orphan", 0xA1, 4096);
    let (committed_item, committed_raw) = make_item(b"r3d04-committed-backfill", 0xB2, 2048);
    let (later_included_item, later_included_raw) =
        make_item(b"r3d04-later-included", 0xC3, 2048);
    let (backfill_promoted_item, backfill_promoted_raw) =
        make_item(b"r3d04-backfill-promoted", 0xD4, 2048);

    // 1. Store uncommitted gossip-converged orphan with `expire_after_height = Some(25)`
    arch.store_verified_archivable_blob_with_expiry(&orphan_item, &orphan_raw, Some(25))
        .unwrap();
    // 2. Store committed backfill blob with `None` (permanent)
    arch.store_verified_archivable_blob(&committed_item, &committed_raw)
        .unwrap();
    // 3. Store uncommitted gossip-converged blob that will later be included in ArchivableList
    arch.store_verified_archivable_blob_with_expiry(
        &later_included_item,
        &later_included_raw,
        Some(25),
    )
    .unwrap();
    // 4. Store uncommitted gossip-converged blob later backfilled with `expire_after_height = None`
    arch.store_verified_archivable_blob_with_expiry(
        &backfill_promoted_item,
        &backfill_promoted_raw,
        Some(25),
    )
    .unwrap();
    let tail_before_gc = arch.tail_zst_bytes();

    // At height 25 (`local_head == expire_after_height`), nothing has expired yet!
    assert!(!arch.has_expired_tail_orphans(25));
    assert_eq!(
        arch.compact_tail_at_height(25, 0, |_, _| None).unwrap(),
        (0, 0)
    );
    assert!(arch.has_archived_blob(&orphan_item.tx_cid, 0));

    // Calling `store_verified_archivable_blob_with_expiry(..., None)` on an already-present
    // expiring row MUST clear `expire_after_height = NULL` without duplicating tail bytes!
    arch.store_verified_archivable_blob_with_expiry(
        &backfill_promoted_item,
        &backfill_promoted_raw,
        None,
    )
    .unwrap();
    assert_eq!(
        arch.tail_zst_bytes(),
        tail_before_gc,
        "promoting existing row to permanent MUST NOT append duplicate tail bytes"
    );

    // At height 26 (`local_head > 25`), `orphan_item` is unincluded and MUST be reclaimed,
    // while `later_included_item` (present in lookup_span), `committed_item` (`None`), and
    // `backfill_promoted_item` (expiry cleared to `NULL`) MUST ALL survive!
    assert!(arch.has_expired_tail_orphans(26));
    let (promoted, dropped) = arch
        .compact_tail_at_height(26, 0, |cid, bi| {
            (*cid == later_included_item.tx_cid && bi == 0).then_some((0, 1))
        })
        .unwrap();
    assert_eq!(promoted, 0);
    assert_eq!(
        dropped, 1,
        "ONLY the unincluded expired gossip-converged orphan MUST be dropped!"
    );
    assert!(
        !arch.has_archived_blob(&orphan_item.tx_cid, 0),
        "expired gossip-converged orphan MUST be deleted from archive_blobs"
    );
    assert_eq!(
        arch.read_archived_blob(&orphan_item.tx_cid, 0).unwrap(),
        None
    );
    assert!(
        arch.tail_zst_bytes() < tail_before_gc,
        "tail bytes MUST shrink after reclaiming expired gossip-converged orphan"
    );

    // All 3 permanent/committed items MUST remain intact with `expire_after_height = NULL`
    assert!(!arch.has_expired_tail_orphans(100));
    assert_eq!(
        arch.compact_tail_at_height(100, 0, |_, _| None).unwrap(),
        (0, 0),
        "committed, lookup_span-cleared, and backfill-promoted blobs MUST survive future GC"
    );
    assert_eq!(
        arch.read_archived_blob(&committed_item.tx_cid, 0).unwrap(),
        Some(committed_raw)
    );
    assert_eq!(
        arch.read_archived_blob(&later_included_item.tx_cid, 0)
            .unwrap(),
        Some(later_included_raw)
    );
    assert_eq!(
        arch.read_archived_blob(&backfill_promoted_item.tx_cid, 0)
            .unwrap(),
        Some(backfill_promoted_raw)
    );
}
