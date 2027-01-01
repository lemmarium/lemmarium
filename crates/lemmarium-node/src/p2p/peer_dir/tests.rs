use std::collections::BTreeSet;
use std::net::SocketAddr;

use iroh::{EndpointAddr, EndpointId, TransportAddr};
use lemmarium_crypto::{AuthKeypair, NodeId, SIG_ALG_ED25519, sha256};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::Network;

use super::*;

fn make_record(seed_u32: u32, seq: u64) -> SignedEndpointRecord {
    let seed = sha256(&seed_u32.to_be_bytes());
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed).unwrap();
    let node_id = kp.public_key().derive_node_id();
    let ep_secret = iroh::SecretKey::from_bytes(&seed);
    let ep_addr = EndpointAddr::from_parts(ep_secret.public(), Vec::new());
    let rec = SignedEndpointRecord::build_signed(
        Network::Devnet,
        &[0x42; 32],
        &kp,
        &ep_addr,
        seq,
        true,
    );
    assert_eq!(rec.node_id, node_id);
    rec
}

#[test]
fn peer_dir_evicts_non_roster_for_roster_and_enforces_monotonic_seq() {
    let mut dir = PeerDirectory::new();
    let mut roster = BTreeSet::new();

    // Fill directory to MAX_PEER_DIR_ENTRIES with unbonded non-roster records
    for i in 0..(MAX_PEER_DIR_ENTRIES as u32) {
        let mut rec = make_record(i, 10);
        let (ins, evicted) = dir.insert_verified_with_roster(rec.clone(), &roster);
        assert!(ins);
        assert!(evicted.is_empty());
        // Equal or lower seq rejected
        assert!(!dir.insert_verified_with_roster(rec.clone(), &roster).0);
        rec.seq = 9;
        assert!(!dir.insert_verified_with_roster(rec, &roster).0);
    }
    assert_eq!(dir.len(), MAX_PEER_DIR_ENTRIES);

    // Additional non-roster record is rejected when full
    let sybil = make_record(999_999, 10);
    let (ins_sybil, ev_sybil) = dir.insert_verified_with_roster(sybil, &roster);
    assert!(!ins_sybil);
    assert!(ev_sybil.is_empty());

    // On-chain roster record MUST evict a non-roster victim and report its stale EndpointId (`R2A-07`)!
    let bonded = make_record(1_000_000, 10);
    roster.insert(bonded.node_id);
    let (ins_bonded, ev_bonded) = dir.insert_verified_with_roster(bonded.clone(), &roster);
    assert!(ins_bonded);
    assert_eq!(ev_bonded.len(), 1);
    assert_eq!(dir.len(), MAX_PEER_DIR_ENTRIES);
    assert!(dir.get(&bonded.node_id).is_some());

    // Higher seq with SAME EndpointId updates in-place with NO stale EndpointId reported
    let bonded_v2 = make_record(1_000_000, 11);
    let (ins_v2, ev_v2) = dir.insert_verified_with_roster(bonded_v2, &roster);
    assert!(ins_v2);
    assert!(ev_v2.is_empty());
    assert_eq!(dir.get(&bonded.node_id).unwrap().seq, 11);

    // Higher seq with ROTATED EndpointId reports the superseded old EndpointId (`R2A-07`)!
    let old_ep = EndpointId::from_bytes(&bonded.iroh_endpoint_id).unwrap();
    let seed_auth = sha256(&1_000_000u32.to_be_bytes());
    let kp_auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed_auth).unwrap();
    let new_ep_secret = iroh::SecretKey::from_bytes(&sha256(b"rotated-ep"));
    let new_ep_addr = EndpointAddr::from_parts(new_ep_secret.public(), Vec::new());
    let bonded_rotated = SignedEndpointRecord::build_signed(
        Network::Devnet,
        &[0x42; 32],
        &kp_auth,
        &new_ep_addr,
        12,
        true,
    );
    let (ins_rot, ev_rot) = dir.insert_verified_with_roster(bonded_rotated, &roster);
    assert!(ins_rot);
    assert_eq!(ev_rot, vec![old_ep]);
    assert!(dir.contains_roster_endpoint(&new_ep_secret.public(), &roster));
    assert!(!dir.contains_roster_endpoint(&old_ep, &roster));
}

#[test]
fn peer_dir_encode_batch_prioritizes_on_chain_roster_first() {
    let mut dir = PeerDirectory::new();
    let mut roster = BTreeSet::new();
    let r1 = make_record(1, 5);
    let r2 = make_record(2, 5);
    let u1 = make_record(3, 5);
    let u2 = make_record(4, 5);
    roster.insert(r1.node_id);
    roster.insert(r2.node_id);

    for rec in [&u1, &u2, &r1, &r2] {
        assert!(dir.insert_verified_with_roster(rec.clone(), &roster).0);
    }

    // Tight budget that fits exactly 2 records
    let two_rec_budget = 8 + r1.encode_canonical().len() + r2.encode_canonical().len();
    let mut r_cur = 0usize;
    let mut o_cur = 0usize;
    let raw = dir.encode_batch_rotated(&roster, &[], &mut r_cur, &mut o_cur, two_rec_budget);
    let decoded = PeerDirectory::decode_batch(&raw).unwrap();
    assert_eq!(decoded.len(), 2);
    let ids: BTreeSet<NodeId> = decoded.into_iter().map(|r| r.node_id).collect();
    assert!(ids.contains(&r1.node_id));
    assert!(ids.contains(&r2.node_id));
}

fn make_mldsa44_record(seed_u32: u32, seq: u64, port: u16) -> SignedEndpointRecord {
    use lemmarium_crypto::SIG_ALG_ML_DSA_44;
    let seed = sha256(&seed_u32.to_be_bytes());
    let kp = AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &seed).unwrap();
    let ep_secret = iroh::SecretKey::from_bytes(&seed);
    let sa: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let ep_addr = EndpointAddr::from_parts(ep_secret.public(), [TransportAddr::Ip(sa)]);
    SignedEndpointRecord::build_signed(Network::Devnet, &[0x42; 32], &kp, &ep_addr, seq, true)
}

#[test]
fn peer_dir_encode_batch_rotated_covers_160_mldsa44_roster_records_within_3_rounds() {
    let mut dir = PeerDirectory::new();
    let mut roster = BTreeSet::new();
    let mut all_ids = Vec::with_capacity(160);

    for i in 0u32..160 {
        let rec = make_mldsa44_record(50_000 + i, 1, 20_000 + (i as u16));
        // Sanity check ML-DSA-44 record size matches audit #11 (~3.8 KiB)
        let encoded_len = rec.encode_canonical().len();
        assert!(
            (3_700..=4_100).contains(&encoded_len),
            "unexpected ML-DSA-44 record size: {encoded_len}"
        );
        roster.insert(rec.node_id);
        all_ids.push(rec.node_id);
        assert!(dir.insert_verified_with_roster(rec, &roster).0);
    }

    // #11: `encode_batch_rotated` with self + 5 active witnesses in `priority_ids`
    // (plus a duplicate priority ID to test deduping) covers 160/160 unique roster IDs in 3 rounds!
    let priority_ids = vec![
        all_ids[0],
        all_ids[1],
        all_ids[2],
        all_ids[3],
        all_ids[4],
        all_ids[5],
        all_ids[0], // duplicate must be ignored
    ];
    let mut roster_cursor = 0usize;
    let mut other_cursor = 0usize;
    let mut rotated_seen = BTreeSet::new();

    for round in 0..3 {
        let raw = dir.encode_batch_rotated(
            &roster,
            &priority_ids,
            &mut roster_cursor,
            &mut other_cursor,
            MAX_PEER_DIR_FRAME_BYTES,
        );
        assert!(
            raw.len() <= MAX_PEER_DIR_FRAME_BYTES,
            "round {round} exceeded 256 KiB limit: {}",
            raw.len()
        );
        let decoded = PeerDirectory::decode_batch(&raw).unwrap();
        // First 6 entries MUST be the deduped priority_ids in exact caller order
        let prefix: Vec<NodeId> = decoded.iter().take(6).map(|r| r.node_id).collect();
        assert_eq!(prefix, all_ids[..6]);
        // No duplicate NodeIds inside a single batch
        let batch_unique: BTreeSet<NodeId> = decoded.iter().map(|r| r.node_id).collect();
        assert_eq!(batch_unique.len(), decoded.len());
        rotated_seen.extend(batch_unique);
    }

    assert_eq!(
        rotated_seen.len(),
        160,
        "encode_batch_rotated must cover 160/160 roster IDs within 3 rounds"
    );
    assert_eq!(rotated_seen, roster);
}

#[test]
fn peer_dir_rotated_other_cursor_and_roster_projection_helpers_13_and_14() {
    use iroh::address_lookup::memory::MemoryLookup;

    let mut dir = PeerDirectory::new();
    let mut roster = BTreeSet::new();

    let r1 = make_record(101, 1);
    let u1 = make_record(102, 1);
    let u2 = make_record(103, 1);
    let u3 = make_record(104, 1);
    roster.insert(r1.node_id);

    for rec in [&r1, &u1, &u2, &u3] {
        assert!(dir.insert_verified_with_roster(rec.clone(), &roster).0);
    }

    // Tight budget fitting 1 roster + 1 non-roster record: `other_cursor` rotates across all 3 non-roster peers
    let rec_len = r1.encode_canonical().len();
    let budget = 8 + rec_len * 2;
    let mut r_cur = 0usize;
    let mut o_cur = 0usize;
    let mut seen_non_roster = BTreeSet::new();
    for _ in 0..3 {
        let raw = dir.encode_batch_rotated(&roster, &[], &mut r_cur, &mut o_cur, budget);
        for rec in PeerDirectory::decode_batch(&raw).unwrap() {
            if !roster.contains(&rec.node_id) {
                seen_non_roster.insert(rec.node_id);
            }
        }
    }
    assert_eq!(seen_non_roster.len(), 3);

    // #13: Previously-learned unbonded node `u1` joins on-chain `roster` without a new `seq`
    assert_eq!(dir.roster_records(&roster).len(), 1);
    assert_eq!(dir.non_roster_endpoints(&roster).len(), 3);
    roster.insert(u1.node_id);
    let roster_recs = dir.roster_records(&roster);
    assert_eq!(roster_recs.len(), 2);
    assert!(roster_recs.iter().any(|r| r.node_id == u1.node_id));
    assert_eq!(dir.non_roster_endpoints(&roster).len(), 2);

    // #14: Same EndpointId rotates IP/port 32 times -> authoritative `endpoint_addr_for_roster`
    // + `MemoryLookup::set_endpoint_info` retains ONLY the latest 1 address (not 32 stale ports)
    let seed_auth = sha256(&777u32.to_be_bytes());
    let kp_auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed_auth).unwrap();
    let ep_secret = iroh::SecretKey::from_bytes(&sha256(b"fixed-ep-777"));
    let ep_id = ep_secret.public();
    let mut rotating_roster = BTreeSet::new();
    rotating_roster.insert(kp_auth.public_key().derive_node_id());

    let lookup = MemoryLookup::new();
    for step in 1u16..=32 {
        let sa: SocketAddr = format!("127.0.0.1:{}", 30_000 + step).parse().unwrap();
        let ep_addr = EndpointAddr::from_parts(ep_id, [TransportAddr::Ip(sa)]);
        let rec = SignedEndpointRecord::build_signed(
            Network::Devnet,
            &[0x42; 32],
            &kp_auth,
            &ep_addr,
            u64::from(step),
            true,
        );
        assert!(dir.insert_verified_with_roster(rec, &rotating_roster).0);
        let auth_addr = dir
            .endpoint_addr_for_roster(&ep_id, &rotating_roster)
            .expect("authoritative addr must exist");
        lookup.set_endpoint_info(auth_addr);
    }

    let final_addr = dir
        .endpoint_addr_for_roster(&ep_id, &rotating_roster)
        .unwrap();
    let final_ips: Vec<SocketAddr> = final_addr.ip_addrs().copied().collect();
    assert_eq!(
        final_ips,
        vec!["127.0.0.1:30032".parse::<SocketAddr>().unwrap()]
    );
    let lookup_info = lookup.get_endpoint_info(ep_id).expect("stored in lookup");
    let lookup_ips: Vec<SocketAddr> = lookup_info.ip_addrs().copied().collect();
    assert_eq!(lookup_ips, final_ips);
}

#[test]
fn prioritize_direct_ip_addrs_preserves_public_ips_over_docker_and_rfc1918() {
    let mut raw_addrs: Vec<SocketAddr> = vec![
        "169.254.1.2:9000".parse().unwrap(),
        "127.0.0.1:9000".parse().unwrap(),
        "[fe80::1]:9000".parse().unwrap(),
        "10.0.0.1:9000".parse().unwrap(),
        "192.168.1.10:9000".parse().unwrap(),
        "172.17.0.1:9000".parse().unwrap(),
        "172.18.0.1:9000".parse().unwrap(),
        "172.19.0.1:9000".parse().unwrap(),
        "172.20.0.1:9000".parse().unwrap(),
        "172.21.0.1:9000".parse().unwrap(),
        "172.22.0.1:9000".parse().unwrap(),
        // Globally routable IPv4 & IPv6 placed LAST in input:
        "8.8.4.4:9000".parse().unwrap(),
        "[2606:4700::1]:9000".parse().unwrap(),
    ];
    let prioritized = prioritize_direct_ip_addrs(raw_addrs.iter().copied());
    assert_eq!(prioritized.len(), MAX_DIRECT_ADDRS);
    assert!(
        prioritized.contains(&"8.8.4.4:9000".to_string()),
        "public IPv4 MUST survive MAX_DIRECT_ADDRS truncation: {prioritized:?}"
    );
    assert!(
        prioritized.contains(&"[2606:4700::1]:9000".to_string()),
        "public IPv6 MUST survive MAX_DIRECT_ADDRS truncation: {prioritized:?}"
    );
    assert!(
        !prioritized.contains(&"169.254.1.2:9000".to_string()),
        "link-local must be evicted before public/private addrs: {prioritized:?}"
    );

    // Local/LAN-only nodes still retain loopback & RFC1918 addresses cleanly!
    raw_addrs.retain(|a| a.ip().is_loopback() || a.to_string().starts_with("10."));
    let local_only = prioritize_direct_ip_addrs(raw_addrs);
    assert_eq!(
        local_only,
        vec!["10.0.0.1:9000".to_string(), "127.0.0.1:9000".to_string()]
    );
}

#[test]
fn signed_endpoint_record_carries_signed_semver_and_aggregates_roster_versions() {
    assert!(is_valid_software_version("1.0.0-rc.17"));
    assert!(is_valid_software_version("1.0.0+build.42"));
    assert!(!is_valid_software_version(""));
    assert!(!is_valid_software_version("1.0.0\"\nfake_metric 99"));
    assert!(!is_valid_software_version(&"a".repeat(MAX_SOFTWARE_VERSION_LEN + 1)));

    let gh = [0x55; 32];
    let mut dir = PeerDirectory::new();
    let mut roster = BTreeSet::new();

    // 2 bonded nodes on 1.0.0-rc.17, 1 bonded node on 1.0.0-rc.18, 1 unbonded node on 9.9.9-spam
    let specs = [
        (1u8, "1.0.0-rc.17", true),
        (2u8, "1.0.0-rc.17", true),
        (3u8, "1.0.0-rc.18", true),
        (4u8, "9.9.9-spam", false),
    ];
    for (tag, ver, in_roster) in specs {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[tag; 32]).unwrap();
        let ep = iroh::SecretKey::from_bytes(&[tag + 10; 32]).public();
        let addr = EndpointAddr::from_parts(ep, [TransportAddr::Ip("127.0.0.1:31415".parse().unwrap())]);
        let mut rec = SignedEndpointRecord::build_signed_with_version(
            Network::Devnet,
            &gh,
            &kp,
            &addr,
            1,
            true,
            ver,
        );
        assert_eq!(rec.software_version, ver);
        // Round-trip CBOR & verify signature
        let encoded = rec.encode_canonical();
        let decoded = SignedEndpointRecord::decode_canonical(&encoded).unwrap();
        assert_eq!(decoded, rec);
        decoded
            .verify(Network::Devnet, &gh, &[SIG_ALG_ED25519], |_| None)
            .expect("valid signed record must verify");

        // Tampering with software_version MUST break signature verification!
        rec.software_version = "9.9.9-tampered".into();
        assert!(
            rec.verify(Network::Devnet, &gh, &[SIG_ALG_ED25519], |_| None)
                .is_err()
        );

        if in_roster {
            roster.insert(decoded.node_id);
        }
        dir.insert_verified_with_roster(decoded, &roster);
    }

    let dist = dir.roster_version_distribution(&roster);
    assert_eq!(dist.get("1.0.0-rc.17"), Some(&2));
    assert_eq!(dist.get("1.0.0-rc.18"), Some(&1));
    assert!(
        !dist.contains_key("9.9.9-spam"),
        "unbonded Sybil nodes MUST NOT pollute bonded roster version telemetry: {dist:?}"
    );

    // Every inserted verified peer records a local `last_seen_unix_ms`, and `touch_last_seen`
    // monotonically advances only existing entries (never creating unbounded keys).
    let first_nid = *roster.iter().next().unwrap();
    let seen0 = dir.last_seen_unix_ms(&first_nid).expect("recorded last_seen");
    assert!(seen0 > 0);
    dir.touch_last_seen(&first_nid, seen0 + 5000);
    assert_eq!(dir.last_seen_unix_ms(&first_nid), Some(seen0 + 5000));
    let ghost = [0xEE; 32];
    dir.touch_last_seen(&ghost, seen0 + 9999);
    assert_eq!(dir.last_seen_unix_ms(&ghost), None);
}

#[test]
fn c2_peer_dir_decode_batch_rejects_null_array_heap_amplification() {
    use lemmarium_protocol::cbor::CborError;

    // 256 KiB canonical CBOR array of `0xf6` nulls within MAX_PEER_DIR_FRAME_BYTES
    let count: usize = MAX_PEER_DIR_FRAME_BYTES - 5;
    let mut payload = Vec::with_capacity(5 + count);
    payload.push(0x9a);
    payload.extend_from_slice(&(count as u32).to_be_bytes());
    payload.resize(5 + count, 0xf6);

    let err = PeerDirectory::decode_batch(&payload)
        .expect_err("256 KiB CBOR null array MUST be rejected by bounded item limit");
    assert!(
        matches!(err, CborError::ItemBudgetExceeded(_)),
        "expected ItemBudgetExceeded, got {err:?}"
    );
}
