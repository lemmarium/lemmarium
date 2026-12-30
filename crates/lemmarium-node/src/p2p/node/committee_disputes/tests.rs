use std::collections::BTreeMap;

use lemmarium_crypto::Hash32;
use lemmarium_protocol::state_leaves::StubLeaf;
use lemmarium_protocol::types::TAG_TX_PROOF_SUBMIT;

use super::MAX_TRANSITIVE_DEPS;
use super::tx_inputs::{DepStubSource, collect_transitive_dep_stubs};

#[derive(Default)]
struct MockDepStore {
    leaves: BTreeMap<Hash32, StubLeaf>,
    mod_names: BTreeMap<Hash32, String>,
    stub_leans: BTreeMap<Hash32, String>,
    axioms: BTreeMap<Hash32, Vec<String>>,
    patch_deps: BTreeMap<Hash32, Vec<Hash32>>,
}

impl DepStubSource for MockDepStore {
    fn get_stub_leaf(&self, cid: &Hash32) -> Option<StubLeaf> {
        self.leaves.get(cid).cloned()
    }

    fn resolve_module_name(&self, root_cid: &Hash32) -> Option<String> {
        self.mod_names.get(root_cid).cloned()
    }

    fn load_stub_lean(&self, cid: &Hash32) -> Option<String> {
        self.stub_leans.get(cid).cloned()
    }

    fn load_stub_axioms(&self, cid: &Hash32) -> Option<Vec<String>> {
        self.axioms.get(cid).cloned()
    }

    fn load_patch_used_dep_cids(&self, patch_cid: &Hash32) -> Vec<Hash32> {
        self.patch_deps.get(patch_cid).cloned().unwrap_or_default()
    }
}

fn make_stub_leaf(
    status: u8,
    used_deps: Vec<Hash32>,
    active_patch: Option<Hash32>,
) -> StubLeaf {
    StubLeaf {
        tx_kind: TAG_TX_PROOF_SUBMIT,
        status,
        foundation: "mathlib-v4.36.0".to_string(),
        stub_cid_opt: Some([0x22; 32]),
        exported_decls_hash: [0x33; 32],
        used_dep_cids_sorted: used_deps,
        taint_reasons_sorted: if status == StubLeaf::STATUS_TAINTED {
            vec![[0xEE; 32]]
        } else {
            Vec::new()
        },
        active_patch_cid_opt: active_patch,
        orig_revoked: false,
        sender: [0x44; 32],
        cu_declared: 1,
        signers_sorted: vec![[0x55; 32]],
    }
}

#[test]
fn r3d03_collect_transitive_dep_stubs_walks_goal_deps_patches_and_tainted_fallback() {
    let cid_a = [0x0A; 32];
    let cid_a_patch = [0x1A; 32];
    let cid_b = [0x0B; 32];
    let cid_c = [0x0C; 32];

    let mut store = MockDepStore::default();
    // Root A (healed via patch A_patch) depends on B; patch A_patch also depends on C (tainted!)
    store.leaves.insert(
        cid_a,
        make_stub_leaf(StubLeaf::STATUS_HEALED, vec![cid_b], Some(cid_a_patch)),
    );
    store.leaves.insert(
        cid_b,
        make_stub_leaf(StubLeaf::STATUS_CONFIRMED, vec![cid_a], None), // cycle back to A
    );
    store.leaves.insert(
        cid_c,
        make_stub_leaf(StubLeaf::STATUS_TAINTED, Vec::new(), None),
    );

    store.mod_names.insert(cid_a, "MathDep.A".into());
    store.mod_names.insert(cid_b, "MathDep.B".into());
    store.mod_names.insert(cid_c, "MathDep.C".into());

    store.stub_leans.insert(cid_a, "def rootA : Prop := True".into());
    store
        .stub_leans
        .insert(cid_a_patch, "def patchedA : Prop := True".into());
    store.stub_leans.insert(cid_b, "def rootB : Prop := True".into());
    store.stub_leans.insert(cid_c, "def taintedC : Prop := True".into());

    store.axioms.insert(cid_a_patch, vec!["propext".into()]);
    store.axioms.insert(cid_b, vec![]);
    store.axioms.insert(cid_c, vec!["Classical.choice".into()]);

    store.patch_deps.insert(cid_a_patch, vec![cid_c]);

    let mut goal_deps_lock = BTreeMap::new();
    goal_deps_lock.insert("MathDep.A".to_string(), cid_a);

    // Goal dependency resolution (`require_healthy = false`, `allow_root_fallback = true`):
    // walks A (patched to A_patch) -> B (cycle safe) + C (from patch_deps, tainted allowed!)
    let collected = collect_transitive_dep_stubs(&store, &goal_deps_lock, false, true)
        .expect("goal transitive closure must succeed even with tainted dep & cycle");
    assert_eq!(collected.len(), 3);
    assert_eq!(collected[0].module_name, "MathDep.A");
    assert_eq!(collected[0].tx_cid, cid_a);
    assert_eq!(collected[0].active_cid, cid_a_patch);
    assert_eq!(collected[0].stub_lean_utf8, "def patchedA : Prop := True");
    assert_eq!(collected[1].module_name, "MathDep.B");
    assert_eq!(collected[2].module_name, "MathDep.C");

    // `require_healthy = true` (0x03 PROOF_PATCH) MUST reject transitive tainted dep C!
    let err = collect_transitive_dep_stubs(&store, &goal_deps_lock, true, false)
        .expect_err("require_healthy must reject tainted transitive dep");
    assert!(err.contains("tainted or revoked"), "unexpected err: {err}");

    // If patch stub is missing locally, goal mode falls back to root A stub, while strict mode fails
    store.stub_leans.remove(&cid_a_patch);
    let fallback = collect_transitive_dep_stubs(&store, &goal_deps_lock, false, true)
        .expect("goal fallback must use root_cid Stub.lean when active_patch stub missing");
    assert_eq!(fallback[0].active_cid, cid_a);
    assert_eq!(fallback[0].stub_lean_utf8, "def rootA : Prop := True");

    let strict_err = collect_transitive_dep_stubs(&store, &goal_deps_lock, false, false)
        .expect_err("strict deps_lock must fail DepsUnavailable when active patch stub missing");
    assert!(strict_err.starts_with("DepsUnavailable:"));
}

#[test]
fn r3d03_collect_transitive_dep_stubs_enforces_max_transitive_deps_cap() {
    let mut store = MockDepStore::default();
    let count = MAX_TRANSITIVE_DEPS + 2;
    for i in 0..count {
        let mut cid = [0u8; 32];
        cid[0..4].copy_from_slice(&(i as u32).to_be_bytes());
        let mut next = Vec::new();
        if i + 1 < count {
            let mut ncid = [0u8; 32];
            ncid[0..4].copy_from_slice(&((i + 1) as u32).to_be_bytes());
            next.push(ncid);
        }
        store
            .leaves
            .insert(cid, make_stub_leaf(StubLeaf::STATUS_CONFIRMED, next, None));
        store.mod_names.insert(cid, format!("Chain.M{i}"));
        store.stub_leans.insert(cid, "def x : Prop := True".into());
        store.axioms.insert(cid, Vec::new());
    }
    let mut seed = BTreeMap::new();
    seed.insert("Chain.M0".to_string(), [0u8; 32]);
    let err = collect_transitive_dep_stubs(&store, &seed, false, true)
        .expect_err("chain exceeding MAX_TRANSITIVE_DEPS must fail closed");
    assert!(err.contains("exceeds cap"), "unexpected err: {err}");
}

#[test]
fn audit_42_rotating_dir_sync_peer_selection_covers_bridge_peer_and_respects_cooldown() {
    use std::collections::BTreeSet;
    use std::time::Instant;

    use iroh::{EndpointId, SecretKey};
    use lemmarium_crypto::NodeId;

    use crate::p2p::peer_score::PeerScoreTable;

    use super::peer_dir_sync::select_rotated_dir_sync_peers;

    // Build 10 connected peers in deterministic NodeId order, with peer 9 as the highest-ID
    // cross-region bridge peer (permanently starved by fixed prefix `take(3)`!).
    let mut connected: Vec<(NodeId, EndpointId)> = Vec::new();
    for i in 0u8..10 {
        let mut nid = [0u8; 32];
        nid[0] = i;
        let ep = SecretKey::from_bytes(&[i.wrapping_add(1); 32]).public();
        connected.push((nid, ep));
    }
    // Shuffle input order to verify deterministic sorting regardless of HashMap iteration order
    connected.reverse();
    let bridge_nid = {
        let mut nid = [0u8; 32];
        nid[0] = 9;
        nid
    };

    let mut scores = PeerScoreTable::new();
    let protected = BTreeSet::new();
    let now = Instant::now();
    let mut cursor = 0usize;

    // 1. All 10 peers healthy, max_peers = 3 -> bridge peer MUST be covered within 4 rounds!
    let mut seen = BTreeSet::new();
    for _ in 0..4 {
        let chosen = select_rotated_dir_sync_peers(
            &connected,
            &scores,
            &protected,
            &mut cursor,
            3,
            now,
        );
        assert_eq!(chosen.len(), 3);
        for (nid, _) in chosen {
            seen.insert(nid);
        }
    }
    assert_eq!(cursor, 12);
    assert_eq!(seen.len(), 10, "all 10 peers must be covered within 4 rounds");
    assert!(seen.contains(&bridge_nid), "cross-region bridge peer must be covered");

    // 2. Cooled-down non-witness peer is skipped, while cooled-down active protected witness
    //    is STILL selected!
    let mut cooled_non_witness = [0u8; 32];
    cooled_non_witness[0] = 2;
    let mut cooled_witness = [0u8; 32];
    cooled_witness[0] = 5;
    for k in 0..3u64 {
        let ts = now + std::time::Duration::from_secs(k * 3);
        scores.record_timeout(cooled_non_witness, true, ts);
        scores.record_timeout(cooled_witness, true, ts);
    }
    let now_after = now + std::time::Duration::from_secs(6);
    assert!(scores.is_dial_cooled_down(&cooled_non_witness, now_after));
    assert!(scores.is_dial_cooled_down(&cooled_witness, now_after));

    let mut protected_set = BTreeSet::new();
    protected_set.insert(cooled_witness);
    let mut cursor2 = 0usize;
    let mut seen_filtered = BTreeSet::new();
    for _ in 0..4 {
        let chosen = select_rotated_dir_sync_peers(
            &connected,
            &scores,
            &protected_set,
            &mut cursor2,
            3,
            now_after,
        );
        for (nid, _) in chosen {
            seen_filtered.insert(nid);
        }
    }
    assert!(
        !seen_filtered.contains(&cooled_non_witness),
        "cooled-down non-witness must be skipped during cooldown"
    );
    assert!(
        seen_filtered.contains(&cooled_witness),
        "cooled-down active protected witness must still be dialed"
    );
    assert!(
        seen_filtered.contains(&bridge_nid),
        "healthy bridge peer must still be covered"
    );
    assert_eq!(seen_filtered.len(), 9);
}

#[test]
fn audit_14_merge_static_and_dynamic_addr_preserves_static_and_caps_at_max_direct_addrs() {
    use std::collections::BTreeSet;
    use std::net::SocketAddr;

    use iroh::SecretKey;

    use crate::p2p::peer_dir::MAX_DIRECT_ADDRS;

    use super::peer_dir_sync::merge_static_and_dynamic_addr;

    let ep = SecretKey::from_bytes(&[0x44; 32]).public();
    let static_sa: SocketAddr = "10.0.0.1:9000".parse().unwrap();
    let mut static_set = BTreeSet::new();
    static_set.insert(static_sa);

    let dynamic: Vec<SocketAddr> = (0..12u16)
        .map(|i| format!("127.0.0.1:{}", 31_000 + i).parse().unwrap())
        .collect();
    let merged = merge_static_and_dynamic_addr(ep, dynamic, Some(&static_set));
    let ips: Vec<SocketAddr> = merged.ip_addrs().copied().collect();
    assert_eq!(ips.len(), MAX_DIRECT_ADDRS);
    assert!(
        ips.contains(&static_sa),
        "static bootstrap address must always be preserved"
    );
}

#[test]
fn spec01_dynamic_committee_attempt_timeout_matches_mainnet_and_short_devnet() {
    use lemmarium_protocol::params::ProtocolParams;

    use super::committee::calc_committee_attempt_timeout_sec;

    // Mainnet V1: `block_duration_sec = 60`, `tx_inclusion_window_blocks = 15`, `window = 900s`
    let mainnet = ProtocolParams::mainnet_v1();
    assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 1), 45);
    assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 30), 45);
    assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 31), 47);
    assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 60), 90);
    assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 200), 300);
    assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 60, 300), 300);

    // Short-block Devnet: `block_interval = 4s`, `tx_inclusion_window_blocks = 15` (`window = 60s`, `third = 20s`)
    assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 4, 1), 15);
    assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 4, 10), 15);
    assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 4, 20), 20);
    assert_eq!(calc_committee_attempt_timeout_sec(&mainnet, 4, 300), 20);

    // Long-window heavy Devnet: `block_interval = 5s`, `tx_inclusion_window_blocks = 120` (`window = 600s`, `third = 200s`)
    let mut heavy_dev = ProtocolParams::devnet_v1();
    heavy_dev.tx_inclusion_window_blocks = 120;
    assert_eq!(calc_committee_attempt_timeout_sec(&heavy_dev, 5, 1), 15);
    assert_eq!(calc_committee_attempt_timeout_sec(&heavy_dev, 5, 50), 75);
    assert_eq!(calc_committee_attempt_timeout_sec(&heavy_dev, 5, 100), 150);
    assert_eq!(calc_committee_attempt_timeout_sec(&heavy_dev, 5, 300), 200);

    // Ultra-short Devnet floor clamps cleanly at >= 3s
    let mut tiny = ProtocolParams::devnet_v1();
    tiny.tx_inclusion_window_blocks = 2;
    assert_eq!(calc_committee_attempt_timeout_sec(&tiny, 1, 1), 3);
}
