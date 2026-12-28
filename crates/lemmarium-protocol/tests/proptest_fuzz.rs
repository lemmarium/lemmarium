//! Property-based & malformed-input fuzzing suite (`dev-roadmap.md §4 M1 gate`).

use proptest::prelude::*;

use lemmarium_protocol::cbor::{CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::consensus::consume_window64;
use lemmarium_protocol::economics::{distribute_divmod, route_node_reward};
use lemmarium_protocol::fec::{s2d_rs_decode, s2d_rs_encode};
use lemmarium_protocol::merkle::{jmt_prove, jmt_root, jmt_verify_inclusion, jmt_verify_non_existence};
use lemmarium_protocol::settlement::{CompNode, cross_route_mode2, winning_layer_split};
use lemmarium_protocol::types::WireFrame;

fn arb_cbor_value(max_depth: u32) -> BoxedStrategy<CborValue> {
    let leaf = prop_oneof![
        Just(CborValue::Null),
        any::<bool>().prop_map(CborValue::Bool),
        any::<u64>().prop_map(CborValue::Uint),
        prop::collection::vec(any::<u8>(), 0..32).prop_map(CborValue::Bytes),
        "[a-zA-Z0-9_]{0,16}".prop_map(CborValue::Text),
    ];
    leaf.prop_recursive(max_depth, 32, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(CborValue::Array),
            prop::collection::btree_map("[a-z]{1,6}", inner, 0..5).prop_map(|m| {
                CborValue::Map(m.into_iter().map(|(k, v)| (CborValue::Text(k), v)).collect())
            }),
        ]
    })
    .boxed()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_cbor_canonical_roundtrip(val in arb_cbor_value(6)) {
        let encoded = encode_cbor(&val);
        let decoded = decode_strict_cbor(&encoded).expect("canonical encode must decode strictly");
        let re_encoded = encode_cbor(&decoded);
        prop_assert_eq!(encoded, re_encoded);
    }

    #[test]
    fn prop_cbor_arbitrary_bytes_bijective_or_rejected(raw in prop::collection::vec(any::<u8>(), 0..256)) {
        // Strict decoder MUST NEVER panic on arbitrary bytes, and any accepted input must re-encode identically!
        if let Ok(decoded) = decode_strict_cbor(&raw) {
            prop_assert_eq!(encode_cbor(&decoded), raw.as_slice());
        }
        let _ = WireFrame::decode(&raw);
    }

    #[test]
    fn prop_jmt_permutation_invariance_and_proofs(
        entries in prop::collection::btree_map(
            prop::collection::vec(any::<u8>(), 1..16),
            prop::collection::vec(any::<u8>(), 1..16),
            0..12
        ),
        probe_key in prop::collection::vec(any::<u8>(), 1..16),
    ) {
        let items: Vec<(&[u8], &[u8])> = entries.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let mut reversed = items.clone();
        reversed.reverse();
        let root = jmt_root(&items).unwrap();
        prop_assert_eq!(root, jmt_root(&reversed).unwrap());

        // Inclusion for every inserted key
        for &(k, v) in &items {
            let p = jmt_prove(&items, k).unwrap();
            prop_assert!(jmt_verify_inclusion(&root, k, v, &p));
            prop_assert!(!jmt_verify_non_existence(&root, k, &p));
        }
        // Non-existence if probe_key absent
        if !entries.contains_key(&probe_key) {
            let p = jmt_prove(&items, &probe_key).unwrap();
            prop_assert!(jmt_verify_non_existence(&root, &probe_key, &p));
            prop_assert!(!jmt_verify_inclusion(&root, &probe_key, b"x", &p));
        }
    }

    #[test]
    fn prop_rs_fec_random_erasure_recovery(
        extra in 1usize..=280_000usize,
        seed in any::<u8>(),
        drop_idx in 0usize..3usize,
    ) {
        // Exercise both fec_scheme=0 (<=256 KiB) and fec_scheme=1 (262,145..542,144 B -> k=2..3, r=1)
        let len = if (seed & 1) == 0 { extra } else { 262_144 + extra };
        let raw: Vec<u8> = (0..len).map(|i| seed.wrapping_add((i * 13) as u8)).collect();
        let (params, shards) = s2d_rs_encode(&raw).unwrap();
        let drop_pos = if params.r == 0 { usize::MAX } else { drop_idx % shards.len() };
        let subset: Vec<(u8, &[u8])> = shards
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != drop_pos)
            .map(|(i, s)| (i as u8, s.as_slice()))
            .collect();
        let recovered = s2d_rs_decode(raw.len(), &subset).unwrap();
        prop_assert_eq!(recovered, raw);
    }

    #[test]
    fn prop_window64_random_permutations_collapse_cleanly(
        mut seqs in prop::collection::btree_set(1u64..=64u64, 1..=64)
            .prop_map(|s| s.into_iter().collect::<Vec<_>>()),
        rot in 0usize..64usize,
    ) {
        let len = seqs.len();
        seqs.rotate_left(rot % len);
        let mut base = 0u64;
        let mut bm = 0u64;
        for &s in &seqs {
            let (nb, nbm) = consume_window64(base, bm, s).unwrap();
            prop_assert_eq!(nbm & 1, 0, "bitmap bit 0 must always normalize to 0");
            // Duplicate must fail
            prop_assert!(consume_window64(nb, nbm, s).is_err());
            base = nb;
            bm = nbm;
        }
        if len == 64 {
            prop_assert_eq!((base, bm), (64, 0));
        }
    }

    #[test]
    fn prop_economics_and_settlement_1lemma_conservation(
        pool in 0u64..=10_000_000_000_000u64,
        cur_bond in 0u64..=50_000_000_000u64,
        cap in 0u64..=100_000_000_000u64,
        ratio in 0u16..=10_000u16,
        n_recip in 1usize..=32usize,
        w1 in 0u16..=10_000u16,
        w2 in 0u16..=10_000u16,
    ) {
        // divmod conservation
        let parts = distribute_divmod(pool, n_recip);
        prop_assert_eq!(parts.iter().sum::<u64>(), pool);

        // B-group reward routing conservation
        let (tb, tq) = route_node_reward(cur_bond, pool, cap, ratio);
        prop_assert_eq!(tb + tq, pool);
        prop_assert!(cur_bond.saturating_add(tb) <= cap.max(cur_bond));

        // Winning layer conservation when weights sum to 10_000
        let w_rest = 10_000 - w1;
        let ws = winning_layer_split(pool, &[0, w1, w_rest]);
        prop_assert_eq!(ws[0], 0);
        prop_assert_eq!(ws.iter().sum::<u64>(), pool);

        // Mode-2 recursive cross-route conservation
        let (_, payouts, rem) = cross_route_mode2(
            pool,
            &[
                CompNode { id: "A".into(), weight_bps: w1, matched_whole: true, route_id: [1u8; 32], children: vec![] },
                CompNode { id: "B".into(), weight_bps: w2, matched_whole: true, route_id: [2u8; 32], children: vec![] },
            ],
        );
        prop_assert_eq!(payouts.values().sum::<u64>() + rem, pool);
    }
}
