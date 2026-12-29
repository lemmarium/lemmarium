//! Zero-ZK Lightweight Per-Node `32 MiB` Sector DRG + Sloth-256 PoRep (`SPEC-01 §3.4 v1.0.0-rc17`).
//!
//! Pure `#![no_std] + alloc`, `#![forbid(unsafe_code)]`, `wasm32-unknown-unknown` compatible.
//!
//! Cryptographic design:
//! - Total bijective 256-bit Sloth permutation over the largest 256-bit Crandall prime
//!   `p = 2^256 - 189 ≡ 3 (mod 4)` (`(p + 1) / 4 = 2^254 - 47`), ~350× asymmetric encode vs decode!
//! - 32-byte (`256-bit`) DRG nodes (`1:1` node-to-hash ratio: zero hash-compression bypass!).
//! - 4-parent log-uniform Depth-Robust Graph (`p0 = k - 1`, `p1..p3` log-uniform in `0..k`) defeating
//!   both empty-disk proxy freeloaders AND checkpointing/pebbling attacks.
//! - Flat binary Merkle trees (`0x01 || left || right`, odd-leaf promotion) for per-sector roots
//!   and per-node `replica_super_root` (`0x07 || node_id` in Tree 1 `Roster`).

use alloc::vec::Vec;

use lemmarium_crypto::{Hash32, NodeId, sha256};

use crate::merkle::empty_tree_root;
use crate::types::archive_audit_draw_hash;

/// Number of `32 B` DRG nodes inside each `4 KiB` (`4,096 B`) `chunk_root` slot.
pub const SEAL_NODES_PER_CHUNK: u32 = 128;

/// Hard maximum sealed sector count (`2^24 = 16,777,216` sectors = `512 TiB`, matching `sector_super_proof <= 24`).
pub const MAX_SEALED_SECTORS: u64 = 1u64 << 24;

/// Largest 256-bit prime `p = 2^256 - 189 ≡ 3 (mod 4)` in little-endian 64-bit limbs.
const SLOTH_P: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FF43,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// Crandall folding constant `c = 2^256 - p = 189`.
const CRANDALL_C: u128 = 189;

#[inline]
fn from_be_bytes(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(b[24..32].try_into().unwrap()),
        u64::from_be_bytes(b[16..24].try_into().unwrap()),
        u64::from_be_bytes(b[8..16].try_into().unwrap()),
        u64::from_be_bytes(b[0..8].try_into().unwrap()),
    ]
}

#[inline]
fn to_be_bytes(x: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&x[3].to_be_bytes());
    out[8..16].copy_from_slice(&x[2].to_be_bytes());
    out[16..24].copy_from_slice(&x[1].to_be_bytes());
    out[24..32].copy_from_slice(&x[0].to_be_bytes());
    out
}

#[inline]
fn ge_p(x: &[u64; 4]) -> bool {
    if x[3] != SLOTH_P[3] {
        return x[3] > SLOTH_P[3];
    }
    if x[2] != SLOTH_P[2] {
        return x[2] > SLOTH_P[2];
    }
    if x[1] != SLOTH_P[1] {
        return x[1] > SLOTH_P[1];
    }
    x[0] >= SLOTH_P[0]
}

#[inline]
fn sub_p(x: [u64; 4]) -> [u64; 4] {
    let (d0, b0) = x[0].overflowing_sub(SLOTH_P[0]);
    let (d1, b1a) = x[1].overflowing_sub(SLOTH_P[1]);
    let (d1, b1b) = d1.overflowing_sub(b0 as u64);
    let (d2, b2a) = x[2].overflowing_sub(SLOTH_P[2]);
    let (d2, b2b) = d2.overflowing_sub((b1a || b1b) as u64);
    let d3 = x[3]
        .wrapping_sub(SLOTH_P[3])
        .wrapping_sub((b2a || b2b) as u64);
    [d0, d1, d2, d3]
}

/// Negate `x mod p` for `0 <= x < p`.
#[inline]
fn neg_mod_p(x: [u64; 4]) -> [u64; 4] {
    if x == [0, 0, 0, 0] {
        return x;
    }
    let (d0, b0) = SLOTH_P[0].overflowing_sub(x[0]);
    let (d1, b1a) = SLOTH_P[1].overflowing_sub(x[1]);
    let (d1, b1b) = d1.overflowing_sub(b0 as u64);
    let (d2, b2a) = SLOTH_P[2].overflowing_sub(x[2]);
    let (d2, b2b) = d2.overflowing_sub((b1a || b1b) as u64);
    let d3 = SLOTH_P[3]
        .wrapping_sub(x[3])
        .wrapping_sub((b2a || b2b) as u64);
    [d0, d1, d2, d3]
}

/// Exact 256-bit Crandall modular multiplication `(a * b) mod (2^256 - 189)`.
#[inline]
fn mul_mod_p(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        let ai = a[i] as u128;
        for j in 0..4 {
            let acc = (prod[i + j] as u128) + ai * (b[j] as u128) + carry;
            prod[i + j] = acc as u64;
            carry = acc >> 64;
        }
        prod[i + 4] = carry as u64;
    }

    // Fold upper 256 bits using `2^256 ≡ 189 (mod p)`: lo + hi * 189
    let mut carry = 0u128;
    let mut r = [0u64; 4];
    for i in 0..4 {
        let acc = (prod[i] as u128) + (prod[i + 4] as u128) * CRANDALL_C + carry;
        r[i] = acc as u64;
        carry = acc >> 64;
    }

    // Second fold for `carry * 2^256 ≡ carry * 189 (mod p)` (`carry <= 189`)
    let mut c2 = carry * CRANDALL_C;
    for limb in &mut r {
        let acc = (*limb as u128) + c2;
        *limb = acc as u64;
        c2 = acc >> 64;
    }
    if c2 != 0 {
        let mut c3 = c2 * CRANDALL_C;
        for limb in &mut r {
            let acc = (*limb as u128) + c3;
            *limb = acc as u64;
            c3 = acc >> 64;
        }
    }
    while ge_p(&r) {
        r = sub_p(r);
    }
    r
}

#[inline]
fn sq_mod_p(a: &[u64; 4]) -> [u64; 4] {
    mul_mod_p(a, a)
}

#[inline]
fn sq_n_mod_p(mut a: [u64; 4], n: u32) -> [u64; 4] {
    for _ in 0..n {
        a = sq_mod_p(&a);
    }
    a
}

/// Fast branchless addition chain computing `x^{(p+1)/4} mod p` where
/// `(p + 1) / 4 = 2^254 - 47 = (2^248 - 1) * 64 + 17` (`253` squarings + `12` multiplies).
#[inline]
fn pow_p_plus_1_div_4(x: &[u64; 4]) -> [u64; 4] {
    let x2 = mul_mod_p(&sq_mod_p(x), x); // 2^2 - 1
    let x4 = mul_mod_p(&sq_n_mod_p(x2, 2), &x2); // 2^4 - 1
    let x8 = mul_mod_p(&sq_n_mod_p(x4, 4), &x4); // 2^8 - 1
    let x16 = mul_mod_p(&sq_n_mod_p(x8, 8), &x8); // 2^16 - 1
    let x32 = mul_mod_p(&sq_n_mod_p(x16, 16), &x16); // 2^32 - 1
    let x64 = mul_mod_p(&sq_n_mod_p(x32, 32), &x32); // 2^64 - 1
    let x128 = mul_mod_p(&sq_n_mod_p(x64, 64), &x64); // 2^128 - 1

    // 2^248 - 1 = 128 + 64 + 32 + 16 + 8 ones
    let mut t = mul_mod_p(&sq_n_mod_p(x128, 64), &x64);
    t = mul_mod_p(&sq_n_mod_p(t, 32), &x32);
    t = mul_mod_p(&sq_n_mod_p(t, 16), &x16);
    t = mul_mod_p(&sq_n_mod_p(t, 8), &x8);

    // Bottom 6 bits `010001` (= 17):
    t = mul_mod_p(&sq_n_mod_p(t, 2), x);
    mul_mod_p(&sq_n_mod_p(t, 4), x)
}

/// Total bijective 256-bit Sloth encoding over `p = 2^256 - 189` (`SPEC-01 §3.4 rc17`).
/// Slow & strictly sequential (`rounds` modular square roots).
pub fn sloth256_encode(raw32: &Hash32, rounds: u16) -> Hash32 {
    let mut z = from_be_bytes(raw32);
    if ge_p(&z) {
        return *raw32;
    }
    for _ in 0..rounds {
        let r = pow_p_plus_1_div_4(&z);
        if sq_mod_p(&r) == z {
            // Quadratic residue (or 0): choose even root
            z = if (r[0] & 1) == 0 { r } else { neg_mod_p(r) };
        } else {
            // Quadratic non-residue: `r^2 ≡ -z (mod p)`; choose odd root
            z = if (r[0] & 1) == 1 { r } else { neg_mod_p(r) };
        }
    }
    to_be_bytes(&z)
}

/// Exact inverse of `sloth256_encode` (`~350×` faster: only `rounds` modular squarings!).
pub fn sloth256_decode(enc32: &Hash32, rounds: u16) -> Hash32 {
    let mut y = from_be_bytes(enc32);
    if ge_p(&y) {
        return *enc32;
    }
    for _ in 0..rounds {
        let is_odd = (y[0] & 1) == 1;
        let s = sq_mod_p(&y);
        y = if is_odd { neg_mod_p(s) } else { s };
    }
    to_be_bytes(&y)
}

#[inline]
pub fn xor32(a: &Hash32, b: &Hash32) -> Hash32 {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Deterministic 4-parent log-uniform DRG parent indices (`SPEC-01 §3.4 rc17`):
/// - `k == 0` -> `[]`
/// - `k >= 1` -> `[k - 1, p1, p2, p3]` with all `p_j < k`.
pub fn drg_parents(sector_id: u64, k: u32) -> Vec<u32> {
    if k == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(4);
    out.push(k - 1);
    let max_b = 31 - k.leading_zeros();
    let mut buf = [0u8; 28]; // "LMR_SEAL_DRG_V1" (15) + sector_id (8) + k (4) + j (1)
    buf[0..15].copy_from_slice(b"LMR_SEAL_DRG_V1");
    buf[15..23].copy_from_slice(&sector_id.to_be_bytes());
    buf[23..27].copy_from_slice(&k.to_be_bytes());
    for j in 1u8..=3u8 {
        buf[27] = j;
        let h = sha256(&buf);
        let b = u32::from_be_bytes(h[0..4].try_into().unwrap()) % (max_b + 1);
        let lo = 1u64 << b;
        let hi_excl = (1u64 << (b + 1)).min((k as u64) + 1);
        let dist = lo + ((u32::from_be_bytes(h[4..8].try_into().unwrap()) as u64) % (hi_excl - lo));
        out.push(((k as u64) - dist) as u32);
    }
    out
}

/// Deterministic per-node sealing mask:
/// `SHA256("LMR_SEAL_MASK_V1" || node_id || u64_be(sector_id) || u32_be(k) || parent_vals...)`.
pub fn seal_mask(node_id: &NodeId, sector_id: u64, k: u32, parent_vals: &[Hash32]) -> Hash32 {
    let mut buf = Vec::with_capacity(16 + 32 + 8 + 4 + parent_vals.len() * 32);
    buf.extend_from_slice(b"LMR_SEAL_MASK_V1");
    buf.extend_from_slice(node_id);
    buf.extend_from_slice(&sector_id.to_be_bytes());
    buf.extend_from_slice(&k.to_be_bytes());
    for pv in parent_vals {
        buf.extend_from_slice(pv);
    }
    sha256(&buf)
}

/// Leaf hash of sealed node `k` inside Sector `s`'s binary Merkle tree:
/// `SHA256(0x00 || u32_be(k) || sealed_node_k)`.
#[inline]
pub fn sector_node_leaf_hash(k: u32, sealed_node: &Hash32) -> Hash32 {
    let mut buf = [0u8; 37];
    buf[0] = 0x00;
    buf[1..5].copy_from_slice(&k.to_be_bytes());
    buf[5..37].copy_from_slice(sealed_node);
    sha256(&buf)
}

/// Leaf hash of `sector_root_s` inside `replica_super_root`:
/// `SHA256(0x00 || u64_be(sector_id) || sector_root_s)`.
#[inline]
pub fn super_sector_leaf_hash(sector_id: u64, sector_root: &Hash32) -> Hash32 {
    let mut buf = [0u8; 41];
    buf[0] = 0x00;
    buf[1..9].copy_from_slice(&sector_id.to_be_bytes());
    buf[9..41].copy_from_slice(sector_root);
    sha256(&buf)
}

/// Flat binary Merkle root (`0x01 || left || right`, odd-leaf promotion) over pre-hashed leaves.
pub fn flat_merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return empty_tree_root();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut nxt = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut buf = [0u8; 65];
                buf[0] = 0x01;
                buf[1..33].copy_from_slice(&level[i]);
                buf[33..65].copy_from_slice(&level[i + 1]);
                nxt.push(sha256(&buf));
            } else {
                nxt.push(level[i]);
            }
            i += 2;
        }
        level = nxt;
    }
    level[0]
}

/// Flat binary Merkle root + inclusion proof for `target_idx`.
pub fn flat_merkle_root_and_proof(leaves: &[Hash32], target_idx: usize) -> Option<(Hash32, Vec<Hash32>)> {
    if leaves.is_empty() || target_idx >= leaves.len() {
        return None;
    }
    let mut level = leaves.to_vec();
    let mut idx = target_idx;
    let mut proof = Vec::new();
    while level.len() > 1 {
        if (idx & 1) == 0 {
            if idx + 1 < level.len() {
                proof.push(level[idx + 1]);
            }
        } else {
            proof.push(level[idx - 1]);
        }
        let mut nxt = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut buf = [0u8; 65];
                buf[0] = 0x01;
                buf[1..33].copy_from_slice(&level[i]);
                buf[33..65].copy_from_slice(&level[i + 1]);
                nxt.push(sha256(&buf));
            } else {
                nxt.push(level[i]);
            }
            i += 2;
        }
        level = nxt;
        idx >>= 1;
    }
    Some((level[0], proof))
}

/// Verify a flat binary Merkle proof (`0x01 || left || right`, odd-leaf promotion).
pub fn verify_flat_merkle_proof(
    root: &Hash32,
    total_leaves: usize,
    target_idx: usize,
    leaf_hash: &Hash32,
    proof: &[Hash32],
) -> bool {
    if total_leaves == 0 || target_idx >= total_leaves {
        return false;
    }
    let mut cur = *leaf_hash;
    let mut idx = target_idx;
    let mut cur_len = total_leaves;
    let mut p_idx = 0usize;
    while cur_len > 1 {
        if (idx & 1) == 0 {
            if idx + 1 < cur_len {
                let Some(sib) = proof.get(p_idx) else {
                    return false;
                };
                p_idx += 1;
                let mut buf = [0u8; 65];
                buf[0] = 0x01;
                buf[1..33].copy_from_slice(&cur);
                buf[33..65].copy_from_slice(sib);
                cur = sha256(&buf);
            }
        } else {
            let Some(sib) = proof.get(p_idx) else {
                return false;
            };
            p_idx += 1;
            let mut buf = [0u8; 65];
            buf[0] = 0x01;
            buf[1..33].copy_from_slice(sib);
            buf[33..65].copy_from_slice(&cur);
            cur = sha256(&buf);
        }
        idx >>= 1;
        cur_len = cur_len.div_ceil(2);
    }
    p_idx == proof.len() && &cur == root
}

/// Seal a complete Sector's raw byte array (`raw_sector_bytes.len() == sector_chunks * 4096`)
/// for `node_id`, returning `(sealed_nodes, sector_root)`.
pub fn seal_sector_raw(
    node_id: &NodeId,
    sector_id: u64,
    raw_sector_bytes: &[u8],
    sloth_rounds: u16,
) -> Option<(Vec<Hash32>, Hash32)> {
    if raw_sector_bytes.is_empty() || !raw_sector_bytes.len().is_multiple_of(32) {
        return None;
    }
    let n_nodes = raw_sector_bytes.len() / 32;
    let mut sealed: Vec<Hash32> = Vec::with_capacity(n_nodes);
    let mut leaves: Vec<Hash32> = Vec::with_capacity(n_nodes);
    let mut pvals: Vec<Hash32> = Vec::with_capacity(4);
    for k in 0..n_nodes {
        pvals.clear();
        for p in drg_parents(sector_id, k as u32) {
            pvals.push(sealed[p as usize]);
        }
        let mk = seal_mask(node_id, sector_id, k as u32, &pvals);
        let raw_k: Hash32 = raw_sector_bytes[k * 32..(k + 1) * 32].try_into().unwrap();
        let x_k = sloth256_encode(&xor32(&raw_k, &mk), sloth_rounds);
        leaves.push(sector_node_leaf_hash(k as u32, &x_k));
        sealed.push(x_k);
    }
    let root = flat_merkle_root(&leaves);
    Some((sealed, root))
}

/// Compute `replica_super_root` over all sealed `sector_roots[0..sealed_sectors]`.
pub fn compute_replica_super_root(sector_roots: &[Hash32]) -> Hash32 {
    let leaves: Vec<Hash32> = sector_roots
        .iter()
        .enumerate()
        .map(|(s, r)| super_sector_leaf_hash(s as u64, r))
        .collect();
    flat_merkle_root(&leaves)
}

/// Compute `replica_super_root` and inclusion proof for `sector_id`.
pub fn compute_replica_super_root_and_proof(
    sector_roots: &[Hash32],
    sector_id: u64,
) -> Option<(Hash32, Vec<Hash32>)> {
    let target_idx = usize::try_from(sector_id).ok()?;
    let leaves: Vec<Hash32> = sector_roots
        .iter()
        .enumerate()
        .map(|(s, r)| super_sector_leaf_hash(s as u64, r))
        .collect();
    flat_merkle_root_and_proof(&leaves, target_idx)
}

/// Deterministic `LMR_AUDIT_DRAW_V1` draw for Mode 1 Sealed PoRep (`S_required(h) >= 1`):
/// returns `(sector_id, node_index)` where `sector_id < required_sectors` and
/// `node_index < seal_sector_chunks * 128`.
pub fn calc_sealed_audit_draw(
    prev_block_seed: &Hash32,
    archive_node_id: &NodeId,
    required_sectors: u64,
    seal_sector_chunks: u32,
) -> Option<(u64, u32)> {
    if required_sectors == 0 || required_sectors > MAX_SEALED_SECTORS || seal_sector_chunks == 0 {
        return None;
    }
    let sector_nodes = (seal_sector_chunks as u64).checked_mul(SEAL_NODES_PER_CHUNK as u64)?;
    if sector_nodes == 0 || sector_nodes > u32::MAX as u64 {
        return None;
    }
    let d = archive_audit_draw_hash(prev_block_seed, archive_node_id);
    let sector_id = u64::from_be_bytes(d[0..8].try_into().unwrap()) % required_sectors;
    let node_index = (u64::from_be_bytes(d[8..16].try_into().unwrap()) % sector_nodes) as u32;
    Some((sector_id, node_index))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn sloth256_bijection_and_sector_seal_roundtrip() {
        let samples = [
            [0u8; 32],
            {
                let mut x = [0u8; 32];
                x[31] = 1;
                x
            },
            sha256(b"sloth-test-qr"),
            sha256(b"sloth-test-nqr"),
            [0xFFu8; 32],
        ];
        for s in samples {
            let enc = sloth256_encode(&s, 4);
            let dec = sloth256_decode(&enc, 4);
            assert_eq!(dec, s);
        }

        let nid = sha256(b"arch-node-test");
        let raw = vec![0x42u8; 4096];
        let (nodes, root) = seal_sector_raw(&nid, 0, &raw, 2).unwrap();
        assert_eq!(nodes.len(), 128);
        let k = 77u32;
        let pvals: Vec<Hash32> = drg_parents(0, k).into_iter().map(|p| nodes[p as usize]).collect();
        let dec = xor32(&sloth256_decode(&nodes[k as usize], 2), &seal_mask(&nid, 0, k, &pvals));
        assert_eq!(dec, [0x42u8; 32]);

        let leaves: Vec<Hash32> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| sector_node_leaf_hash(i as u32, n))
            .collect();
        let (r2, proof) = flat_merkle_root_and_proof(&leaves, k as usize).unwrap();
        assert_eq!(r2, root);
        assert!(verify_flat_merkle_proof(&root, 128, k as usize, &leaves[k as usize], &proof));
    }
}
