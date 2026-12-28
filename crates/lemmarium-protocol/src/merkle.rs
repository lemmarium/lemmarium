//! Static flat binary Merkle tree (`SPEC-01 §0.5 #1-2`) and 256-bit path-compressed
//! Binary SMT / JMT state trees (`SPEC-01 §0.5 #3`, `SPEC-03 §4.2`).

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::{Hash32, sha256, sha256_slices};

use crate::cbor::{CanonicalCbor, CborError, CborValue, encode_cbor};

/// Chunk size for `ContentBlobRef.chunk_root` (`4 KiB = 4,096 B`).
pub const CHUNK_SIZE_BYTES: usize = 4_096;

/// Empty tree / empty subtree root `SHA256("LMR_EMPTY_TREE_V1")`.
#[inline]
pub fn empty_tree_root() -> Hash32 {
    sha256(b"LMR_EMPTY_TREE_V1")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MerkleError {
    EmptyBlobForbidden,
    ChunkIndexOutOfBounds { index: u32, num_chunks: u32 },
    DuplicateKeyHash,
}

impl fmt::Display for MerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBlobForbidden => write!(f, "empty blob forbidden (raw_bytes must be >= 1)"),
            Self::ChunkIndexOutOfBounds { index, num_chunks } => {
                write!(f, "chunk index {index} >= num_chunks {num_chunks}")
            }
            Self::DuplicateKeyHash => write!(f, "duplicate JMT key_hash"),
        }
    }
}

impl core::error::Error for MerkleError {}

// ---------------------------------------------------------------------------
// 1. Static flat binary Merkle tree (chunk_root, files_merkle_root, genesis_goals_merkle_root)
// ---------------------------------------------------------------------------

/// Compute static flat leaf hash:
/// `SHA256(0x00 || CanonicalCBOR([bstr(key), bstr(val_cbor)]))`.
pub fn merkle_leaf(key: &[u8], val_cbor: &[u8]) -> Hash32 {
    let encoded = encode_cbor(&CborValue::Array(vec![
        CborValue::bytes(key),
        CborValue::bytes(val_cbor),
    ]));
    sha256_slices(&[&[0x00], &encoded])
}

/// Fold a flat level of leaf hashes into a single root with odd-leaf promotion (no duplication).
pub fn fold_flat_merkle(mut level: Vec<Hash32>) -> Hash32 {
    if level.is_empty() {
        return empty_tree_root();
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(sha256_slices(&[&[0x01], &level[i], &level[i + 1]]));
            } else {
                next.push(level[i]); // SPEC-01 §0.5 odd-leaf promotion
            }
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Static flat sorted binary Merkle root over `(key_bytes, val_cbor_bytes)` entries.
pub fn merkle_root(entries: &[(&[u8], &[u8])]) -> Hash32 {
    if entries.is_empty() {
        return empty_tree_root();
    }
    let mut ordered: Vec<(&[u8], &[u8])> = entries.to_vec();
    ordered.sort_by(|a, b| a.0.cmp(b.0));
    let leaves: Vec<Hash32> = ordered
        .into_iter()
        .map(|(k, v)| merkle_leaf(k, v))
        .collect();
    fold_flat_merkle(leaves)
}

/// Compute a `4 KiB` chunk leaf hash: `SHA256(0x00 || u32_be(chunk_index) || chunk_bytes)`.
pub fn chunk_leaf_hash(chunk_index: u32, chunk_bytes: &[u8]) -> Hash32 {
    sha256_slices(&[&[0x00], &chunk_index.to_be_bytes(), chunk_bytes])
}

/// Compute `ContentBlobRef.chunk_root` over non-empty canonical bytes (`SPEC-01 §0.5 #1`).
pub fn chunk_root(raw_bytes: &[u8]) -> Result<Hash32, MerkleError> {
    if raw_bytes.is_empty() {
        return Err(MerkleError::EmptyBlobForbidden);
    }
    let leaves: Vec<Hash32> = raw_bytes
        .chunks(CHUNK_SIZE_BYTES)
        .enumerate()
        .map(|(i, chunk)| chunk_leaf_hash(i as u32, chunk))
        .collect();
    Ok(fold_flat_merkle(leaves))
}

/// Generate a Merkle proof for `0x76 ARCHIVE_AUDIT_PROOF` at `chunk_index`.
/// Returns `(chunk_bytes, siblings_bottom_up)`.
pub fn chunk_merkle_proof(
    raw_bytes: &[u8],
    chunk_index: u32,
) -> Result<(Vec<u8>, Vec<Hash32>), MerkleError> {
    if raw_bytes.is_empty() {
        return Err(MerkleError::EmptyBlobForbidden);
    }
    let chunks: Vec<&[u8]> = raw_bytes.chunks(CHUNK_SIZE_BYTES).collect();
    let num_chunks = chunks.len() as u32;
    if chunk_index >= num_chunks {
        return Err(MerkleError::ChunkIndexOutOfBounds {
            index: chunk_index,
            num_chunks,
        });
    }
    let target_chunk = chunks[chunk_index as usize].to_vec();
    let mut level: Vec<Hash32> = chunks
        .iter()
        .enumerate()
        .map(|(i, c)| chunk_leaf_hash(i as u32, c))
        .collect();
    let mut idx = chunk_index as usize;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let sib_idx = if idx.is_multiple_of(2) { idx + 1 } else { idx - 1 };
        if sib_idx < level.len() {
            siblings.push(level[sib_idx]);
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(sha256_slices(&[&[0x01], &level[i], &level[i + 1]]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
        idx /= 2;
    }
    Ok((target_chunk, siblings))
}

/// Verify a `0x76 ARCHIVE_AUDIT_PROOF` chunk slice against `expected_root` in O(log n) (~0.01 ms).
pub fn verify_chunk_merkle_proof(
    expected_root: &Hash32,
    raw_bytes_len: u32,
    chunk_index: u32,
    chunk_bytes: &[u8],
    siblings_bottom_up: &[Hash32],
) -> bool {
    if raw_bytes_len == 0 || chunk_bytes.is_empty() || chunk_bytes.len() > CHUNK_SIZE_BYTES {
        return false;
    }
    let num_chunks = raw_bytes_len.div_ceil(CHUNK_SIZE_BYTES as u32);
    if chunk_index >= num_chunks {
        return false;
    }
    let expected_chunk_len = if chunk_index + 1 < num_chunks {
        CHUNK_SIZE_BYTES
    } else {
        let rem = (raw_bytes_len as usize) % CHUNK_SIZE_BYTES;
        if rem == 0 { CHUNK_SIZE_BYTES } else { rem }
    };
    if chunk_bytes.len() != expected_chunk_len {
        return false;
    }

    let mut cur = chunk_leaf_hash(chunk_index, chunk_bytes);
    let mut idx = chunk_index as usize;
    let mut level_len = num_chunks as usize;
    let mut sib_iter = siblings_bottom_up.iter();

    while level_len > 1 {
        let sib_idx = if idx.is_multiple_of(2) { idx + 1 } else { idx - 1 };
        if sib_idx < level_len {
            let Some(sib) = sib_iter.next() else {
                return false;
            };
            cur = if idx.is_multiple_of(2) {
                sha256_slices(&[&[0x01], &cur, sib])
            } else {
                sha256_slices(&[&[0x01], sib, &cur])
            };
        }
        level_len = level_len.div_ceil(2);
        idx /= 2;
    }
    if sib_iter.next().is_some() {
        return false;
    }
    &cur == expected_root
}

// ---------------------------------------------------------------------------
// 2. 256-bit Path-Compressed Binary SMT / JMT (4 Dynamic State Trees)
// ---------------------------------------------------------------------------

/// MSB-first path bit at `depth ∈ 0..256` (`0 = LEFT`, `1 = RIGHT`).
#[inline]
pub fn jmt_bit(key_hash: &Hash32, depth: usize) -> u8 {
    (key_hash[depth >> 3] >> (7 - (depth & 7))) & 1
}

/// Fixed 65-byte JMT leaf hash: `SHA256(0x00 || key_hash || val_hash)`.
#[inline]
pub fn jmt_leaf_hash(key_hash: &Hash32, val_hash: &Hash32) -> Hash32 {
    sha256_slices(&[&[0x00], key_hash, val_hash])
}

/// Single-path inclusion / 2-branch non-existence proof (`SPEC-03 §4.2`).
/// CBOR encoding: `[leaf_opt: Option<[Hash32, Hash32]>, siblings_top_down: Vec<Hash32>]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtProof {
    pub leaf_opt: Option<(Hash32, Hash32)>,
    pub siblings_top_down: Vec<Hash32>,
}

impl CanonicalCbor for SmtProof {
    fn to_cbor(&self) -> CborValue {
        let leaf = CborValue::opt(self.leaf_opt, |(kh, vh)| {
            CborValue::Array(vec![CborValue::hash32(&kh), CborValue::hash32(&vh)])
        });
        let sibs = CborValue::Array(
            self.siblings_top_down
                .iter()
                .map(CborValue::hash32)
                .collect(),
        );
        CborValue::Array(vec![leaf, sibs])
    }

    fn from_cbor(v: &CborValue) -> Result<Self, CborError> {
        let arr = v.as_array_exact(2)?;
        let leaf_opt = arr[0].as_opt(|inner| {
            let pair = inner.as_array_exact(2)?;
            Ok((pair[0].as_hash32()?, pair[1].as_hash32()?))
        })?;
        let sib_arr = arr[1].as_array()?;
        if sib_arr.len() > 256 {
            return Err(CborError::ConstraintViolation("SmtProof depth > 256"));
        }
        let mut siblings_top_down = Vec::with_capacity(sib_arr.len());
        for s in sib_arr {
            siblings_top_down.push(s.as_hash32()?);
        }
        Ok(Self {
            leaf_opt,
            siblings_top_down,
        })
    }
}

fn jmt_root_sorted(items: &[(Hash32, Hash32)], depth: usize) -> Hash32 {
    match items.len() {
        0 => empty_tree_root(),
        1 => jmt_leaf_hash(&items[0].0, &items[0].1),
        _ => {
            debug_assert!(depth < 256);
            let mid = items.partition_point(|it| jmt_bit(&it.0, depth) == 0);
            let lh = jmt_root_sorted(&items[..mid], depth + 1);
            let rh = jmt_root_sorted(&items[mid..], depth + 1);
            sha256_slices(&[&[0x01], &lh, &rh])
        }
    }
}

fn collect_jmt_items(entries: &[(&[u8], &[u8])]) -> Result<Vec<(Hash32, Hash32)>, MerkleError> {
    let mut items = Vec::with_capacity(entries.len());
    for &(k, val_cbor) in entries {
        items.push((sha256(k), sha256(val_cbor)));
    }
    items.sort_unstable_by_key(|a| a.0);
    for w in items.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(MerkleError::DuplicateKeyHash);
        }
    }
    Ok(items)
}

/// Compute canonical 256-bit path-compressed Binary SMT / JMT root over `(key_bytes, val_cbor_bytes)`.
pub fn jmt_root(entries: &[(&[u8], &[u8])]) -> Result<Hash32, MerkleError> {
    let items = collect_jmt_items(entries)?;
    Ok(jmt_root_sorted(&items, 0))
}

/// Generate a single-path `SmtProof` for `target_key` (works for both inclusion & non-existence).
pub fn jmt_prove(entries: &[(&[u8], &[u8])], target_key: &[u8]) -> Result<SmtProof, MerkleError> {
    let items = collect_jmt_items(entries)?;
    let mut cur: &[(Hash32, Hash32)] = &items;
    let target_kh = sha256(target_key);
    let mut siblings_top_down = Vec::new();
    let mut depth = 0usize;
    while cur.len() >= 2 {
        debug_assert!(depth < 256);
        let mid = cur.partition_point(|it| jmt_bit(&it.0, depth) == 0);
        if jmt_bit(&target_kh, depth) == 0 {
            siblings_top_down.push(jmt_root_sorted(&cur[mid..], depth + 1));
            cur = &cur[..mid];
        } else {
            siblings_top_down.push(jmt_root_sorted(&cur[..mid], depth + 1));
            cur = &cur[mid..];
        }
        depth += 1;
    }
    let leaf_opt = cur.first().copied();
    Ok(SmtProof {
        leaf_opt,
        siblings_top_down,
    })
}

// ---------------------------------------------------------------------------
// 3. Persistent Incremental `JmtTree` (`O(k log N)` root update, `O(log N)` proof)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum JmtNode {
    Leaf {
        key_hash: Hash32,
        val_hash: Hash32,
        hash: Hash32,
    },
    Branch {
        left: Option<Arc<JmtNode>>,
        right: Option<Arc<JmtNode>>,
        hash: Hash32,
    },
}

#[inline]
fn jmt_node_hash(node: &Option<Arc<JmtNode>>) -> Hash32 {
    match node {
        None => empty_tree_root(),
        Some(n) => match n.as_ref() {
            JmtNode::Leaf { hash, .. } | JmtNode::Branch { hash, .. } => *hash,
        },
    }
}

fn jmt_insert_node(
    node: &Option<Arc<JmtNode>>,
    kh: Hash32,
    vh: Hash32,
    depth: usize,
) -> Option<Arc<JmtNode>> {
    match node {
        None => Some(Arc::new(JmtNode::Leaf {
            key_hash: kh,
            val_hash: vh,
            hash: jmt_leaf_hash(&kh, &vh),
        })),
        Some(arc) => match arc.as_ref() {
            JmtNode::Leaf {
                key_hash: cur_kh,
                val_hash: cur_vh,
                ..
            } => {
                if *cur_kh == kh {
                    if *cur_vh == vh {
                        return node.clone();
                    }
                    return Some(Arc::new(JmtNode::Leaf {
                        key_hash: kh,
                        val_hash: vh,
                        hash: jmt_leaf_hash(&kh, &vh),
                    }));
                }
                debug_assert!(depth < 256);
                let b_cur = jmt_bit(cur_kh, depth);
                let b_new = jmt_bit(&kh, depth);
                let (left, right) = if b_cur == b_new {
                    let child = jmt_insert_node(node, kh, vh, depth + 1);
                    if b_new == 0 {
                        (child, None)
                    } else {
                        (None, child)
                    }
                } else {
                    let new_leaf = Some(Arc::new(JmtNode::Leaf {
                        key_hash: kh,
                        val_hash: vh,
                        hash: jmt_leaf_hash(&kh, &vh),
                    }));
                    if b_new == 0 {
                        (new_leaf, node.clone())
                    } else {
                        (node.clone(), new_leaf)
                    }
                };
                let hash = sha256_slices(&[&[0x01], &jmt_node_hash(&left), &jmt_node_hash(&right)]);
                Some(Arc::new(JmtNode::Branch { left, right, hash }))
            }
            JmtNode::Branch { left, right, .. } => {
                debug_assert!(depth < 256);
                let (new_left, new_right) = if jmt_bit(&kh, depth) == 0 {
                    (jmt_insert_node(left, kh, vh, depth + 1), right.clone())
                } else {
                    (left.clone(), jmt_insert_node(right, kh, vh, depth + 1))
                };
                let hash =
                    sha256_slices(&[&[0x01], &jmt_node_hash(&new_left), &jmt_node_hash(&new_right)]);
                Some(Arc::new(JmtNode::Branch {
                    left: new_left,
                    right: new_right,
                    hash,
                }))
            }
        },
    }
}

fn jmt_remove_node(node: &Option<Arc<JmtNode>>, kh: Hash32, depth: usize) -> Option<Arc<JmtNode>> {
    match node {
        None => None,
        Some(arc) => match arc.as_ref() {
            JmtNode::Leaf {
                key_hash: cur_kh, ..
            } => {
                if *cur_kh == kh {
                    None
                } else {
                    node.clone()
                }
            }
            JmtNode::Branch { left, right, .. } => {
                debug_assert!(depth < 256);
                let (new_left, new_right) = if jmt_bit(&kh, depth) == 0 {
                    (jmt_remove_node(left, kh, depth + 1), right.clone())
                } else {
                    (left.clone(), jmt_remove_node(right, kh, depth + 1))
                };
                match (&new_left, &new_right) {
                    (None, None) => None,
                    (Some(l), None) if matches!(l.as_ref(), JmtNode::Leaf { .. }) => new_left,
                    (None, Some(r)) if matches!(r.as_ref(), JmtNode::Leaf { .. }) => new_right,
                    _ => {
                        let hash = sha256_slices(&[
                            &[0x01],
                            &jmt_node_hash(&new_left),
                            &jmt_node_hash(&new_right),
                        ]);
                        Some(Arc::new(JmtNode::Branch {
                            left: new_left,
                            right: new_right,
                            hash,
                        }))
                    }
                }
            }
        },
    }
}

/// Persistent path-compressed 256-bit Binary SMT / JMT (`SPEC-01 §0.5 #3`).
///
/// Bit-for-bit identical to stateless `jmt_root` / `jmt_prove`, with `O(1)` snapshot clone,
/// `O(k log N)` incremental root updates, and `O(log N)` proof generation (`~3 us`).
#[derive(Clone, Debug, Default)]
pub struct JmtTree {
    root: Option<Arc<JmtNode>>,
}

impl JmtTree {
    pub fn new() -> Self {
        Self { root: None }
    }

    pub fn root(&self) -> Hash32 {
        jmt_node_hash(&self.root)
    }

    pub fn insert_raw(&mut self, key: &[u8], val_cbor: &[u8]) {
        let kh = sha256(key);
        let vh = sha256(val_cbor);
        self.root = jmt_insert_node(&self.root, kh, vh, 0);
    }

    pub fn remove_raw(&mut self, key: &[u8]) {
        let kh = sha256(key);
        self.root = jmt_remove_node(&self.root, kh, 0);
    }

    /// Non-mutating copy-on-write root computation for a batch of `(key, Option<val_cbor>)` mutations.
    pub fn preview_root_with_mutations(&self, mutations: &[(&[u8], Option<&[u8]>)]) -> Hash32 {
        if mutations.is_empty() {
            return self.root();
        }
        let mut tmp = self.root.clone();
        for &(k, v_opt) in mutations {
            let kh = sha256(k);
            tmp = match v_opt {
                Some(v) => jmt_insert_node(&tmp, kh, sha256(v), 0),
                None => jmt_remove_node(&tmp, kh, 0),
            };
        }
        jmt_node_hash(&tmp)
    }

    /// Generate an `O(log N)` inclusion or 2-branch non-existence proof directly from cached hashes.
    pub fn prove(&self, target_key: &[u8]) -> SmtProof {
        let target_kh = sha256(target_key);
        let mut siblings_top_down = Vec::new();
        let mut cur = self.root.as_ref();
        let mut depth = 0usize;
        while let Some(node) = cur {
            match node.as_ref() {
                JmtNode::Leaf {
                    key_hash,
                    val_hash,
                    ..
                } => {
                    return SmtProof {
                        leaf_opt: Some((*key_hash, *val_hash)),
                        siblings_top_down,
                    };
                }
                JmtNode::Branch { left, right, .. } => {
                    if jmt_bit(&target_kh, depth) == 0 {
                        siblings_top_down.push(jmt_node_hash(right));
                        cur = left.as_ref();
                    } else {
                        siblings_top_down.push(jmt_node_hash(left));
                        cur = right.as_ref();
                    }
                    depth += 1;
                }
            }
        }
        SmtProof {
            leaf_opt: None,
            siblings_top_down,
        }
    }
}

fn jmt_fold(start: Hash32, target_kh: &Hash32, siblings_top_down: &[Hash32]) -> Hash32 {
    let mut cur = start;
    for (d, sib) in siblings_top_down.iter().enumerate().rev() {
        cur = if jmt_bit(target_kh, d) == 0 {
            sha256_slices(&[&[0x01], &cur, sib])
        } else {
            sha256_slices(&[&[0x01], sib, &cur])
        };
    }
    cur
}

/// Verify an inclusion `SmtProof` against `root` for `(target_key, val_cbor)`.
pub fn jmt_verify_inclusion(
    root: &Hash32,
    target_key: &[u8],
    val_cbor: &[u8],
    proof: &SmtProof,
) -> bool {
    if proof.siblings_top_down.len() > 256 {
        return false;
    }
    let Some((leaf_kh, leaf_vh)) = proof.leaf_opt else {
        return false;
    };
    let target_kh = sha256(target_key);
    let target_vh = sha256(val_cbor);
    if leaf_kh != target_kh || leaf_vh != target_vh {
        return false;
    }
    &jmt_fold(
        jmt_leaf_hash(&target_kh, &target_vh),
        &target_kh,
        &proof.siblings_top_down,
    ) == root
}

/// Verify a 2-branch non-existence `SmtProof` against `root` (`SPEC-03 §4.2`).
pub fn jmt_verify_non_existence(root: &Hash32, target_key: &[u8], proof: &SmtProof) -> bool {
    let depth = proof.siblings_top_down.len();
    if depth > 256 {
        return false;
    }
    let target_kh = sha256(target_key);
    match proof.leaf_opt {
        None => &jmt_fold(empty_tree_root(), &target_kh, &proof.siblings_top_down) == root,
        Some((other_kh, other_vh)) => {
            if other_kh == target_kh {
                return false;
            }
            for d in 0..depth {
                if jmt_bit(&other_kh, d) != jmt_bit(&target_kh, d) {
                    return false;
                }
            }
            &jmt_fold(
                jmt_leaf_hash(&other_kh, &other_vh),
                &target_kh,
                &proof.siblings_top_down,
            ) == root
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_root_and_audit_proof_roundtrip() {
        // 3 chunks (4096 + 4096 + 17 bytes) exercises odd-leaf promotion!
        let blob: Vec<u8> = (0..(4096 * 2 + 17)).map(|i| (i * 31) as u8).collect();
        let root = chunk_root(&blob).unwrap();
        for idx in 0..3u32 {
            let (chunk, sibs) = chunk_merkle_proof(&blob, idx).unwrap();
            assert!(verify_chunk_merkle_proof(&root, blob.len() as u32, idx, &chunk, &sibs));
            // Tamper 1 byte -> must fail
            let mut bad = chunk.clone();
            bad[0] ^= 1;
            assert!(!verify_chunk_merkle_proof(&root, blob.len() as u32, idx, &bad, &sibs));
        }
        assert_eq!(chunk_root(&[]), Err(MerkleError::EmptyBlobForbidden));
    }
}
