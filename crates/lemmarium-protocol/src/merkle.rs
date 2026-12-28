//! Static flat binary Merkle tree (`SPEC-01 §0.5 #1-2`) and 256-bit path-compressed
//! Binary SMT / JMT state trees (`SPEC-01 §0.5 #3`, `SPEC-03 §4.2`).

use alloc::collections::BTreeSet;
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

fn jmt_root_hashes(items: &[(Hash32, Hash32)], depth: usize) -> Hash32 {
    match items.len() {
        0 => empty_tree_root(),
        1 => jmt_leaf_hash(&items[0].0, &items[0].1),
        _ => {
            debug_assert!(depth < 256);
            let mut left = Vec::new();
            let mut right = Vec::new();
            for &it in items {
                if jmt_bit(&it.0, depth) == 0 {
                    left.push(it);
                } else {
                    right.push(it);
                }
            }
            let lh = jmt_root_hashes(&left, depth + 1);
            let rh = jmt_root_hashes(&right, depth + 1);
            sha256_slices(&[&[0x01], &lh, &rh])
        }
    }
}

fn collect_jmt_items(entries: &[(&[u8], &[u8])]) -> Result<Vec<(Hash32, Hash32)>, MerkleError> {
    let mut items = Vec::with_capacity(entries.len());
    let mut seen = BTreeSet::new();
    for &(k, val_cbor) in entries {
        let kh = sha256(k);
        if !seen.insert(kh) {
            return Err(MerkleError::DuplicateKeyHash);
        }
        let vh = sha256(val_cbor);
        items.push((kh, vh));
    }
    Ok(items)
}

/// Compute canonical 256-bit path-compressed Binary SMT / JMT root over `(key_bytes, val_cbor_bytes)`.
pub fn jmt_root(entries: &[(&[u8], &[u8])]) -> Result<Hash32, MerkleError> {
    let items = collect_jmt_items(entries)?;
    Ok(jmt_root_hashes(&items, 0))
}

/// Generate a single-path `SmtProof` for `target_key` (works for both inclusion & non-existence).
pub fn jmt_prove(entries: &[(&[u8], &[u8])], target_key: &[u8]) -> Result<SmtProof, MerkleError> {
    let mut cur = collect_jmt_items(entries)?;
    let target_kh = sha256(target_key);
    let mut siblings_top_down = Vec::new();
    let mut depth = 0usize;
    while cur.len() >= 2 {
        debug_assert!(depth < 256);
        let mut left = Vec::new();
        let mut right = Vec::new();
        for it in cur {
            if jmt_bit(&it.0, depth) == 0 {
                left.push(it);
            } else {
                right.push(it);
            }
        }
        if jmt_bit(&target_kh, depth) == 0 {
            siblings_top_down.push(jmt_root_hashes(&right, depth + 1));
            cur = left;
        } else {
            siblings_top_down.push(jmt_root_hashes(&left, depth + 1));
            cur = right;
        }
        depth += 1;
    }
    let leaf_opt = cur.first().copied();
    Ok(SmtProof {
        leaf_opt,
        siblings_top_down,
    })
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
