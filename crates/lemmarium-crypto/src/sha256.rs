use sha2::{Digest, Sha256};

/// 32-byte SHA-256 digest (`Hash32`).
pub type Hash32 = [u8; 32];

/// 32-byte wallet address identity (`SHA256(CanonicalCBOR(["LMR_ADDR_V1", alg_id, pk_bytes]))`).
pub type WalletId = Hash32;

/// 32-byte node consensus identity (`SHA256(CanonicalCBOR(["LMR_NODE_ID_V1", alg_id, pk_bytes]))`).
pub type NodeId = Hash32;

/// Compute SHA-256 of a contiguous byte slice.
#[inline]
pub fn sha256(data: &[u8]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Compute SHA-256 over a sequence of byte slices without intermediate allocation.
#[inline]
pub fn sha256_slices(slices: &[&[u8]]) -> Hash32 {
    let mut h = Sha256::new();
    for s in slices {
        h.update(s);
    }
    h.finalize().into()
}

/// Minimal RFC 8949 §4.2.1 unsigned integer / length header helper used internally
/// for domain-separated identity derivation (`LMR_ADDR_V1`, `LMR_NODE_ID_V1`).
pub(crate) fn push_cbor_head(out: &mut alloc::vec::Vec<u8>, major: u8, val: usize) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u8::MAX as usize {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as usize {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as usize {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&(val as u64).to_be_bytes());
    }
}
