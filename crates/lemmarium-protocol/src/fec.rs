//! S2d deterministic systematic Cauchy RS-FEC over `GF(2^8) / 0x11D` (`SPEC-01 §3.4`).
//!
//! Maps `BlockBody` CBOR length `L ∈ 1..=4_177_408` uniquely to `(fec_scheme, k, r, shard_size)`:
//! - `L <= 262_144`: `fec_scheme = 0 (RAW_SINGLE_SHARD)`, `k = 1, r = 0, shard_size = L`.
//! - `L >= 262_145`: `fec_scheme = 1 (RS_GF256_256K)`, `k = ceil(L / 262_144) ∈ 2..=16`,
//!   `r = ceil(k / 4) ∈ 1..=4`, `shard_size = ceil(L / k) ∈ 131_073..=262_144`.
//!   Parity matrix `M[p, j] = inv((k + p) ^ j)` over `GF(2^8)` with primitive polynomial `0x11D`.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// `GF(2^8)` primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1 = 0x11D`.
pub const GF256_POLY: u16 = 0x11D;

/// `max_block_body_bytes = 4 MiB - 16 KiB - 512 B = 4,177,408 B` (`16 * 261,088 B`, 0 padding).
pub const MAX_BLOCK_BODY_BYTES: usize = 4 * 1024 * 1024 - 16 * 1024 - 512;

/// Single-shard raw threshold (`256 KiB = 262,144 B`).
pub const FEC_SINGLE_SHARD_THRESHOLD: usize = 256 * 1024;

/// Maximum `inline_body_opt` fast-path size inside `0x82` (`2 KiB = 2,048 B`).
pub const MAX_INLINE_BLOCK_BODY_BYTES: usize = 2 * 1024;

pub const FEC_SCHEME_RAW_SINGLE: u8 = 0;
pub const FEC_SCHEME_RS_GF256_256K: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecParams {
    pub fec_scheme: u8,
    pub k: usize,
    pub r: usize,
    pub shard_size: usize,
}

impl FecParams {
    #[inline]
    pub const fn total_shards(&self) -> usize {
        self.k + self.r
    }

    #[inline]
    pub const fn pad_bytes(&self, body_cbor_len: usize) -> usize {
        self.k * self.shard_size - body_cbor_len
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FecError {
    BodyLengthOutOfBounds(usize),
    InsufficientShards { needed: usize, got: usize },
    DuplicateShardIndex(u8),
    InvalidShardIndex { index: u8, total: usize },
    InvalidShardLength { index: u8, expected: usize, actual: usize },
    SingularMatrix,
    NonZeroTrailingPadding,
}

impl fmt::Display for FecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BodyLengthOutOfBounds(n) => write!(f, "BlockBody length {n} out of bounds"),
            Self::InsufficientShards { needed, got } => {
                write!(f, "need {needed} shards to decode, got {got}")
            }
            Self::DuplicateShardIndex(i) => write!(f, "duplicate shard index {i}"),
            Self::InvalidShardIndex { index, total } => {
                write!(f, "shard index {index} >= total shards {total}")
            }
            Self::InvalidShardLength {
                index,
                expected,
                actual,
            } => write!(
                f,
                "shard {index} length mismatch: expected {expected}, got {actual}"
            ),
            Self::SingularMatrix => write!(f, "singular GF(2^8) decode matrix"),
            Self::NonZeroTrailingPadding => write!(f, "non-zero trailing RS-FEC padding bytes"),
        }
    }
}

impl core::error::Error for FecError {}

struct Gf256Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

const GF: Gf256Tables = {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF256_POLY;
        }
        i += 1;
    }
    let mut j = 255;
    while j < 512 {
        exp[j] = exp[j - 255];
        j += 1;
    }
    Gf256Tables { exp, log }
};

#[inline]
pub const fn gf256_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF.exp[(GF.log[a as usize] as usize) + (GF.log[b as usize] as usize)]
    }
}

#[inline]
pub const fn gf256_inv(a: u8) -> u8 {
    assert!(a != 0, "GF(2^8) inverse of 0");
    GF.exp[255 - (GF.log[a as usize] as usize)]
}

#[inline]
fn build_mul_lut(coeff: u8) -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut v = 0usize;
    while v < 256 {
        lut[v] = gf256_mul(coeff, v as u8);
        v += 1;
    }
    lut
}

/// Unique deterministic mapping `body_cbor_len -> FecParams` (`SPEC-01 §3.4`).
pub fn s2d_fec_params(body_cbor_len: usize) -> Result<FecParams, FecError> {
    if body_cbor_len == 0 || body_cbor_len > MAX_BLOCK_BODY_BYTES {
        return Err(FecError::BodyLengthOutOfBounds(body_cbor_len));
    }
    if body_cbor_len <= FEC_SINGLE_SHARD_THRESHOLD {
        return Ok(FecParams {
            fec_scheme: FEC_SCHEME_RAW_SINGLE,
            k: 1,
            r: 0,
            shard_size: body_cbor_len,
        });
    }
    let k = body_cbor_len.div_ceil(FEC_SINGLE_SHARD_THRESHOLD);
    let r = k.div_ceil(4);
    let shard_size = body_cbor_len.div_ceil(k);
    debug_assert!((2..=16).contains(&k));
    debug_assert!((1..=4).contains(&r));
    debug_assert!((131_073..=262_144).contains(&shard_size));
    Ok(FecParams {
        fec_scheme: FEC_SCHEME_RS_GF256_256K,
        k,
        r,
        shard_size,
    })
}

/// Systematic Cauchy RS-FEC encoder over `GF(2^8) / 0x11D`: `M[p, j] = inv((k + p) ^ j)`.
pub fn s2d_rs_encode(raw: &[u8]) -> Result<(FecParams, Vec<Vec<u8>>), FecError> {
    let params = s2d_fec_params(raw.len())?;
    if params.fec_scheme == FEC_SCHEME_RAW_SINGLE {
        return Ok((params, vec![raw.to_vec()]));
    }
    let k = params.k;
    let r = params.r;
    let sz = params.shard_size;
    let total = k + r;
    let mut shards = Vec::with_capacity(total);

    // Data shards 0..k (trailing pad bytes zero-filled)
    for j in 0..k {
        let start = j * sz;
        let mut s = vec![0u8; sz];
        if start < raw.len() {
            let copy_len = core::cmp::min(sz, raw.len() - start);
            s[..copy_len].copy_from_slice(&raw[start..start + copy_len]);
        }
        shards.push(s);
    }

    // Parity shards k..k+r
    for p in 0..r {
        let mut acc = vec![0u8; sz];
        for (j, dj) in shards.iter().enumerate().take(k) {
            let coeff = gf256_inv(((k + p) ^ j) as u8);
            let lut = build_mul_lut(coeff);
            for b in 0..sz {
                acc[b] ^= lut[dj[b] as usize];
            }
        }
        shards.push(acc);
    }
    Ok((params, shards))
}

fn invert_gf256_matrix(mat: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, FecError> {
    let n = mat.len();
    let mut aug: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let mut row = Vec::with_capacity(2 * n);
            row.extend_from_slice(&mat[i]);
            for j in 0..n {
                row.push(if i == j { 1 } else { 0 });
            }
            row
        })
        .collect();

    for col in 0..n {
        let piv = (col..n)
            .find(|&r| aug[r][col] != 0)
            .ok_or(FecError::SingularMatrix)?;
        if piv != col {
            aug.swap(col, piv);
        }
        let inv_p = gf256_inv(aug[col][col]);
        for cell in aug[col].iter_mut().take(2 * n) {
            *cell = gf256_mul(*cell, inv_p);
        }
        for r in 0..n {
            if r != col && aug[r][col] != 0 {
                let factor = aug[r][col];
                for c in 0..2 * n {
                    let delta = gf256_mul(factor, aug[col][c]);
                    aug[r][c] ^= delta;
                }
            }
        }
    }
    Ok(aug.into_iter().map(|row| row[n..].to_vec()).collect())
}

/// Reconstruct exact `CanonicalCBOR(BlockBody)` from any `k` verified shards (`SPEC-01 §3.4`).
/// Enforces zero trailing padding bytes.
pub fn s2d_rs_decode(body_cbor_len: usize, received: &[(u8, &[u8])]) -> Result<Vec<u8>, FecError> {
    let params = s2d_fec_params(body_cbor_len)?;
    let total = params.total_shards();
    let sz = params.shard_size;

    let mut sorted: Vec<(u8, &[u8])> = received.to_vec();
    sorted.sort_by_key(|&(idx, _)| idx);
    for w in sorted.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(FecError::DuplicateShardIndex(w[0].0));
        }
    }
    for &(idx, bytes) in &sorted {
        if (idx as usize) >= total {
            return Err(FecError::InvalidShardIndex { index: idx, total });
        }
        if bytes.len() != sz {
            return Err(FecError::InvalidShardLength {
                index: idx,
                expected: sz,
                actual: bytes.len(),
            });
        }
    }
    if sorted.len() < params.k {
        return Err(FecError::InsufficientShards {
            needed: params.k,
            got: sorted.len(),
        });
    }
    if params.fec_scheme == FEC_SCHEME_RAW_SINGLE {
        return Ok(sorted[0].1.to_vec());
    }

    let k = params.k;
    let chosen = &sorted[..k];

    // Fast path: all k data shards 0..k present verbatim
    if chosen.iter().enumerate().all(|(i, &(idx, _))| idx as usize == i) {
        let mut padded = Vec::with_capacity(k * sz);
        for &(_, bytes) in chosen {
            padded.extend_from_slice(bytes);
        }
        if padded[body_cbor_len..].iter().any(|&b| b != 0) {
            return Err(FecError::NonZeroTrailingPadding);
        }
        padded.truncate(body_cbor_len);
        return Ok(padded);
    }

    let mut sub = Vec::with_capacity(k);
    for &(idx, _) in chosen {
        let idx_usize = idx as usize;
        let row = if idx_usize < k {
            (0..k).map(|j| if j == idx_usize { 1 } else { 0 }).collect()
        } else {
            (0..k).map(|j| gf256_inv((idx_usize ^ j) as u8)).collect()
        };
        sub.push(row);
    }
    let inv_sub = invert_gf256_matrix(&sub)?;

    let mut padded = Vec::with_capacity(k * sz);
    for inv_row in inv_sub.iter().take(k) {
        let mut out_shard = vec![0u8; sz];
        for (col, &coeff) in inv_row.iter().enumerate().take(k) {
            if coeff != 0 {
                let lut = build_mul_lut(coeff);
                let src = chosen[col].1;
                for b in 0..sz {
                    out_shard[b] ^= lut[src[b] as usize];
                }
            }
        }
        padded.extend_from_slice(&out_shard);
    }
    if padded[body_cbor_len..].iter().any(|&b| b != 0) {
        return Err(FecError::NonZeroTrailingPadding);
    }
    padded.truncate(body_cbor_len);
    Ok(padded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rs_fec_schedule_and_padding_check() {
        let p_full = s2d_fec_params(MAX_BLOCK_BODY_BYTES).unwrap();
        assert_eq!(p_full.fec_scheme, 1);
        assert_eq!(p_full.k, 16);
        assert_eq!(p_full.r, 4);
        assert_eq!(p_full.shard_size, 261_088);
        assert_eq!(p_full.pad_bytes(MAX_BLOCK_BODY_BYTES), 0);

        // 262,145 B -> k=2, r=1, shard_size=131,073, pad=1
        let data: Vec<u8> = (0..262_145).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        let (p, shards) = s2d_rs_encode(&data).unwrap();
        assert_eq!((p.fec_scheme, p.k, p.r, p.shard_size, shards.len()), (1, 2, 1, 131_073, 3));
        // Recover dropping shard 0
        let rec = s2d_rs_decode(data.len(), &[(1, shards[1].as_slice()), (2, shards[2].as_slice())]).unwrap();
        assert_eq!(rec, data);
        // Corrupt trailing pad byte -> must reject
        let mut bad_s1 = shards[1].clone();
        bad_s1[131_072] ^= 1;
        assert_eq!(
            s2d_rs_decode(data.len(), &[(0, shards[0].as_slice()), (1, bad_s1.as_slice())]),
            Err(FecError::NonZeroTrailingPadding)
        );
    }
}
