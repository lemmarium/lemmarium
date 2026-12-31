//! Bounded single-frame streaming Zstd codecs (`SPEC-01 §0.2 #5`, `SPEC-03 §3.1`).
//!
//! Enforces `window_log <= 19` (`512 KiB`), no dictionary, exact single-frame EOF (no trailing
//! bytes or concatenated frames), and hard defensive raw/compressed size ceilings against zip bombs.

use std::fmt;
use std::io::{Cursor, Read, Write};

pub const WIRE_ZSTD_LEVEL: i32 = 3;
/// Default compression level for `lemmarium-cli` proof submissions (`SPEC-01 §0.2 #5`).
pub const CLI_SUBMIT_ZSTD_DEFAULT_LEVEL: i32 = 6;
/// Escalation levels tried when a CLI submission exceeds the `64 KiB` wire entry budget.
pub const CLI_SUBMIT_ZSTD_ESCALATION_LEVELS: [i32; 2] = [15, 19];
/// Compression level for network-resident `0x80` `stub_lean_zstd` outputs.
pub const STUB_ZSTD_LEVEL: i32 = 9;
/// Compression level for offline Epoch bundles & `genesis-goals.cbor.zst`.
pub const OFFLINE_BUNDLE_ZSTD_LEVEL: i32 = 12;
pub const WIRE_ZSTD_WINDOW_LOG: u32 = 19; // 512 KiB (`SPEC-03 §3.1`)
pub const MAX_WIRE_ZSTD_BYTES: usize = 262_656; // 256 KiB + 512 B
pub const MAX_RAW_BLOB_BYTES: usize = 262_144; // 256 KiB
pub const MAX_GOAL_STMT_RAW_BYTES: usize = 32_768; // 32 KiB (`SPEC-01 §1.5/1.7`)
pub const MAX_TX_TOTAL_RAW_BYTES: usize = 384 * 1024; // 384 KiB (`SPEC-01 §1.2/1.7`)
/// Hard defensive ceiling on `decode_wire_zstd` output (`16 MiB`).
pub const MAX_DECODE_ZSTD_RAW_BYTES: usize = 16 * 1024 * 1024;
/// Maximum compressed size of `genesis-goals.cbor.zst` (`1 MiB`, `SPEC-01:707`).
pub const MAX_GENESIS_GOALS_ZSTD_BYTES: usize = 1024 * 1024;
/// Maximum decompressed canonical CBOR size of `genesis-goals.cbor.zst` (`16 MiB`, `SPEC-01:707`).
pub const MAX_GENESIS_GOALS_RAW_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZstdCodecError {
    Zstd(String),
    PayloadTooLarge { actual: usize, max: usize },
    IntegrityMismatch(&'static str),
}

impl fmt::Display for ZstdCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ZstdCodecError {}

/// Bounded streaming Zstd compressor with explicit level (`window_log = 19`, single frame, no dict).
pub fn zstd_compress_bounded_with_level(raw: &[u8], level: i32) -> Result<Vec<u8>, std::io::Error> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), level)?;
    enc.window_log(WIRE_ZSTD_WINDOW_LOG)?;
    enc.write_all(raw)?;
    enc.finish()
}

/// Bounded streaming single-frame Zstd decompressor (`window_log <= 19`, exact trailing-EOF check,
/// capped at `min(max_raw_bytes, MAX_DECODE_ZSTD_RAW_BYTES)`). Returns `Ok(None)` if decompressed
/// bytes exceed the effective cap.
pub fn zstd_decompress_bounded(
    zstd_bytes: &[u8],
    max_raw_bytes: usize,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    let capped_max = max_raw_bytes.min(MAX_DECODE_ZSTD_RAW_BYTES);
    let mut dec = zstd::stream::read::Decoder::with_buffer(Cursor::new(zstd_bytes))?.single_frame();
    dec.window_log_max(WIRE_ZSTD_WINDOW_LOG)?;
    let mut out = Vec::new();
    let limit = (capped_max as u64).saturating_add(1);
    dec.by_ref().take(limit).read_to_end(&mut out)?;
    if out.len() > capped_max {
        return Ok(None);
    }
    let cursor = dec.finish();
    if cursor.position() as usize != zstd_bytes.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trailing bytes or concatenated multi-frame zstd stream forbidden",
        ));
    }
    Ok(Some(out))
}

/// Encode raw source/statement/evidence bytes into standard wire Zstd (`SPEC-01 §0.2 #5`, `SPEC-03 §3.1`)
/// at an explicit compression `level`: single frame, no dictionary, `window_log <= 19`, `<= 262,656 B`.
pub fn encode_wire_zstd_with_level(raw: &[u8], level: i32) -> Result<Vec<u8>, ZstdCodecError> {
    if raw.is_empty() {
        return Err(ZstdCodecError::IntegrityMismatch("empty blob forbidden"));
    }
    if raw.len() > MAX_RAW_BLOB_BYTES {
        return Err(ZstdCodecError::PayloadTooLarge {
            actual: raw.len(),
            max: MAX_RAW_BLOB_BYTES,
        });
    }
    let out = zstd_compress_bounded_with_level(raw, level)
        .map_err(|e| ZstdCodecError::Zstd(e.to_string()))?;
    if out.len() > MAX_WIRE_ZSTD_BYTES {
        return Err(ZstdCodecError::PayloadTooLarge {
            actual: out.len(),
            max: MAX_WIRE_ZSTD_BYTES,
        });
    }
    Ok(out)
}

/// Encode raw source/statement/evidence bytes into standard wire Zstd (`level = 3`).
pub fn encode_wire_zstd(raw: &[u8]) -> Result<Vec<u8>, ZstdCodecError> {
    encode_wire_zstd_with_level(raw, WIRE_ZSTD_LEVEL)
}

/// Streaming bounded single-frame wire Zstd decoder enforcing `window_log <= 19`, exact single-frame
/// EOF, and defensive `min(max_raw_bytes, MAX_DECODE_ZSTD_RAW_BYTES)` anti-zip-bomb limit.
pub fn decode_wire_zstd(zstd_bytes: &[u8], max_raw_bytes: usize) -> Result<Vec<u8>, ZstdCodecError> {
    if zstd_bytes.is_empty() {
        return Err(ZstdCodecError::Zstd("empty zstd frame".into()));
    }
    let capped_max = max_raw_bytes.min(MAX_DECODE_ZSTD_RAW_BYTES);
    let Some(out) = zstd_decompress_bounded(zstd_bytes, capped_max)
        .map_err(|e| ZstdCodecError::Zstd(e.to_string()))?
    else {
        return Err(ZstdCodecError::PayloadTooLarge {
            actual: capped_max.saturating_add(1),
            max: capped_max,
        });
    };
    if out.is_empty() {
        return Err(ZstdCodecError::IntegrityMismatch(
            "decompressed blob is empty",
        ));
    }
    Ok(out)
}

/// Encode canonical CBOR `genesis-goals` bytes into a single-frame Zstd archive (`SPEC-01:707`):
/// `1 ..= 16 MiB` raw, single frame, `level = 12`, `window_log <= 19`, `<= 1 MiB` compressed.
pub fn encode_genesis_goals_zstd(raw: &[u8]) -> Result<Vec<u8>, ZstdCodecError> {
    if raw.is_empty() {
        return Err(ZstdCodecError::IntegrityMismatch(
            "empty genesis goals payload forbidden",
        ));
    }
    if raw.len() > MAX_GENESIS_GOALS_RAW_BYTES {
        return Err(ZstdCodecError::PayloadTooLarge {
            actual: raw.len(),
            max: MAX_GENESIS_GOALS_RAW_BYTES,
        });
    }
    let out = zstd_compress_bounded_with_level(raw, OFFLINE_BUNDLE_ZSTD_LEVEL)
        .map_err(|e| ZstdCodecError::Zstd(e.to_string()))?;
    if out.len() > MAX_GENESIS_GOALS_ZSTD_BYTES {
        return Err(ZstdCodecError::PayloadTooLarge {
            actual: out.len(),
            max: MAX_GENESIS_GOALS_ZSTD_BYTES,
        });
    }
    Ok(out)
}

/// Streaming bounded single-frame Zstd decoder for `genesis-goals.cbor.zst` (`SPEC-01:707`).
pub fn decode_genesis_goals_zstd(zstd_bytes: &[u8]) -> Result<Vec<u8>, ZstdCodecError> {
    if zstd_bytes.is_empty() {
        return Err(ZstdCodecError::Zstd("empty zstd frame".into()));
    }
    if zstd_bytes.len() > MAX_GENESIS_GOALS_ZSTD_BYTES {
        return Err(ZstdCodecError::PayloadTooLarge {
            actual: zstd_bytes.len(),
            max: MAX_GENESIS_GOALS_ZSTD_BYTES,
        });
    }
    let Some(out) = zstd_decompress_bounded(zstd_bytes, MAX_GENESIS_GOALS_RAW_BYTES)
        .map_err(|e| ZstdCodecError::Zstd(e.to_string()))?
    else {
        return Err(ZstdCodecError::PayloadTooLarge {
            actual: MAX_GENESIS_GOALS_RAW_BYTES.saturating_add(1),
            max: MAX_GENESIS_GOALS_RAW_BYTES,
        });
    };
    if out.is_empty() {
        return Err(ZstdCodecError::IntegrityMismatch(
            "decompressed genesis goals payload is empty",
        ));
    }
    Ok(out)
}

/// Compress an offline Epoch bundle CBOR payload with streaming Zstd (`level = 12`, `window_log = 19`).
pub fn compress_bundle_zstd(raw_cbor: &[u8]) -> Result<Vec<u8>, String> {
    zstd_compress_bounded_with_level(raw_cbor, OFFLINE_BUNDLE_ZSTD_LEVEL)
        .map_err(|e| format!("bundle zstd compress: {e}"))
}

/// Decompress a bundle payload with bounded `window_log` and explicit max byte cap.
pub fn decompress_bundle_zstd(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    match zstd_decompress_bounded(compressed, max_bytes).map_err(|e| e.to_string())? {
        Some(out) => Ok(out),
        None => Err(format!("decompressed bundle exceeds {max_bytes} B cap")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::sha256;

    fn zstd_compress_bounded(raw: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        zstd_compress_bounded_with_level(raw, WIRE_ZSTD_LEVEL)
    }

    fn compressible_payload(len: usize) -> Vec<u8> {
        let template = b"theorem genesis_goal_seed (n : Nat) : n + 0 = n := Nat.add_zero n\n";
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let rem = len - out.len();
            let take = rem.min(template.len());
            out.extend_from_slice(&template[..take]);
        }
        out
    }

    fn incompressible_payload(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut counter = 0u64;
        while out.len() < len {
            let block = sha256(&counter.to_be_bytes());
            let rem = len - out.len();
            let take = rem.min(block.len());
            out.extend_from_slice(&block[..take]);
            counter += 1;
        }
        out
    }

    #[test]
    fn genesis_goals_zstd_roundtrip_on_audit_repro_sizes() {
        let empty_cbor = [0x80u8];
        let enc_empty_cbor = encode_genesis_goals_zstd(&empty_cbor).unwrap();
        assert_eq!(decode_genesis_goals_zstd(&enc_empty_cbor).unwrap(), empty_cbor);
        assert_eq!(
            encode_genesis_goals_zstd(&[]),
            Err(ZstdCodecError::IntegrityMismatch(
                "empty genesis goals payload forbidden"
            ))
        );

        for size in [262_144usize, 262_145usize, 1_048_577usize] {
            let raw = compressible_payload(size);
            let encoded = encode_genesis_goals_zstd(&raw)
                .unwrap_or_else(|e| panic!("encode_genesis_goals_zstd failed for {size} B: {e}"));
            assert!(encoded.len() <= MAX_GENESIS_GOALS_ZSTD_BYTES);
            let decoded = decode_genesis_goals_zstd(&encoded)
                .unwrap_or_else(|e| panic!("decode_genesis_goals_zstd failed for {size} B: {e}"));
            assert_eq!(decoded, raw);
        }

        let over_wire = compressible_payload(262_145);
        assert_eq!(
            encode_wire_zstd(&over_wire),
            Err(ZstdCodecError::PayloadTooLarge {
                actual: 262_145,
                max: MAX_RAW_BLOB_BYTES,
            })
        );
    }

    #[test]
    fn genesis_goals_zstd_rejects_oversized_compressed_and_raw() {
        let incompressible = incompressible_payload(MAX_GENESIS_GOALS_ZSTD_BYTES + 64 * 1024);
        match encode_genesis_goals_zstd(&incompressible) {
            Err(ZstdCodecError::PayloadTooLarge { actual, max }) => {
                assert!(actual > MAX_GENESIS_GOALS_ZSTD_BYTES);
                assert_eq!(max, MAX_GENESIS_GOALS_ZSTD_BYTES);
            }
            other => panic!("expected PayloadTooLarge for >1 MiB compressed, got: {other:?}"),
        }

        let oversized_zstd = zstd_compress_bounded(&incompressible).unwrap();
        assert!(oversized_zstd.len() > MAX_GENESIS_GOALS_ZSTD_BYTES);
        assert_eq!(
            decode_genesis_goals_zstd(&oversized_zstd),
            Err(ZstdCodecError::PayloadTooLarge {
                actual: oversized_zstd.len(),
                max: MAX_GENESIS_GOALS_ZSTD_BYTES,
            })
        );

        let oversized_raw = vec![0x80u8; MAX_GENESIS_GOALS_RAW_BYTES + 1];
        assert_eq!(
            encode_genesis_goals_zstd(&oversized_raw),
            Err(ZstdCodecError::PayloadTooLarge {
                actual: MAX_GENESIS_GOALS_RAW_BYTES + 1,
                max: MAX_GENESIS_GOALS_RAW_BYTES,
            })
        );

        let bomb_zstd = zstd_compress_bounded(&oversized_raw).unwrap();
        assert!(bomb_zstd.len() <= MAX_GENESIS_GOALS_ZSTD_BYTES);
        assert_eq!(
            decode_genesis_goals_zstd(&bomb_zstd),
            Err(ZstdCodecError::PayloadTooLarge {
                actual: MAX_GENESIS_GOALS_RAW_BYTES + 1,
                max: MAX_GENESIS_GOALS_RAW_BYTES,
            })
        );

        assert!(matches!(
            decode_genesis_goals_zstd(&[]),
            Err(ZstdCodecError::Zstd(_))
        ));
        let empty_frame = zstd_compress_bounded(&[]).unwrap();
        assert_eq!(
            decode_genesis_goals_zstd(&empty_frame),
            Err(ZstdCodecError::IntegrityMismatch(
                "decompressed genesis goals payload is empty"
            ))
        );
        let one_frame = encode_genesis_goals_zstd(&[0x80]).unwrap();
        let mut two_frames = one_frame.clone();
        two_frames.extend_from_slice(&one_frame);
        assert!(matches!(
            decode_genesis_goals_zstd(&two_frames),
            Err(ZstdCodecError::Zstd(_))
        ));
    }

    #[test]
    fn tiered_zstd_levels_3_6_9_12_15_19_roundtrip_and_shrink_repetitive_lean_payloads() {
        let mut lean_bundle = Vec::with_capacity(96 * 1024);
        for i in 0..300u32 {
            lean_bundle.extend_from_slice(
                format!(
                    "theorem lemmarium_stub_{i:04} (n : Nat) : n + {m} = {m} + n := by omega\n\
                     -- dependency_anchor: Mathlib.Data.Nat.Prime.Defs section_{s}\n",
                    m = i % 17,
                    s = i % 23
                )
                .as_bytes(),
            );
        }
        let z3 = encode_wire_zstd_with_level(&lean_bundle, WIRE_ZSTD_LEVEL).unwrap();
        let z6 = encode_wire_zstd_with_level(&lean_bundle, CLI_SUBMIT_ZSTD_DEFAULT_LEVEL).unwrap();
        let z9 = encode_wire_zstd_with_level(&lean_bundle, STUB_ZSTD_LEVEL).unwrap();
        let z12 = encode_wire_zstd_with_level(&lean_bundle, OFFLINE_BUNDLE_ZSTD_LEVEL).unwrap();
        let z15 = encode_wire_zstd_with_level(&lean_bundle, CLI_SUBMIT_ZSTD_ESCALATION_LEVELS[0])
            .unwrap();
        let z19 = encode_wire_zstd_with_level(&lean_bundle, CLI_SUBMIT_ZSTD_ESCALATION_LEVELS[1])
            .unwrap();

        for (lvl, z) in [
            (WIRE_ZSTD_LEVEL, &z3),
            (CLI_SUBMIT_ZSTD_DEFAULT_LEVEL, &z6),
            (STUB_ZSTD_LEVEL, &z9),
            (OFFLINE_BUNDLE_ZSTD_LEVEL, &z12),
            (CLI_SUBMIT_ZSTD_ESCALATION_LEVELS[0], &z15),
            (CLI_SUBMIT_ZSTD_ESCALATION_LEVELS[1], &z19),
        ] {
            let decoded = decode_wire_zstd(z, lean_bundle.len()).unwrap();
            assert_eq!(decoded, lean_bundle, "roundtrip failed at zstd level {lvl}");
        }
        assert!(z12.len() <= z3.len());
        assert!(z19.len() <= z6.len());
    }
}
