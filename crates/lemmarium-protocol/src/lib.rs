#![no_std]
#![forbid(unsafe_code)]

//! Lemmarium pure synchronous protocol core (`SPEC-01..04 v1.0.0-rc14`).
//!
//! Architecture invariants (`dev-roadmap.md §2.1`):
//! - `#![no_std] + alloc`, zero `async`, zero `tokio`, zero IO, zero wall clock, zero RNG.
//! - Direct `wasm32-unknown-unknown` compilation for browser wallets & SDKs.
//! - Byte-for-byte parity with `lemmarium-specs` tag `spec-v1.0.0-rc14`.

extern crate alloc;

pub mod cbor;
pub mod consensus;
pub mod economics;
pub mod executor;
pub mod fec;
pub mod lean_canon;
pub mod merkle;
pub mod params;
pub mod patch_dag;
pub mod settlement;
pub mod snapshot;
pub mod state_leaves;
pub mod state_view;
pub mod types;

/// Locked `lemmarium-specs` release tag.
pub const LOCKED_SPEC_TAG: &str = "spec-v1.0.0-rc14";

/// Locked `lemmarium-specs/spec-vectors/golden_vectors.json` `spec_version` string.
pub const LOCKED_SPEC_VERSION: &str = "v1.0.0-rc14";

/// Locked `lemmarium-specs/spec-vectors/golden_vectors.json` exact SHA-256 hex digest.
pub const LOCKED_GOLDEN_VECTORS_SHA256: &str =
    "34c73d4b4211300ea5476c25b0c54acd1eacf57649be6b3f5472e624c6e0c89b";

/// `1 QED = 1_000_000_000 lemma`.
pub const LEMMA_PER_QED: u64 = 1_000_000_000;
