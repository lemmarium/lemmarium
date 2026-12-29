#![no_std]
#![forbid(unsafe_code)]

//! Lemmarium pure synchronous protocol core (`SPEC-01..04 v1.0.0-rc17`).
//!
//! Architecture invariants (`dev-roadmap.md §2.1`):
//! - `#![no_std] + alloc`, zero `async`, zero `tokio`, zero IO, zero wall clock, zero RNG.
//! - Direct `wasm32-unknown-unknown` compilation for browser wallets & SDKs.
//! - Byte-for-byte parity with `lemmarium-specs` tag `spec-v1.0.0-rc17`.

extern crate alloc;

pub mod bundles;
pub mod cbor;
pub mod consensus;
pub mod economics;
pub mod executor;
pub mod fec;
pub mod lean_canon;
pub mod merkle;
pub mod params;
pub mod patch_dag;
pub mod seal;
pub mod settlement;
pub mod snapshot;
pub mod state_leaves;
pub mod state_view;
pub mod types;

/// Locked `lemmarium-specs` release tag.
pub const LOCKED_SPEC_TAG: &str = "spec-v1.0.0-rc17";

/// Locked `lemmarium-specs/spec-vectors/golden_vectors.json` `spec_version` string.
pub const LOCKED_SPEC_VERSION: &str = "v1.0.0-rc17";

/// Locked `lemmarium-specs/spec-vectors/golden_vectors.json` exact SHA-256 hex digest.
pub const LOCKED_GOLDEN_VECTORS_SHA256: &str =
    "f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9";

/// `1 QED = 1_000_000_000 lemma`.
pub const LEMMA_PER_QED: u64 = 1_000_000_000;
