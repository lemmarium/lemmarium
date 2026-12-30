//! `SPEC-05 §4.2 & §5`: Zero-Trust `GoalBundle` / `StubBundle` Catalog Schemas,
//! Wallet Concurrency Window `W(w)`, Static Source/Namespace Preflight Rules,
//! and Pure `#![no_std]` Light-Client 256-bit JMT Stub Verification.
//!
//! Strictly `#![no_std] + alloc`, zero async, zero IO, zero RNG, `wasm32-unknown-unknown` clean!


mod catalog_bundles;
mod light_verify;
mod static_scan;
#[cfg(test)]
mod tests;

use crate::types::Lemma;

pub use self::catalog_bundles::{
    BundleError, GoalBundleManifest, GoalBundlePayload, StubBundleManifest, StubBundlePayload,
    verify_goal_bundle, verify_stub_bundle,
};
pub use self::light_verify::{
    FreshnessStatus, LightStubResponse, LightStubVerifyError, PreconfirmAnchor, StubStateStatus,
    VerifiedLightStub, check_header_freshness, verify_light_stub_response,
};
pub use self::static_scan::{
    PreflightStaticError, RESERVED_LEAN_ROOTS, is_reserved_lean_root, scan_static_escapes,
    validate_module_namespace,
};

// ---------------------------------------------------------------------------
// 1. Wallet Concurrency Window `W(w)` (`LEMMARIUM-WHITEPAPER §10.7`, `SPEC-05 §3.3`)
// ---------------------------------------------------------------------------

/// Local pending compile concurrency cap `W(w) = min(16, max(1, floor(balance / (60 * base_rate))))`.
#[inline]
pub fn wallet_concurrency_window(balance_lemma: Lemma, block_base_rate: Lemma) -> u64 {
    let denom = 60u128.saturating_mul(block_base_rate.max(1) as u128);
    let slots = (balance_lemma as u128) / denom;
    (slots.clamp(1, 16)) as u64
}
