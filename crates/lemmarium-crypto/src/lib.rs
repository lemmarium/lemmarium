#![no_std]
#![forbid(unsafe_code)]

//! Lemmarium crypto-agility abstraction layer (`SPEC-01 §0.1, §0.4`).
//!
//! Pure `#![no_std] + alloc`, zero async, zero IO, zero wall clock, zero implicit OS RNG.
//! Supports:
//! - SHA-256 (`Hash32`, `WalletId`, `NodeId`)
//! - `alg_id = 1`: `Ed25519` (`verify_strict`, 32 B pk / 64 B sig)
//! - `alg_id = 2`: `ML-DSA-44` (NIST FIPS 204 default, empty context `b""`, 1,312 B pk / 2,420 B sig)
//! - `seed_alg_id = 1`: `BLS12-381` RFC 9380 `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`
//!   (48 B G1 pk / 96 B G2 sig, pure-Rust default with optional `blst-backend` feature).

extern crate alloc;

pub mod auth;
pub mod bls;
pub mod sha256;

use core::fmt;

pub use auth::{
    AuthKeypair, AuthPubKey, AuthSig, DEFAULT_ENABLED_SIG_ALGS, ED25519_PK_LEN, ED25519_SIG_LEN,
    ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, derive_node_id,
    derive_wallet_id, verify_auth_sig,
};
pub use bls::{
    BLS_POP_DST, BLS12_381_PK_LEN, BLS12_381_SIG_LEN, BlsSecretKey, DEFAULT_ENABLED_SEED_ALGS,
    SEED_ALG_BLS12_381, SeedPubKey, SeedReveal, validate_seed_pubkey, verify_seed_reveal,
};
pub use sha256::{Hash32, NodeId, WalletId, sha256, sha256_slices};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    UnsupportedSignatureAlgorithm(u8),
    UnsupportedSeedAlgorithm(u8),
    AlgorithmMismatch { pubkey_alg: u8, sig_alg: u8 },
    InvalidPublicKeyLength { alg_id: u8, expected: usize, actual: usize },
    InvalidSignatureLength { alg_id: u8, expected: usize, actual: usize },
    InvalidPublicKeyEncoding,
    InvalidSignatureEncoding,
    IdentityPublicKeyForbidden,
    VerificationFailed,
    SigningFailed(&'static str),
    InvalidKeyMaterial(&'static str),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSignatureAlgorithm(a) => {
                write!(f, "unsupported signature algorithm id {a}")
            }
            Self::UnsupportedSeedAlgorithm(a) => write!(f, "unsupported seed algorithm id {a}"),
            Self::AlgorithmMismatch { pubkey_alg, sig_alg } => {
                write!(f, "algorithm mismatch: pubkey alg {pubkey_alg} != sig alg {sig_alg}")
            }
            Self::InvalidPublicKeyLength { alg_id, expected, actual } => write!(
                f,
                "invalid public key length for alg {alg_id}: expected {expected}, got {actual}"
            ),
            Self::InvalidSignatureLength { alg_id, expected, actual } => write!(
                f,
                "invalid signature length for alg {alg_id}: expected {expected}, got {actual}"
            ),
            Self::InvalidPublicKeyEncoding => write!(f, "invalid public key encoding or subgroup"),
            Self::InvalidSignatureEncoding => write!(f, "invalid signature encoding or subgroup"),
            Self::IdentityPublicKeyForbidden => {
                write!(f, "identity / point-at-infinity public key forbidden")
            }
            Self::VerificationFailed => write!(f, "signature verification failed"),
            Self::SigningFailed(msg) => write!(f, "signing failed: {msg}"),
            Self::InvalidKeyMaterial(msg) => write!(f, "invalid key material: {msg}"),
        }
    }
}

impl core::error::Error for CryptoError {}
