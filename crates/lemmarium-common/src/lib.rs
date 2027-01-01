#![forbid(unsafe_code)]

//! Lightweight shared utilities for `lemmarium-node`, `lemmarium-cli`, and `lemmascan`.
//!
//! Intentionally keeps a minimal dependency footprint (zero P2P/QUIC/HTTP/SQLite/Verifier deps)
//! so `lemmarium-cli` and `lemmascan` never pull in the full consensus node runtime.

pub mod fs_utils;
pub mod node_keys;
pub mod rpc_codec;
pub mod rpc_error;
pub mod strict_json;
pub mod zstd_codec;

use lemmarium_crypto::Hash32;
use lemmarium_protocol::bundles::{GoalBundleManifest, StubBundleManifest};
use lemmarium_protocol::snapshot::StateSnapshotManifest;
use lemmarium_protocol::state_view::StateTreeId;

/// Single state-tree mutation persisted per block for `lmr_getBlocks(detail = "results"|"full")`.
pub type StateLeafMutation = (StateTreeId, Vec<u8>, Option<Vec<u8>>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BundleKind {
    State,
    Goals,
    Stubs,
}

impl BundleKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "state" => Some(Self::State),
            "goals" => Some(Self::Goals),
            "stubs" => Some(Self::Stubs),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Goals => "goals",
            Self::Stubs => "stubs",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleManifest {
    State(StateSnapshotManifest),
    Goals(GoalBundleManifest),
    Stubs(StubBundleManifest),
}

impl BundleManifest {
    pub fn height(&self) -> u64 {
        match self {
            Self::State(m) => m.height,
            Self::Goals(m) => m.height,
            Self::Stubs(m) => m.height,
        }
    }

    pub fn manifest_sha256(&self) -> Hash32 {
        match self {
            Self::State(m) => m.manifest_sha256(),
            Self::Goals(m) => m.manifest_sha256(),
            Self::Stubs(m) => m.manifest_sha256(),
        }
    }

    pub fn chunk_count(&self) -> usize {
        match self {
            Self::State(m) => m.chunk_hashes.len(),
            Self::Goals(m) => m.chunk_hashes.len(),
            Self::Stubs(m) => m.chunk_hashes.len(),
        }
    }
}

/// Returns `true` iff a `tx_status` lifecycle string is terminal (no further transitions).
pub fn is_terminal_tx_status(status: &str) -> bool {
    matches!(
        status,
        "FINALIZED"
            | "REJECTED"
            | "REJECTED_REVOKED"
            | "EXPIRED"
            | "REVOKED"
            | "SUPERSEDED"
    )
}
