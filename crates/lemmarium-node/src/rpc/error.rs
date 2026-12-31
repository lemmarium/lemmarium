//! SPEC-05 §2.3 & §2.4: Re-exports canonical RpcError & sanitizers from lemmarium-common
//! plus node-specific From<BundleLookupError> and From<RpcTxError> conversions.

use serde_json::json;

pub use lemmarium_common::rpc_error::*;

use crate::bundles::BundleLookupError;
use crate::p2p::rpc_bridge::RpcTxError;

impl From<BundleLookupError> for RpcError {
    fn from(e: BundleLookupError) -> Self {
        match e {
            BundleLookupError::FeatureDisabled => {
                Self::feature_disabled("bundle serving disabled on this node")
            }
            BundleLookupError::NotFound => Self::not_found("bundle checkpoint or chunk not found"),
            BundleLookupError::Io(msg) => Self::internal_error(msg),
        }
    }
}

impl From<RpcTxError> for RpcError {
    fn from(e: RpcTxError) -> Self {
        match e {
            RpcTxError::BadTxOrSource {
                message,
                stderr_preview,
            } => Self {
                code: CODE_BAD_TX_OR_SOURCE,
                error_code: "BAD_TX_OR_SOURCE",
                retryable: false,
                message,
                details: match stderr_preview {
                    Some(p) => json!({ "stderr_preview": sanitize_stderr_preview(&p) }),
                    None => json!({}),
                },
            },
            RpcTxError::InsufficientFunds {
                required_lemma,
                balance_lemma,
                message,
            } => Self {
                code: CODE_INSUFFICIENT_FUNDS,
                error_code: "INSUFFICIENT_FUNDS",
                retryable: false,
                message,
                details: json!({
                    "required_lemma": required_lemma.to_string(),
                    "balance_lemma": balance_lemma.to_string(),
                }),
            },
            RpcTxError::ForbiddenNamespace(message) => Self {
                code: CODE_FORBIDDEN_NAMESPACE,
                error_code: "FORBIDDEN_NAMESPACE",
                retryable: false,
                message,
                details: json!({}),
            },
            RpcTxError::SequenceConflict {
                message,
                expected_seq,
                expires_at_block,
            } => Self {
                code: CODE_SEQUENCE_CONFLICT,
                error_code: "SEQUENCE_CONFLICT",
                retryable: false,
                message,
                details: json!({
                    "expected_seq": expected_seq.to_string(),
                    "expires_at_block": expires_at_block.map(|h| h.to_string()),
                }),
            },
            RpcTxError::StateConflict(message) => Self {
                code: CODE_STATE_CONFLICT,
                error_code: "STATE_CONFLICT",
                retryable: false,
                message,
                details: json!({}),
            },
            RpcTxError::PayloadTooLarge(message) => Self::payload_too_large(message),
            RpcTxError::RateLimited(message) => Self::rate_limited(message),
            RpcTxError::ChainHalted(message) => Self {
                code: CODE_CHAIN_HALTED,
                error_code: "CHAIN_HALTED",
                retryable: true,
                message,
                details: json!({}),
            },
        }
    }
}

