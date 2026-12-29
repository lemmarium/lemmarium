//! Mandatory Stream 0 mutual `0x40 PEER_HELLO` authentication (`SPEC-01 §0.4 & §3.1`).
//!
//! Strictly binds `iroh::EndpointId` to on-chain consensus `NodeId` via `LMR_PEER_HELLO_V1`
//! signature and anchors `network` + original `genesis_hash`.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::EndpointId;
use iroh::endpoint::Connection;
use lemmarium_crypto::{AuthKeypair, AuthPubKey, AuthSig, Hash32, NodeId, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::{Network, PROTOCOL_VERSION_V1, PeerHello, TAG_PEER_HELLO};
use tokio::sync::Semaphore;

use crate::p2p::wire::{
    WireIoError, read_frame_expected_tag, read_frame_expected_tag_budgeted,
    write_typed_frame_timeout,
};

/// Unified Stream 0 mutual `0x40 PEER_HELLO` handshake budget (`6s` survives 1 lost packet
/// over 1,000ms intercontinental WAN links while still preventing slowloris DoS, `F-06`/`F-24`).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Debug)]
pub enum HandshakeError {
    Io(WireIoError),
    Connection(String),
    WrongTag(u8),
    ProtocolVersionMismatch { expected: u16, actual: u16 },
    NetworkOrGenesisMismatch,
    EndpointIdBindingMismatch,
    MissingOrMismatchedPubKey,
    InvalidSignature,
    SelfConnection,
    PeerRevoked,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HandshakeError {}

impl From<WireIoError> for HandshakeError {
    fn from(e: WireIoError) -> Self {
        Self::Io(e)
    }
}

/// Authenticated peer identity resulting from a successful Stream 0 `0x40` exchange.
#[derive(Clone, Debug)]
pub struct VerifiedPeer {
    pub node_id: NodeId,
    pub endpoint_id: EndpointId,
    pub auth_pubkey: AuthPubKey,
    pub latest_block: u64,
    pub latest_block_hash: Hash32,
    pub is_archive: bool,
    pub initial_rtt: Duration,
}

/// Construct and deterministically sign our local `0x40 PEER_HELLO`.
#[allow(clippy::too_many_arguments)]
pub fn build_peer_hello(
    network: Network,
    genesis_hash: Hash32,
    latest_block: u64,
    latest_block_hash: Hash32,
    is_archive: bool,
    keypair: &AuthKeypair,
    endpoint_id: EndpointId,
    nonce_seed: u64,
) -> PeerHello {
    let pk = keypair.public_key();
    let node_id = pk.derive_node_id();
    // F-08: Mix 256-bit OS CSPRNG entropy into every `0x40 PEER_HELLO` handshake nonce!
    let mut os_rand = [0u8; 32];
    getrandom::fill(&mut os_rand).expect("OS CSPRNG unavailable for PeerHello handshake nonce");
    let mut nonce_in = Vec::with_capacity(104);
    nonce_in.extend_from_slice(&node_id);
    nonce_in.extend_from_slice(endpoint_id.as_bytes());
    nonce_in.extend_from_slice(&nonce_seed.to_be_bytes());
    nonce_in.extend_from_slice(&os_rand);
    let handshake_nonce = sha256(&nonce_in);

    let mut hello = PeerHello {
        protocol_version: PROTOCOL_VERSION_V1,
        network,
        genesis_hash,
        latest_block,
        latest_block_hash,
        is_archive,
        observed_peer_addr: None,
        node_id,
        iroh_endpoint_id: *endpoint_id.as_bytes(),
        auth_pubkey_opt: Some(pk),
        handshake_nonce,
        handshake_sig: AuthSig {
            alg_id: keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let dig = hello.sign_digest();
    hello.handshake_sig = keypair.sign_deterministic(&dig).expect("sign");
    hello
}

/// Strictly verify an incoming `0x40 PEER_HELLO` against the authenticated QUIC `remote_endpoint_id`.
pub fn verify_peer_hello(
    hello: &PeerHello,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
    remote_endpoint_id: EndpointId,
    known_roster_pk: Option<&AuthPubKey>,
    enabled_sig_algs: &[u8],
    initial_rtt: Duration,
) -> Result<VerifiedPeer, HandshakeError> {
    if hello.protocol_version != PROTOCOL_VERSION_V1 {
        return Err(HandshakeError::ProtocolVersionMismatch {
            expected: PROTOCOL_VERSION_V1,
            actual: hello.protocol_version,
        });
    }
    if hello.network != expected_network || &hello.genesis_hash != expected_genesis_hash {
        return Err(HandshakeError::NetworkOrGenesisMismatch);
    }
    if hello.iroh_endpoint_id != *remote_endpoint_id.as_bytes() {
        return Err(HandshakeError::EndpointIdBindingMismatch);
    }

    let pk = if let Some(rpk) = known_roster_pk {
        if rpk.derive_node_id() != hello.node_id {
            return Err(HandshakeError::MissingOrMismatchedPubKey);
        }
        if let Some(inline_pk) = &hello.auth_pubkey_opt
            && inline_pk != rpk
        {
            return Err(HandshakeError::MissingOrMismatchedPubKey);
        }
        rpk.clone()
    } else {
        let Some(inline_pk) = &hello.auth_pubkey_opt else {
            return Err(HandshakeError::MissingOrMismatchedPubKey);
        };
        if inline_pk.derive_node_id() != hello.node_id {
            return Err(HandshakeError::MissingOrMismatchedPubKey);
        }
        inline_pk.clone()
    };

    let digest = hello.sign_digest();
    verify_auth_sig(&pk, &digest, &hello.handshake_sig, enabled_sig_algs)
        .map_err(|_| HandshakeError::InvalidSignature)?;

    Ok(VerifiedPeer {
        node_id: hello.node_id,
        endpoint_id: remote_endpoint_id,
        auth_pubkey: pk,
        latest_block: hello.latest_block,
        latest_block_hash: hello.latest_block_hash,
        is_archive: hello.is_archive,
        initial_rtt,
    })
}

/// Outbound dialer: opens Stream 0, sends our `0x40`, reads and verifies peer's `0x40`.
pub async fn perform_outbound_handshake<F>(
    conn: &Connection,
    local_hello: &PeerHello,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
    enabled_sig_algs: &[u8],
    lookup_roster_pk: F,
) -> Result<VerifiedPeer, HandshakeError>
where
    F: Fn(&NodeId) -> Option<AuthPubKey>,
{
    perform_outbound_handshake_checked(
        conn,
        local_hello,
        expected_network,
        expected_genesis_hash,
        enabled_sig_algs,
        lookup_roster_pk,
        |_| false,
    )
    .await
}

/// Outbound dialer with unified `3s` handshake timeout, self-connection rejection, and
/// `PREFIX_REVOKED` enforcement (`F-06`/`F-24`).
pub async fn perform_outbound_handshake_checked<F, R>(
    conn: &Connection,
    local_hello: &PeerHello,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
    enabled_sig_algs: &[u8],
    lookup_roster_pk: F,
    is_revoked: R,
) -> Result<VerifiedPeer, HandshakeError>
where
    F: Fn(&NodeId) -> Option<AuthPubKey>,
    R: Fn(&NodeId) -> bool,
{
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let t0 = Instant::now();
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| HandshakeError::Connection(e.to_string()))?;

        write_typed_frame_timeout(&mut send, TAG_PEER_HELLO, local_hello, HANDSHAKE_TIMEOUT)
            .await?;
        send.finish()
            .map_err(|e| HandshakeError::Connection(e.to_string()))?;

        let (frame, val) = read_frame_expected_tag(&mut recv, TAG_PEER_HELLO, HANDSHAKE_TIMEOUT)
            .await
            .map_err(|e| match e {
                WireIoError::UnexpectedTag { actual, .. } => HandshakeError::WrongTag(actual),
                other => HandshakeError::Io(other),
            })?;
        drop(frame);
        let peer_hello = PeerHello::from_cbor(&val).map_err(WireIoError::Cbor)?;
        if peer_hello.node_id == local_hello.node_id {
            return Err(HandshakeError::SelfConnection);
        }
        if is_revoked(&peer_hello.node_id) {
            return Err(HandshakeError::PeerRevoked);
        }
        let rtt = t0.elapsed();
        let known_pk = lookup_roster_pk(&peer_hello.node_id);
        verify_peer_hello(
            &peer_hello,
            expected_network,
            expected_genesis_hash,
            conn.remote_id(),
            known_pk.as_ref(),
            enabled_sig_algs,
            rtt,
        )
    })
    .await
    .map_err(|_| HandshakeError::Io(WireIoError::Timeout))?
}

/// Inbound listener: accepts Stream 0 FIRST, verifies peer's `0x40` BEFORE replying with our `0x40`.
/// Any non-`0x40` stream or bad signature rejects and closes the connection immediately.
pub async fn perform_inbound_handshake<F>(
    conn: &Connection,
    local_hello: &PeerHello,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
    enabled_sig_algs: &[u8],
    lookup_roster_pk: F,
) -> Result<VerifiedPeer, HandshakeError>
where
    F: Fn(&NodeId) -> Option<AuthPubKey>,
{
    perform_inbound_handshake_checked(
        conn,
        local_hello,
        expected_network,
        expected_genesis_hash,
        enabled_sig_algs,
        lookup_roster_pk,
        |_| false,
    )
    .await
}

/// Inbound listener with unified handshake timeout, self-connection rejection, and
/// `PREFIX_REVOKED` rejection BEFORE replying (`F-06`/`F-24`/`R3A-01`).
pub async fn perform_inbound_handshake_checked<F, R>(
    conn: &Connection,
    local_hello: &PeerHello,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
    enabled_sig_algs: &[u8],
    lookup_roster_pk: F,
    is_revoked: R,
) -> Result<VerifiedPeer, HandshakeError>
where
    F: Fn(&NodeId) -> Option<AuthPubKey>,
    R: Fn(&NodeId) -> bool,
{
    perform_inbound_handshake_inner(
        conn,
        local_hello,
        expected_network,
        expected_genesis_hash,
        enabled_sig_algs,
        lookup_roster_pk,
        is_revoked,
        None,
    )
    .await
}

/// Inbound listener enforcing BOTH 5-byte header `TAG_PEER_HELLO` filtering AND upfront inbound
/// byte-budget reservation from `inbound_budget_kib` before allocating/reading payload bytes,
/// releasing the byte-budget guard immediately after `PeerHello` decode (`R3A-01`).
#[allow(clippy::too_many_arguments)]
pub async fn perform_inbound_handshake_checked_budgeted<F, R>(
    conn: &Connection,
    local_hello: &PeerHello,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
    enabled_sig_algs: &[u8],
    lookup_roster_pk: F,
    is_revoked: R,
    inbound_budget_kib: &Arc<Semaphore>,
) -> Result<VerifiedPeer, HandshakeError>
where
    F: Fn(&NodeId) -> Option<AuthPubKey>,
    R: Fn(&NodeId) -> bool,
{
    perform_inbound_handshake_inner(
        conn,
        local_hello,
        expected_network,
        expected_genesis_hash,
        enabled_sig_algs,
        lookup_roster_pk,
        is_revoked,
        Some(inbound_budget_kib),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn perform_inbound_handshake_inner<F, R>(
    conn: &Connection,
    local_hello: &PeerHello,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
    enabled_sig_algs: &[u8],
    lookup_roster_pk: F,
    is_revoked: R,
    inbound_budget_kib: Option<&Arc<Semaphore>>,
) -> Result<VerifiedPeer, HandshakeError>
where
    F: Fn(&NodeId) -> Option<AuthPubKey>,
    R: Fn(&NodeId) -> bool,
{
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| HandshakeError::Connection(e.to_string()))?;

        let t0 = Instant::now();
        let peer_hello = if let Some(budget_sem) = inbound_budget_kib {
            let (frame, val, byte_guard) = read_frame_expected_tag_budgeted(
                &mut recv,
                TAG_PEER_HELLO,
                HANDSHAKE_TIMEOUT,
                budget_sem,
            )
            .await
            .map_err(|e| match e {
                WireIoError::UnexpectedTag { actual, .. } => HandshakeError::WrongTag(actual),
                other => HandshakeError::Io(other),
            })?;
            drop(frame);
            let hello = PeerHello::from_cbor(&val).map_err(WireIoError::Cbor)?;
            drop(val);
            drop(byte_guard);
            hello
        } else {
            let (frame, val) =
                read_frame_expected_tag(&mut recv, TAG_PEER_HELLO, HANDSHAKE_TIMEOUT)
                    .await
                    .map_err(|e| match e {
                        WireIoError::UnexpectedTag { actual, .. } => {
                            HandshakeError::WrongTag(actual)
                        }
                        other => HandshakeError::Io(other),
                    })?;
            drop(frame);
            PeerHello::from_cbor(&val).map_err(WireIoError::Cbor)?
        };
        if peer_hello.node_id == local_hello.node_id {
            return Err(HandshakeError::SelfConnection);
        }
        if is_revoked(&peer_hello.node_id) {
            return Err(HandshakeError::PeerRevoked);
        }
        let known_pk = lookup_roster_pk(&peer_hello.node_id);
        let verified = verify_peer_hello(
            &peer_hello,
            expected_network,
            expected_genesis_hash,
            conn.remote_id(),
            known_pk.as_ref(),
            enabled_sig_algs,
            t0.elapsed(),
        )?;

        write_typed_frame_timeout(&mut send, TAG_PEER_HELLO, local_hello, HANDSHAKE_TIMEOUT)
            .await?;
        send.finish()
            .map_err(|e| HandshakeError::Connection(e.to_string()))?;
        Ok(verified)
    })
    .await
    .map_err(|_| HandshakeError::Io(WireIoError::Timeout))?
}
