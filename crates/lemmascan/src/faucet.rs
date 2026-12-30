//! Optional Devnet-only faucet (`POST /api/v1/faucet`).
//!
//! Strictly fail-closed unless:
//! 1. Explicitly opted in via `--enable-devnet-faucet`, AND
//! 2. Upstream node reports `network == "devnet"`.
//!
//! Enforces per-IP and per-wallet cooldowns, then submits a canonical signed `0xF0 DEVNET_AIRDROP`
//! transaction through `lmr_sendTx` using a dedicated ephemeral Ed25519 faucet keypair.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lemmarium_crypto::{AuthKeypair, AuthSig, Hash32, SIG_ALG_ED25519, WalletId};
use lemmarium_node::rpc::codec::{parse_network, tx_header_to_json};
use lemmarium_node::rpc::strict_json::{parse_hash32_str, parse_u64_dec_str};
use lemmarium_protocol::types::{Network, TxHeader, TxPayloadHead};
use serde_json::{Value, json};

use crate::rpc_upstream::UpstreamRpcClient;

const MAX_TRACKED_COOLDOWNS: usize = 8192;

#[derive(Clone)]
pub(crate) struct DevnetFaucet {
    enabled: bool,
    cooldown: Duration,
    signer: Arc<AuthKeypair>,
    state: Arc<Mutex<FaucetCooldownState>>,
}

struct FaucetCooldownState {
    by_ip: HashMap<IpAddr, Instant>,
    by_wallet: HashMap<WalletId, Instant>,
}

impl DevnetFaucet {
    pub(crate) fn new(enabled: bool, cooldown_secs: u64) -> Result<Self, String> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| format!("faucet RNG: {e}"))?;
        let signer = AuthKeypair::from_seed(SIG_ALG_ED25519, &seed)
            .map_err(|e| format!("faucet keygen: {e}"))?;
        Ok(Self {
            enabled,
            cooldown: Duration::from_secs(cooldown_secs.max(5)),
            signer: Arc::new(signer),
            state: Arc::new(Mutex::new(FaucetCooldownState {
                by_ip: HashMap::new(),
                by_wallet: HashMap::new(),
            })),
        })
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) async fn request_airdrop(
        &self,
        upstream: &UpstreamRpcClient,
        peer_ip: IpAddr,
        wallet_hex: &str,
    ) -> Result<Value, (u16, String)> {
        if !self.enabled {
            return Err((403, "Devnet faucet is disabled on this explorer".into()));
        }
        let recipient =
            parse_hash32_str(wallet_hex.trim(), "wallet_id").map_err(|e| (400, e))?;

        // Check cooldown before touching upstream RPC
        let now = Instant::now();
        {
            let mut g = self.state.lock().unwrap();
            if g.by_ip.len() > MAX_TRACKED_COOLDOWNS {
                let cd = self.cooldown;
                g.by_ip.retain(|_, t| now.duration_since(*t) < cd);
            }
            if g.by_wallet.len() > MAX_TRACKED_COOLDOWNS {
                let cd = self.cooldown;
                g.by_wallet.retain(|_, t| now.duration_since(*t) < cd);
            }
            if let Some(prev) = g.by_ip.get(&peer_ip) {
                let elapsed = now.duration_since(*prev);
                if elapsed < self.cooldown {
                    let wait = (self.cooldown - elapsed).as_secs().max(1);
                    return Err((
                        429,
                        format!("IP cooldown active; retry in {wait}s"),
                    ));
                }
            }
            if let Some(prev) = g.by_wallet.get(&recipient) {
                let elapsed = now.duration_since(*prev);
                if elapsed < self.cooldown {
                    let wait = (self.cooldown - elapsed).as_secs().max(1);
                    return Err((
                        429,
                        format!("Wallet cooldown active; retry in {wait}s"),
                    ));
                }
            }
        }

        // Verify upstream is strictly Devnet
        let status = upstream
            .call("lmr_getStatus", json!({}))
            .await
            .map_err(|e| (502, format!("upstream status failed: {e}")))?;
        let chain = status
            .get("chain")
            .ok_or_else(|| (502, "upstream status missing chain".to_string()))?;
        let net_val = chain
            .get("network")
            .ok_or_else(|| (502, "upstream status missing network".to_string()))?;
        let network = parse_network(net_val, "network").map_err(|e| (502, e.message))?;
        if network != Network::Devnet {
            return Err((
                403,
                "SECURITY VIOLATION: faucet only operates on devnet".into(),
            ));
        }
        let chain_ctx: Hash32 = parse_hash32_str(
            chain
                .get("chain_context_hash")
                .and_then(Value::as_str)
                .ok_or_else(|| (502, "missing chain_context_hash".to_string()))?,
            "chain_context_hash",
        )
        .map_err(|e| (502, e))?;
        let block_ref = parse_u64_dec_str(
            chain
                .get("recommended_block_ref")
                .ok_or_else(|| (502, "missing recommended_block_ref".to_string()))?,
            "recommended_block_ref",
        )
        .map_err(|e| (502, e.message))?;

        // Allocate next sequence number for the faucet's own signer wallet
        let signer_wallet = self.signer.wallet_id();
        let acct = upstream
            .call("lmr_getAccount", json!({ "wallet": hex::encode(signer_wallet) }))
            .await
            .map_err(|e| (502, format!("upstream faucet account failed: {e}")))?;
        let base_seq = parse_u64_dec_str(
            acct.get("base_seq")
                .ok_or_else(|| (502, "missing base_seq".to_string()))?,
            "base_seq",
        )
        .map_err(|e| (502, e.message))?;
        let bitmap = parse_u64_dec_str(
            acct.get("seq_bitmap_u64")
                .ok_or_else(|| (502, "missing seq_bitmap_u64".to_string()))?,
            "seq_bitmap_u64",
        )
        .map_err(|e| (502, e.message))?;
        let pubkey_cached = acct
            .get("pubkey_cached")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut pending: Vec<u64> = acct
            .get("pending_seqs")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| parse_u64_dec_str(v, "pending_seq").ok())
                    .collect()
            })
            .unwrap_or_default();
        pending.sort_unstable();
        let seq = (0u64..64)
            .find_map(|off| {
                let cand = base_seq.saturating_add(1).saturating_add(off);
                let bit_used = (bitmap & (1u64 << off)) != 0;
                if !bit_used && !pending.contains(&cand) {
                    Some(cand)
                } else {
                    None
                }
            })
            .ok_or_else(|| (503, "faucet sequence window saturated; retry shortly".into()))?;

        let mut hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: chain_ctx,
            sender: signer_wallet,
            sender_pubkey_opt: if pubkey_cached {
                None
            } else {
                Some(self.signer.public_key())
            },
            seq_num: seq,
            block_ref,
            payload_head: TxPayloadHead::DevnetAirdrop { recipient },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: Vec::new(),
            },
        };
        let cid = hdr.tx_cid();
        hdr.sig = self
            .signer
            .sign_deterministic(&cid)
            .map_err(|e| (500, format!("faucet sign failed: {e}")))?;
        let tx_cid = hex::encode(cid);

        let send_res = upstream
            .call(
                "lmr_sendTx",
                json!({
                    "header": tx_header_to_json(&hdr),
                    "blobs_b64": [],
                }),
            )
            .await
            .map_err(|e| (502, format!("upstream lmr_sendTx failed: {e}")))?;

        // Record cooldown only after successful upstream acceptance
        {
            let mut g = self.state.lock().unwrap();
            let accepted_at = Instant::now();
            g.by_ip.insert(peer_ip, accepted_at);
            g.by_wallet.insert(recipient, accepted_at);
        }

        Ok(json!({
            "ok": true,
            "tx_cid": tx_cid,
            "recipient": hex::encode(recipient),
            "cooldown_secs": self.cooldown.as_secs(),
            "upstream": send_res,
        }))
    }
}
