//! Optional Devnet-only faucet (`POST /api/v1/faucet`).
//!
//! Strictly fail-closed unless:
//! 1. Explicitly opted in via `--enable-devnet-faucet`, AND
//! 2. Upstream node reports `network == "devnet"`.
//!
//! Enforces per-IP and per-wallet cooldowns, then submits a canonical signed `0xF0 DEVNET_AIRDROP`
//! transaction through `lmr_sendTx` using a dedicated ephemeral Ed25519 faucet keypair.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lemmarium_crypto::{AuthKeypair, AuthSig, Hash32, SIG_ALG_ED25519, WalletId};
use lemmarium_common::rpc_codec::{parse_network, tx_header_to_json};
use lemmarium_common::strict_json::{parse_hash32_str, parse_u64_dec_str};
use lemmarium_protocol::types::{Network, TxHeader, TxPayloadHead};
use serde_json::{Value, json};

use crate::rpc_upstream::UpstreamRpcClient;

const MAX_TRACKED_COOLDOWNS: usize = 8192;

/// Normalize a client IP for per-IP faucet cooldown tracking (`I13`):
/// - IPv4 addresses (including IPv4-mapped IPv6 `::ffff:a.b.c.d`) are keyed by IPv4 address.
/// - IPv6 loopback `::1` is preserved as-is.
/// - All other IPv6 addresses are aggregated to their `/64` network prefix so an attacker
///   cannot rotate the 64-bit host identifier to bypass faucet cooldowns.
pub(crate) fn normalize_faucet_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else if v6.is_loopback() {
                IpAddr::V6(v6)
            } else {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum CooldownSlot {
    InFlight(u64),
    Completed(Instant),
}

#[derive(Clone)]
pub(crate) struct DevnetFaucet {
    enabled: bool,
    cooldown: Duration,
    signer: Arc<AuthKeypair>,
    state: Arc<Mutex<FaucetCooldownState>>,
}

struct FaucetCooldownState {
    next_token: u64,
    by_ip: HashMap<IpAddr, CooldownSlot>,
    by_wallet: HashMap<WalletId, CooldownSlot>,
}

/// RAII reservation guard holding atomic in-flight per-IP and per-wallet cooldown slots
/// across async upstream RPC calls (`I13`). Automatically rolls back both slots on error
/// or task cancellation if `commit()` was not reached.
struct CooldownReservationGuard {
    state: Arc<Mutex<FaucetCooldownState>>,
    ip_key: IpAddr,
    wallet: WalletId,
    token: u64,
    committed: bool,
}

impl CooldownReservationGuard {
    fn commit(mut self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let accepted_at = Instant::now();
        g.by_ip
            .insert(self.ip_key, CooldownSlot::Completed(accepted_at));
        g.by_wallet
            .insert(self.wallet, CooldownSlot::Completed(accepted_at));
        self.committed = true;
    }
}

impl Drop for CooldownReservationGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(g.by_ip.get(&self.ip_key), Some(CooldownSlot::InFlight(t)) if *t == self.token)
        {
            g.by_ip.remove(&self.ip_key);
        }
        if matches!(g.by_wallet.get(&self.wallet), Some(CooldownSlot::InFlight(t)) if *t == self.token)
        {
            g.by_wallet.remove(&self.wallet);
        }
    }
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
                next_token: 1,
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
        let ip_key = normalize_faucet_ip(peer_ip);

        // Atomically check AND reserve both per-IP (IPv6 `/64`-aggregated) and per-wallet
        // cooldown slots under the mutex BEFORE any `.await` (`I13`). If any upstream call
        // fails or this future is dropped before `lmr_sendTx` succeeds, `reservation` rolls
        // back cleanly on Drop.
        let reservation = {
            let now = Instant::now();
            let cd = self.cooldown;
            let mut g = self.state.lock().unwrap();
            if g.by_ip.len() > MAX_TRACKED_COOLDOWNS {
                g.by_ip.retain(|_, slot| match slot {
                    CooldownSlot::InFlight(_) => true,
                    CooldownSlot::Completed(t) => now.duration_since(*t) < cd,
                });
            }
            if g.by_wallet.len() > MAX_TRACKED_COOLDOWNS {
                g.by_wallet.retain(|_, slot| match slot {
                    CooldownSlot::InFlight(_) => true,
                    CooldownSlot::Completed(t) => now.duration_since(*t) < cd,
                });
            }
            match g.by_ip.get(&ip_key) {
                Some(CooldownSlot::InFlight(_)) => {
                    return Err((
                        429,
                        "IP cooldown active: airdrop request already in progress; retry shortly"
                            .into(),
                    ));
                }
                Some(CooldownSlot::Completed(prev)) => {
                    let elapsed = now.duration_since(*prev);
                    if elapsed < cd {
                        let wait = (cd - elapsed).as_secs().max(1);
                        return Err((429, format!("IP cooldown active; retry in {wait}s")));
                    }
                }
                None => {}
            }
            match g.by_wallet.get(&recipient) {
                Some(CooldownSlot::InFlight(_)) => {
                    return Err((
                        429,
                        "Wallet cooldown active: airdrop request already in progress; retry shortly"
                            .into(),
                    ));
                }
                Some(CooldownSlot::Completed(prev)) => {
                    let elapsed = now.duration_since(*prev);
                    if elapsed < cd {
                        let wait = (cd - elapsed).as_secs().max(1);
                        return Err((429, format!("Wallet cooldown active; retry in {wait}s")));
                    }
                }
                None => {}
            }
            let token = g.next_token;
            g.next_token = g.next_token.wrapping_add(1);
            g.by_ip.insert(ip_key, CooldownSlot::InFlight(token));
            g.by_wallet.insert(recipient, CooldownSlot::InFlight(token));
            CooldownReservationGuard {
                state: Arc::clone(&self.state),
                ip_key,
                wallet: recipient,
                token,
                committed: false,
            }
        };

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

        // Promote in-flight reservation to completed cooldown timestamp after upstream acceptance
        reservation.commit();

        Ok(json!({
            "ok": true,
            "tx_cid": tx_cid,
            "recipient": hex::encode(recipient),
            "cooldown_secs": self.cooldown.as_secs(),
            "upstream": send_res,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use lemmarium_crypto::sha256;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    async fn read_http_body(stream: &mut TcpStream) -> Option<String> {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let mut header_end: Option<usize> = None;
        let mut content_len: usize = 0;
        loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                for line in hdr_str.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                        && let Ok(cl) = v.trim().parse::<usize>()
                    {
                        content_len = cl;
                    }
                }
            }
            if let Some(hend) = header_end
                && buf.len() >= hend + content_len
            {
                let end = hend + content_len;
                return Some(String::from_utf8_lossy(&buf[hend..end]).into_owned());
            }
        }
        None
    }

    #[test]
    fn normalize_faucet_ip_aggregates_ipv6_slash64_and_unmaps_ipv4() {
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(normalize_faucet_ip(v4), v4);

        let v4_mapped: IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        assert_eq!(normalize_faucet_ip(v4_mapped), v4);

        let v6_loop: IpAddr = "::1".parse().unwrap();
        assert_eq!(normalize_faucet_ip(v6_loop), v6_loop);

        let v6_a: IpAddr = "2001:db8:1234:5678::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:1234:5678:dead:beef:cafe:9999".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:1234:5679::1".parse().unwrap();
        let expected_prefix: IpAddr = "2001:db8:1234:5678::".parse().unwrap();
        assert_eq!(normalize_faucet_ip(v6_a), expected_prefix);
        assert_eq!(normalize_faucet_ip(v6_b), expected_prefix);
        assert_ne!(normalize_faucet_ip(v6_other), expected_prefix);
    }

    #[tokio::test]
    async fn faucet_concurrent_requests_serialize_per_ip_ipv6_slash64_and_rollback_on_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let gate_armed = Arc::new(AtomicBool::new(true));
        let fail_send_tx = Arc::new(AtomicBool::new(false));
        let send_tx_count = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let chain_ctx_hex = hex::encode(sha256(b"faucet-race-ctx"));

        let srv_gate = Arc::clone(&gate_armed);
        let srv_fail = Arc::clone(&fail_send_tx);
        let srv_cnt = Arc::clone(&send_tx_count);
        let srv_entered = Arc::clone(&entered);
        let srv_release = Arc::clone(&release);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let gate = Arc::clone(&srv_gate);
                let fail = Arc::clone(&srv_fail);
                let cnt = Arc::clone(&srv_cnt);
                let ent = Arc::clone(&srv_entered);
                let rel = Arc::clone(&srv_release);
                let ctx_hex = chain_ctx_hex.clone();
                tokio::spawn(async move {
                    let Some(body_str) = read_http_body(&mut stream).await else {
                        return;
                    };
                    let req_v: Value = serde_json::from_str(&body_str).unwrap_or(Value::Null);
                    let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                    let resp_body = match method {
                        "lmr_getStatus" => {
                            if gate.swap(false, Ordering::SeqCst) {
                                ent.notify_one();
                                rel.notified().await;
                            }
                            json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": {
                                    "chain": {
                                        "network": "devnet",
                                        "chain_context_hash": ctx_hex,
                                        "recommended_block_ref": "10",
                                    }
                                }
                            })
                            .to_string()
                        }
                        "lmr_getAccount" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "base_seq": "0",
                                "seq_bitmap_u64": "0",
                                "pubkey_cached": false,
                                "pending_seqs": [],
                            }
                        })
                        .to_string(),
                        "lmr_sendTx" => {
                            if fail.load(Ordering::SeqCst) {
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "error": { "code": -32000, "message": "simulated sendTx failure" }
                                })
                                .to_string()
                            } else {
                                cnt.fetch_add(1, Ordering::SeqCst);
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": { "accepted": true }
                                })
                                .to_string()
                            }
                        }
                        _ => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "error": { "code": -32601, "message": "unknown method" }
                        })
                        .to_string(),
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let upstream = UpstreamRpcClient::new(&format!("http://{addr}")).unwrap();
        let faucet = DevnetFaucet::new(true, 60).unwrap();

        let ip_v6_a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let ip_v6_same_64: IpAddr = "2001:db8:abcd:1234:ffff:eeee:dddd:42".parse().unwrap();
        let ip_v6_diff_64: IpAddr = "2001:db8:abcd:1235::1".parse().unwrap();
        let ip_v4_other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ip_v4_rollback = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));

        let wallet_a = hex::encode(sha256(b"wallet-a"));
        let wallet_b = hex::encode(sha256(b"wallet-b"));
        let wallet_c = hex::encode(sha256(b"wallet-c"));
        let wallet_d = hex::encode(sha256(b"wallet-d"));
        let wallet_e = hex::encode(sha256(b"wallet-e"));

        // 1. Launch request 1 and pause it deterministically mid-flight inside `lmr_getStatus`.
        let f1 = faucet.clone();
        let u1 = upstream.clone();
        let wa1 = wallet_a.clone();
        let req1 = tokio::spawn(async move { f1.request_airdrop(&u1, ip_v6_a, &wa1).await });
        entered.notified().await;

        // 2. Concurrent request from SAME IP with a DIFFERENT recipient wallet MUST be rejected (429)!
        let (code_same_ip, _) = faucet
            .request_airdrop(&upstream, ip_v6_a, &wallet_b)
            .await
            .unwrap_err();
        assert_eq!(code_same_ip, 429);

        // 3. Concurrent request from SAME IPv6 `/64` (rotated host bits) with DIFFERENT wallet MUST be rejected (429)!
        let (code_same_64, _) = faucet
            .request_airdrop(&upstream, ip_v6_same_64, &wallet_c)
            .await
            .unwrap_err();
        assert_eq!(code_same_64, 429);

        // 4. Concurrent request from DIFFERENT IP for SAME wallet_a MUST also be rejected (429)!
        let (code_same_wallet, _) = faucet
            .request_airdrop(&upstream, ip_v4_other, &wallet_a)
            .await
            .unwrap_err();
        assert_eq!(code_same_wallet, 429);

        // 5. Release request 1 -> completes cleanly with exactly 1 upstream `lmr_sendTx`.
        release.notify_one();
        let ok1 = req1.await.unwrap().unwrap();
        assert_eq!(ok1["ok"], true);
        assert_eq!(send_tx_count.load(Ordering::SeqCst), 1);

        // 6. After completion, same IPv6 `/64` with fresh wallet STILL hits committed cooldown (429),
        //    while a different `/64` with fresh wallet succeeds!
        let (code_post_64, _) = faucet
            .request_airdrop(&upstream, ip_v6_same_64, &wallet_d)
            .await
            .unwrap_err();
        assert_eq!(code_post_64, 429);
        let ok_diff_64 = faucet
            .request_airdrop(&upstream, ip_v6_diff_64, &wallet_d)
            .await
            .unwrap();
        assert_eq!(ok_diff_64["ok"], true);

        // 7. If `lmr_sendTx` fails, BOTH per-IP and per-wallet reservations MUST roll back!
        fail_send_tx.store(true, Ordering::SeqCst);
        let (code_fail, _) = faucet
            .request_airdrop(&upstream, ip_v4_rollback, &wallet_e)
            .await
            .unwrap_err();
        assert_eq!(code_fail, 502);

        fail_send_tx.store(false, Ordering::SeqCst);
        let ok_retry = faucet
            .request_airdrop(&upstream, ip_v4_rollback, &wallet_e)
            .await
            .unwrap();
        assert_eq!(ok_retry["ok"], true);

        srv_task.abort();
    }
}
