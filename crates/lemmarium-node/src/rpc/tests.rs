use super::methods::{block_page_item_to_json, encode_blocks_page_bounded};
use super::rate_limit::*;
use super::*;
use std::net::Ipv4Addr;
use std::time::Instant;

use lemmarium_crypto::{BLS12_381_SIG_LEN, SEED_ALG_BLS12_381, SeedReveal};
use lemmarium_protocol::types::{BlockHeader, FinalityCert, Network};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::p2p::peer_score::PeerScoreSummary;
use crate::p2p::rpc_bridge::{BlockPageItem, BlocksRangeSnapshot, PrometheusMetricsSnapshot};
use crate::rpc::error::CODE_PAYLOAD_TOO_LARGE;

async fn loopback_guarded_pair(
    header_deadline: Duration,
    idle_timeout: Duration,
    max_header_bytes: usize,
) -> (TcpStream, GuardedTcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tracker = ConnTracker::new(MAX_GLOBAL_RPC_CONNS, MAX_PER_IP_RPC_CONNS);
    let client_fut = TcpStream::connect(addr);
    let server_fut = listener.accept();
    let (client_res, server_res) = tokio::join!(client_fut, server_fut);
    let client = client_res.unwrap();
    let (server, peer) = server_res.unwrap();
    let guard = tracker.try_acquire(peer.ip()).unwrap();
    let guarded = GuardedTcpStream::with_limits(
        server,
        guard,
        header_deadline,
        idle_timeout,
        max_header_bytes,
    );
    (client, guarded)
}

#[tokio::test]
async fn r2c_07_guarded_tcp_stream_kills_slowloris_trickle_and_preserves_valid_headers() {
    // 1. Slowloris trickle: 1 byte every 500ms without `\r\n\r\n` MUST be killed by the
    //    non-resetting header deadline (1.2s), NOT kept alive by the 60s idle timeout!
    let (mut client, mut guarded) = loopback_guarded_pair(
        Duration::from_millis(1_200),
        Duration::from_secs(60),
        MAX_HTTP_HEADER_BYTES,
    )
    .await;
    let trickle_task = tokio::spawn(async move {
        for &b in b"GET /health HTTP/1.1\r\nX-Slow: aaaaaaaaaa" {
            if client.write_all(&[b]).await.is_err() {
                break;
            }
            let _ = client.flush().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    let started = Instant::now();
    let mut buf = [0u8; 64];
    let err = loop {
        match guarded.read(&mut buf).await {
            Ok(0) => panic!("stream closed before header timeout"),
            Ok(_) => continue,
            Err(e) => break e,
        }
    };
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(!guarded.header_complete);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "Slowloris trickle was NOT killed promptly by non-resetting header deadline ({:?})",
        started.elapsed()
    );
    trickle_task.abort();

    // 2. Oversized header (> max_header_bytes without `\r\n\r\n`) is immediately terminated!
    let (mut client2, mut guarded2) =
        loopback_guarded_pair(Duration::from_secs(10), Duration::from_secs(60), 256).await;
    client2.write_all(&[b'X'; 300]).await.unwrap();
    client2.flush().await.unwrap();
    let mut buf2 = [0u8; 512];
    let err2 = loop {
        match guarded2.read(&mut buf2).await {
            Ok(0) => panic!("stream closed before oversized header rejection"),
            Ok(_) => continue,
            Err(e) => break e,
        }
    };
    assert_eq!(err2.kind(), std::io::ErrorKind::TimedOut);
    assert!(!guarded2.header_complete);

    // 3. Complete HTTP header (even split across `\r\n\r` and `\n`) transitions
    //    `header_complete = true` AND survives past the original header deadline (WS safe!).
    let (mut client3, mut guarded3) = loopback_guarded_pair(
        Duration::from_millis(200),
        Duration::from_secs(5),
        256,
    )
    .await;
    let part1 = b"GET /health HTTP/1.1\r\nHost: x\r\n\r";
    client3.write_all(part1).await.unwrap();
    client3.flush().await.unwrap();
    let mut hdr_part1 = vec![0u8; part1.len()];
    guarded3.read_exact(&mut hdr_part1).await.unwrap();
    assert_eq!(hdr_part1, part1);
    assert!(!guarded3.header_complete);

    client3.write_all(b"\n").await.unwrap();
    client3.flush().await.unwrap();
    let mut last_byte = [0u8; 1];
    guarded3.read_exact(&mut last_byte).await.unwrap();
    assert_eq!(&last_byte, b"\n");
    assert!(guarded3.header_complete);

    // Wait past original 200ms header deadline and verify post-upgrade WS payload still reads!
    tokio::time::sleep(Duration::from_millis(300)).await;
    client3.write_all(b"ws-frame").await.unwrap();
    client3.flush().await.unwrap();
    let mut ws_buf = [0u8; 8];
    guarded3.read_exact(&mut ws_buf).await.unwrap();
    assert_eq!(&ws_buf, b"ws-frame");

    // 4. Complete HTTP header followed by a body larger than `max_header_bytes` in ONE read
    //    transitions cleanly without counting body bytes as header bytes!
    let (mut client4, mut guarded4) =
        loopback_guarded_pair(Duration::from_secs(10), Duration::from_secs(60), 256).await;
    let mut payload = b"POST / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
    payload.extend_from_slice(&[b'B'; 512]);
    client4.write_all(&payload).await.unwrap();
    client4.shutdown().await.unwrap();
    let mut received = Vec::new();
    guarded4.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, payload);
    assert!(guarded4.header_complete);
}

#[test]
fn r2c_11_is_terminal_tx_status_includes_superseded() {
    for terminal in [
        "FINALIZED",
        "REJECTED",
        "REJECTED_REVOKED",
        "EXPIRED",
        "REVOKED",
        "SUPERSEDED",
    ] {
        assert!(
            is_terminal_tx_status(terminal),
            "expected '{terminal}' to be terminal"
        );
    }
    for active in [
        "QUEUED_RPC",
        "IN_COMMITTEE",
        "PRECONFIRMED",
        "REJECTED_UNINCLUDED",
    ] {
        assert!(
            !is_terminal_tx_status(active),
            "expected '{active}' to be non-terminal"
        );
    }
}

#[test]
fn r2c_08_bounded_single_response_and_blocks_page_truncation() {
    // Single Value::Object response exceeding cap returns None (mapped to -32013 in handler)
    let small = json!({ "jsonrpc": "2.0", "id": 1, "result": { "ok": true } });
    assert!(serialize_json_bounded(&small, 128).is_some());
    let big = json!({ "jsonrpc": "2.0", "id": 1, "result": { "blob": "x".repeat(4096) } });
    assert!(serialize_json_bounded(&big, 1024).is_none());

    // `encode_blocks_page_bounded` truncates cleanly at soft cap and updates `next_height_opt`
    let make_block = |height: u64| {
        let hdr = BlockHeader {
            genesis_hash: [1u8; 32],
            block_height: height,
            prev_block_hash: [2u8; 32],
            orig_proposer_id: [3u8; 32],
            orig_round: 0,
            timestamp_utc: 1_700_000_000 + height,
            body_hash: [4u8; 32],
            proposer_bls_reveal: SeedReveal {
                seed_alg_id: SEED_ALG_BLS12_381,
                sig_bytes: vec![0u8; BLS12_381_SIG_LEN],
            },
            roster_merkle_root: [5u8; 32],
            stubs_merkle_root: [6u8; 32],
            goals_state_merkle_root: [7u8; 32],
            gas_state_merkle_root: [8u8; 32],
            next_block_seed: [9u8; 32],
            next_base_rate: 1_000,
            next_ema_base_rate: 1_000,
            next_transfer_fee_lemma: 500,
        };
        BlockPageItem {
            height,
            header_hash: hdr.header_hash(),
            header: hdr,
            finality_cert: FinalityCert {
                round: 0,
                precommits: Vec::new(),
            },
            body_opt: None,
            executed_records_opt: None,
            state_deltas_opt: None,
        }
    };
    let page = BlocksRangeSnapshot {
        blocks: vec![make_block(1), make_block(2), make_block(3)],
        next_height_opt: None,
    };
    let one_block_len = serde_json::to_vec(&block_page_item_to_json(&page.blocks[0]))
        .unwrap()
        .len();

    // Soft cap fits 1 block (~one_block_len + 128) but not 2 -> returns 1 block, next_height_opt="2"
    let truncated =
        encode_blocks_page_bounded(&page, one_block_len + 128, MAX_SINGLE_RESPONSE_BYTES)
            .unwrap();
    assert_eq!(truncated["blocks"].as_array().unwrap().len(), 1);
    assert_eq!(truncated["blocks"][0]["height"], "1");
    assert_eq!(truncated["next_height_opt"], "2");

    // Hard single-block ceiling smaller than block 1 -> returns -32013 PAYLOAD_TOO_LARGE
    let Err(err) = encode_blocks_page_bounded(&page, 128, 128) else {
        panic!("block exceeding hard single-block ceiling must fail");
    };
    assert_eq!(err.code, CODE_PAYLOAD_TOO_LARGE);
}

async fn read_http1_response(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    let header_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .expect("timed out reading HTTP response headers")
            .expect("read error on HTTP response headers");
        assert!(n > 0, "unexpected EOF while reading HTTP response headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = header_text
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .expect("timed out reading HTTP response body")
            .expect("read error on HTTP response body");
        assert!(n > 0, "unexpected EOF while reading HTTP response body");
        buf.extend_from_slice(&tmp[..n]);
    }
    String::from_utf8_lossy(&buf[..header_end + content_len]).into_owned()
}

#[tokio::test]
async fn r3c_04_keepalive_request2_slowloris_header_killed_by_hyper_timeout() {
    async fn ping(ConnectInfo(peer): ConnectInfo<PeerConnInfo>) -> String {
        format!("pong:{}", peer.0.ip())
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bounded =
        BoundedTcpListener::new(listener, MAX_GLOBAL_RPC_CONNS, MAX_PER_IP_RPC_CONNS);
    let app = Router::new().route("/ping", get(ping));

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(serve_bounded_http1(
        bounded,
        app,
        Duration::from_millis(400),
        MAX_HTTP_HEADER_BYTES,
        shutdown_rx,
    ));

    // 1. Valid Request #1 + Valid Request #2 over the SAME keep-alive TCP socket both succeed
    //    and preserve `ConnectInfo<PeerConnInfo>`.
    let mut ok_stream = TcpStream::connect(addr).await.unwrap();
    ok_stream
        .write_all(b"GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    ok_stream.flush().await.unwrap();
    let resp1 = read_http1_response(&mut ok_stream).await;
    assert!(
        resp1.starts_with("HTTP/1.1 404"),
        "expected 404 on Request #1, got: {resp1:?}"
    );
    assert!(
        !resp1.to_ascii_lowercase().contains("connection: close"),
        "expected keep-alive socket to remain open after Request #1: {resp1:?}"
    );

    ok_stream
        .write_all(b"GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    ok_stream.flush().await.unwrap();
    let resp2 = read_http1_response(&mut ok_stream).await;
    assert!(
        resp2.starts_with("HTTP/1.1 200"),
        "expected 200 on keep-alive Request #2, got: {resp2:?}"
    );
    assert!(
        resp2.ends_with("pong:127.0.0.1"),
        "expected ConnectInfo<PeerConnInfo> body on Request #2, got: {resp2:?}"
    );
    drop(ok_stream);

    // 2. Keep-Alive Request #2 Slowloris trickle: Request #1 completes cleanly (tripping
    //    `GuardedTcpStream.header_complete = true`), then Request #2 trickles 1 byte every
    //    100ms without `\r\n\r\n` — hyper's `header_read_timeout` (400ms) MUST forcibly close
    //    the TCP connection within `<= 1.5s`!
    let mut slow_stream = TcpStream::connect(addr).await.unwrap();
    slow_stream
        .write_all(b"GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    slow_stream.flush().await.unwrap();
    let slow_resp1 = read_http1_response(&mut slow_stream).await;
    assert!(
        slow_resp1.starts_with("HTTP/1.1 404"),
        "expected 404 on Slowloris socket Request #1, got: {slow_resp1:?}"
    );
    assert!(
        !slow_resp1.to_ascii_lowercase().contains("connection: close"),
        "expected keep-alive socket to remain open before Request #2 trickle: {slow_resp1:?}"
    );

    let (mut reader, mut writer) = slow_stream.into_split();
    let started = Instant::now();
    writer
        .write_all(b"GET /health HTTP/1.1\r\nX-Slow: ")
        .await
        .unwrap();
    writer.flush().await.unwrap();

    let trickle_task = tokio::spawn(async move {
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if writer.write_all(b"a").await.is_err() {
                break;
            }
            let _ = writer.flush().await;
        }
    });

    let closed_res = tokio::time::timeout(Duration::from_millis(1_500), async {
        let mut buf = [0u8; 256];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            }
        }
    })
    .await;
    let elapsed = started.elapsed();
    trickle_task.abort();

    assert!(
        closed_res.is_ok(),
        "Slowloris Request #2 over keep-alive was NOT forcibly closed within 1.5s ({elapsed:?})"
    );
    assert!(
        elapsed <= Duration::from_millis(1_500),
        "Slowloris Request #2 close exceeded 1.5s bound ({elapsed:?})"
    );

    // 3. Graceful shutdown exits cleanly and promptly.
    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server did not shut down within 2s")
        .expect("server task panicked");
}

#[test]
fn prometheus_metrics_exposition_renders_expected_gauges_and_counters() {
    let snap = PrometheusMetricsSnapshot {
        network: Network::Devnet,
        is_archive: true,
        latest_height: 42,
        current_epoch: 1,
        chain_halted: false,
        safety_halted: false,
        bft_round: 2,
        active_roster_count: 4,
        active_archive_count: 2,
        unknown_lip_alerts_count: 0,
        base_rate_lemma: 10_000,
        ema_base_rate_lemma: 10_500,
        transfer_fee_lemma: 5_000,
        connected_peers: 3,
        roster_peer_versions: std::collections::BTreeMap::from([
            ("1.0.0-rc.17".to_string(), 3),
            ("1.0.0-rc.18".to_string(), 1),
        ]),
        peer_scores: PeerScoreSummary {
            tracked: 5,
            healthy: 4,
            soft_isolated: 1,
            hard_banned: 0,
        },
        pending_ledger_txs: 2,
        pending_records: 1,
        pending_disputes: 0,
        in_flight_verifies: 1,
        sealed_sectors: 7,
        pack_files: 1,
        tail_zst_bytes: 123_456,
        hot_cache_bytes: 0,
        staging_bytes: 4096,
        blocks_committed: 42,
        handshakes_ok: 12,
        handshakes_rejected: 1,
        relay_only_rejected: 0,
        shards_pushed_ok: 88,
        shards_rejected_invalid: 0,
        shard_pulls_sent: 16,
        shard_pulls_timeout: 0,
        block_fallbacks_0x74: 1,
        gossip_blk_received: 50,
        gossip_blk_lagged: 0,
        gossip_tx_received: 25,
        gossip_tx_lagged: 0,
        committee_proposes_handled: 9,
        committee_records_sealed: 8,
        committee_attempt_escalations: 0,
        da_pushes_received: 15,
        da_receipts_signed: 15,
        archive_audits_sent: 3,
        archive_audits_verified: 6,
        source_pulls_0x72: 4,
        double_signs_detected: 0,
        heartbeats_sent: 5,
    };

    let body = crate::rpc::metrics::render_prometheus_metrics(&snap);
    assert!(body.contains("lemmarium_node_info{network=\"devnet\""));
    assert!(body.contains("is_archive=\"true\""));
    assert!(body.contains("lemmarium_chain_height 42\n"));
    assert!(body.contains("lemmarium_active_archive_count 2\n"));
    assert!(body.contains("lemmarium_archive_sealed_sectors 7\n"));
    assert!(body.contains("lemmarium_p2p_peerscore_soft_isolated 1\n"));
    assert!(body.contains("lemmarium_p2p_peer_version_nodes{version=\"1.0.0-rc.17\"} 3\n"));
    assert!(body.contains("lemmarium_p2p_peer_version_nodes{version=\"1.0.0-rc.18\"} 1\n"));
    assert!(body.contains("lemmarium_blocks_committed_total 42\n"));
    assert!(body.contains("# TYPE lemmarium_chain_height gauge\n"));
    assert!(body.contains("# TYPE lemmarium_blocks_committed_total counter\n"));
}

#[test]
fn i3_trusted_proxy_real_ip_and_loopback_conn_limits() {
    use std::net::{IpAddr, Ipv6Addr};

    let loopback_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let loopback_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let direct_public = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

    // 1. Non-loopback TCP peer MUST ignore proxy headers completely (anti-spoofing)
    let mut spoofed = HeaderMap::new();
    spoofed.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
    spoofed.insert(
        "x-forwarded-for",
        HeaderValue::from_static("10.0.0.1, 203.0.113.9"),
    );
    assert_eq!(resolve_client_ip(direct_public, &spoofed), direct_public);

    // 2. Loopback TCP peer prefers valid `cf-connecting-ip` over `x-forwarded-for`
    assert_eq!(
        resolve_client_ip(loopback_v4, &spoofed),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
    );
    assert_eq!(
        resolve_client_ip(loopback_v6, &spoofed),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
    );

    // 3. Without valid `cf-connecting-ip`, loopback peer uses the rightmost valid `x-forwarded-for`
    let mut xff_only = HeaderMap::new();
    xff_only.insert("cf-connecting-ip", HeaderValue::from_static("not-an-ip"));
    xff_only.append(
        "x-forwarded-for",
        HeaderValue::from_static("192.0.2.1, 192.0.2.2"),
    );
    xff_only.append("x-forwarded-for", HeaderValue::from_static("203.0.113.42"));
    assert_eq!(
        resolve_client_ip(loopback_v4, &xff_only),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))
    );

    // 4. Loopback TCP peer with no valid proxy headers falls back to loopback TCP IP
    assert_eq!(resolve_client_ip(loopback_v4, &HeaderMap::new()), loopback_v4);

    // 5. ConnTracker TCP accept (`try_acquire`): non-loopback capped at MAX_PER_IP_RPC_CONNS,
    //    while loopback proxy allows > MAX_PER_IP_RPC_CONNS up to MAX_GLOBAL_RPC_CONNS!
    let tcp_tracker = ConnTracker::new(64, MAX_PER_IP_RPC_CONNS);
    let mut direct_guards = Vec::new();
    for _ in 0..MAX_PER_IP_RPC_CONNS {
        direct_guards.push(
            tcp_tracker
                .try_acquire(direct_public)
                .expect("direct peer within per-IP cap"),
        );
    }
    assert!(
        tcp_tracker.try_acquire(direct_public).is_none(),
        "direct non-loopback peer MUST be capped at MAX_PER_IP_RPC_CONNS"
    );
    drop(direct_guards);

    let mut proxy_guards = Vec::new();
    for _ in 0..(MAX_PER_IP_RPC_CONNS * 2) {
        proxy_guards.push(
            tcp_tracker
                .try_acquire(loopback_v4)
                .expect("loopback proxy MUST NOT be capped at 16 connections"),
        );
    }
    drop(proxy_guards);

    // 6. Per-real-client-IP tracker (`try_acquire_per_client`) strictly enforces MAX_PER_IP_RPC_CONNS
    //    per resolved client IP while allowing distinct clients concurrently!
    let client_tracker = ConnTracker::new(64, MAX_PER_IP_RPC_CONNS);
    let client_a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let client_b = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11));
    let mut a_guards = Vec::new();
    for _ in 0..MAX_PER_IP_RPC_CONNS {
        a_guards.push(
            client_tracker
                .try_acquire_per_client(client_a)
                .expect("client_a within per-client cap"),
        );
    }
    assert!(
        client_tracker.try_acquire_per_client(client_a).is_none(),
        "single real client IP behind proxy MUST be capped at MAX_PER_IP_RPC_CONNS"
    );
    assert!(
        client_tracker.try_acquire_per_client(client_b).is_some(),
        "distinct proxied client IP must still be admitted"
    );
    drop(a_guards);
}
