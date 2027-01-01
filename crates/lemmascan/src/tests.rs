use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::SecretKey;
use iroh::address_lookup::memory::MemoryLookup;
use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519, sha256};
use lemmarium_node::archive::encode_wire_zstd;
use lemmarium_node::bundles::{BundleConfig, BundleKind};
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_node::rpc::{start_metrics_server, start_public_rpc_server};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::lean_canon::canonicalize_lean_source;
use lemmarium_protocol::merkle::{chunk_root, merkle_root};
use lemmarium_protocol::params::{
    DevnetOverrides, GenesisConfig, GenesisGoalEntry, GenesisSeed,
};
use lemmarium_protocol::types::{
    ContentBlobRef, Network, TxEnvelope, TxHeader, TxPayloadHead,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::api::{ApiRateLimiter, ApiState, build_router};
use crate::db::ExplorerDb;
use crate::faucet::DevnetFaucet;
use crate::indexer::{IndexerConfig, IndexerRuntime, UpstreamStatusCache};
use crate::rpc_upstream::UpstreamRpcClient;
use crate::source_cache::SourceLruCache;

#[tokio::test]
async fn sidecar_e2e_indexes_live_archive_node_serves_cors_api_source_lru_and_devnet_faucet() {
    let tmp = std::env::temp_dir().join(format!(
        "lemmascan_e2e_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Boot a real in-process Archive DA Devnet node with rolling catalog bundles + Public RPC
    let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x41; 32]).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&[0x42; 32], b"sidecar-test").unwrap();
    let reward_wallet = auth.wallet_id();
    let goals = vec![GenesisGoalEntry {
        goal_id: "devnet/welcome".to_string(),
        title: "Welcome Goal".to_string(),
        foundation: "mathlib-v4.36.0".to_string(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 10 * LEMMA_PER_QED,
        statement_raw_bytes: b"import Mathlib\ntheorem welcome : 1 + 1 = 2 := by sorry\n".to_vec(),
    }];
    let goal_entries: Vec<(Vec<u8>, Vec<u8>)> = goals
        .iter()
        .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
        .collect();
    let goal_refs: Vec<(&[u8], &[u8])> = goal_entries
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let genesis = GenesisConfig {
        version: 1,
        network: Network::Devnet,
        genesis_seed: sha256(b"sidecar-e2e-seed"),
        initial_foundation: "mathlib-v4.36.0".to_string(),
        mathlib_manifest_sha256: sha256(b"sidecar-e2e-mathlib"),
        genesis_seeds: vec![GenesisSeed {
            auth_pubkey: auth.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet,
            is_archive: true,
        }],
        genesis_goals_merkle_root: merkle_root(&goal_refs),
        devnet_overrides: Some(DevnetOverrides {
            allow_single_node_bootstrap: Some(true),
            ..Default::default()
        }),
    };
    let params = genesis.derive_protocol_params().unwrap();
    let node_cfg = LiveNodeConfig {
        genesis,
        genesis_goals: goals,
        params,
        lips: LipRegistry::new(),
        auth_keypair: auth,
        bls_secret: bls,
        iroh_secret: SecretKey::from_bytes(&[0x43; 32]),
        is_archive: true,
        data_dir: Some(tmp.join("node")),
        round_timeout: Duration::from_millis(1500),
        block_interval: Duration::from_millis(250),
        auto_produce_blocks: true,
        max_auto_height: 60,
        byzantine: ByzantineMode::Honest,
        transport: P2pTransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            static_lookup: MemoryLookup::new(),
        },
    };
    let node = LiveP2pNode::start(node_cfg, Vec::new()).await.unwrap();
    node.configure_bundles(BundleConfig {
        serve_snapshots: true,
        serve_catalog: true,
        bundle_interval: 1,
        chunk_size_bytes: 1024 * 1024,
        max_retained_checkpoints: 2,
    });
    let rpc_srv = start_public_rpc_server("127.0.0.1:0".parse().unwrap(), node.handle())
        .await
        .unwrap();
    let metrics_srv = start_metrics_server("127.0.0.1:0".parse().unwrap(), node.handle())
        .await
        .unwrap();

    // Wait for height >= 2 and export state bundle so genesis goals/roster are servable
    for _ in 0..80 {
        if node.handle().latest_height() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(node.handle().latest_height() >= 2);
    let _ = node.handle().export_bundle_now(BundleKind::State);

    // Submit a signed Devnet Airdrop + ProofSubmit so the sidecar indexes both ledger & compile txs
    let user_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x77; 32]).unwrap();
    let upstream = UpstreamRpcClient::new(&rpc_srv.base_url()).unwrap();
    let status_val = upstream.call("lmr_getStatus", json!({})).await.unwrap();
    let ctx_hash = hex::decode(status_val["chain"]["chain_context_hash"].as_str().unwrap()).unwrap();
    let mut ctx_arr = [0u8; 32];
    ctx_arr.copy_from_slice(&ctx_hash);
    let block_ref: u64 = status_val["chain"]["recommended_block_ref"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let mut air_hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: ctx_arr,
        sender: user_kp.wallet_id(),
        sender_pubkey_opt: Some(user_kp.public_key()),
        seq_num: 1,
        block_ref,
        payload_head: TxPayloadHead::DevnetAirdrop {
            recipient: user_kp.wallet_id(),
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: Vec::new(),
        },
    };
    let cid0 = air_hdr.tx_cid();
    air_hdr.sig = user_kp.sign_deterministic(&cid0).unwrap();
    let _ = node
        .submit_tx_envelope(TxEnvelope {
            header: air_hdr,
            blobs: vec![],
        })
        .await
        .unwrap();

    // Wait until airdrop is finalized and user_kp has balance
    for _ in 0..80 {
        let acct = upstream
            .call(
                "lmr_getAccount",
                json!({ "wallet": hex::encode(user_kp.wallet_id()) }),
            )
            .await
            .unwrap();
        if acct["base_seq"].as_str() == Some("1") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let acct_check = upstream
        .call(
            "lmr_getAccount",
            json!({ "wallet": hex::encode(user_kp.wallet_id()) }),
        )
        .await
        .unwrap();

    // Submit a ProofSubmit with canonicalized Lean source under the sender's personal U_<hex16> namespace
    let u_prefix = format!("U_{}", hex::encode(&user_kp.wallet_id()[..8]));
    let lean_src = canonicalize_lean_source(&format!(
        "module\npublic import Mathlib.Tactic.Ring\npublic theorem {u_prefix}.demo_ok : 2 + 2 = 4 := by ring\n"
    ))
    .unwrap();
    let raw_bytes = lean_src.as_bytes();
    let zstd_blob = encode_wire_zstd(raw_bytes).unwrap();
    let mod_name = format!("{u_prefix}.DemoOk");
    let mut prf_hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: ctx_arr,
        sender: user_kp.wallet_id(),
        sender_pubkey_opt: if acct_check["pubkey_cached"].as_bool() == Some(true) {
            None
        } else {
            Some(user_kp.public_key())
        },
        seq_num: 2,
        block_ref: node.handle().latest_height(),
        payload_head: TxPayloadHead::ProofSubmit {
            module_name: mod_name,
            foundation: "mathlib-v4.36.0".to_string(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: Default::default(),
            tags: vec!["demo".to_string()],
            goal_close: None,
            content_manifest: vec![ContentBlobRef {
                role: 1,
                cid: sha256(raw_bytes),
                raw_bytes: raw_bytes.len() as u32,
                chunk_root: chunk_root(raw_bytes).unwrap(),
            }],
        },
        sig: AuthSig {
            alg_id: SIG_ALG_ED25519,
            sig_bytes: Vec::new(),
        },
    };
    let cid1 = prf_hdr.tx_cid();
    prf_hdr.sig = user_kp.sign_deterministic(&cid1).unwrap();
    let prf_cid = hex::encode(cid1);
    node.submit_tx_envelope(TxEnvelope {
        header: prf_hdr,
        blobs: vec![zstd_blob],
    })
    .await
    .unwrap();

    let mut finalized_prf = false;
    for _ in 0..160 {
        if let Ok(tx_val) = upstream
            .call("lmr_getTx", json!({ "tx_cid": prf_cid }))
            .await
            && matches!(
                tx_val.get("status").and_then(Value::as_str),
                Some("FINALIZED") | Some("DA_CONFIRMED")
            )
        {
            finalized_prf = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        finalized_prf,
        "ProofSubmit {prf_cid} was not finalized: {:?}",
        upstream
            .call("lmr_getTx", json!({ "tx_cid": prf_cid }))
            .await
    );
    let h_after_prf = node.handle().latest_height();

    // 2. Start lemmascan indexer + API router
    let db = Arc::new(Mutex::new(ExplorerDb::open_in_memory().unwrap()));
    let status = Arc::new(Mutex::new(UpstreamStatusCache::default()));
    let source_cache = SourceLruCache::new(4 * 1024 * 1024);
    let faucet = DevnetFaucet::new(true, 60).unwrap();
    let indexer = Arc::new(IndexerRuntime {
        upstream: upstream.clone(),
        db: db.clone(),
        status: status.clone(),
        cfg: IndexerConfig {
            expected_network: Some(Network::Devnet),
            expected_genesis_hash: None,
            genesis_file: None,
            genesis_goals_file: None,
            poll_interval: Duration::from_millis(500),
        },
    });
    let synced = indexer.sync_once().await.unwrap();
    assert!(synced >= h_after_prf, "synced {synced} < {h_after_prf}");

    let app = build_router(ApiState {
        db: db.clone(),
        status: status.clone(),
        upstream: upstream.clone(),
        source_cache: source_cache.clone(),
        faucet,
        rate_limiter: ApiRateLimiter::new(100),
        cors_allow_origin: "*".to_string(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let api_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let base = format!("http://{api_addr}");
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // 3. Verify CORS + tiered Cache-Control headers (strict 1h ceiling) across endpoints
    let assert_cc = |resp: &reqwest::Response, expected: &str, label: &str| {
        let got = resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(got, expected, "unexpected Cache-Control on {label}");
    };
    let health_resp = http.get(format!("{base}/api/v1/health")).send().await.unwrap();
    assert_eq!(health_resp.status(), 200);
    assert_cc(&health_resp, "no-store", "/api/v1/health");

    let st_resp = http.get(format!("{base}/api/v1/status")).send().await.unwrap();
    assert_eq!(st_resp.status(), 200);
    assert_cc(
        &st_resp,
        "public, max-age=5, s-maxage=10, stale-while-revalidate=15",
        "/api/v1/status",
    );
    assert_eq!(
        st_resp
            .headers()
            .get("access-control-allow-origin")
            .unwrap()
            .to_str()
            .unwrap(),
        "*"
    );
    let st_json: Value = st_resp.json().await.unwrap();
    assert_eq!(st_json["service"], "lemmascan");
    assert_eq!(st_json["network"], "devnet");
    assert_eq!(st_json["faucet_enabled"], true);
    assert_ne!(st_json["fees"]["base_rate_lemma"], "0");
    assert_ne!(st_json["fees"]["transfer_fee_lemma"], "0");
    assert!(st_json["counts"]["open_goals"].as_u64().unwrap() >= 1);
    assert_eq!(st_json["counts"]["active_stubs"].as_u64().unwrap(), 1);

    let goals_resp = http
        .get(format!("{base}/api/v1/goals?status=open"))
        .send()
        .await
        .unwrap();
    assert_cc(
        &goals_resp,
        "public, max-age=15, s-maxage=60, stale-while-revalidate=60",
        "/api/v1/goals",
    );
    let goals_json: Value = goals_resp.json().await.unwrap();
    assert!(goals_json["goals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["goal_id"] == "devnet/welcome"));

    let goal_detail_resp = http
        .get(format!("{base}/api/v1/goals/devnet/welcome"))
        .send()
        .await
        .unwrap();
    assert_eq!(goal_detail_resp.status(), 200);
    assert_cc(
        &goal_detail_resp,
        "public, max-age=10, s-maxage=30, stale-while-revalidate=30",
        "/api/v1/goals/{id}",
    );

    let missing_blk_resp = http
        .get(format!("{base}/api/v1/blocks/999999999"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_blk_resp.status(), 404);
    assert_cc(&missing_blk_resp, "no-store", "404 /api/v1/blocks/{h}");

    let acct_resp = http
        .get(format!(
            "{base}/api/v1/account/{}",
            hex::encode(user_kp.wallet_id())
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(acct_resp.status(), 200);
    assert_cc(&acct_resp, "public, max-age=2, s-maxage=5", "/api/v1/account");

    let fees_resp = http
        .get(format!("{base}/api/v1/metrics/fees"))
        .send()
        .await
        .unwrap();
    assert_eq!(fees_resp.status(), 200);
    assert_cc(
        &fees_resp,
        "public, max-age=15, s-maxage=60, stale-while-revalidate=60",
        "/api/v1/metrics/fees",
    );

    let stubs_resp = http
        .get(format!("{base}/api/v1/stubs?status=active"))
        .send()
        .await
        .unwrap();
    assert_cc(
        &stubs_resp,
        "public, max-age=15, s-maxage=60, stale-while-revalidate=60",
        "/api/v1/stubs",
    );
    let stubs_json: Value = stubs_resp.json().await.unwrap();
    let stubs_arr = stubs_json["stubs"].as_array().unwrap();
    assert!(stubs_arr.iter().any(|s| s["orig_tx_cid"] == prf_cid));
    assert!(
        stubs_arr
            .iter()
            .all(|s| matches!(s["tx_kind"].as_u64(), Some(1 | 3))),
        "non-proof stubs leaked into /api/v1/stubs: {stubs_arr:?}"
    );

    // Ensure non-proof 0x20 GoalCreate rows in `stubs` are excluded from /api/v1/stubs and counts
    {
        let mut g = db.lock().unwrap();
        g.upsert_genesis_seed_data(
            &[],
            &[],
            &[crate::db::StubUpsertRow {
                orig_tx_cid: hex::encode(sha256(b"goal-create-dummy")),
                active_tx_cid: hex::encode(sha256(b"goal-create-dummy")),
                tx_kind: 0x20,
                status: 1,
                foundation: "mathlib-v4.36.0".into(),
                sender: hex::encode(user_kp.wallet_id()),
                cu_declared: 2,
                module_name_opt: None,
                exported_decls_json: None,
                transitive_axioms_json: None,
                stub_lean_utf8_opt: None,
                orig_revoked: false,
                updated_height: h_after_prf,
            }],
        )
        .unwrap();
    }
    let stubs_after_goal: Value = http
        .get(format!("{base}/api/v1/stubs?status=active"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stubs_after_goal["stubs"].as_array().unwrap().len(), 1);
    let st_after_goal: Value = http
        .get(format!("{base}/api/v1/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_after_goal["counts"]["active_stubs"].as_u64().unwrap(), 1);

    let search_resp = http
        .get(format!("{base}/api/v1/search?q=welcome"))
        .send()
        .await
        .unwrap();
    assert_cc(&search_resp, "public, max-age=10, s-maxage=15", "/api/v1/search");
    let search_json: Value = search_resp.json().await.unwrap();
    assert!(!search_json["goals"].as_array().unwrap().is_empty());

    // 3b. Verify list_txs / block txs omit heavy `summary` (PQ sigs) by default, opt-in works,
    //     and `/api/v1/tx/{cid}` deduplicates `live.execution_record_opt` when `indexed` exists!
    let txs_list: Value = http
        .get(format!("{base}/api/v1/txs?limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let txs_arr = txs_list["txs"].as_array().unwrap();
    assert!(txs_arr.iter().any(|t| t["tx_cid"] == prf_cid));
    assert!(
        txs_arr.iter().all(|t| t.get("summary").is_none()),
        "default /api/v1/txs must omit heavy summary_json: {txs_arr:?}"
    );
    let txs_with_summary: Value = http
        .get(format!("{base}/api/v1/txs?limit=10&include_summary=true"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        txs_with_summary["txs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t.get("summary").is_some()),
        "include_summary=true must preserve summary"
    );
    let tx_detail_resp = http
        .get(format!("{base}/api/v1/tx/{prf_cid}"))
        .send()
        .await
        .unwrap();
    assert_cc(
        &tx_detail_resp,
        "public, max-age=5, s-maxage=10, stale-while-revalidate=20",
        "/api/v1/tx/{cid}",
    );
    let tx_detail: Value = tx_detail_resp.json().await.unwrap();
    assert!(tx_detail["indexed"]["summary"].is_object());
    assert!(
        tx_detail["live"].get("execution_record_opt").is_none(),
        "indexed /api/v1/tx must not duplicate live.execution_record_opt"
    );
    assert!(tx_detail["live"]["status"].is_string());
    let blk_h = tx_detail["indexed"]["block_height"].as_str().unwrap();
    let blk_detail_resp = http
        .get(format!("{base}/api/v1/blocks/{blk_h}"))
        .send()
        .await
        .unwrap();
    assert_cc(
        &blk_detail_resp,
        "public, max-age=300, s-maxage=3600, stale-while-revalidate=60",
        "/api/v1/blocks/{h}",
    );
    let blk_detail: Value = blk_detail_resp.json().await.unwrap();
    assert!(
        blk_detail["txs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t.get("summary").is_none()),
        "/api/v1/blocks/{{h}} txs must omit heavy summary_json"
    );
    assert!(
        goals_json["goals"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g.get("statement_utf8").is_none()),
        "default /api/v1/goals must omit statement_utf8"
    );
    assert!(
        stubs_arr.iter().all(|s| s.get("stub_lean_utf8").is_none()),
        "default /api/v1/stubs must omit stub_lean_utf8"
    );
    let stub_detail_resp = http
        .get(format!("{base}/api/v1/stubs/{prf_cid}"))
        .send()
        .await
        .unwrap();
    assert_cc(
        &stub_detail_resp,
        "public, max-age=10, s-maxage=30, stale-while-revalidate=30",
        "/api/v1/stubs/{key}",
    );
    let stub_detail: Value = stub_detail_resp.json().await.unwrap();
    assert!(stub_detail["indexed"]["stub_lean_utf8"].is_string());
    assert!(
        stub_detail["live"]["stub_lean_utf8_opt"].is_null(),
        "indexed /api/v1/stubs/{{key}} should request include_stub=false from upstream"
    );

    // 4. Verify /api/v1/source LRU cache miss -> hit and 1h Cache-Control ceiling
    let src1_resp = http
        .get(format!("{base}/api/v1/source/{prf_cid}/0"))
        .send()
        .await
        .unwrap();
    assert_cc(
        &src1_resp,
        "public, max-age=3600, s-maxage=3600",
        "/api/v1/source",
    );
    let src1: Value = src1_resp.json().await.unwrap();
    assert_eq!(src1["cache_hit"], false);
    assert_eq!(src1["source_utf8"], lean_src);

    let src2: Value = http
        .get(format!("{base}/api/v1/source/{prf_cid}/0"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(src2["cache_hit"], true);
    assert_eq!(src2["source_utf8"], lean_src);

    // 4b. Verify public `lmr_getPeers` RPC + consolidated `/api/v1/roster` semver/online enrichment & version_counts
    let raw_peers = upstream.call("lmr_getPeers", json!({})).await.unwrap();
    let raw_peers_arr = raw_peers["peers"].as_array().unwrap();
    assert_eq!(raw_peers_arr.len(), 1);
    let self_peer = raw_peers_arr[0].as_object().unwrap();
    assert_eq!(
        self_peer.len(),
        5,
        "lmr_getPeers must expose ONLY the 5 minimal fields (zero IP/endpoint_id leak): {self_peer:?}"
    );
    assert_eq!(self_peer["node_id"], hex::encode(node.node_id()));
    assert_eq!(self_peer["role"], "archive");
    assert_eq!(self_peer["software_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(self_peer["connected"], true);
    assert!(
        self_peer["last_seen_unix_ms"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );

    let roster_resp = http
        .get(format!("{base}/api/v1/roster"))
        .send()
        .await
        .unwrap();
    assert_cc(
        &roster_resp,
        "public, max-age=5, s-maxage=10, stale-while-revalidate=15",
        "/api/v1/roster",
    );
    let api_roster: Value = roster_resp.json().await.unwrap();
    let roster_arr = api_roster["roster"].as_array().unwrap();
    assert_eq!(roster_arr.len(), 1);
    assert_eq!(roster_arr[0]["node_id"], hex::encode(node.node_id()));
    assert_eq!(
        roster_arr[0]["software_version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(roster_arr[0]["connected"], true);
    assert!(roster_arr[0]["last_seen_unix_ms"].as_str().is_some());
    assert_eq!(
        api_roster["version_counts"][env!("CARGO_PKG_VERSION")],
        1
    );

    // 5. Verify Devnet faucet grants once then enforces 429 cooldown
    let target_wallet = hex::encode(sha256(b"fresh-faucet-wallet"));
    let f1 = http
        .post(format!("{base}/api/v1/faucet"))
        .json(&json!({ "wallet_id": target_wallet }))
        .send()
        .await
        .unwrap();
    assert_eq!(f1.status(), 200);
    assert_cc(&f1, "no-store", "POST /api/v1/faucet 200");
    let f1_json: Value = f1.json().await.unwrap();
    assert_eq!(f1_json["ok"], true);

    let f2 = http
        .post(format!("{base}/api/v1/faucet"))
        .json(&json!({ "wallet_id": target_wallet }))
        .send()
        .await
        .unwrap();
    assert_eq!(f2.status(), 429);
    assert_cc(&f2, "no-store", "POST /api/v1/faucet 429");

    // 6. Verify live Prometheus /metrics and /health exporter on the node
    let metrics_resp = http
        .get(format!("{}/metrics", metrics_srv.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), 200);
    assert!(
        metrics_resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/plain; version=0.0.4")
    );
    let metrics_body = metrics_resp.text().await.unwrap();
    assert!(metrics_body.contains("lemmarium_node_info{network=\"devnet\""));
    assert!(metrics_body.contains("lemmarium_chain_height "));
    assert!(metrics_body.contains("lemmarium_active_roster_count 1"));
    assert!(metrics_body.contains("lemmarium_active_archive_count 1"));

    let mhealth = http
        .get(format!("{}/health", metrics_srv.base_url()))
        .send()
        .await
        .unwrap();
    assert_eq!(mhealth.status(), 200);

    api_task.abort();
    metrics_srv.shutdown().await;
    rpc_srv.shutdown().await;
    node.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
