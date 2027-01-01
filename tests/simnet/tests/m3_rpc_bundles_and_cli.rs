//! M3 End-to-End `SPEC-05` Public RPC (4 routes · 10 methods · 3 WS subscriptions),
//! Rolling Checkpoint Bundles (`state / goals / stubs`), Isolated `127.0.0.1` Admin RPC
//! (triple auth + `webui.token`), Light-Client 256-bit JMT Stub Verification, and
//! Real `lemmarium-cli` Binary End-to-End Integration Suite!

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use iroh::SecretKey;
use iroh::address_lookup::memory::MemoryLookup;
use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, Hash32, SIG_ALG_ED25519, sha256};
use lemmarium_node::admin::start_admin_rpc_server;
use lemmarium_node::archive::encode_wire_zstd;
use lemmarium_node::bundles::{BundleConfig, decompress_bundle_zstd};
use lemmarium_node::p2p::node::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
use lemmarium_node::rpc::codec::{
    parse_block_header, parse_goal_bundle_manifest, parse_smt_proof, parse_state_snapshot_manifest,
    parse_stub_bundle_manifest, parse_stub_leaf, tx_header_to_json,
};
use lemmarium_node::rpc::start_public_rpc_server;
use lemmarium_node::rpc::strict_json::{encode_base64_standard, parse_hash32_hex, parse_u64_dec_str};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::bundles::{
    LightStubResponse, StubStateStatus, verify_goal_bundle, verify_light_stub_response,
    verify_stub_bundle,
};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::lean_canon::canonicalize_lean_source;
use lemmarium_protocol::merkle::merkle_root;
use lemmarium_protocol::params::{
    GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams, compute_genesis_state_roots,
};
use lemmarium_protocol::snapshot::verify_snapshot_payload;
use lemmarium_protocol::types::{Network, TxEnvelope, TxHeader, TxPayloadHead};
use lemmarium_simnet::{make_blob_ref, temp_test_dir};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

struct NodeSecrets {
    auth: AuthKeypair,
    bls: BlsSecretKey,
    iroh_sk: SecretKey,
    is_archive: bool,
}

fn make_node_secrets(idx: u8, salt: u8, is_archive: bool) -> NodeSecrets {
    let mut s = [0u8; 32];
    s[0] = idx.wrapping_add(1);
    s[1] = salt;
    let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
    let bls = BlsSecretKey::keygen_ietf(&s, b"m3-rpc-bls").unwrap();
    let iroh_sk = SecretKey::from_bytes(&sha256(&[b"m3-rpc-iroh-".as_slice(), &s].concat()));
    NodeSecrets {
        auth,
        bls,
        iroh_sk,
        is_archive,
    }
}

fn make_rpc_genesis(
    salt: u8,
) -> (
    GenesisConfig,
    Vec<GenesisGoalEntry>,
    ProtocolParams,
    Vec<NodeSecrets>,
) {
    let mut params = ProtocolParams::devnet_v1();
    params.steady_witness_count = 4;
    params.committee_size_m = 3;
    params.committee_quorum_k = 2;
    params.archive_audit_interval_blocks = 5;
    params.da_required_copies = 2;
    params.tx_inclusion_window_blocks = 4; // short window to verify N07 auto-release quickly!
    params.seal_sector_chunks = 2;
    params.seal_sloth_rounds = 2;
    params.seal_grace_blocks = 2;

    let archive_flags = [true, true, false, false];
    let mut nodes = Vec::with_capacity(4);
    let mut seeds = Vec::with_capacity(4);
    for (i, &is_arch) in archive_flags.iter().enumerate() {
        let ns = make_node_secrets(i as u8, salt, is_arch);
        seeds.push(GenesisSeed {
            auth_pubkey: ns.auth.public_key(),
            seed_pubkey: ns.bls.public_key(),
            reward_wallet: sha256(&[i as u8, salt, 0x99]),
            is_archive: is_arch,
        });
        nodes.push(ns);
    }
    seeds.sort_by_key(GenesisSeed::node_id);

    // Goal ID deliberately includes `/` and `%` to verify JSON-RPC avoids URL-escaping ambiguity!
    let goals = vec![GenesisGoalEntry {
        goal_id: "goldbach/even%2026".into(),
        title: "RPC Seed Goal".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 20 * LEMMA_PER_QED,
        statement_raw_bytes: b"def RpcSeedGoal : Prop := True\n".to_vec(),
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
        genesis_seed: sha256(&[b"m3-rpc-seed-".as_slice(), &[salt]].concat()),
        initial_foundation: "mathlib-v4.36.0".into(),
        mathlib_manifest_sha256: sha256(b"mathlib-v4.36.0-manifest"),
        genesis_seeds: seeds,
        genesis_goals_merkle_root: merkle_root(&goal_refs),
        devnet_overrides: None,
    };
    (genesis, goals, params, nodes)
}

async fn boot_rpc_cluster(
    tag: &str,
    salt: u8,
) -> (
    GenesisConfig,
    Hash32,
    ProtocolParams,
    Vec<LiveP2pNode>,
    PathBuf,
) {
    let (genesis, goals, params, secrets) = make_rpc_genesis(salt);
    let genesis_roster_root = compute_genesis_state_roots(&genesis, &goals, &params)
        .expect("genesis state roots")
        .roster_merkle_root_0;
    let root_dir = temp_test_dir(&format!("m3_rpc_{tag}"));
    let lookup = MemoryLookup::new();
    let mut nodes = Vec::with_capacity(secrets.len());
    let mut boot_eps = Vec::new();

    for (i, ns) in secrets.into_iter().enumerate() {
        let dir = root_dir.join(format!("node_{i}"));
        let cfg = LiveNodeConfig {
            genesis: genesis.clone(),
            genesis_goals: goals.clone(),
            params: params.clone(),
            lips: LipRegistry::new(),
            auth_keypair: ns.auth,
            bls_secret: ns.bls,
            iroh_secret: ns.iroh_sk,
            is_archive: ns.is_archive,
            data_dir: Some(dir),
            round_timeout: Duration::from_millis(2_500),
            block_interval: Duration::from_millis(450),
            auto_produce_blocks: true,
            max_auto_height: 40,
            byzantine: ByzantineMode::Honest,
            transport: P2pTransportMode::Udp {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                static_lookup: lookup.clone(),
            },
        };
        let node = LiveP2pNode::start(cfg, boot_eps.clone())
            .await
            .expect("node start");
        let addr = node.endpoint_addr();
        lookup.add_endpoint_info(addr.clone());
        boot_eps.push(node.endpoint_id());
        nodes.push(node);
    }

    for i in 0..nodes.len() {
        for j in 0..nodes.len() {
            if i != j {
                nodes[i]
                    .register_known_endpoint(nodes[j].node_id(), nodes[j].endpoint_id())
                    .await;
            }
        }
    }
    for i in 0..nodes.len() {
        for j in (i + 1)..nodes.len() {
            nodes[i]
                .connect_peer(nodes[j].node_id(), nodes[j].endpoint_id())
                .await
                .expect("peer connect");
        }
    }

    (genesis, genesis_roster_root, params, nodes, root_dir)
}

async fn wait_for_height(node: &LiveP2pNode, target: u64, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if node.latest_height() >= target {
            return;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    panic!(
        "timed out waiting for height {target} (stuck at {})",
        node.latest_height()
    );
}

fn sign_header(
    kp: &AuthKeypair,
    genesis_hash: Hash32,
    seq: u64,
    block_ref: u64,
    include_pk: bool,
    payload_head: TxPayloadHead,
) -> TxHeader {
    let mut hdr = TxHeader {
        version: 1,
        network: Network::Devnet,
        chain_context_hash: genesis_hash,
        sender: kp.wallet_id(),
        sender_pubkey_opt: include_pk.then(|| kp.public_key()),
        seq_num: seq,
        block_ref,
        payload_head,
        sig: AuthSig {
            alg_id: kp.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let cid = hdr.tx_cid();
    hdr.sig = kp.sign_deterministic(&cid).unwrap();
    hdr
}

async fn rpc_post_raw(http: &reqwest::Client, url: &str, raw_body: &str) -> (u16, Value) {
    let resp = http
        .post(format!("{url}/"))
        .header("content-type", "application/json")
        .body(raw_body.to_string())
        .send()
        .await
        .expect("HTTP POST /");
    let status = resp.status().as_u16();
    let val: Value = resp.json().await.expect("JSON response");
    (status, val)
}

async fn rpc_call(http: &reqwest::Client, url: &str, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let (status, body) = rpc_post_raw(http, url, &req.to_string()).await;
    assert_eq!(status, 200, "RPC {method} HTTP status != 200: {body}");
    body
}

async fn run_cli(cli_bin: &Path, args: &[&str]) -> Value {
    let out = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::process::Command::new(cli_bin)
            .arg("--json")
            .args(args)
            .output(),
    )
    .await
    .unwrap_or_else(|_| panic!("lemmarium-cli {args:?} timed out after 20s"))
    .expect("spawn lemmarium-cli");
    assert!(
        out.status.success(),
        "lemmarium-cli {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice::<Value>(&out.stdout).expect("CLI JSON stdout")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_rpc_01_public_4_routes_10_methods_strict_json_n07_ws_bundles_admin_and_cli() {
    let (genesis, genesis_roster_root, params, nodes, root_dir) = boot_rpc_cluster("e2e", 0x51).await;
    let genesis_hash = genesis.genesis_hash();

    // Enable rolling snapshots & catalog bundles on Node 0 (retained 1..=2)
    nodes[0].configure_bundles(BundleConfig {
        serve_snapshots: true,
        serve_catalog: true,
        bundle_interval: 0, // export explicitly at controlled heights for deterministic retention check
        chunk_size_bytes: 1024, // small chunk size so multi-chunk download & SHA-256 verification are exercised!
        max_retained_checkpoints: 2,
    });

    // Wait until chain produces height >= 2
    wait_for_height(&nodes[0], 2, Duration::from_secs(20)).await;

    // 1. Start Public 4-Route RPC + Physically Isolated Local Admin RPC on Node 0
    let rpc = start_public_rpc_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nodes[0].handle(),
    )
    .await
    .expect("start public RPC");

    // Admin MUST reject non-loopback bind (`0.0.0.0`)!
    let bad_admin = start_admin_rpc_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        root_dir.join("bad.token"),
        nodes[0].handle(),
    )
    .await;
    assert!(bad_admin.is_err(), "admin-listen MUST refuse 0.0.0.0");

    let token_path = root_dir.join("node_0").join("webui.token");
    let admin = start_admin_rpc_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token_path.clone(),
        nodes[0].handle(),
    )
    .await
    .expect("start isolated admin RPC");

    let http = reqwest::Client::new();
    let rpc_url = rpc.base_url();
    let admin_url = admin.base_url();

    // -----------------------------------------------------------------------
    // 2. Route `GET /health` + Strict JSON Defenses + Batch Limits
    // -----------------------------------------------------------------------
    let health_resp = http
        .get(format!("{rpc_url}/health"))
        .send()
        .await
        .expect("GET /health");
    assert_eq!(health_resp.status().as_u16(), 200);
    let health_json: Value = health_resp.json().await.unwrap();
    assert_eq!(health_json["ok"], true);
    assert_eq!(health_json["chain_halted"], false);
    assert!(
        health_json["latest_height"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= 2
    );

    // Duplicate keys -> -32700 PARSE_ERROR
    let (_, dup_res) = rpc_post_raw(
        &http,
        &rpc_url,
        r#"{"jsonrpc":"2.0","id":1,"method":"lmr_getStatus","method":"lmr_getStatus","params":{}}"#,
    )
    .await;
    assert_eq!(dup_res["error"]["code"], -32700);
    assert_eq!(dup_res["error"]["data"]["error_code"], "PARSE_ERROR");

    // Floating-point number -> -32700 PARSE_ERROR
    let (_, float_res) = rpc_post_raw(
        &http,
        &rpc_url,
        r#"{"jsonrpc":"2.0","id":2,"method":"lmr_getBlocks","params":{"from_height":"1","count":1.5}}"#,
    )
    .await;
    assert_eq!(float_res["error"]["code"], -32700);

    // Positional array params -> -32600 INVALID_REQUEST
    let (_, pos_res) = rpc_post_raw(
        &http,
        &rpc_url,
        r#"{"jsonrpc":"2.0","id":3,"method":"lmr_getStatus","params":[]}"#,
    )
    .await;
    assert_eq!(pos_res["error"]["code"], -32600);

    // Unknown param key -> -32602 INVALID_PARAMS
    let unk_param = rpc_call(&http, &rpc_url, "lmr_getStatus", json!({ "extra": 1 })).await;
    assert_eq!(unk_param["error"]["code"], -32602);

    // Leading zero u64 string -> -32602 INVALID_PARAMS
    let lead_zero = rpc_call(
        &http,
        &rpc_url,
        "lmr_getBlocks",
        json!({ "from_height": "01" }),
    )
    .await;
    assert_eq!(lead_zero["error"]["code"], -32602);

    // Calling `admin_*` on public RPC port -> -32601 METHOD_NOT_FOUND (`SPEC-05 §6`)
    let admin_on_pub = rpc_call(&http, &rpc_url, "admin_getNodeInfo", json!({})).await;
    assert_eq!(admin_on_pub["error"]["code"], -32601);

    // Batch 3 OK; empty batch & 21-item batch -> -32600
    let (_, batch_ok) = rpc_post_raw(
        &http,
        &rpc_url,
        &json!([
            { "jsonrpc": "2.0", "id": 10, "method": "lmr_getStatus", "params": {} },
            { "jsonrpc": "2.0", "id": 11, "method": "lmr_getGoal", "params": { "goal_id": "goldbach/even%2026" } },
            { "jsonrpc": "2.0", "id": 12, "method": "lmr_getBlocks", "params": { "from_height": "latest" } }
        ])
        .to_string(),
    )
    .await;
    assert_eq!(batch_ok.as_array().unwrap().len(), 3);
    assert_eq!(batch_ok[0]["result"]["node"]["ok"], true);
    assert_eq!(batch_ok[1]["result"]["goal_id"], "goldbach/even%2026");
    assert_eq!(
        batch_ok[1]["result"]["statement_utf8_opt"],
        "def RpcSeedGoal : Prop := True\n"
    );

    let big_batch: Vec<Value> = (0..21)
        .map(|i| json!({ "jsonrpc": "2.0", "id": i, "method": "lmr_getStatus", "params": {} }))
        .collect();
    let (_, batch_21) = rpc_post_raw(&http, &rpc_url, &Value::Array(big_batch).to_string()).await;
    assert_eq!(batch_21["error"]["code"], -32600);

    // -----------------------------------------------------------------------
    // 3. WebSocket `GET /ws`: `lmr_subscribeHeaders` (backfill + live) & `lmr_unsubscribe`
    // -----------------------------------------------------------------------
    let (mut ws, _) = tokio_tungstenite::connect_async(rpc.ws_url())
        .await
        .expect("WS connect");
    ws.send(Message::Text(
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "lmr_subscribeHeaders",
            "params": { "from_height": "1" }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();

    let sub_ack: Value = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("unexpected WS msg: {other:?}"),
    };
    let sub_id = sub_ack["result"]["subscription_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Receive backfilled Block #1 header notification + wait for at least 1 live header!
    let mut saw_h1 = false;
    let mut saw_live_gt_2 = false;
    let ws_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < ws_deadline && !(saw_h1 && saw_live_gt_2) {
        if let Ok(Some(Ok(Message::Text(t)))) =
            tokio::time::timeout(Duration::from_secs(3), ws.next()).await
        {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["method"] == "lmr_subscription" && v["params"]["event"] == "header" {
                let h = v["params"]["data"]["height"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
                if h == 1 {
                    saw_h1 = true;
                }
                if h >= 3 {
                    saw_live_gt_2 = true;
                }
            }
        }
    }
    assert!(saw_h1, "WS lmr_subscribeHeaders must backfill from_height=1");
    assert!(saw_live_gt_2, "WS lmr_subscribeHeaders must push live finalized headers");

    ws.send(Message::Text(
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "lmr_unsubscribe",
            "params": { "subscription_id": sub_id }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let mut unsub_ok = false;
    for _ in 0..8 {
        if let Ok(Some(Ok(Message::Text(t)))) =
            tokio::time::timeout(Duration::from_secs(2), ws.next()).await
        {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["id"] == 101 {
                assert_eq!(v["result"]["unsubscribed"], true);
                unsub_ok = true;
                break;
            }
        }
    }
    assert!(unsub_ok, "WS lmr_unsubscribe must acknowledge");
    let _ = ws.close(None).await;

    // -----------------------------------------------------------------------
    // 4. `lmr_preflightTx`, `lmr_sendTx`, `N07` Sequence Conflict + Post-Window Release,
    //    `lmr_getTx`, `lmr_getAccount`, `lmr_getStub` (JMT verified!), `lmr_getSource`, `lmr_getBlocks`
    // -----------------------------------------------------------------------
    let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xAB; 32]).unwrap();
    let wallet_hex = hex::encode(wallet_kp.wallet_id());

    // 4a. Airdrop funds via `lmr_sendTx` (with named JSON `{ header, blobs_b64 }`) & test idempotency
    let cur_h = nodes[0].latest_height();
    let airdrop_hdr = sign_header(
        &wallet_kp,
        genesis_hash,
        1,
        cur_h,
        true,
        TxPayloadHead::DevnetAirdrop {
            recipient: wallet_kp.wallet_id(),
        },
    );
    let airdrop_cid_hex = hex::encode(airdrop_hdr.tx_cid());
    let send_1 = rpc_call(
        &http,
        &rpc_url,
        "lmr_sendTx",
        json!({ "header": tx_header_to_json(&airdrop_hdr), "blobs_b64": [] }),
    )
    .await;
    assert_eq!(send_1["result"]["tx_cid"], airdrop_cid_hex);
    assert_eq!(send_1["result"]["status"], "QUEUED_RPC");

    // Idempotent duplicate submission -> ALREADY_KNOWN
    let send_1_dup = rpc_call(
        &http,
        &rpc_url,
        "lmr_sendTx",
        json!({ "header": tx_header_to_json(&airdrop_hdr), "blobs_b64": [] }),
    )
    .await;
    assert_eq!(send_1_dup["result"]["status"], "ALREADY_KNOWN");

    // Wait for airdrop finalization
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let tx_res = rpc_call(&http, &rpc_url, "lmr_getTx", json!({ "tx_cid": airdrop_cid_hex })).await;
        if tx_res["result"]["status"] == "FINALIZED" {
            break;
        }
        assert!(Instant::now() < deadline, "airdrop did not finalize: {tx_res}");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let acc_res = rpc_call(&http, &rpc_url, "lmr_getAccount", json!({ "wallet": wallet_hex })).await;
    assert_eq!(acc_res["result"]["pubkey_cached"], true);
    assert_eq!(acc_res["result"]["base_seq"], "1");
    assert_eq!(
        acc_res["result"]["balance_lemma"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap(),
        LEMMA_PER_QED
    );

    // 4b. Preflight negative checks: stolen U_<hex16> namespace (-32003) & `sorry` escape (-32001)
    let cur_h = nodes[0].latest_height();
    let bad_src = canonicalize_lean_source("theorem steal : True := trivial\n").unwrap();
    let bad_bref = make_blob_ref(1, bad_src.as_bytes());
    let stolen_hdr = sign_header(
        &wallet_kp,
        genesis_hash,
        2,
        cur_h,
        false,
        TxPayloadHead::ProofSubmit {
            module_name: "U_0000000000000000.Steal".into(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: None,
            content_manifest: vec![bad_bref],
        },
    );
    let pre_stolen = rpc_call(
        &http,
        &rpc_url,
        "lmr_preflightTx",
        json!({ "header": tx_header_to_json(&stolen_hdr), "blobs_utf8": [bad_src] }),
    )
    .await;
    assert_eq!(pre_stolen["result"]["ok"], false);
    assert_eq!(pre_stolen["result"]["error_opt"]["code"], -32003);
    assert_eq!(
        pre_stolen["result"]["error_opt"]["data"]["error_code"],
        "FORBIDDEN_NAMESPACE"
    );

    let sorry_src = canonicalize_lean_source("theorem cheat : False := sorry\n").unwrap();
    let sorry_bref = make_blob_ref(1, sorry_src.as_bytes());
    let sorry_hdr = sign_header(
        &wallet_kp,
        genesis_hash,
        2,
        cur_h,
        false,
        TxPayloadHead::ProofSubmit {
            module_name: format!("U_{}.SorryTest", hex::encode(&wallet_kp.wallet_id()[..8])),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: None,
            content_manifest: vec![sorry_bref],
        },
    );
    let pre_sorry = rpc_call(
        &http,
        &rpc_url,
        "lmr_preflightTx",
        json!({ "header": tx_header_to_json(&sorry_hdr), "blobs_utf8": [sorry_src] }),
    )
    .await;
    assert_eq!(pre_sorry["result"]["ok"], false);
    assert_eq!(pre_sorry["result"]["error_opt"]["code"], -32001);

    // 4c. N07 Sequence Conflict (`-32009`) + Post-Window Automatic Release!
    // Use an out-of-window future-expired test by picking seq=10 with a transfer to self:
    // First submit seq=10 with memo=1, then immediately submit conflicting seq=10 with memo=2 -> -32009!
    let cur_h = nodes[0].latest_height();
    let t_a = sign_header(
        &wallet_kp,
        genesis_hash,
        10,
        cur_h,
        false,
        TxPayloadHead::QedTransfer {
            to_wallet: sha256(b"recipient-a"),
            amount_lemma: 1_000_000,
            max_fee_lemma: 20_000_000,
            memo_opt: Some(1),
        },
    );
    let t_b = sign_header(
        &wallet_kp,
        genesis_hash,
        10,
        cur_h,
        false,
        TxPayloadHead::QedTransfer {
            to_wallet: sha256(b"recipient-b"),
            amount_lemma: 1_000_000,
            max_fee_lemma: 20_000_000,
            memo_opt: Some(2),
        },
    );
    let r_a = rpc_call(
        &http,
        &rpc_url,
        "lmr_sendTx",
        json!({ "envelope_b64": encode_base64_standard(&TxEnvelope { header: t_a, blobs: vec![] }.encode_canonical()) }),
    )
    .await;
    assert_eq!(r_a["result"]["status"], "QUEUED_RPC");
    let r_b = rpc_call(
        &http,
        &rpc_url,
        "lmr_sendTx",
        json!({ "envelope_b64": encode_base64_standard(&TxEnvelope { header: t_b, blobs: vec![] }.encode_canonical()) }),
    )
    .await;
    assert_eq!(
        r_b["error"]["code"], -32009,
        "conflicting same-seq tx MUST return -32009 SEQUENCE_CONFLICT: {r_b}"
    );
    assert_eq!(r_b["error"]["data"]["error_code"], "SEQUENCE_CONFLICT");

    // 4d. Submit a real `0x01 PROOF_SUBMIT` via `lmr_sendTx`, wait for FINALIZED + `0x14` DA confirmed!
    let cur_h = nodes[0].latest_height();
    let my_prefix = hex::encode(&wallet_kp.wallet_id()[..8]);
    let mod_name = format!("U_{my_prefix}.RpcProof");
    let decl_fqn = format!("U_{my_prefix}.rpc_demo_thm");
    let proof_src =
        canonicalize_lean_source(&format!("theorem {decl_fqn} : True := trivial\n")).unwrap();
    let proof_zstd = encode_wire_zstd(proof_src.as_bytes()).unwrap();
    let proof_bref = make_blob_ref(1, proof_src.as_bytes());
    let proof_hdr = sign_header(
        &wallet_kp,
        genesis_hash,
        2,
        cur_h,
        false,
        TxPayloadHead::ProofSubmit {
            module_name: mod_name.clone(),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec!["rpc-e2e".into()],
            goal_close: None,
            content_manifest: vec![proof_bref],
        },
    );
    let proof_cid = proof_hdr.tx_cid();
    let proof_cid_hex = hex::encode(proof_cid);
    let proof_env = TxEnvelope {
        header: proof_hdr,
        blobs: vec![proof_zstd],
    };
    let proof_send = rpc_call(
        &http,
        &rpc_url,
        "lmr_sendTx",
        json!({ "envelope_b64": encode_base64_standard(&proof_env.encode_canonical()) }),
    )
    .await;
    assert_eq!(proof_send["result"]["tx_cid"], proof_cid_hex);

    // Wait until proof tx is FINALIZED AND `da_confirmed == true`!
    let deadline = Instant::now() + Duration::from_secs(20);
    let proof_included_h: u64 = loop {
        let tx_res = rpc_call(&http, &rpc_url, "lmr_getTx", json!({ "tx_cid": proof_cid_hex })).await;
        if tx_res["result"]["status"] == "FINALIZED" && tx_res["result"]["da_confirmed"] == true {
            assert!(tx_res["result"]["execution_record_opt"].is_object());
            break tx_res["result"]["included_block"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
        }
        assert!(
            Instant::now() < deadline,
            "proof tx did not finalize+DA: {tx_res}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    };

    // 4e. `lmr_getStub` 3-way XOR enforcement, lookup by `tx_cid` / `module_name` / `decl_fqn`,
    //     and FULL `SPEC-05 §5` 256-bit JMT Inclusion & 2-branch Non-Existence Verification!
    let bad_xor = rpc_call(
        &http,
        &rpc_url,
        "lmr_getStub",
        json!({ "tx_cid": proof_cid_hex, "module_name": mod_name }),
    )
    .await;
    assert_eq!(bad_xor["error"]["code"], -32602);

    let stub_by_mod = rpc_call(
        &http,
        &rpc_url,
        "lmr_getStub",
        json!({ "module_name": mod_name }),
    )
    .await;
    assert_eq!(stub_by_mod["result"]["found"], true);
    assert_eq!(stub_by_mod["result"]["tx_cid_opt"], proof_cid_hex);
    assert_eq!(stub_by_mod["result"]["state_status"], "FINALIZED");
    let stub_by_decl = rpc_call(
        &http,
        &rpc_url,
        "lmr_getStub",
        json!({ "decl_fqn": decl_fqn, "include_stub": false, "include_proof": false }),
    )
    .await;
    assert_eq!(stub_by_decl["result"]["found"], true);
    assert_eq!(stub_by_decl["result"]["tx_cid_opt"], proof_cid_hex);
    assert!(stub_by_decl["result"]["stub_lean_utf8_opt"].is_null());
    assert!(stub_by_decl["result"]["smt_proof_opt"].is_null());

    // Cryptographically verify `stub_by_mod` against `BlockHeader[at_height]`!
    let at_h = parse_u64_dec_str(&stub_by_mod["result"]["at_height"], "at_height").unwrap();
    let hdr_page = rpc_call(
        &http,
        &rpc_url,
        "lmr_getBlocks",
        json!({ "from_height": at_h.to_string(), "count": 1, "detail": "headers" }),
    )
    .await;
    let trusted_hdr = parse_block_header(&hdr_page["result"]["blocks"][0]["header"]).unwrap();
    let stub_leaf = parse_stub_leaf(&stub_by_mod["result"]["stub_leaf_opt"]).unwrap();
    let smt_proof = parse_smt_proof(&stub_by_mod["result"]["smt_proof_opt"]).unwrap();
    let da_proof = parse_smt_proof(&stub_by_mod["result"]["da_smt_proof_opt"]).unwrap();
    let da_h = parse_u64_dec_str(&stub_by_mod["result"]["da_confirmed_block_opt"], "da").unwrap();
    let stub_body = stub_by_mod["result"]["stub_lean_utf8_opt"]
        .as_str()
        .unwrap()
        .as_bytes();
    let verified = verify_light_stub_response(
        &trusted_hdr,
        &LightStubResponse {
            tx_cid: proof_cid,
            claimed_status: StubStateStatus::Finalized,
            stub_leaf_opt: Some(&stub_leaf),
            stub_lean_utf8_opt: Some(stub_body),
            active_patch_cid_opt: None,
            patch_stub_leaf_opt: None,
            da_confirmed_block_opt: Some(da_h),
            smt_proof_opt: Some(&smt_proof),
            patch_smt_proof_opt: None,
            da_smt_proof_opt: Some(&da_proof),
            reject_smt_proof_opt: None,
            preconfirm_record_opt: None,
        },
        true,
        None,
    )
    .expect("SPEC-05 §5 JMT inclusion + DA proof MUST verify!");
    assert_eq!(verified.status, StubStateStatus::Finalized);
    assert_eq!(verified.da_confirmed_block_opt, Some(da_h));

    // Unknown stub -> 2-branch non-existence proof MUST verify!
    let missing_cid = sha256(b"does-not-exist-stub");
    let stub_missing = rpc_call(
        &http,
        &rpc_url,
        "lmr_getStub",
        json!({ "tx_cid": hex::encode(missing_cid) }),
    )
    .await;
    assert_eq!(stub_missing["result"]["found"], false);
    assert_eq!(stub_missing["result"]["state_status"], "UNKNOWN");
    let m_h = parse_u64_dec_str(&stub_missing["result"]["at_height"], "at_height").unwrap();
    let m_hdr_page = rpc_call(
        &http,
        &rpc_url,
        "lmr_getBlocks",
        json!({ "from_height": m_h.to_string(), "count": 1, "detail": "headers" }),
    )
    .await;
    let m_hdr = parse_block_header(&m_hdr_page["result"]["blocks"][0]["header"]).unwrap();
    let m_proof = parse_smt_proof(&stub_missing["result"]["smt_proof_opt"]).unwrap();
    let verified_unk = verify_light_stub_response(
        &m_hdr,
        &LightStubResponse {
            tx_cid: missing_cid,
            claimed_status: StubStateStatus::Unknown,
            stub_leaf_opt: None,
            stub_lean_utf8_opt: None,
            active_patch_cid_opt: None,
            patch_stub_leaf_opt: None,
            da_confirmed_block_opt: None,
            smt_proof_opt: Some(&m_proof),
            patch_smt_proof_opt: None,
            da_smt_proof_opt: None,
            reject_smt_proof_opt: None,
            preconfirm_record_opt: None,
        },
        false,
        None,
    )
    .expect("SPEC-05 §5 2-branch non-existence proof MUST verify!");
    assert_eq!(verified_unk.status, StubStateStatus::Unknown);

    // 4f. `lmr_getSource`: hit on Archive Node 0 + `-32004 NOT_FOUND` on unknown CID
    let src_hit = rpc_call(
        &http,
        &rpc_url,
        "lmr_getSource",
        json!({ "tx_cid": proof_cid_hex, "blob_index": 0 }),
    )
    .await;
    assert_eq!(src_hit["result"]["evicted"], false);
    assert_eq!(src_hit["result"]["source_utf8"], proof_src);
    let src_miss = rpc_call(
        &http,
        &rpc_url,
        "lmr_getSource",
        json!({ "tx_cid": hex::encode(missing_cid), "blob_index": 0 }),
    )
    .await;
    assert_eq!(src_miss["error"]["code"], -32004);

    // 4g. `lmr_getBlocks`: all 4 detail modes (`headers`, `body`, `results`, `full`)
    for mode in ["headers", "body", "results", "full"] {
        let res = rpc_call(
            &http,
            &rpc_url,
            "lmr_getBlocks",
            json!({ "from_height": proof_included_h.to_string(), "count": 1, "detail": mode }),
        )
        .await;
        let blk = &res["result"]["blocks"][0];
        assert_eq!(blk["height"], proof_included_h.to_string());
        if mode == "body" || mode == "full" {
            assert!(blk["body"].is_object());
        }
        if mode == "results" || mode == "full" {
            assert_eq!(blk["executed_records"].as_array().unwrap().len(), 1);
            assert!(blk["executed_records"][0]["stub_lean_utf8_opt"].is_string());
            assert!(
                !blk["state_deltas"]["tree1_stub_and_name_changes"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
        }
    }
    let bad_latest = rpc_call(
        &http,
        &rpc_url,
        "lmr_getBlocks",
        json!({ "from_height": "latest", "count": 2 }),
    )
    .await;
    assert_eq!(bad_latest["error"]["code"], -32602);

    // -----------------------------------------------------------------------
    // 5. Physically Isolated Admin RPC Triple-Defense (`SPEC-05 §6`) + All 4 Admin Methods
    // -----------------------------------------------------------------------
    let token = std::fs::read_to_string(&token_path)
        .expect("webui.token written")
        .trim()
        .to_string();
    assert_eq!(token.len(), 64, "256-bit hex bearer token");

    let admin_req_body =
        json!({ "jsonrpc": "2.0", "id": 1, "method": "admin_getNodeInfo", "params": {} })
            .to_string();

    // Missing Bearer -> 401
    let r_no_auth = http
        .post(format!("{admin_url}/"))
        .header("content-type", "application/json")
        .body(admin_req_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_no_auth.status().as_u16(), 401);

    // Wrong Bearer -> 401
    let r_bad_auth = http
        .post(format!("{admin_url}/"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {}", "00".repeat(32)))
        .body(admin_req_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_auth.status().as_u16(), 401);

    // DNS Rebinding `Host: evil.com` -> 403
    let r_bad_host = http
        .post(format!("{admin_url}/"))
        .header("content-type", "application/json")
        .header("host", "evil.com")
        .header("authorization", format!("Bearer {token}"))
        .body(admin_req_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_host.status().as_u16(), 403);

    // Cross-origin CSRF `Origin: https://evil.com` -> 403
    let r_bad_origin = http
        .post(format!("{admin_url}/"))
        .header("content-type", "application/json")
        .header("origin", "https://evil.com")
        .header("authorization", format!("Bearer {token}"))
        .body(admin_req_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_origin.status().as_u16(), 403);

    // Cross-site `Sec-Fetch-Site: cross-site` -> 403
    let r_bad_sfs = http
        .post(format!("{admin_url}/"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "cross-site")
        .header("authorization", format!("Bearer {token}"))
        .body(admin_req_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_sfs.status().as_u16(), 403);

    // Valid token succeeds on all 4 Admin methods!
    let admin_post = |method: &str, params: Value| {
        let http = http.clone();
        let admin_url = admin_url.clone();
        let token = token.clone();
        let method = method.to_string();
        async move {
            let resp = http
                .post(format!("{admin_url}/"))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(
                    json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
                        .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            resp.json::<Value>().await.unwrap()
        }
    };

    let info_res = admin_post("admin_getNodeInfo", json!({})).await;
    assert_eq!(info_res["result"]["is_archive"], true);
    let peers_res = admin_post("admin_getPeers", json!({})).await;
    assert_eq!(peers_res["result"]["peers"].as_array().unwrap().len(), 3);
    let seal_res = admin_post("admin_sealSectors", json!({})).await;
    assert!(seal_res["result"]["newly_sealed_sectors"].is_string());

    // -----------------------------------------------------------------------
    // 6. Export & Cryptographically Verify `state`, `goals`, and `stubs` Bundles + Rolling 1..=2 Eviction
    // -----------------------------------------------------------------------
    let mut goal_heights = Vec::new();
    for kind in ["state", "goals", "stubs"] {
        let exp = admin_post("admin_exportBundle", json!({ "kind": kind })).await;
        assert_eq!(exp["result"]["kind"], kind);
        if kind == "goals" {
            goal_heights.push(
                exp["result"]["height"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap(),
            );
        }
    }

    // Download & zero-trust verify `state`, `goals`, and `stubs` over public `GET /bundles/...`!
    // (a) State snapshot
    let st_man_json = rpc_call(
        &http,
        &rpc_url,
        "lmr_getBundleManifest",
        json!({ "kind": "state" }),
    )
    .await["result"]
        .clone();
    let st_man = parse_state_snapshot_manifest(&st_man_json).unwrap();
    let mut st_chunks = Vec::new();
    for i in 0..st_man.chunk_hashes.len() {
        let resp = http
            .get(format!("{rpc_url}/bundles/state/{}/chunk/{i}", st_man.height))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/octet-stream"
        );
        st_chunks.push(resp.bytes().await.unwrap().to_vec());
    }
    let expected_st_sha = parse_hash32_hex(&st_man_json["manifest_sha256"], "sha").unwrap();
    verify_snapshot_payload(
        &st_man,
        &expected_st_sha,
        Network::Devnet,
        &genesis_hash,
        &genesis.genesis_seed,
        &genesis_roster_root,
        &st_chunks,
        &params,
        &LipRegistry::new(),
    )
    .expect("public /bundles/state download MUST pass zero-trust verification!");

    // (b) GoalBundle + StubBundle zero-trust verification
    let g_man_json = rpc_call(
        &http,
        &rpc_url,
        "lmr_getBundleManifest",
        json!({ "kind": "goals" }),
    )
    .await["result"]
        .clone();
    let g_man = parse_goal_bundle_manifest(&g_man_json).unwrap();
    let mut g_chunks = Vec::new();
    for i in 0..g_man.chunk_hashes.len() {
        g_chunks.push(
            http.get(format!("{rpc_url}/bundles/goals/{}/chunk/{i}", g_man.height))
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
                .to_vec(),
        );
    }
    let g_hdr = nodes[0].get_block(g_man.height).unwrap().header;
    let g_payload = verify_goal_bundle(
        &g_man,
        Network::Devnet,
        &genesis_hash,
        g_hdr.block_height,
        &g_hdr.header_hash(),
        &g_hdr.goals_state_merkle_root,
        &g_chunks,
        |z| decompress_bundle_zstd(z, 16 * 1024 * 1024),
    )
    .expect("GoalBundle MUST pass zero-trust JMT + statement_cid verification!");
    assert_eq!(g_payload.open_goal_statements_sorted.len(), 1);

    let s_man_json = rpc_call(
        &http,
        &rpc_url,
        "lmr_getBundleManifest",
        json!({ "kind": "stubs" }),
    )
    .await["result"]
        .clone();
    let s_man = parse_stub_bundle_manifest(&s_man_json).unwrap();
    let mut s_chunks = Vec::new();
    for i in 0..s_man.chunk_hashes.len() {
        s_chunks.push(
            http.get(format!("{rpc_url}/bundles/stubs/{}/chunk/{i}", s_man.height))
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
                .to_vec(),
        );
    }
    let s_hdr = nodes[0].get_block(s_man.height).unwrap().header;
    let s_payload = verify_stub_bundle(
        &s_man,
        Network::Devnet,
        &genesis_hash,
        s_hdr.block_height,
        &s_hdr.header_hash(),
        &s_hdr.stubs_merkle_root,
        &s_chunks,
        |z| decompress_bundle_zstd(z, 16 * 1024 * 1024),
    )
    .expect("StubBundle MUST pass zero-trust JMT + stub_cid_opt verification!");
    assert_eq!(s_payload.active_stubs_sorted.len(), 1);
    assert_eq!(s_payload.active_stubs_sorted[0].0, proof_cid);

    // Rolling 1..=2 checkpoint eviction test: advance 2 more distinct heights, export `goals` twice -> oldest returns 404!
    let h_next_1 = goal_heights[0] + 1;
    wait_for_height(&nodes[0], h_next_1, Duration::from_secs(10)).await;
    let e2 = admin_post("admin_exportBundle", json!({ "kind": "goals" })).await;
    let h2: u64 = e2["result"]["height"].as_str().unwrap().parse().unwrap();
    wait_for_height(&nodes[0], h2 + 1, Duration::from_secs(10)).await;
    let _e3 = admin_post("admin_exportBundle", json!({ "kind": "goals" })).await;
    let evicted_resp = http
        .get(format!("{rpc_url}/bundles/goals/{}/chunk/0", goal_heights[0]))
        .send()
        .await
        .unwrap();
    assert_eq!(
        evicted_resp.status().as_u16(),
        404,
        "rolling 1..=2 checkpoint policy MUST evict 3rd-oldest height"
    );

    // -----------------------------------------------------------------------
    // 7. Real Compiled `lemmarium-cli` Binary End-to-End Against Live RPC + Admin!
    // -----------------------------------------------------------------------
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let cli_bin_name = if cfg!(windows) {
        "lemmarium-cli.exe"
    } else {
        "lemmarium-cli"
    };
    let cli_bin = workspace_root.join("target").join("debug").join(cli_bin_name);
    if !cli_bin.exists() {
        let build_out = tokio::process::Command::new("cargo")
            .args(["build", "-p", "lemmarium-cli"])
            .current_dir(&workspace_root)
            .output()
            .await
            .expect("build lemmarium-cli");
        assert!(
            build_out.status.success(),
            "failed to build lemmarium-cli: {}",
            String::from_utf8_lossy(&build_out.stderr)
        );
    }

    // 7a. Post-Quantum ML-DSA-44 wallet keygen + show
    let pq_key_path = root_dir.join("pq_wallet.json");
    let pq_key_str = pq_key_path.to_string_lossy().to_string();
    let kg = run_cli(
        &cli_bin,
        &["wallet", "keygen", "--alg", "mldsa44", "--out", &pq_key_str],
    )
    .await;
    assert_eq!(kg["alg"], "mldsa44");
    let pq_wallet_hex = kg["wallet_id"].as_str().unwrap().to_string();

    // 7b. `health`, `status`, `airdrop --wait` (ML-DSA-44!), `account`
    let cli_health = run_cli(&cli_bin, &["health", "--rpc", &rpc_url]).await;
    assert_eq!(cli_health["http_status"], 200);
    let cli_airdrop = run_cli(
        &cli_bin,
        &["airdrop", "--rpc", &rpc_url, "--key", &pq_key_str, "--wait"],
    )
    .await;
    assert_eq!(cli_airdrop["terminal"]["status"], "FINALIZED");
    let cli_acc = run_cli(&cli_bin, &["account", "--rpc", &rpc_url, &pq_wallet_hex]).await;
    assert_eq!(cli_acc["pubkey_cached"], true);

    // 7c. `submit-proof --wait` with ML-DSA-44 wallet (omits 1,312 B pubkey automatically!)
    let lean_file = root_dir.join("CliDemo.lean");
    let pq_pfx = &pq_wallet_hex[..16];
    std::fs::write(
        &lean_file,
        format!("-- comment stripped by canonicalizer\ntheorem U_{pq_pfx}.cli_pq_thm : True := trivial\n"),
    )
    .unwrap();
    let lean_file_str = lean_file.to_string_lossy().to_string();
    let cli_mod = format!("U_{pq_pfx}.CliDemo");
    let cli_proof = run_cli(
        &cli_bin,
        &[
            "submit-proof",
            "--rpc",
            &rpc_url,
            "--key",
            &pq_key_str,
            "--module",
            &cli_mod,
            "--file",
            &lean_file_str,
            "--allow-unanchored-devnet",
            "--wait",
        ],
    )
    .await;
    assert_eq!(cli_proof["terminal"]["status"], "FINALIZED");

    // 7d. `stub --module ... --verify` (light-client 256-bit JMT + explicit freshness unconfirmed banner!)
    let cli_stub = run_cli(
        &cli_bin,
        &[
            "stub",
            "--rpc",
            &rpc_url,
            "--module",
            &cli_mod,
            "--verify",
            "--allow-unanchored-devnet",
        ],
    )
    .await;
    assert_eq!(cli_stub["light_client_verification"]["verified"], true);
    assert_eq!(cli_stub["light_client_verification"]["status"], "FINALIZED");
    assert!(
        cli_stub["light_client_verification"]["freshness_banner"]
            .as_str()
            .unwrap()
            .contains("(freshness unconfirmed)"),
        "single-RPC light verification MUST display SPEC-05 §5 unconfirmed freshness banner!"
    );

    // 7e. `sync-catalog`: zero-trust `--genesis` + `--trusted-checkpoint` StateSnapshot + StubBundle + intraday `results` catch-up!
    let genesis_cbor_path = root_dir.join("genesis.cbor");
    std::fs::write(&genesis_cbor_path, genesis.encode_canonical()).unwrap();
    let genesis_cbor_str = genesis_cbor_path.to_string_lossy().to_string();
    let cat_dir = root_dir.join("local_catalog");
    let cat_dir_str = cat_dir.to_string_lossy().to_string();
    let trusted_cp = format!("{}:{}", st_man.height, hex::encode(expected_st_sha));
    let cli_sync = run_cli(
        &cli_bin,
        &[
            "sync-catalog",
            "--rpc",
            &rpc_url,
            "--out",
            &cat_dir_str,
            "--genesis",
            &genesis_cbor_str,
            "--trusted-checkpoint",
            &trusted_cp,
        ],
    )
    .await;
    assert!(cli_sync["cold_boot_height"].is_string());
    assert_eq!(cli_sync["goals_verified"], 1);
    assert!(cli_sync["stubs_verified"].as_u64().unwrap() >= 1);
    // Catalog-anchored `stub --verify --catalog` MUST succeed with cryptographic FinalityCert quorum!
    let cli_stub_anchored = run_cli(
        &cli_bin,
        &[
            "stub",
            "--rpc",
            &rpc_url,
            "--module",
            &cli_mod,
            "--verify",
            "--catalog",
            &cat_dir_str,
        ],
    )
    .await;
    assert_eq!(cli_stub_anchored["light_client_verification"]["verified"], true);
    assert_eq!(
        cli_stub_anchored["light_client_verification"]["status"],
        "FINALIZED"
    );
    // Verify local catalog.sqlite has BOTH the original proof stub AND the newer CLI ML-DSA-44 stub!
    let cat_conn = rusqlite::Connection::open(cat_dir.join("catalog.sqlite")).unwrap();
    let stub_cnt: i64 = cat_conn
        .query_row("SELECT COUNT(*) FROM active_stubs", [], |r| r.get(0))
        .unwrap();
    assert!(
        stub_cnt >= 2,
        "local catalog.sqlite must contain cold StubBundle + intraday caught-up CLI stub, got {stub_cnt}"
    );
    let goal_stmt: String = cat_conn
        .query_row(
            "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'goldbach/even%2026'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(goal_stmt, "def RpcSeedGoal : Prop := True\n");
    drop(cat_conn);

    // 7f. `admin info` via CLI using `webui.token`!
    let token_path_str = token_path.to_string_lossy().to_string();
    let cli_admin = run_cli(
        &cli_bin,
        &[
            "admin",
            "--admin-rpc",
            &admin_url,
            "--token-file",
            &token_path_str,
            "info",
        ],
    )
    .await;
    assert_eq!(cli_admin["is_archive"], true);

    // Clean shutdown
    admin.shutdown().await;
    rpc.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}

#[tokio::test]
async fn test_m3_rpc_02_n07_post_window_release_ws_caps_feature_disabled_and_evicted_source() {
    let (genesis, _genesis_roster_root, _params, nodes, root_dir) = boot_rpc_cluster("edge", 0x73).await;
    let genesis_hash = genesis.genesis_hash();

    wait_for_height(&nodes[0], 2, Duration::from_secs(20)).await;

    // Start RPC on Hot non-archive Node 2 (bundles disabled by default!)
    let rpc = start_public_rpc_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nodes[2].handle(),
    )
    .await
    .expect("start hot node RPC");
    let http = reqwest::Client::new();
    let rpc_url = rpc.base_url();

    // 1. Bundles disabled -> `lmr_getBundleManifest` returns `-32016 FEATURE_DISABLED`,
    //    `GET /bundles/state/1/chunk/0` returns `503 Service Unavailable`!
    for kind in ["state", "goals", "stubs"] {
        let man = rpc_call(
            &http,
            &rpc_url,
            "lmr_getBundleManifest",
            json!({ "kind": kind }),
        )
        .await;
        assert_eq!(man["error"]["code"], -32016);
        assert_eq!(man["error"]["data"]["error_code"], "FEATURE_DISABLED");
    }
    let disabled_http = http
        .get(format!("{rpc_url}/bundles/goals/1/chunk/0"))
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_http.status().as_u16(), 503);

    // 2. WebSocket security caps: 33rd subscription -> `-32014 RATE_LIMITED`,
    //    > 16 KiB frame -> `-32013 PAYLOAD_TOO_LARGE`!
    let (mut ws, _) = tokio_tungstenite::connect_async(rpc.ws_url())
        .await
        .expect("WS connect");
    for i in 0..32u32 {
        let cid = hex::encode(sha256(&i.to_be_bytes()));
        ws.send(Message::Text(
            json!({
                "jsonrpc": "2.0",
                "id": i + 1,
                "method": "lmr_subscribeTx",
                "params": { "tx_cid": cid }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        let ack: Value = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("unexpected ws: {other:?}"),
        };
        assert!(ack["result"]["subscription_id"].is_string());
    }
    // 33rd subscription MUST fail with `-32014 RATE_LIMITED`!
    ws.send(Message::Text(
        json!({
            "jsonrpc": "2.0",
            "id": 999,
            "method": "lmr_subscribeTx",
            "params": { "tx_cid": hex::encode(sha256(b"sub-33")) }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let lim_res: Value = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("unexpected ws: {other:?}"),
    };
    assert_eq!(lim_res["error"]["code"], -32014);
    assert_eq!(lim_res["error"]["data"]["error_code"], "RATE_LIMITED");

    // > 16 KiB WS frame -> `-32013 PAYLOAD_TOO_LARGE`!
    let big_ws = " ".repeat(17 * 1024);
    ws.send(Message::Text(big_ws.into())).await.unwrap();
    let big_res: Value = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("unexpected ws: {other:?}"),
    };
    assert_eq!(big_res["error"]["code"], -32013);
    let _ = ws.close(None).await;

    // 3. N07 Post-Window Automatic Release:
    //    Submit a compile tx anchored at `block_ref = h0` with a scripted `@mock infra_error` so committee
    //    never seals it before `h0 + tx_inclusion_window_blocks (4)` -> while inside window, conflicting same-seq
    //    returns `-32009 SEQUENCE_CONFLICT`; once `latest_height + 1 > h0 + 4`, `lmr_getTx` transitions to
    //    `EXPIRED` AND a newly re-signed tx with the EXACT SAME `seq_num` is IMMEDIATELY accepted!
    let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xCD; 32]).unwrap();
    let h_air = nodes[2].latest_height();
    let air_hdr = sign_header(
        &kp,
        genesis_hash,
        1,
        h_air,
        true,
        TxPayloadHead::DevnetAirdrop {
            recipient: kp.wallet_id(),
        },
    );
    let air_cid = hex::encode(air_hdr.tx_cid());
    let _ = rpc_call(
        &http,
        &rpc_url,
        "lmr_sendTx",
        json!({ "header": tx_header_to_json(&air_hdr), "blobs_b64": [] }),
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let tx = rpc_call(&http, &rpc_url, "lmr_getTx", json!({ "tx_cid": air_cid })).await;
        if tx["result"]["status"] == "FINALIZED" {
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    // Submit a compile tx with `seq = 2` that intentionally fails verification (`-- @mock infra_error=stall`)
    // so NO committee outcome is sealed and it expires cleanly after `tx_inclusion_window_blocks = 4`!
    let h0 = nodes[2].latest_height();
    let my_prefix = hex::encode(&kp.wallet_id()[..8]);
    let stall_src = canonicalize_lean_source(
        "def s : String := \"@mock infra_error=forced_stall\"\ntheorem t : True := trivial\n",
    )
    .unwrap();
    let stall_zstd = encode_wire_zstd(stall_src.as_bytes()).unwrap();
    let stall_bref = make_blob_ref(1, stall_src.as_bytes());
    let stall_hdr = sign_header(
        &kp,
        genesis_hash,
        2,
        h0,
        false,
        TxPayloadHead::ProofSubmit {
            module_name: format!("U_{my_prefix}.StallExp"),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: None,
            content_manifest: vec![stall_bref],
        },
    );
    let stall_cid_hex = hex::encode(stall_hdr.tx_cid());
    let s1 = rpc_call(
        &http,
        &rpc_url,
        "lmr_sendTx",
        json!({ "envelope_b64": encode_base64_standard(&TxEnvelope { header: stall_hdr, blobs: vec![stall_zstd] }.encode_canonical()) }),
    )
    .await;
    assert_eq!(s1["result"]["status"], "QUEUED_RPC");

    // Immediately try a DIFFERENT tx with the SAME `seq = 2` -> MUST fail `-32009 SEQUENCE_CONFLICT`!
    let resign_early = sign_header(
        &kp,
        genesis_hash,
        2,
        h0,
        false,
        TxPayloadHead::QedTransfer {
            to_wallet: sha256(b"bob"),
            amount_lemma: 1_000_000,
            max_fee_lemma: 20_000_000,
            memo_opt: Some(77),
        },
    );
    let conflict = rpc_call(
        &http,
        &rpc_url,
        "lmr_sendTx",
        json!({ "header": tx_header_to_json(&resign_early), "blobs_b64": [] }),
    )
    .await;
    assert_eq!(conflict["error"]["code"], -32009);

    // Advance chain past `h0 + 4` (`local_head >= h0 + 4` so `local_head + 1 > h0 + 4`) -> N07 auto-releases!
    wait_for_height(&nodes[2], h0 + 5, Duration::from_secs(20)).await;
    let exp_tx = rpc_call(&http, &rpc_url, "lmr_getTx", json!({ "tx_cid": stall_cid_hex })).await;
    assert_eq!(
        exp_tx["result"]["status"], "EXPIRED",
        "unincluded past-window tx MUST report EXPIRED"
    );

    // Re-sign with the EXACT SAME `seq = 2` at the new `block_ref` -> MUST immediately succeed!
    let h_after = nodes[2].latest_height();
    let resign_ok = sign_header(
        &kp,
        genesis_hash,
        2,
        h_after,
        false,
        TxPayloadHead::QedTransfer {
            to_wallet: sha256(b"bob"),
            amount_lemma: 1_000_000,
            max_fee_lemma: 20_000_000,
            memo_opt: Some(88),
        },
    );
    let ok_cid = hex::encode(resign_ok.tx_cid());
    let released = rpc_call(
        &http,
        &rpc_url,
        "lmr_sendTx",
        json!({ "header": tx_header_to_json(&resign_ok), "blobs_b64": [] }),
    )
    .await;
    assert_eq!(
        released["result"]["status"], "QUEUED_RPC",
        "N07 post-window auto-release MUST accept same seq_num immediately: {released}"
    );
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let tx = rpc_call(&http, &rpc_url, "lmr_getTx", json!({ "tx_cid": ok_cid })).await;
        if tx["result"]["status"] == "FINALIZED" {
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    // 4. Hot non-archive Node 2 `lmr_getSource`: submit proof through Archive Node 0, wait for hot Node 2
    //    to commit its `ArchivableList` entry, then evict Node 2's bounded hot LRU cache so `lmr_getSource`
    //    deterministically returns `{ source_utf8: null, evicted: true }`!
    let h_p = nodes[0].latest_height();
    let p_src =
        canonicalize_lean_source(&format!("theorem U_{my_prefix}.hot_evict_thm : True := trivial\n"))
            .unwrap();
    let p_zstd = encode_wire_zstd(p_src.as_bytes()).unwrap();
    let p_bref = make_blob_ref(1, p_src.as_bytes());
    let p_hdr = sign_header(
        &kp,
        genesis_hash,
        3,
        h_p,
        false,
        TxPayloadHead::ProofSubmit {
            module_name: format!("U_{my_prefix}.HotEvict"),
            foundation: "mathlib-v4.36.0".into(),
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            tags: vec![],
            goal_close: None,
            content_manifest: vec![p_bref],
        },
    );
    let p_cid_hex = hex::encode(p_hdr.tx_cid());
    nodes[0]
        .submit_tx_envelope(TxEnvelope {
            header: p_hdr,
            blobs: vec![p_zstd],
        })
        .await
        .unwrap();
    // Wait until hot Node 2 commits `p_cid`!
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let tx = rpc_call(&http, &rpc_url, "lmr_getTx", json!({ "tx_cid": p_cid_hex })).await;
        if tx["result"]["status"] == "FINALIZED" {
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    // Evict hot Node 2's bounded LRU cache -> `lmr_getSource` MUST deterministically return `{ source_utf8: null, evicted: true }`!
    nodes[2].set_hot_cache_max_bytes(0);
    let hot_src = rpc_call(
        &http,
        &rpc_url,
        "lmr_getSource",
        json!({ "tx_cid": p_cid_hex, "blob_index": 0 }),
    )
    .await;
    assert_eq!(hot_src["result"]["evicted"], true);
    assert!(hot_src["result"]["source_utf8"].is_null());

    rpc.shutdown().await;
    for n in nodes {
        n.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_m3_rpc_03_standalone_lemmarium_node_binary_startup_flags_and_cli_e2e() {
    let root_dir = temp_test_dir("m3_rpc_standalone_bin");
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    let node_bin_name = if cfg!(windows) {
        "lemmarium-node.exe"
    } else {
        "lemmarium-node"
    };
    let cli_bin_name = if cfg!(windows) {
        "lemmarium-cli.exe"
    } else {
        "lemmarium-cli"
    };
    let genesis_bin_name = if cfg!(windows) {
        "lemmarium-genesis.exe"
    } else {
        "lemmarium-genesis"
    };
    let node_bin = workspace_root.join("target").join("debug").join(node_bin_name);
    let cli_bin = workspace_root.join("target").join("debug").join(cli_bin_name);
    let genesis_bin = workspace_root
        .join("target")
        .join("debug")
        .join(genesis_bin_name);

    if !node_bin.exists() || !cli_bin.exists() || !genesis_bin.exists() {
        let build_out = tokio::process::Command::new("cargo")
            .args([
                "build",
                "-p",
                "lemmarium-node",
                "-p",
                "lemmarium-cli",
                "--bins",
            ])
            .current_dir(&workspace_root)
            .output()
            .await
            .expect("build lemmarium-node, lemmarium-genesis & lemmarium-cli");
        assert!(
            build_out.status.success(),
            "failed to build binaries: {}",
            String::from_utf8_lossy(&build_out.stderr)
        );
    }

    // 1. `--help` documents clean decoupled `lemmarium-node` & `lemmarium-genesis` CLIs
    let help_out = tokio::process::Command::new(&node_bin)
        .arg("--help")
        .output()
        .await
        .expect("lemmarium-node --help");
    assert!(help_out.status.success(), "lemmarium-node --help failed");
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    for flag in [
        "--home",
        "--network",
        "--archive",
        "--devnet-single-node",
        "--sync-mode",
        "--trusted-checkpoint",
        "init",
        "config",
        "doctor",
        "keygen",
    ] {
        assert!(
            help_txt.contains(flag),
            "lemmarium-node --help missing expected item '{flag}'"
        );
    }
    for removed_flag in [
        "--config",
        "--data-dir",
        "--genesis",
        "--bootstrap",
        "--bind",
        "--rpc-listen",
        "--admin-listen",
        "--block-interval-ms",
        "--round-timeout-ms",
        "--bundle-interval",
        "--bundle-chunk-bytes",
        "--verify-lanes",
        "--use-bwrap",
        "--use-cgroup",
        "--hot-cache-mib",
        "--max-run-secs",
        "--worker-threads",
        "--cluster",
        "init-devnet",
        "init-network",
    ] {
        assert!(
            !help_txt.contains(removed_flag),
            "lemmarium-node --help must no longer expose removed item '{removed_flag}'"
        );
    }

    let gen_help_out = tokio::process::Command::new(&genesis_bin)
        .arg("--help")
        .output()
        .await
        .expect("lemmarium-genesis --help");
    assert!(gen_help_out.status.success(), "lemmarium-genesis --help failed");
    let gen_help_txt = String::from_utf8_lossy(&gen_help_out.stdout);
    for sub in ["devnet", "ceremony", "verify"] {
        assert!(
            gen_help_txt.contains(sub),
            "lemmarium-genesis --help missing expected subcommand '{sub}'"
        );
    }

    // 2. Security & validation fail-fast guards BEFORE booting P2P
    let bad_admin_home = root_dir.join("bad_admin_home");
    std::fs::create_dir_all(bad_admin_home.join("config")).unwrap();
    std::fs::write(
        bad_admin_home.join("config").join("node.json"),
        r#"{ "listen": { "admin": "0.0.0.0:18546" } }"#,
    )
    .unwrap();
    let bad_admin_out = tokio::process::Command::new(&node_bin)
        .args([
            "--home",
            &bad_admin_home.to_string_lossy(),
            "--devnet-single-node",
        ])
        .output()
        .await
        .expect("run non-loopback admin check");
    assert!(!bad_admin_out.status.success());
    assert!(
        String::from_utf8_lossy(&bad_admin_out.stderr).contains("SECURITY VIOLATION"),
        "expected loopback SECURITY VIOLATION, got: {}",
        String::from_utf8_lossy(&bad_admin_out.stderr)
    );

    let bad_net_out = tokio::process::Command::new(&node_bin)
        .args(["--devnet-single-node", "--network", "mainnet"])
        .output()
        .await
        .expect("run devnet-single-node mainnet check");
    assert!(!bad_net_out.status.success());

    let bad_cp_out = tokio::process::Command::new(&node_bin)
        .args(["--sync-mode", "checkpoint"])
        .output()
        .await
        .expect("run checkpoint missing anchor check");
    assert!(!bad_cp_out.status.success());

    // 3. Drive the real decoupled pipeline: `lemmarium-genesis devnet` -> `lemmarium-genesis verify`
    //    -> `lemmarium-node init` -> `lemmarium-node --home` (with 2s fast test cadence in Genesis)!
    let rpc_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let admin_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let goals_dir = root_dir.join("seed_goals");
    std::fs::create_dir_all(&goals_dir).unwrap();
    std::fs::write(
        goals_dir.join("welcome.lean"),
        "module\n@[expose] public def GoalStatement : Prop := True\n",
    )
    .unwrap();
    let gen_out = root_dir.join("genesis_out");
    let init_reward_wallet = "11".repeat(32);
    let gen_run = tokio::process::Command::new(&genesis_bin)
        .args([
            "devnet",
            "--entrypoint",
            "127.0.0.1:31415",
            "--reward-wallet",
            &init_reward_wallet,
            "--nodes",
            "1",
            "--archives",
            "1",
            "--block-time",
            "2",
            "--epoch-blocks",
            "60",
            "--no-public-relays",
            "--goals-dir",
            &goals_dir.to_string_lossy(),
            "--out",
            &gen_out.to_string_lossy(),
        ])
        .output()
        .await
        .expect("run lemmarium-genesis devnet");
    assert!(
        gen_run.status.success(),
        "lemmarium-genesis devnet failed: {}",
        String::from_utf8_lossy(&gen_run.stderr)
    );
    let pub_dir = gen_out.join("public");
    let ver_run = tokio::process::Command::new(&genesis_bin)
        .args(["verify", &pub_dir.to_string_lossy()])
        .output()
        .await
        .expect("run lemmarium-genesis verify");
    assert!(
        ver_run.status.success(),
        "lemmarium-genesis verify failed: {}",
        String::from_utf8_lossy(&ver_run.stderr)
    );

    let node_home = root_dir.join("node_home");
    let data_dir = node_home.join("data");
    // Place the generated seed-0 keystore into `<home>/keys/node.key.json` before `init` so `init` preserves it!
    std::fs::create_dir_all(node_home.join("keys")).unwrap();
    std::fs::copy(
        gen_out.join("keys").join("seed-0.key.json"),
        node_home.join("keys").join("node.key.json"),
    )
    .unwrap();
    let init_run = tokio::process::Command::new(&node_bin)
        .args([
            "init",
            "--home",
            &node_home.to_string_lossy(),
            "--network",
            "devnet",
            "--archive",
            "--reward-wallet",
            &init_reward_wallet,
            "--genesis-dir",
            &pub_dir.to_string_lossy(),
        ])
        .output()
        .await
        .expect("run lemmarium-node init");
    assert!(
        init_run.status.success(),
        "lemmarium-node init failed: {}",
        String::from_utf8_lossy(&init_run.stderr)
    );
    // Tune local ports / mock verifier / fast bundle cadence in `<home>/config/node.json`
    std::fs::write(
        node_home.join("config").join("node.json"),
        format!(
            r#"{{
  "network": "devnet",
  "storage_mode": "archive",
  "reward_wallet": "1111111111111111111111111111111111111111111111111111111111111111",
  "preflight": false,
  "listen": {{
    "p2p_udp": "127.0.0.1:0",
    "rpc": "127.0.0.1:{rpc_port}",
    "admin": "127.0.0.1:{admin_port}"
  }},
  "bundles": {{
    "serve_catalog": true,
    "serve_snapshots": true,
    "export_on_start": true,
    "interval_blocks": 2
  }},
  "verifier": {{
    "backend": "mock"
  }},
  "runtime": {{
    "round_timeout_ms": 2000,
    "max_run_secs": 45
  }}
}}
"#
        ),
    )
    .unwrap();
    let stdout_log = root_dir.join("node_stdout.log");
    let stderr_log = root_dir.join("node_stderr.log");
    let stdout_file = std::fs::File::create(&stdout_log).unwrap();
    let stderr_file = std::fs::File::create(&stderr_log).unwrap();

    let mut child = tokio::process::Command::new(&node_bin)
        .args(["--home", &node_home.to_string_lossy()])
        .stdout(std::process::Stdio::from(stdout_file))
        .stderr(std::process::Stdio::from(stderr_file))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn standalone lemmarium-node");

    let http = reqwest::Client::new();
    let rpc_url = format!("http://127.0.0.1:{rpc_port}");
    let admin_url = format!("http://127.0.0.1:{admin_port}");
    let token_path = data_dir.join("webui.token");
    let key_file_path = node_home.join("keys").join("node.key.json");

    // Wait for `GET /health` 200 OK AND height >= 2 (so initial bundles are exported!)
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(resp) = http.get(format!("{rpc_url}/health")).send().await
            && resp.status().as_u16() == 200
            && let Ok(v) = resp.json::<Value>().await
            && v["ok"] == true
            && v["latest_height"]
                .as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                >= 2
            && token_path.exists()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "standalone lemmarium-node failed to boot & reach h>=2;\nstderr:\n{}",
            std::fs::read_to_string(&stderr_log).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // 4. Verify persistent node keyfile & ZERO bearer token leakage in stdout/stderr!
    assert!(key_file_path.exists(), "persistent node.key.json missing");
    let token_txt = std::fs::read_to_string(&token_path)
        .expect("read webui.token")
        .trim()
        .to_string();
    assert_eq!(token_txt.len(), 64, "webui.token must be 256-bit hex");
    let out_txt = std::fs::read_to_string(&stdout_log).unwrap_or_default();
    let err_txt = std::fs::read_to_string(&stderr_log).unwrap_or_default();
    assert!(
        !out_txt.contains(&token_txt) && !err_txt.contains(&token_txt),
        "SECURITY VIOLATION: webui.token leaked to stdout/stderr!"
    );

    // 5. Run real `lemmarium-cli` end-to-end against standalone `lemmarium-node`!
    let status_val = run_cli(&cli_bin, &["status", "--rpc", &rpc_url]).await;
    assert_eq!(status_val["node"]["ok"], true);
    assert_eq!(status_val["node"]["is_archive"], true);
    assert_eq!(status_val["node"]["serve_catalog"], true);
    assert_eq!(status_val["node"]["serve_snapshots"], true);

    let wallet_path = root_dir.join("dev_wallet.json");
    let wallet_str = wallet_path.to_string_lossy().to_string();
    let kg = run_cli(
        &cli_bin,
        &["wallet", "keygen", "--alg", "mldsa44", "--out", &wallet_str],
    )
    .await;
    let wallet_hex = kg["wallet_id"].as_str().unwrap().to_string();

    let airdrop = run_cli(
        &cli_bin,
        &["airdrop", "--rpc", &rpc_url, "--key", &wallet_str, "--wait"],
    )
    .await;
    assert_eq!(airdrop["terminal"]["status"], "FINALIZED");

    // Verify default human-readable output (without `--json`): `balance` prints concise `1 QED`
    let human_bal = tokio::process::Command::new(&cli_bin)
        .args(["balance", "--rpc", &rpc_url, "--key", &wallet_str])
        .output()
        .await
        .expect("run human balance");
    assert!(human_bal.status.success());
    assert_eq!(
        String::from_utf8_lossy(&human_bal.stdout).trim(),
        "1 QED",
        "default `lemmarium-cli balance` must emit single-line human QED balance"
    );

    let lean_path = root_dir.join("StandaloneProof.lean");
    let w_pfx = &wallet_hex[..16];
    std::fs::write(
        &lean_path,
        format!("theorem U_{w_pfx}.standalone_devnet_thm : True := trivial\n"),
    )
    .unwrap();
    let lean_path_str = lean_path.to_string_lossy().to_string();
    let mod_name = format!("U_{w_pfx}.StandaloneProof");
    let proof = run_cli(
        &cli_bin,
        &[
            "submit-proof",
            "--rpc",
            &rpc_url,
            "--key",
            &wallet_str,
            "--module",
            &mod_name,
            "--file",
            &lean_path_str,
            "--allow-unanchored-devnet",
            "--wait",
        ],
    )
    .await;
    assert_eq!(proof["terminal"]["status"], "FINALIZED");

    let stub_verify = run_cli(
        &cli_bin,
        &[
            "stub",
            "--rpc",
            &rpc_url,
            "--module",
            &mod_name,
            "--verify",
            "--allow-unanchored-devnet",
        ],
    )
    .await;
    assert_eq!(stub_verify["light_client_verification"]["verified"], true);
    assert_eq!(stub_verify["light_client_verification"]["status"], "FINALIZED");

    // Zero-trust cold catalog sync via `--trusted-checkpoint` StateSnapshot + StubBundle + intraday `StandaloneProof`!
    let snap_man_resp = rpc_call(
        &http,
        &rpc_url,
        "lmr_getBundleManifest",
        json!({ "kind": "state" }),
    )
    .await;
    let snap_res = &snap_man_resp["result"];
    let trusted_cp = format!(
        "{}:{}",
        snap_res["height"].as_str().expect("state snapshot height"),
        snap_res["manifest_sha256"]
            .as_str()
            .expect("state snapshot manifest_sha256"),
    );
    let cat_dir = root_dir.join("cat_out");
    let cat_dir_str = cat_dir.to_string_lossy().to_string();
    let genesis_cbor_str = node_home
        .join("config")
        .join("genesis.cbor")
        .to_string_lossy()
        .to_string();
    let cat_sync = run_cli(
        &cli_bin,
        &[
            "sync-catalog",
            "--rpc",
            &rpc_url,
            "--out",
            &cat_dir_str,
            "--genesis",
            &genesis_cbor_str,
            "--trusted-checkpoint",
            &trusted_cp,
        ],
    )
    .await;
    assert_eq!(cat_sync["goals_verified"], 1);
    let stub_verify_anchored = run_cli(
        &cli_bin,
        &[
            "stub",
            "--rpc",
            &rpc_url,
            "--module",
            &mod_name,
            "--verify",
            "--catalog",
            &cat_dir_str,
        ],
    )
    .await;
    assert_eq!(
        stub_verify_anchored["light_client_verification"]["verified"],
        true
    );
    let cat_conn = rusqlite::Connection::open(cat_dir.join("catalog.sqlite")).unwrap();
    let welcome_stmt: String = cat_conn
        .query_row(
            "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'devnet/welcome'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        welcome_stmt,
        "module\n@[expose] public def GoalStatement : Prop := True\n"
    );
    let stub_cnt: i64 = cat_conn
        .query_row("SELECT COUNT(*) FROM active_stubs", [], |r| r.get(0))
        .unwrap();
    assert!(stub_cnt >= 1, "catalog.sqlite must contain StandaloneProof stub");
    drop(cat_conn);

    // Local isolated Admin RPC via `webui.token`!
    let token_path_str = token_path.to_string_lossy().to_string();
    let admin_info = run_cli(
        &cli_bin,
        &[
            "admin",
            "--admin-rpc",
            &admin_url,
            "--token-file",
            &token_path_str,
            "info",
        ],
    )
    .await;
    assert_eq!(admin_info["is_archive"], true);
    assert_eq!(admin_info["serve_catalog"], true);
    assert_eq!(admin_info["serve_snapshots"], true);
    assert_eq!(admin_info["bundle_interval"], "2");

    // Clean termination & cleanup
    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = std::fs::remove_dir_all(&root_dir);
}
