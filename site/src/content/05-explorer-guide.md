# LemmaScan 浏览器与 Prometheus 监控指南

Lemmarium 在架构上严格分离**共识/验证平面**与**公开检索展示平面**，避免高并发浏览器查询、全文检索或页面流量影响核心节点的出块与 Lean 4 验证稳定性。

```mermaid
flowchart LR
    Node["lemmarium-node (Archive DA)<br/>127.0.0.1:31416 RPC<br/>127.0.0.1:31418 /metrics"] -->|"Loopback 只读同步"| Scan["lemmascan 无头 API Sidecar<br/>WAL SQLite + Source LRU<br/>127.0.0.1:8080 /api/v1/*"]
    Node -->|"Scrape"| Prom["Prometheus + Alertmanager"]
    Scan -->|"TLS + 限流"| Caddy["Caddy / Nginx 反代<br/>https://api.devnet.lemmascan.org"]
    Caddy -->|"CORS JSON"| Web["lemmascan-web (纯静态 React SPA)<br/>Cloudflare Pages / GitHub Pages / CDN"]
```

---

## 1. 在 `lemmarium-node` 开启 Prometheus 监控

任意验证节点或归档节点均可开启 `--metrics-listen`（建议仅绑定回环地址 `127.0.0.1:31418`）：

```bash
lemmarium-node \
  --network devnet \
  --archive \
  --serve-catalog \
  --serve-snapshots \
  --bind 0.0.0.0:31415 \
  --rpc-listen 127.0.0.1:31416 \
  --admin-listen 127.0.0.1:31417 \
  --metrics-listen 127.0.0.1:31418 \
  --genesis /etc/lemmarium/genesis.cbor \
  --genesis-goals /etc/lemmarium/genesis-goals.cbor.zst \
  --bootstrap /etc/lemmarium/bootstrap.toml
```

本地验证指标输出：

```bash
curl -s http://127.0.0.1:31418/metrics \
  | grep -E '^lemmarium_(chain_height|active_roster_count|archive_sealed_sectors|p2p_connected_peers|p2p_peer_version_nodes|p2p_relay_only_rejected_total)'
```

仓库内已预置开箱即用的监控与告警规则模板：
- `deploy/prometheus/prometheus.yml.example`
- `deploy/prometheus/alerts.yml.example`（覆盖出块停滞、Peer 掉线、归档封存异常与磁盘水位告警）

---

## 2. 部署无头索引 API 服务 `lemmascan`

`lemmascan` 作为 Archive DA 节点的独立 Sidecar 运行：它默认通过 `127.0.0.1:31416` 订阅实时块头并索引全部区块、交易、悬赏题面、活跃存根与节点花名册到独立的 WAL SQLite（`explorer.sqlite`），并用受控内存 LRU 缓存（在 `lemmascan.json` 的 `source_cache_mb` 中配置）加速不可变源码 `lmr_getSource` 读取。

```bash
# 编译 lemmascan
cargo build --release --locked --bin lemmascan

# 生成声明式配置文件（含 source_cache_mb、rate_limit_rps、poll_interval_ms、faucet 等调优项）
lemmascan --init-config /etc/lemmarium/lemmascan.json

# 启动无头 API 服务（默认监听 127.0.0.1:8080，--rpc 默认 http://127.0.0.1:31416）
lemmascan --config /etc/lemmarium/lemmascan.json --enable-devnet-faucet
```

> 生产环境可直接参考 `deploy/systemd/lemmascan.service`、`deploy/systemd/lemmascan.json.example`、`deploy/systemd/lemmascan.env.example` 与 `deploy/caddy/Caddyfile.example` 配置自动签发 HTTPS 证书与反代。
> **安全保障**：`--enable-devnet-faucet` 会在启动与调用时校验上游链身份，非 `devnet` 网络将被协议级拒绝。

### 核心 REST API 端点一览（`/api/v1/*`）

| 端点 | 功能说明 |
| :--- | :--- |
| `GET /api/v1/health` | 存活状态、上游节点连通性与索引追平延迟 |
| `GET /api/v1/status` | 网络身份、创世哈希、最新块高、实时费率、总计计数、LRU 命中率与水龙头开关 |
| `GET /api/v1/blocks` · `/blocks/{height}` | 分页区块列表与单块详情（含全部交易摘要） |
| `GET /api/v1/txs` · `/tx/{tx_cid}` | 按类型/地址筛选的交易列表与交易详情 |
| `GET /api/v1/goals` · `/goals/{goal_id}` | 悬赏题面板（筛选/排序/搜索）与题面、子目标树详情 |
| `GET /api/v1/stubs` · `/stubs/{key}` | 全网活跃验证存根、传递公理列表与 `Stub.lean` 原文 |
| `GET /api/v1/source/{tx_cid}/{blob_index}` | 经内容哈希校验的不可变 Lean 源码（带 LRU 缓存） |
| `GET /api/v1/roster` | 活跃验证节点与 Archive DA 节点花名册（含已封存 Sector 数量、实时在线状态、签名 `software_version` 与最近观测时间） |
| `GET /api/v1/peers` | 基于上游 `lmr_getPeers` 导出的在网/目录节点列表（`node_id`、角色、签名校验 `software_version`、`connected`、`last_seen_unix_ms`）及 `version_counts` 分布统计 |
| `GET /api/v1/account/{wallet_id}` | 账户实时余额/Nonce/窗口及历史交易列表 |
| `GET /api/v1/search?q=...` | 全局聚合检索（块高、交易 CID、目标 ID、存根模块、节点 ID） |
| `GET /api/v1/metrics/fees?limit=64` | 近期基础费率与区块交易量序列（供图表渲染） |
| `POST /api/v1/faucet` | 仅限 Devnet 的 `0xF0` 领水端点（含按 IP + 钱包双冷却限流） |

---

## 3. 托管纯静态前端 `lemmascan-web`

浏览器前端独立维护在 `lemmascan-web` 仓库（React 19 + TypeScript + Vite 纯静态构建产物），无需依赖任何后端渲染服务器，可直接部署至 Cloudflare Pages、GitHub Pages、Vercel 或任意对象存储 CDN：

```bash
cd lemmascan-web
npm install
VITE_DEFAULT_API_HOST=https://api.devnet.lemmascan.org npm run build
# 将 dist/ 上传至静态托管平台即可
```

前端默认连接构建时注入的 `VITE_DEFAULT_API_HOST`，同时允许任何用户在顶部地址栏实时切换任意社区自建的 `lemmascan` API 地址，或通过 URL 参数 `?api=https://...` 一键分享特定网络的浏览器视图。
