# LemmaScan 浏览器与 Prometheus 监控指南

Lemmarium 在架构上严格分离**共识/验证平面**与**公开检索展示平面**，避免高并发浏览器查询、全文检索或页面流量影响核心节点的出块与 Lean 4 验证稳定性。

```mermaid
flowchart LR
    Node["lemmarium-node (Archive DA)<br/>127.0.0.1:31416 RPC<br/>127.0.0.1:31418 /metrics"] -->|"Loopback 只读同步"| Scan["lemmascan 无头 API Sidecar<br/>WAL SQLite + Source LRU<br/>127.0.0.1:8080 /api/v1/*"]
    Node -->|"Scrape"| Prom["Prometheus + Alertmanager"]
    Scan -->|"TLS + 限流"| Caddy["Caddy / Nginx 反代<br/>https://devnet-scan.lemmarium.org"]
    Caddy -->|"CORS JSON"| Web["lemmascan-web (纯静态 React SPA)<br/>Cloudflare Pages / GitHub Pages / CDN"]
```

---

## 1. 在 `lemmarium-node` 开启 Prometheus 监控

通过 `lemmarium-node init` 或 `lemmarium-node config init` 生成的 `<home>/config/node.json` 默认已在回环地址绑定 `listen.metrics = "127.0.0.1:31418"`、`listen.rpc = "127.0.0.1:31416"` 与 `listen.admin = "127.0.0.1:31417"`。初始化归档节点目录后，一条命令即可启动归档节点并暴露指标：

```bash
sudo lemmarium-node init --home /var/lib/lemmarium --network devnet --reward-wallet <你的64位冷钱包地址> --archive
sudo lemmarium-node --home /var/lib/lemmarium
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

`install-node.sh` 已自动将 `/usr/local/bin/lemmascan`、`/etc/systemd/system/lemmascan.service` 与 `/var/lib/lemmascan` 安装到系统空间。只需两行命令即可启动常驻 Sidecar：

```bash
# 1. 生成声明式配置文件（默认连 127.0.0.1:31416，监听 127.0.0.1:8080，数据目录 /var/lib/lemmascan）
sudo lemmascan --init-config /etc/lemmarium/lemmascan.json
#    （可选：Devnet 需开放网页水龙头时，将配置内 faucet.enabled 改为 true）

# 2. 启动并设置开机自启
sudo systemctl enable --now lemmascan
sudo journalctl -u lemmascan -f
```

> **开局即可见创世题库**：`lemmarium-node init` 默认写入 `bundles.export_on_start = true`，新链从第 0/1 块起即可向 `lemmascan` 提供 `/bundles/goals/manifest` 索引全部官方悬赏题，无需等待首个 360 块周期。
> **Caddy 反代与 Cloudflare 橙云实战**：
> - 域名建议采用一级子域名（`devnet-api.lemmarium.org`、`devnet-scan.lemmarium.org` 开 Cloudflare 橙云代理；P2P 入口 `devnet-n0.lemmarium.org` 保持**仅 DNS 灰云**），原生兼容免费 Universal SSL；
> - 若服务器已有运行中的 Caddy 站点，切勿直接覆盖 `/etc/caddy/Caddyfile`——参考 `deploy/caddy/Caddyfile.example` 仅**追加**两个反代块，执行 `caddy validate --config /etc/caddy/Caddyfile` 校验后 `systemctl reload caddy` 即可零中断生效并自动签发 HTTPS 证书；
> - **安全保障**：`faucet.enabled = true` / `--enable-devnet-faucet` 会在启动与调用时校验上游链身份，非 `devnet` 网络将被协议级拒绝。源码编译方式：`cargo build --release --locked --bin lemmascan`。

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
| `GET /api/v1/roster` | 活跃验证节点与 Archive DA 节点花名册（含已封存 Sector 数量、实时在线状态、经上游 `lmr_getPeers` 校验的 `software_version`、最近观测时间与 `version_counts` 版本分布统计） |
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
VITE_DEFAULT_API_HOST=https://devnet-scan.lemmarium.org npm run build
# 将 dist/ 上传至静态托管平台即可
```

前端默认连接构建时注入的 `VITE_DEFAULT_API_HOST`，同时允许任何用户在顶部地址栏实时切换任意社区自建的 `lemmascan` API 地址，或通过 URL 参数 `?api=https://...` 一键分享特定网络的浏览器视图。
