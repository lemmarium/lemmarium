# `[SPEC-02]` Lemmarium Lean 4 确定性验证器、具名存根、题面匹配与沙盒规范

> **版本**：`v1.0.0-rc.17`（规范家族分部 02 · `lemmarium-harness`、`crates/lemmarium-verifier` 及三方内核唯一事实源 · 对齐 `rc12` 双档导出轮廓冻结 [`0 = PROP_ONLY` / `1 = SLIM_ROUTE_C`]、`Kernel.isDefEq` 健全性墙、`LMR_EXPR_V3`、`LMR_STUB_IFACE_V3`、`rc13..rc15` 传输标定、`rc16` [SPEC-05-RPC-AND-CLIENT.md](SPEC-05-RPC-AND-CLIENT.md) 与 `rc17` Sector DRG+Sloth-256 归档封存）  
> **所属规范家族**：
> - 分部 01：[SPEC-01-PROTOCOL.md](SPEC-01-PROTOCOL.md)（线协议、Canonical CBOR、39 个类型标签 [10 交易动作 + 29 顶层线/广播帧]、17 签名域、8 阶段状态机与 4 棵 Merkle 树）
> - **分部 02（本文）**：`SPEC-02-LEAN-VERIFIER.md`（源码规范化、沙盒红线、Heartbeats 计量、`type_hash`、具名存根、题面匹配、纯证明补丁与 `shake`）
> - 分部 03：[SPEC-03-SYNC-STORAGE-RPC.md](SPEC-03-SYNC-STORAGE-RPC.md)（P2P 同步、Archive DA、冷热存储与共识状态快照）
> - 分部 04：[SPEC-04-OPS-GOVERNANCE.md](SPEC-04-OPS-GOVERNANCE.md)（经济参数表、LIP 治理、3-of-5 多签与创世/复活运维手册）
> - 分部 05：[SPEC-05-RPC-AND-CLIENT.md](SPEC-05-RPC-AND-CLIENT.md)（对外纯 `O(1)` 具名 JSON-RPC 2.0、WebSocket 订阅、`GoalBundle / StubBundle` 零信任目录同步与客户端验真）
> - 配套向量：[spec-vectors/README.md](spec-vectors/README.md) · 形式化基准：[formal/README.md](formal/README.md) · 实证数据：[experiment.md](experiment.md)
>
> **解决审计条目**：全面收口 Wave-3 独立审计中的 **`H04 / H10 / H11 / H12`（执行隔离部分）及 `§7.2 item 6`**。  
> **架构铁律**：官方原版 Lean 4（零修改内核）为协议唯一 **Reference Oracle**；任意三方内核（如 `leck` / `nanoda` / `lean4lean`）进入主委员会前必须逐字节通过本文规范与 [spec-vectors/](spec-vectors/)，且在 `Shadow Mode` 期间的差分结果**仅本地告警、严禁影响投票、计费或罚没**。

---

## 1. 源码规范化词法状态机（`CanonicalSource` · 解决 `H10`）

所有进入 `content_manifest` 的 `.lean` 文本角色（`role ∈ {1, 2, 3, 4, 5, 6}`）均须在**客户端签名前**完成确定性规范化；**RPC 网关、Checker 与归档节点严禁修改已签名原文，仅执行只读校验**，违者直接拒收（JSON-RPC 返 `-32001 (BAD_TX_OR_SOURCE)`，委员会返 `reject_kind = 4`）。

### 1.1 字节级编码与换行硬约束
1. **严格 UTF-8 且禁止 BOM**：必须为合法 UTF-8 字节序列，禁止以 UTF-8 BOM（`0xEF 0xBB 0xBF`）开头，禁止出现 NUL（`0x00`）及其他 ASCII 控制字符（仅允许 `0x09` 制表符仅出现在字符串字面量内、源码空白仅允许 `0x20` 空格与 `0x0A` `LF`）。
2. **仅允许 LF（`\n`）换行**：禁止出现 `\r`（`0x0D`，彻底消灭 Windows CRLF 差异）。
3. **非空且单尾换行**：解压字节长度 `1 ..= role_max_raw_bytes`（证明源码 `262_144 B` / 题面 `32_768 B`），且必须以单个 `\n` 结尾、不得以空行开头或以连续空行结尾。
4. **行尾与空行（解决 `L01`）**：字符串/原始字符串字面量**之外**的任意行不得含行尾空格（`0x20`）或制表符（`0x09`），且不得出现连续 3 个及以上 `\n`（至多保留 1 个空行分段）；行首缩进只允许空格 `0x20`（禁止行首 `\t`）。**双引号普通字符串 `"..."` 与原始字符串 `r#*"..."#*` 内部字节（含多行换行、连续空行、空格与 `\t`）必须逐字节原样保留，严禁折叠或删改字符串字面量语义！**

### 1.2 词法注释剥离、插值栈与布局列对齐规则（`L01` 方案 A · 全量 Lean 4.36.0 实测通过）
规范化器必须运行带显式嵌套上下文栈的确定性有限状态词法扫描器（禁止使用正则盲删），状态转移如下：

| 词法上下文 | 识别规则 | 规范化动作与错误拒绝 |
| :--- | :--- | :--- |
| **普通字符串 `"..."`** | 在普通态（非 `!` 紧接插值前缀）遇到未转义 `"` 进入；内部识别 `\"`、`\\` 等 Lean 转义直至闭合 `"` | **逐字节原样保留**（内部 `--`、`/-`、连续空行与 `\t` 绝不改动）；到达 EOF 仍未闭合直接判非法拒收 |
| **插值字符串 `<ident>!"..."`（解决 `L01` 方案 A）** | 在普通态遇 `"` 且紧邻左侧为 `<ident_cont>!`（如 `s!"..."`、`m!"..."`、`f!"..."`）进入插值字符串帧；内部 `\"`、`\\`、`\{` 视作两字节转义原样保留；遇未转义 **`{`** 压入嵌套 Lean 表达式帧（`brace_depth = 1`），在表达式帧内递归执行完整普通态词法规则（支持嵌套 `"..."`、`r#*"..."#*`、`'...'`、`«...»`、深层嵌套 `s!"..."`、真实 `--`/`/- -/` 注释及花括号配对 `{` `brace_depth += 1` / `}` `brace_depth -= 1`），直至 `brace_depth == 0` 返回外层插值字符串帧；遇闭合 `"` 弹出插值字符串帧 | **字符串文本段逐字节原样保留**（含多行空行与 `\t`），嵌套表达式内的内部字符串（如 `s!"{"a--b"}"`、`s!"{"a/-x-/b"}"`）作为受保护字符串完整保留，绝不把内部 `--` 或 `/-x-/` 误判为注释！到达 EOF 仍存在未闭合插值帧或表达式帧直接报错拒收 |
| **原始字符串 `r#*"..."#*`** | 仅当非标识符续接位置（严格按 Lean 4.36.0 `Lean.isIdRest` 判定，排除 `⟨`/`⟩`/`→`/`∀`/`¬` 等 Unicode 数学定界符与运算符，仅含 ASCII 字母数字 `_`'?!、`»`、`isLetterLike` 及 `isSubScriptAlnum`）出现 `r` 紧跟 `k ≥ 0` 个 `#` 与 `"` 进入，直至匹配闭合 `"` 后紧跟等量 `k` 个 `#` | **逐字节原样保留**（内部 `--`、`/-`、引号与换行绝不改动）；到达 EOF 未闭合直接判非法拒收 |
| **字符字面量 `'...'`** | 在非标识符尾随且非 Mathlib/Lean 撇号运算符前缀（`]`、`'`、`∑`、`∏`、`¹`）位置遇到 `'`，且其后紧跟闭合的单个合法转义（`'\''`、`'\n'`、`'\xHH'`、`'\uHHHH'` 等）或单个非换行/非 `'` 可打印字符（含 `'"'`！）并立即以 `'` 闭合时识别为字符字面量 | **逐字节原样保留**（避免把 `'"'` 误判成打开双引号字符串导致后续真注释漏删！）；不构成闭合单字符字面量的撇号（如 Mathlib `f '' S`、`∑' n`、`∏' n`、`f ⁻¹' S`、`a[i]'h`）按普通代码记号放行，真正畸形的字符字面量交由 Lean 4.36.0 解析器按 Priority-1 拒收 |
| **法式引号标识符 `«...»`** | 遇到 `«`（`U+00AB`）直至 `»`（`U+00BB`） | **逐字节原样保留**（内部 `--`、`/-` 绝不当作注释截断！）；禁止跨行、含控制字符或到达 EOF 未闭合（命中即拒收） |
| **单行注释 `-- ...`** | 仅在普通态（或插值 `{...}` 表达式普通态）遇到 `--` 直至本行 `\n`（不含 `\n`） | 整段删除；若删除后整行变空则按普通态空行压缩规则处理 |
| **块注释与文档注释 `/- ... -/`、`/-- ... -/`、`/-! ... -/`（解决 `L01` 方案 A 布局破坏）** | 仅在普通态（含插值 `{...}` 表达式普通态）遇到 `/-` 置嵌套深度 `depth = 1`；内部遇 `/-` 令 `depth += 1`，遇 `-/` 令 `depth -= 1`，直至 `depth == 0` | **到达 EOF 仍 `depth > 0`（未闭合 `/-`）必须报错拒收！**<br>① **跨行块注释（内部含至少 1 个 `\n`）**：记闭合 `-/` 结束瞬间在原源码该行的列号为 `col_after_close`；若闭合 `-/` 后该行尚有非空白记号，则将整段跨行块注释替换为 **`"\n" + (" " * col_after_close)`**（完整保留 `let` / `by` 策略块的换行与精确列对齐！）；若闭合 `-/` 后至行尾仅剩空白或 `\n`，则替换为单个 **`"\n"`**；<br>② **单行块注释（内部不含 `\n`）**：若位于本行缩进前缀中（其左侧仅为空白）且右侧本行仍有非空白记号，则替换为等宽 ASCII 空格 `" " * comment_len` 保住行内记号列号；否则仅当左侧最后字符与右侧首个字符均非空白且非定界符 `()[]{},;` 时插入**恰好 1 个 ASCII 空格 `0x20`** 防记号粘连！ |

> **四重验收不变量（强制对 Lean 4.36.0 实测回归）**：对任意合法源码 $s$，必须同时满足：① **幂等性**：$\text{canonicalize}(\text{canonicalize}(s)) == \text{canonicalize}(s)$；② **只读校验一致**：`verify_canonical_source(canonicalize(s)) == Ok(())`；③ **编译同判**：`lean 4.36.0` 对原文 $s$ 与规范化结果 $\text{canonicalize}(s)$ 的通过/失败结果完全一致；④ **语义常值等价**：字符串与插值字面量长度/内容逐字节不变（见 `spec-vectors/verify_vectors.py` 15 组 Lean 4.36.0 实测回归套件）。

---

## 2. 10ms 静态预筛与双层 OS 防 RCE 沙盒（解决 `H12`）

**核心原则**：静态预筛用于 10ms 挡掉低级洪泛与明显违规；**OS 级断网只读沙盒是唯一安全边界，绝不可依赖静态预筛防 RCE**。所有会解析或执行不可信 `.lean` 内容的代码路径（Checker、Archive 1-Hop 重放、公网 RPC 预检、`lemmarium-cli check --local`）**必须复用同一沙盒隔离模块**；启动自检未检测到强制 OS 沙盒能力时，必须拒绝启动执行模式，**严禁静默回退至宿主裸跑**。

### 2.1 第一层：10ms 词法级静态预筛（校验后不改写原文）
基于 §1.2 同一插值栈与字符字面量词法扫描器（空白化普通/原始字符串、字符字面量 `'...'` 与注释；**保留插值字符串 `<ident>!"...{...}..."` 内 `{...}` 表达式洞为活代码**；**解包法式引号 `«...»` 露出内部真实标识符文本**；在完整跨行记号流而非行首正则上匹配，彻底封死 `s!"{sorry}"`、`public import «Lean»`、`Char := '"'` 词法失步、`public import\n Lean` 跨行与同行多命令绕过）：

1. **强制禁止的顶层/元编程/IO/公理记号**（命中直接拒收 JSON-RPC `-32001 (BAD_TX_OR_SOURCE)` / `reject_kind = 4`；并在 `Lemmarium.Profile` AST 门禁于调用 `elabCommand` 前二次硬拦截，遇违禁即刻 `break` 零 Elaboration 执行）：
   - 系统与元编程逃逸：`run_cmd`、`run_tac`、`run_io`、`by_elab`、`include_str`、`dbg_trace`、`Task`、`#eval`、`#reduce`、`#check`、`#print`、`elab`、`elab_rules`、`command_elab`、`term_elab`、`tactic_elab`、`macro`、`macro_rules`、`syntax`、`declare_syntax_cat`、`initialize`、`builtin_initialize`、`extern`、`unsafe`、`meta`（含 `private` / `example` 上无条件禁止）、`implemented_by`、`partial`（V1 禁止公开 `partial def`）、`local_elab`；
   - 危险与非确定性模块导入：`import Lean`（及其任意子模块 `Lean.*`）、`import Lake`（`Lake.*`）、`import IO`、`import System`、`import BaseIO`、`import EIO`、`import EST`、`import RealWorld`、`import Init.System.*`（含 `Init.System.IO`、`Init.System.FilePath`、`Init.System.Platform`）、`import Std.Time`、`import Std.Net`、`import Std.Process`、`import Std.Internal.UV`、`import Mathlib.Tactic.RunTac`、`import Mathlib.Tactic.RunCmd`、`import Mathlib`（裸写全量导入，须先经 `lemmarium shake` 裁剪）；
   - 非法公理与保留命名空间：`axiom`、`sorry`、`sorryAx`、`admit`、`native_decide`、`__LMR_PROOF_ERASED__`、`Lean.ofReduceBool`、`Lean.trustCompiler`，以及保留前缀 **`Lemmarium.Stub`、`Lemmarium.Harness`、`_LmrWrap`**（含 `_root_.` 前缀剥离与法式引号解包后匹配，且内核分析器 `analyzeCurrentModule` 执行二次强制封杀！）；
   - 危险编译选项：仅放行严格安全白名单 `set_option linter.*`、`set_option quotPrecheck` 与 `set_option tactic.hygienic`；禁止源码内使用 `set_option` 修改 `maxHeartbeats`、`maxRecDepth`、`synthInstance.*`、`Elab.async`、`trustCompiler`、`autoImplicit`、`relaxedAutoImplicit`、`debug.*`、`compiler.*`、`pp.*` 或任何白名单外选项；
   - 顶层声明计数与结构限制：顶层声明总数 **`≤ 128`**（按 `theorem / lemma / def / abbrev / structure / inductive / class / instance / example / opaque` 顶层关键字加内核导出复核双重计）；V1 禁止顶层 `mutual` 块、**禁止 `public opaque`**（彻底封死透明体依赖/私有引用洗白）并**禁止公开非定理声明体内与定理签名内直接出现 `by`/`decreasing_by`/`autoParam := by` 策略块**（见 §5.1 Option A 铁律）。
2. **显式放行的数学声明语法**（0% 误杀红线）：
   - `notation`、`scoped notation`、`local notation`、`prefix`、`infix`、`infixl`、`infixr`、`postfix`（纯声明式数学记号）；
   - Mathlib 4 标准基数前缀记号 `#S` / `#A` / `#T` / `#t`（`Finset.card` / `Cardinal.mk`，表达式内任意缩进位置放行；仅在 Layer 0/1 封杀已知 `#eval`/`#check`/`#print`/`#guard`/`#lint`/... 列表及顶层第 0 列 `^#[A-Za-z_]` 指令，Layer 2 AST 门禁仍对全量顶层指令执行严格白名单封禁）；
   - `section`、`end`、`variable`、`universe`、`namespace`、`open`、`open scoped`、`attribute [simp|ext|gcongr|fun_prop]`、`@[expose] public`、`private`、`where`。

### 2.2 第二层：OS 级零网络只读沙盒与资源硬顶（全平台矩阵）

| 运行平台 | 强制沙盒实现 | 文件系统与路径规范化 | 网络 / 内存 / 进程硬顶 |
| :--- | :--- | :--- | :--- |
| **Linux `x86_64`（V1 唯一生产认证校验节点）** | `bubblewrap (bwrap --unshare-all --die-with-parent --clearenv --cap-drop ALL --new-session --seccomp <FD>)`（内置纯 **`x86_64` `lmr-seccomp-v1`** 内核系统调用白名单，见 §2.2.1） + `systemd-run --user --scope -p OOMPolicy=kill` (`cgroup v2`) | 固定虚拟工作目录 **`/work`**（屏蔽宿主机路径防 `VerdictHash` 污染）；不可信用户源码与驱动脚本/配置分别只读绑定至 **`--ro-bind /ro_in`** 与 **`--ro-bind /ro_drv`**；结论/Stub/NDJSON 写入隔离 **`/out`** 并采用每调用 128-bit 随机 nonce 文件名（严禁信任非零退出码产物）；只读绑定 (`--ro-bind`) 对应 `x86_64-unknown-linux-gnu` `foundation` 最小 Mathlib 闭包与 `Lemmarium.Harness.olean`；挂载隔离 tmpfs `/tmp`（`--size 536870912` = `512 MiB`）；宿主机 `$HOME`、环境变量、钱包目录与 `/etc/passwd` 不可见；子进程 `stdout`/`stderr` 双管流式截断上限 `256 KiB` | `--unshare-net`（含阻断 `127.0.0.1`）+ **`lmr-seccomp-v1` 内核态 syscall 白名单**（阻断全部 `socket*`、`fork`/`vfork`/`execveat`、命名空间 `clone`/`unshare`/`setns`、`io_uring_*`、`ptrace`/`bpf`/`userfaultfd`/`ioctl`/`memfd_create`/`keyctl`/`mount*`，同时覆及官方 Lean 4.36.0 与全部 5 个独立外部内核）；`MemoryMax = 6 GiB`（`6,144 MiB`）、`MemorySwapMax = 0`、`TasksMax = 48`、`OOMPolicy=kill`（生产 Runner 须以 `memory.events` `oom_kill > 0`、`systemctl --user show -p Result == oom-kill` 或 `rc ∈ {-9, 137}` 判定内核 OOM，绝不可仅查 `rc == 137`，因默认 `OOMPolicy=stop` 会向 `bwrap` 传回 `SIGTERM / -15`！）；**栈与 Core 硬配额（对齐 Goldbach CI v4 沙盒）**：`preexec_fn` 在启动 `systemd-run --scope` / `bwrap` 前统一设置 `RLIMIT_STACK = 512 MiB`（`536,870,912 B`，Linux 按需懒分配零额外物理 RSS）与 `RLIMIT_CORE = 0`（严禁核心转储），Lean 统一传 **`--tstack=400000`**（`~390.6 MiB` 线程栈），独立 Rust 外核（`nanoda_bin`、`con-ron` 等）统一注入 **`RUST_MIN_STACK=134217728`**（`128 MiB`）；单 Lane 单核绑核/配额、动态墙钟硬熔断 **`max(wall_clock_min_sec, ceil(cu_declared × wall_clock_base_ms_per_cu × (10_000 + wall_clock_slack_bps) / 10_000_000))`**（V1 默认 `120 s` / `2_041 ms/CU` / **`+20%` [`2_000 bps`]**，Track 2 LIP 可调冗余百分比 `5%..=100%`；`300 CU → 735 s`，超限 `SIGKILL` 整组 `cgroup.kill` + 清理 `/tmp`） |
| **Windows `x86_64` 校验节点** | **统一运行 WSL2 `x86_64` Linux `lemmarium-node` 二进制**（复用上方 `bwrap + seccomp-bpf + cgroup v2`；放弃原生 `AppContainer`） | 同 Linux 虚拟 `/work`、`/ro_in`、`/ro_drv`、`/out` | 启动前强制自检：① `networkingMode=mirrored`（确保 IPv6 与打洞直连）；② 可用内存 `≥ 12 GiB`（推荐宿主机 `≥ 16 GiB`）；③ `x86_64` 内核、`cgroup2fs`、`/usr/bin/bwrap` 与 `CONFIG_SECCOMP_FILTER` 就绪；任一项不满足立即给出配置指引并拒绝入册 |
| **非 `x86_64` / macOS 宿主机** | **V1 不作为生产 Mainnet/Testnet 共识校验节点目标**（避免多架构 Stripped Mathlib 供应链翻倍与跨架构 `heartbeats` 临界分歧；生产校验节点启动必须 fail-closed 拒启）；仅支持原生运行轻客户端 `lemmarium-cli` 或本地开发测试 | — | 生产主网/测试网仅签发并认证单一 `x86_64-unknown-linux-gnu` `mathlib-manifest.json` 底座与沙盒规则 |
| **轻客户端 `lemmarium-cli`** | 原生跨平台无重依赖（Windows / macOS ARM & Intel / Linux `x86_64` & `aarch64`）；运行 `lemmarium check --local` 时若本地无 `bwrap` 须明确提示 `UNSANDBOXED_LOCAL_CHECK`，且**必须按完整输入闭包（含自动拉取的上游依赖、Stub、构建脚本、插件与缓存）评估信任边界——严禁在无沙盒环境下自动拉取并编译任何含不可信第三方代码的闭包**（服务端与自动化流水线缺沙盒必须硬拒绝执行，解决 `L04`） | 独立隔离缓存目录，不接触冷钱包私钥 | 钱包签名与本地编译进程物理分离；云端 AI Agent 须使用独立低额提交钱包（禁止给 Agent 暴露冷钱包大额私钥） |

#### 2.2.1 Linux `x86_64` `seccomp-bpf` 系统调用白名单契约（`lmr-seccomp-v1`）
为收敛宿主机共享 Linux 内核攻击面（防止沙箱内代码经 `io_uring`、网络栈、命名空间、BPF 或内核驱动 `ioctl` 触发内核提权 0-day），所有启用 `bwrap` 的 Linux 验证子进程（含官方 Lean 4.36.0 与 `Shadow Mode` 全部 5 个独立外部内核）**必须无条件通过匿名管道文件描述符向 `bwrap --seccomp <FD>` 加载 `lmr-seccomp-v1` 经典 BPF 过滤规则**（零外部库依赖，父进程启动后即刻关闭 FD 防泄漏；**禁止提供静默关闭或降级开关**）：

1. **纯 `x86_64` 架构与 ABI 硬锁（Fail-Closed）**：
   - 仅允许原生 64 位 **`x86_64`（`AUDIT_ARCH_X86_64 = 0xC000003E`）**；在任何非 `x86_64` 架构（含 `aarch64`）上启动生产沙盒必须**立即以 Priority-0 `SandboxStartupFailed` 拒绝执行**，严禁回退至无 `seccomp` 模式。
   - 任何不匹配 `AUDIT_ARCH_X86_64` 的 32 位兼容层系统调用（如 `i386` `int 0x80`）以及携带 x32 ABI 标志（`nr ≥ 0x40000000`）的调用，直接由内核执行 **`SECCOMP_RET_KILL_PROCESS`**。
2. **寄存器级参数过滤与最小白名单（三段式跨 LTS 兼容策略）**：
   - **`clone` 强约束（仅许线程、严禁进程派生与嵌套命名空间）**：检验 `arg0` 高 32 位恒为 `0`，禁止任何 `CLONE_NEW* | CLONE_PTRACE | CLONE_UNTRACED | CLONE_PIDFD` 标志位，并**强制要求置位 `CLONE_THREAD`**（放行运行时 pthread，阻断 `fork()` 与新建命名空间；违者返 `EPERM`）。
   - **`ioctl` 全量阻断**：统一返回 **`SECCOMP_RET_ERRNO(ENOTTY)`**，彻底关闭内核 `ioctl` 驱动攻击面，同时使 glibc `isatty()` 干净识别为非终端管道而不报错。
   - **最小验证白名单（`SECCOMP_RET_ALLOW`，`x86_64` 共 104 项）**：仅放行经实测必需的内存管理（`brk`/`mmap`/`munmap`/`mprotect`/`mremap`/`madvise`）、受 `bwrap` 只读/隔离挂载约束的基础文件操作（`read`/`write`/`openat`/`close`/`newfstatat`/`statx`/`rename*`/`unlink*` 等，**显式排除 `chmod*`/`chown*`/`symlink*`/`link*`/`mknod*`**）、运行时同步与退出（`execve` 供 `bwrap` 启动目标二进制、`wait4`/`waitid` 供 `bwrap` PID-1 回收、`futex`/`rseq`/`arch_prctl`/`rt_sig*`/`exit_group`）、`libuv` `epoll` 回退与时钟/熵（`epoll_*`/`pipe2`/`eventfd2`/`poll`/`clock_gettime`/`getrandom`）。
   - **显式高危拒绝列表（`SECCOMP_RET_ERRNO(EPERM)`，`x86_64` 共 69 项）**：全部网络调用（`socket`/`connect`/`bind`/`listen`/`accept*`/`send*`/`recv*`/`socketpair`/`setsockopt` 等）、调试与内核扩展（`ptrace`/`bpf`/`userfaultfd`/`perf_event_open`/`keyctl`/`add_key`/`request_key`/`process_vm_*`/`pidfd_*`/`memfd_create`/`personality`/`modify_ldt`/`ioperm`/`iopl`）、挂载/命名空间/宿主修改（`mount*`/`umount2`/`pivot_root`/`chroot`/`unshare`/`setns`/`open_tree`/`move_mount`/`fsopen`/`open_by_handle_at`/`kexec_*`/`*_module`/`reboot`/`swapon`/`clock_settime`/`sethostname`）及非线程派生（`fork`/`vfork`/`execveat`）。
   - **其余与未来系统调用默认 `SECCOMP_RET_ERRNO(ENOSYS)`（跨 LTS 零共识分裂保障）**：包括 **`io_uring_setup` / `io_uring_enter` / `io_uring_register`**、**`clone3`**、**`prctl`** 及未来新版 glibc 新增变体（如 `openat2`/`mseal`）统一返回 `ENOSYS`——确保 Lean 内置 `libuv` 确定性降级至 `epoll`（彻底移除 `io_uring` 内核攻击面）、glibc `pthread_create` 确定性降级至受寄存器校验的 `clone`，在主流活跃 `x86_64` Linux LTS（Ubuntu 22.04–26.04、Debian 12–13、RHEL/Rocky 9–10，glibc 2.34–2.42+）上零误杀且零 `SIGSYS` 共识分歧。

---

## 3. 全文件同步 Heartbeats 计量与失败分类优先级（解决 `H10`）

### 3.1 唯一协议计量口径（Phase 0 实验 3D 实证 · 解决 `L04 / L06`）
- **强制启动参数与 `loader_mode` 分派（解决 `L06`）**：所有 Checker 与 Reference Oracle 按 §7.3 中该底座对应 `target_triple` 的 `loader_mode` 分派零 `.olean.private` 加载参数，并统一强制传入同步单线程与心跳硬锁：
  ```text
  # loader_mode == "setup_json_v436" (如 mathlib-v4.36.0):
  lean -j 1 --tstack=400000 -DElab.async=false -DautoImplicit=false -DrelaxedAutoImplicit=false -DmaxRecDepth=131072 -DmaxHeartbeats=<cu_declared * 20_000> --setup=<setup.json> /work/Input.lean
  # loader_mode == "lean_path" (如 mathlib-v4.30.0):
  LEAN_PATH=<ro_stripped_closure> lean -j 1 --tstack=400000 -DElab.async=false -DautoImplicit=false -DrelaxedAutoImplicit=false -DmaxRecDepth=131072 -DmaxHeartbeats=<cu_declared * 20_000> /work/Input.lean
  ```
  - `-j 1 -DElab.async=false` 彻底关闭异步 elaborator / 内核子线程；`--tstack=400000` 与 OS `RLIMIT_STACK=512 MiB` 配合协议统一锁定的 **`-DmaxRecDepth=131072`**（覆盖 99.4% 真实重载/内核证明需求，同时远低于 400 MiB 线程栈溢界点，确保恶意无限递归始终确定性命中 `maximum recursion depth` → `REJECT(2)` 而绝不先触发非确定性 `SIGSEGV`）；`-DautoImplicit=false -DrelaxedAutoImplicit=false`（对齐 Mathlib 4 全仓红线，且 Harness 与 KernelGate 在 `CommandElabM` `Scope.opts` 内二次硬锁定全部三项选项）彻底消除未声明隐式绑定导致的 `@axiom` 参数错位与歧义。
  - **结构化心跳超时判定与即刻停环铁律（Round-2 E1/E2 修复）**：Harness 严禁通过 `"heartbeats"` 子串匹配 `Message.toString`（防路径或用户字面量劫持 Priority 2 造成共识分裂！），**必须仅以 Lean 4.36.0 内置 `Exception.isMaxHeartbeat` 与 `MessageData.hasTag (· == \`runtime.maxHeartbeats)` 判定**；一旦无先前 `parseError` 时触发 `hbExceeded`，必须**立即中止**后续命令的 `parseCommand`，严禁在跳过 `infixl`/`notation` Elaboration 后的陈旧环境继续解析而伪造 Priority-1 `PARSE_ERROR (4)`！
- **精确起止点、多文件 `0x22` 累计与硬截断规范汇报（解决 `L04`）**：
  - `budget_raw: u64 = u64(cu_declared) × 20_000_000`（`0x01 / 0x03 / 0x22` 上限 `params.max_tx_cu` [主网 V1 `300 CU` = `6,000,000,000 raw`]，`0x20 GOAL_CREATE` 专用上限 `10 CU`）；
  - **全文件先解析后计量（解决 `L04` 优先级歧义）**：必须先对整份文件（或 `0x22` 的全部 `m` 个子题面 + 桥接文件）完成 Priority 1 校验（UTF-8、规范化、静态预筛、全文件词法/语法解析、顶层声明总数 `≤ 128`）再进入 Elaboration 计费阶段，彻底消除“前段超心跳 vs 后段语法错”的顺序分歧；
  - **起点 `hb_start` 与 `0x22` 跨文件累计**：在 `Environment` 完成前置依赖加载后、开始 Elaboration 第 1 条用户命令前读取 `IO.getNumHeartbeats`（前置 Stub 惰性重编耗时不计入用户 `heartbeats_raw`）；对 `0x22 GOAL_DECOMPOSE`，`heartbeats_raw` 严格为全部 `m` 份子题面与桥接文件 Elaboration 增量之和（每完成 1 份子题面或 1 条顶层命令即时核对累计值）；
  - **终点 `hb_end` 与双预算共享防免费 Priority-0 DoS（M0 红队实证修订）**：M0 在 `hermes` 实测证明，若对 §5.1 的 Stub 自编回验设“免计费 + 独立 `15 s` Priority-0 超时”，攻击者仅需 `0.0159 CU`（`317,526` raw HB）在 `decreasing_by` 塞入 `3× Nat.gcd` 即可免费白嫖单节点 `31.12 s`（3 席委员会 `> 93 s`）CPU。因此正式废除独立 `15 s` 免费悬崖，采用**双预算共享制**：
    1. **共享总心跳预算**：`heartbeats_raw = orig_hb_raw + stub_recompile_hb_raw`，强制要求 `heartbeats_raw ≤ budget_raw`；原件 Elaboration 或 Stub 自编回验任一阶段超限均确定性签发**收费 `REJECT (1 = HEARTBEAT_EXCEEDED)`**（M0 全部 22 个复杂样本最大合计仅 `6.94M` raw HB = `0.35 CU`，`22/22` 零误杀）；
    2. **共享单交易硬墙**：原件编译、导出与 Stub 自编回验全程共享同一 `cgroup v2`（`MemoryMax = 6 GiB, MemorySwapMax = 0`）与同一动态墙钟硬熔断 `wall_clock_sec(cu_declared)`，任一阶段触顶均确定性签发**收费 `REJECT (6 = RESOURCE_LIMIT_EXCEEDED)`**；
  - **唯一可验证心跳谓词（解决 `L04` `-DmaxHeartbeats` 截断盲区）**：若单条命令触发 Lean 内部 `-DmaxHeartbeats` 硬截断且截断瞬间累计 `cur_total_hb ≤ budget_raw`，Harness 确定性规范化上报 **`heartbeats_raw = max(cur_total_hb, budget_raw + 1)`**！由此全网第三方验票端只需核对单一无歧义谓词：**`PASS` 票恒满足 `heartbeats_raw ≤ budget_raw`，`HEARTBEAT_EXCEEDED (1)` 票恒满足 `heartbeats_raw > budget_raw`**！
  - **单进程驱动优先序保障（M0 修订）**：Harness 必须采用单进程 `CommandElabM` 驱动循环（而非在用户源码尾部拼接 `#eval`），确保单文件与多文件 `0x22` 均可严格执行“先全量 Priority 1 语法/声明数校验，再按 Priority 2 → 3 → 4 → 5 归类”，并原生捕捉单命令 `-DmaxHeartbeats` 截断。

### 3.2 确定性失败分类优先级矩阵（杜绝多错并存时的无谓争议）
当一笔交易同时存在多种错误时，所有诚实 Checker **必须按下列严格自上而下顺序**判定首个命中错误，确保委员会产出的 `reject_kind` 100% 一致：

| 优先级 | 触发条件 | 归类 (`verdict` / `reject_kind`) | 是否可生成收费回执 (`0x81`) | 结论负载清零规则 |
| :---: | :--- | :--- | :---: | :--- |
| **0** | 缺失上游依赖（`deps_lock` 中 CID 不可达） / 宿主机本地沙盒启动异常 / **极窄确定性导出器内部缺陷（仅限原件与 Stub 均未超共享心跳、未触共享资源硬墙，但 Stub 抛出非超时/非 OOM 编译错或 `StubInterfaceProjection` 不一致；M0 路线 C 压测库命中率 `0%`）** | **非确定性网络/宿主机/导出器内部故障（本地退避并告警）** | **否（绝不收费驳回！）** | 不发确定性拒票；若全组无果则静默过期 0 扣费 |
| **0.5** | 原件编译、导出或 Stub 自编回验任一阶段命中共享 `cgroup` 内存墙 OOM (`> 6 GiB`, `MemorySwapMax=0`, 无气囊直杀) 或共享动态墙钟硬熔断 (V1 `20%` 冗余，LIP 可调) | **`REJECT (6 = RESOURCE_LIMIT_EXCEEDED)`** | **是（吃掉全额 CU：95% 销毁 + 5% 打包人 + 0% Checker）** | 全清零（`exported_decls = []`, `transitive_axioms = []`, `used_dep_cids = []`, `stub_cid = null`, `goal_match = 0`, `matched_decl = null`）；首轮即达 `≥ k` 票当场盖棺定论绝不扩池，且与 `PASS` 之分歧绝不触发任何罚没或 `0x02` 挑战 |
| **1** | 非法 UTF-8 / 未规范化（注释/CRLF/空行）/ 命中静态禁止原语 / `U_<hex16>.*` 或保留命名空间（`Lemmarium.Stub` / `Lemmarium.Harness` / `_LmrWrap` / `__LMR_PROOF_ERASED__`）违规 / 顶层声明 `> 128`（含 `opaque`/`lemma`） / 词法或语法解析失败 / **导出轮廓违禁（`export_profile = 0 [PROP_ONLY]` 下 `0x01`/`0x03` 导出任意非-`Prop` 公开声明 `NON_PROP_EXPORT_FORBIDDEN`；或 `export_profile = 1 [SLIM_ROUTE_C]` 下出现 `public opaque` 或公开非定理/定理签名内嵌 `by`/`decreasing_by`/`autoParam := by`）** / 公开计算体引用非 `Prop` 私有辅助 `private def`（含 Lean `module` 可见性私引报错与后置分析，强制先于 Priority 3 返回，解决 `F3`！） / 已 Elaborated 内核 `Expr` 深度 `> 4,096` 或节点数 `> 1,000,000`（§4.1） | `REJECT (4 = SYNTAX_OR_CANONICAL_ERROR)` | 是 | `exported_decls = []`, `transitive_axioms = []`, `used_dep_cids = []`, `stub_cid = null` |
| **2** | 原件 Elaboration、导出或 Stub 自编回验任一阶段耗尽共享心跳预算（`orig_hb_raw + stub_recompile_hb_raw > budget_raw`；命中 `-DmaxHeartbeats` 硬截断时规范化记 `max(cur_total_hb, budget_raw + 1)`，解决 `L04` 与 M0 Priority-0 DoS） | `REJECT (1 = HEARTBEAT_EXCEEDED)` | 是 | 同上全清零 |
| **3** | Lean 内核类型检查失败 / 未知标识符 / 策略未闭目标（不含 `sorryAx`） | `REJECT (2 = TYPE_ERROR)` | 是 | 同上全清零 |
| **4** | 内核公理审计发现白名单外公理（含 `sorryAx`、`Lean.ofReduceBool`、`Lean.trustCompiler`、自定义 `axiom`、未授权 `Lemmarium.Stub.*`） | `REJECT (3 = AXIOM_VIOLATION)` | 是 | `exported_decls = []`, `used_dep_cids = []`, `stub_cid = null`, `goal_match = 0`, `matched_decl = null`；**`transitive_axioms` 严格按四步流水线生成（解决 `L04`）：① 对每条超 `128 B` 的违规公理名先规范化为 `"sha256:" + hex64(SHA256(name))`；② 去重；③ 按 UTF-8 原始字节严格升序排序；④ 截取前至多 `16` 条** |
| **5** | 类型与公理全部合法，但 `GOAL_CREATE` 题面非 `: Prop` / `GOAL_CLOSE` `target_decl` 缺失或不匹配 `P`/`¬P` / `GOAL_DECOMPOSE` 桥接不匹配 `Q₁→…→Qₘ→P` / `PROOF_PATCH` `StubInterfaceProjection` 不一致或引用受污染闭包 | `REJECT (5 = INVALID_GOAL_OR_BRIDGE)` | 是 | 依 `SPEC-01 §3.2` 全清零（`exported_decls = []`, `transitive_axioms = []`, `used_dep_cids = []`, `stub_cid = null`, `goal_match = 0`, `matched_decl = null`） |
| **6** | 全部校验通过，但生成的 `CommitteeOutcome` CBOR 超过 `32 KiB`（`32,768 B`）或**未压缩规范 UTF-8 `Stub.lean` 超过 `65,536 B`（`64 KiB`）**（按解压原文判定；合法 `≤ 65,536 B` 原文允许单帧 Zstd 编码至 `66,048 B` [`64 KiB + 512 B`] 以容纳不可压缩帧头，解决 `L02 / L04`！） | `REJECT (4 = SYNTAX_OR_CANONICAL_ERROR)` | 是 | 同上全清零（签名前统一映射，**严禁截断任何签名字段**！） |
| **7** | 以上全部通过 | **`PASS`（线层 `verdict_kind = 1, reject_kind = 0`）** | 生成 `0x80` | `0x01 / 0x03` 填齐 `exported_decls`, `used_dep_cids`, `transitive_axioms`, `stub_cid`, `stub_lean_zstd`；`0x20 / 0x22` 按 `SPEC-01 §4.1` 置 `stub_cid = null, stub_lean_zstd = null` 并附 `goal_statements_zstd` |

---

## 4. 确定性 Alpha-规范化 `type_hash` 与非证明接口投影（解决 `H10 / H11`）

### 4.1 规范 `Expr` 与 `Level` 的无深度墙证明擦除前序字节流投影（`LMR_EXPR_V3` · M0 证明无关性修复）
对导出声明在 Lean 内核 `Environment` 中的完整展开类型或计算体 `expr`（经 `instantiateLevelParams` 规范化后，要求不含任何 `fvar` / `mvar`）：
> **解除线层 16 层 CBOR 嵌套冲突（`L02`）与修复证明无关性（M0 关键发现）**：`SPEC-01 §0.2` 的 `MAX_CBOR_DEPTH = 16` 仅约束网络线包与状态树叶；内部 `Expr` / `Level` / `Name` 投影采用**扁平迭代前序字节流**（`MAX_EXPR_DEPTH = 4,096`、`MAX_EXPR_NODES = 1,000,000`，超限判 `reject_kind = 4`）。M0 实测证明：若不对 `Expr` 做证明擦除，不仅 `value_expr_hash` 会在 `Subtype` 内嵌证明（`by omega` vs `Nat.succ_pos`）、`0x03 PROOF_PATCH` 更换 `instance` 证明字段（`by ring` → `congrArg`）时误杀，**连 `type_hash` 本身**都会因 `structure` `autoParam` 在 `abstractNestedProofs` 缓存中复用不同内部 `_proof_*` 常量名而漂移！因此 **`LMR_EXPR_V3` 在前序编码前统一执行确定性 `eraseProofsPure`（受同一 `MAX_EXPR_DEPTH = 4,096` 与 `MAX_EXPR_NODES = 1,000,000` 护栏约束）：凡满足内核 `Meta.isProof e == true` 的子项统一擦除为单字节哨兵标签 `0x09`**（不嵌入 `inferType e`，因外层非证明骨架已唯一锁定期望类型；一切 `Prop` 命题类型、谓词 `def : Prop` 体与计算体均不满足 `isProof` 故 100% 原样保留！）。

1. **Universe 参数严格位置索引（`D-CRIT-01` 修复）**：将声明自身有序 `ci.levelParams` 列表按声明位置预填为 `ci.levelParams[i] ↦ u32(i)`（`0 .. k-1`），遍历 `type_expr`、`value_expr` 与 `ctor_type_expr` 时严格按此固定位置表编码 `Level.param`（遇未声明参数立即拒收）！由此既保持 α-重命名不变性（`{u, v}` 与 `{a, b}` 哈希相同），又彻底封死“固定 `type` 仅在 `value` 中互换 `u ↔ v`”造成的 `100%` 碰撞（如 `PProd (Type u) (Type v)` vs `PProd (Type v) (Type u)`）。
2. **本模块编译器 `match_*` 透明展开（`B8d` 确定性修复）**：`eraseProofsPure` 在擦除 `isProof` 子项的同时，对当前模块局部生成的编译器辅助匹配器（`env.constants.map₂.contains n && isMatcherCore env n`）透明展开为其纯定义体（受同一 `MAX_EXPR_DEPTH` / `MAX_EXPR_NODES` 护栏约束），彻底消除原件与 Stub 间编译器 gensym 名称（`thm.match_1` vs `Stub.match_1`）引起的 `pe_type_hash` 漂移。
3. **`Name` 精确区分编码 `enc_name(name)`**（区分字符串段与数字段，解决 `L02`）：从根到叶依次输出组件列表 `u32_be(len)` + 每段 `0x01 || u32_be(utf8_len) || utf8_bytes`（`Name.str`）或 `0x02 || u64_be(num)`（`Name.num`）。
4. **`Level` 前序流编码 `enc_level(l)`**：先经 Lean 内核标准 `Level.normalize` 化简，再按前序标签字节写出：
   - `Level.zero` → `0x00`
   - `Level.succ l'` → `0x01 || enc_level(l')`
   - `Level.max a b` → `0x02 || enc_level(a) || enc_level(b)`
   - `Level.imax a b` → `0x03 || enc_level(a) || enc_level(b)`
   - `Level.param name` → `0x04 || u32_be(param_idx[name])`
   - 出现 `Level.mvar` → 判定非法中间状态，直接拒收。
5. **`Expr` 证明擦除前序流编码 `enc_expr_pe(e)`**（透明剥离 `Expr.mdata` 元数据包装与全部 binder 显示名，并将所有 `isProof` 子项替换为哨兵 `0x09`）：
   - `Expr.mdata _ inner` → 直接输出 `enc_expr_pe(inner)`
   - `Expr.bvar idx` → `0x00 || u64_be(idx)`
   - `Expr.sort lvl` → `0x01 || enc_level(lvl)`
   - `Expr.const name lvls` → `0x02 || enc_name(name) || u32_be(lvls.len) || concat(enc_level(l))`
   - `Expr.app fn arg` → `0x03 || enc_expr_pe(fn) || enc_expr_pe(arg)`
   - `Expr.lam _ ty body bi` → `0x04 || u8(bi_code(bi)) || enc_expr_pe(ty) || enc_expr_pe(body)`（**忽略 binder 名！**）
   - `Expr.forallE _ ty body bi` → `0x05 || u8(bi_code(bi)) || enc_expr_pe(ty) || enc_expr_pe(body)`（**忽略 binder 名！**）
   - `Expr.letE _ ty val body nondep` → `0x06 || u8(nondep) || enc_expr_pe(ty) || enc_expr_pe(val) || enc_expr_pe(body)`（**忽略 binder 名！**）
   - `Expr.lit (natVal n)` → `0x07 || 0x00 || u32_be(be_len) || minimal_be_bytes(n)`（`0` 编码为 `be_len = 0`）
   - `Expr.lit (strVal s)` → `0x07 || 0x01 || u32_be(utf8_len) || utf8_bytes(s)`
   - `Expr.proj typeName idx structExpr` → `0x08 || enc_name(typeName) || u64_be(idx) || enc_expr_pe(structExpr)`
   - **擦除证明哨兵（`isProof e == true`）** → **`0x09`**
   - 出现 `Expr.fvar` 或 `Expr.mvar` → 判定非法未实例化中间状态，直接拒收！
   - `bi_code` 映射：`default = 0`, `implicit = 1`, `strictImplicit = 2`, `instImplicit = 3`。
6. **最终 `type_hash` 与 `value_expr_hash`**：
   ```text
   type_hash       = SHA256("LMR_EXPR_V3" || u32_be(num_level_params) || enc_expr_pe(eraseProofsPure(type_expr), ci.levelParams))
   value_expr_hash = SHA256("LMR_EXPR_V3" || u32_be(num_level_params) || enc_expr_pe(eraseProofsPure(value_expr), ci.levelParams))
   ```

### 4.2 可从 Stub 独立重算的接口投影 `StubInterfaceProjection` 与认证公理分离（`LMR_STUB_IFACE_V3` · 封死 Round-2 全部 10 项 `0x03` 伪造漏洞）
仅比较 `exported_decls = [name, kind, type_hash]` 无法区分计算体、字段名/默认值、`class`/`structure`、`notation`、属性方向/作用域/优先级或 `@[expose]` 的篡改；同时剥离 `: Prop` 证明体生成的 `Stub.lean` 必然丢弃仅出现在原证明体中的 `Classical.choice`。因此本规范彻底分离**可仅凭 `Stub.lean` 100% 独立重算的 6 元数组 `StubInterfaceProjection`（版本标签 `"LMR_STUB_IFACE_V3"` + 5 个业务槽，全部哈希采用 §4.1 位置索引 `LMR_EXPR_V3`）**与**永久保存于 `TxExecutionRecord.outcome.transitive_axioms` 的完整证明公理集**：
```text
StubInterfaceProjection(env, module) = CanonicalCBOR([
  "LMR_STUB_IFACE_V3",
  // 业务槽 1：全部公开非-Prop 计算体 def / abbrev / instance（按全限定名 UTF-8 升序；
  //   instance_priority_opt 编码为无界 Nat：≤ u64::MAX 用 CBOR uint，更大用 minimal_be bstr，消除 u32 模绕！）
  [ [name, kind, reducibility: u8, type_hash, value_expr_hash, instance_priority_opt] ... ],
  // 业务槽 2：全部公开 inductive / structure / class（按全限定名升序；
  //   显式包含 is_class: bool、ctors_list 与有序 fields_list = [[field_name, default_val_hash_opt], ...]，
  //   彻底封死 class→structure 降级(D5f)、字段重命名(D5g)与 structure 默认值篡改(D5b)！）
  [ [name, is_class: bool, num_params: u32, num_indices: u32, is_unsafe: bool, ctors_list, fields_list] ... ],
  // 业务槽 3：全部白名单属性集合（按 [decl_name, attr_tag, scope_ns_opt, flags, priority_opt] 升序：
  //   attr_tag: 1=simp, 2=ext, 3=gcongr, 4=fun_prop, 5=expose；
  //   scope_ns_opt: null=global, tstr=scoped 命名空间(封死 D5d2)；
  //   flags(u8): simp 编码 bit0=post, bit1=inv(←)(封死 D5d3), bit2=toUnfold, bit3=eqThm(封死 D5d1)；
  //   expose(tag=5) 严格按 envPub.hasExposedBody(decl) 真实写入(封死 D5h)；
  //   priority_opt 为无界 Nat 编码(封死 D5d4 u32 溢出)！）
  [ [decl_name, attr_tag: u8, scope_ns_opt: Option<tstr>, flags: u8, priority_opt] ... ],
  // 业务槽 4：非证明公开接口实际使用的上游依赖 CID 升序集
  used_dep_cids_for_nonproof,
  // 业务槽 5：模块导出的规范化非私有 notation / infix* / prefix / postfix / mixfix 声明 UTF-8 升序数组（封死 D5c！）
  exported_notations_sorted
])
```
- **纵深防御（`0x03 PROOF_PATCH` 非证明 AST 冻结）**：除要求 `patch.exported_decls == orig.exported_decls` 且 **`StubInterfaceProjection(patch) == StubInterfaceProjection(orig)` (`LMR_STUB_IFACE_V3`)** 之外，协议同时要求 `0x03 PROOF_PATCH` 仅可修改 `theorem`/`lemma` 证明体与 `private` 辅助证明，不得修改任何非证明公开声明之语义接口。
- 其中 `type_hash`、`value_expr_hash` 与 `ctor_type_hash` 统一采用 §4.1 `LMR_EXPR_V3` 证明擦除无深度墙 Alpha-哈希（确保替换 `def`/`instance` 内嵌 `: Prop` 证明体时 `StubInterfaceProjection` 严格保持一致，而修改任意计算体、谓词 `def : Prop`、`abbrev` 可约性、实例优先级或白名单属性均 100% 触发不等！）；
- **校验分工（零回填作弊、零证明公理误判、无自检口径歧义，解决 `L03` 与 Round-2 §8）**：
  - **Stub 自编回验（§5.1）**：Checker 重编刚导出的 `Stub.lean` 后，断言 **`recompiled.exported_decls == orig_elab.exported_decls`**（明确按协议 3 元组 **`[name, kind, pe_type_hash]`** 逐项全等，采用 `LMR_EXPR_V3` 证明擦除口径，不含未擦除的 `raw_val_hash`）且 **`StubInterfaceProjection(recompiled) == StubInterfaceProjection(orig_elab)` (`LMR_STUB_IFACE_V3`)**（豁免自身占位公理 `Lemmarium.Stub.tx<own_cid>.*`，绝不企图从剥离证明体的 Stub 重建证明体专用 `Classical.choice`！）；
  - **`0x03 PROOF_PATCH` 核验**：Checker 拉取原根交易的 `Stub.lean`（重算原 `StubInterfaceProjection`）并与补丁完整 Elaboration 产物比对，强制断言：
    1. `patch.exported_decls == orig.exported_decls`（逐项全等）；
    2. **`StubInterfaceProjection(patch) == StubInterfaceProjection(orig)`**（计算体、`abbrev` 可约性、构造子、实例优先级、白名单属性与非证明依赖 0 变更）；
    3. 独立审计补丁新证明体的 `transitive_axioms`（展开补丁自身使用的有效上游认证公理集）全部落于底座白名单内（允许新证明去除旧证明曾用的 `Classical.choice` 变为更强构造性证明！）；
    4. `patch.deps_lock` 不得直接或间接引用 `target_tx_cid` 或任何仍处于未自愈污染态的上游。
  - **补丁 Stub 命名与不可变根叶（解决 `L03 / N02`）**：`0x11[root].stub_cid_opt` 永久不可变（锚定原根 Stub，占位前缀 `Lemmarium.Stub.tx<root_cid>.*`）；新补丁 `0x03` 生成自身独立的 `0x11[patch_cid]` 与 `Stub.lean`（占位前缀 `Lemmarium.Stub.tx<patch_cid>.*`）。Archive 抽检与轻客户端通过 `0x11[root].active_patch_cid_opt -> Some(patch_cid)` 追踪至 `0x11[patch_cid]` 核验活跃 Stub 字节与等价 `exported_decls_hash`。

---

## 5. 双档具名存根导出器与内核健全性墙（`Lemmarium.Harness` · `export_profile` 0/1 · 65/65 红队冻结）

### 5.0 双档导出轮廓 `export_profile`（主网保底 + Devnet 实验两手准备）
为兼顾**主网绝对安全底线**与**链上共建自定义数学概念的长期表达力**，协议通过 `ProtocolParams.export_profile: u8`（受 Track 2 LIP Feature Gate 治理）在同一份 `lemmarium-harness` 内核底座上提供两档严格嵌套的导出轮廓：

| `export_profile` | 轮廓名 | 定位与默认链 | 公开导出约束（`0x01 PROOF_SUBMIT` / `0x03 PROOF_PATCH`） | `0x20`/`0x22` 题面与内部私有辅助 |
| :---: | :--- | :--- | :--- | :--- |
| **`0`** | **`PROP_ONLY`** | **Mainnet 保底基线**（若 Devnet 验证 `1` 无致命问题亦可在主网启用 `1`，否则主网零改动以 `0` 上线） | 仅允许导出 **`1 ..= 128` 条公开 `: Prop` `theorem` / `lemma`（`kind = 1`）**（所有定理类型不得引用本模块私有声明）；任何公开 `def` / `abbrev` / `structure` / `inductive` / `class` / `instance` / `opaque` / `notation` 一律 Priority 1 拒收 **`REJECT(4) NON_PROP_EXPORT_FORBIDDEN`**。`StubInterfaceProjection` 槽 1/2/5 恒为空，`0x03` 退化为极简 `[name, kind=1, pe_type_hash]` 全等核验。 | `role = 2` 题面照常允许 `@[expose] public def GoalStatement : Prop`；交易内部 `private def`/`structure`/`theorem`/`by ring`/`decide +kernel` **100% 不受限**（编译后全剥离、绝不进 Stub） |
| **`1`** | **`SLIM_ROUTE_C`** | **Devnet 实验特性 / Mainnet Track 2 LIP 升档目标** | 启用 Option A 瘦身版路线 C：允许跨交易公开导出 `theorem`/`lemma`、`def`、`abbrev`、`structure`、`inductive`、`class`、`instance`、`notation`；强制禁用 `public opaque`、`autoImplicit` 及公开非定理/定理签名内嵌 `by`/`decreasing_by`/`autoParam := by`，并启用完整 6 元 `LMR_STUB_IFACE_V3` 投影。 | 同上 |

- **严格子集向前兼容铁律**：`export_profile = 0 (PROP_ONLY)` 是 `export_profile = 1 (SLIM_ROUTE_C)` 的严格子集——任意在 `0` 下合法通过的交易，在日后经 LIP 升档至 `1` 时产出**逐字节完全相同的 `Stub.lean`、`exported_decls`、`pe_iface_hash` 与 `VerdictHash`**；且两档共享完全相同的 **Lean C++ `Kernel.isDefEq` 健全性墙**与**内核模块来源绑定公理审计**。

> **M0 + 双独立红队（Carbon 54 + Lead 11 = 65 套件）定型说明**：
> - M0 真机实测证伪纯 `ppExpr` 路线 A（`5/22 = 22.7%`）与纯源码切片路线 B（`19/22 = 86.4%`）；
> - 第二轮双独立对抗红队（Carbon 54 套 + Lead 25 项去重 11 套增量）证实完整路线 C 的 `InfoTree` 内嵌 `by` 手术与手工作用域栈风险过高；重构落地 Option A（`SLIM_ROUTE_C`）+ `Kernel.isDefEq` 内核墙 + 内核来源绑定 `auditTransitiveAxioms` 后，WSL2 复测 **`65/65` 红队套件 `0 CRITICAL / 0 HIGH / 0 MEDIUM` 全通**，且以 `export_profile = 0 (PROP_ONLY)` 作为主网零风险保底开关。

### 5.1 导出规则、Option A 策略红线与内核级健全性墙（54/54 红队冻结）
1. **单进程 `CommandElabM` 驱动、真实作用域读取与精准辅助常量过滤**：
   - 强制 `-DautoImplicit=false -DrelaxedAutoImplicit=false`；直接调用 Lean 原生 `Parser.parseHeader` + `Lean.Elab.headerToImports` 解析导入头（彻底封死跨行 `public import\n Mod` 丢导入 `F2`）；直接从 Lean 运行时 `Command.Scope` 读取真实 `currNamespace`、`isPublic`、`levelNames`、`openDecls`、`varDecls`（彻底封死 `section public_helpers` 子串误判 `B8b` 与 `namespace A.B; end B; end A` 栈下溢 `A-CRIT-02`）；
   - **`userDeclNames` 全覆盖、`_root_.` 剥离与隐式模块私有判定**：完整识别 `theorem`、顶层 `` `lemma ``、`def`、`abbrev`、`structure`、`inductive`、`classInductive`、`instance`、`axiom`、`opaque`，解析声明名时优先剥离前导 `_root_.`（封死 `A-CRIT-03`、`C-CRIT-01`、`C1b`）；并严格对齐 Lean 4.36.0 `module` 可见性——处于 `public section` 外且未标注 `public` 的声明属于**隐式模块私有**（`isEffectivelyPrivate`，内核以 `_private.*` 隔离），自动排除出 `exported_decls` 与 `Stub.lean`（但仍计入 `≤ 128` 顶层声明上限、接受全模块公理扫尾且禁止被公开非定理引用）；
   - **零豁免保留命名空间与全模块公理扫尾**：`isCompilerGeneratedAux` 与全模块 `collectAxioms` 扫尾**绝不对 `_LmrWrap.*` 或 `Lemmarium.Harness.*` 做任何豁免**，且内核层禁止任何用户常量声明或引用 `Lemmarium.Stub.*`（非匹配器）、`Lemmarium.Harness.*`、`_LmrWrap.*` 或 `__LMR_PROOF_ERASED__`。
2. **Option A 公开非定理零内嵌策略铁律与导入 DAG 闭包瘦身**：
   - 任何非 `private`、非 `example` 的非定理声明（`def`/`abbrev`/`instance`/`structure`/`inductive`/`class`/`notation`）体内以及 `theorem`/`lemma` 签名 `declSig` 内，**禁止出现任何策略语法节点**（`byTactic` / `binderTactic` / `decreasingBy` / `tacticSeq`），违者 Priority 1 即时拒收 `reject_kind = 4 (EMBEDDED_TACTIC_FORBIDDEN)`；`public opaque` 同样在 Priority 1 拒收 `reject_kind = 4 (PUBLIC_OPAQUE_FORBIDDEN)`。**`theorem`/`lemma` 证明体与全部 `private` 辅助声明仍 100% 无限制支持任意 Mathlib 策略（`ring` / `omega` / `nlinarith` / `decide +kernel` 等）！**
   - `Stub.lean` 头部通过检查 `env.header.moduleData` 传递导入 DAG，安全剥离纯策略 `Mathlib.Tactic.*` 模块的同时，自动保留或补齐所有被非证明公开常量引用的非策略定义模块（彻底封死删 `Ring` 顺带丢 `NPow.toPow` 的 `B7b` 崩溃）。
3. **纯命题 `theorem`/`lemma` 零 `ppExpr` 健全导出（封死 `A2b` / `A3a` / `A5b` / `B1`）**：
   - `section` 内匿名 `variable` 按源码顺序确定性命名为 `_lmr_v<k>`；使用 `Term.elabBinders` + `mkFreshLevelMVar` + `isDefEq` 对 `ci.type` 前导 binder 做**类型检查级精准匹配**（彻底封死多匿名类型类错绑 `A2b` 及 `Type*` 宇宙元变量不统一）；
   - 所有 `public theorem` 与 `public lemma` 统一转换输出为 `public theorem`，将原签名 binder 折叠进 **`∀ <binders>, <Type>`**（彻底消除定理同名参数遮蔽外层 `include` 变量 `A3a`），对吸收的 `section` 变量包裹 `(fun _ ... _ => ...) v₁ ... vₖ`，对仅在证明体出现的 `universe` 级参数包裹 `(fun (_ : Type v) => ...) PUnit.{v + 1}` 并在调用端显式传入 `.{u₁, ...}`（彻底封死 `A5b` 漂移与 `A5c` 宇宙元变量崩溃）：
     ```lean
     public axiom _root_.Lemmarium.Stub.tx<tx_cid_hex_64>.<escaped_decl>{uText} : <axTypeStr>
     include v₁ ... vₖ in
     @[simp] public theorem <decl>{uText} : ∀ <binders>, <Type> := @_root_.Lemmarium.Stub.tx<tx_cid_hex_64>.<escaped_decl>{callUnivText} v₁ ... vₖ
     ```
   - **非证明公开声明与可见性红线**：`namespace`/`section`/`variable`/`universe`/`open`/`notation`/`attribute`/`def`/`abbrev`/`structure`/`inductive`/`class`/`instance` 源码原样保留（`private` 与 `example` 剔除）；带 `deriving DecidableEq` 的公开结构须置于 `@[expose] public section` 内；任何公开非定理声明引用 `private` 常量直接归 Priority 1 `PRIVATE_REF_VIOLATION (4)`（严格优先于 Priority 3 `TYPE_ERROR (2)`）。
4. **内核级健全性墙（`verifyStubKernelSoundness` · 彻底封死一切 `False` 公理漏洞）与双预算共享自编回验**：
   - 导出器仅被视为**不可信提案器（Proposer）**：签发 `PASS` 前，Harness 先在内存干净基态 `stateBase` 上完整解析并 Elaborate `Stub.lean` 得到 `envStub`，并执行四重**内核硬门禁**：
     1. 零语法/Elaboration 错误；
     2. `envStub.constants.map₂` 中**每一条** `.axiomInfo` 必须属于已登记的 `Lemmarium.Stub.tx<own_cid>.*`；
     3. 对每一条 `(axName, origThmName)`，将 `envStub` 中纯 `isMatcherCore` `.defnInfo` 经 `addDeclCore` 内核校验并入 `envCheck`，调用 Lean C++ 内核 **`Lean.Kernel.isDefEq envCheck {} axTy origTy == .ok true`** 且 `levelParams` 数量严格相等（数学上保证绝不可能发射任何原文件未证明的公理！）；
     4. `Stub` 与原件的 `exported_decls` 与 **`LMR_STUB_IFACE_V3`** 逐字节一致。
   - 同时保留独立外部最小导入自编回验与双预算共享防 DoS：`len(stub_raw) ≤ 65_536 B`，`orig_hb_raw + stub_recompile_hb_raw ≤ budget_raw`（超限收费 `REJECT(1)`），共享同一 `cgroup v2`（`6 GiB / Swap=0 / OOMPolicy=kill`）与动态墙钟硬熔断（超限收费 `REJECT(6)`）。
5. **传递公理完整收集与全模块防逃逸扫尾（防洗白 · 闭合 `H1` 与 M0 P0 审计）**：
   - 使用内核 `collectAxioms` 扫描全部导出常量（包含类型、计算体与证明体）生成 `transitive_axioms`，**并对 `env.constants.map₂` 内其余全部非内部常量执行全模块非白名单公理兜底扫描**（彻底封死任何利用命名或未使用私有声明藏匿 `sorryAx` / `Lean.ofReduceBool` / 自定义 `axiom` 的绕过路径！）；
   - 凡遇到上游 `Lemmarium.Stub.tx<upstream_cid>.*` 公理，**严禁仅凭字符串前缀放行（封死 Round-2 `R2-C02` 上游 Stub 公理仿冒！）**——在 `0x01` / `0x03` / `0x22` 全路径上，审计器必须先在内核 `Environment` 校验 **`!env.constants.map₂.contains axName`**（绝非当前模块私自声明）且 **`modToCid[env.getModuleIdxFor? axName] == upstream_cid`**（fail-closed 内核模块来源绑定，确保该公理确实来自已认证的 `upstream_cid` 对应 Stub `.olean`！），核验通过后方查表替换为对应环境视图下上游版本（新提交取目标环境 `active_version(upstream_cid)`；**历史复核/挑战严格使用原交易认证时的历史环境与历史有效版本**）对应的已认证 `TxExecutionRecord.outcome.transitive_axioms` 并集；
   - 最终 `transitive_axioms` 按 UTF-8 升序去重，白名单仅允许 `{"propext", "Quot.sound", "Classical.choice"}`；任何白名单外公理或未授权 `Lemmarium.Stub.*` 立即判 `AXIOM_VIOLATION (3)`！
   - **跨底座原位补丁约束（`H1`）**：`0x03 PROOF_PATCH` 仅允许在与原消费者具备明确兼容承诺、且通过接口投影与兼容性校验的环境生效；不兼容跨代替换必须走新命名空间普通 `0x01 PROOF_SUBMIT`（新 CID）。

---

## 6. 题面匹配器（`GOAL_*`）与 `PROOF_PATCH` 治愈语义（解决 `H11 / C01 / C11 / L02`）

### 6.1 四类编译动作的 `goal_close` / `goal_match` / `matched_decl` 双向硬约束
| 动作 Tag | `TxHeader.goal_close` | 匹配执行规则 | `CommitteeOutcome.goal_match` | `CommitteeOutcome.matched_decl` |
| :--- | :---: | :--- | :---: | :---: |
| **`0x01`（普通证明）** | `None` | 仅做通用编译、公理审计与 Stub 导出 | `0 (NONE)` | `None` |
| **`0x01`（直接闭合目标）** | `Some([goal_id, reopen_epoch, target_decl, salt])` | 在 `goal.foundation` 或 `compatible_from` 兼容活跃底座下，于隔离包装模块 `Lemmarium.GoalCheck` 中加载 `goal.statement` 导出的 **`def GoalStatement : Prop`**（不占全局 `0x13` 名锁），复用与 §5.1 相同的上游 `Lemmarium.Stub.tx<up_cid>.*` 传递公理展开审计，校验用户导出声明 `target_decl` 的类型在**无额外前提、相同 Universe 参数**下经内核 `isDefEq` 精确匹配 `GoalStatement`（返 `1 = PROVED`）或 `Not GoalStatement`（返 `2 = REFUTED`），且无任何非白名单公理；不匹配则整笔驳回 `reject_kind = 5` | `1 (PROVED)` 或 `2 (REFUTED)` | `Some(target_decl)`（须存在于 `exported_decls`） |
| **`0x20 GOAL_CREATE`** | 无此字段 | 编译 `role = 2` 题面文件，校验存在唯一公开命题定义 **`def GoalStatement : Prop := ...`**（须为 `def` 而非不透明 `theorem`；沙盒名 `GoalStatement` **不进入 `exported_decls`（恒为 `[]`）亦不写全局 `0x12/0x13` 锁**，`used_dep_cids` 收集题面实际引用的上游根 CID；解决 `C17 / L05`） | `0 (NONE)` | `None` |
| **`0x22 GOAL_DECOMPOSE`** | 无此字段 | 在独立隔离模块依次编译 `m ∈ [2, 32]` 个子题面与父题面（**M0 命名空间包裹铁律**：因 Lean 4 模块名不自动形成命名空间，Checker 须将每份 `role = 2` 子题面之 `import` 头部前置，并把其主体包裹于独立命名空间 `namespace _LmrWrap.Subgoal_i ... end` [校验作用域括号配平防提前逃逸] 后公开 `public abbrev Subgoal_i : Prop := _LmrWrap.Subgoal_i.GoalStatement`，父题面同理导出 `ParentGoal`，彻底消除多子题根级 `GoalStatement` 符号冲突！）与桥接文件 `role = 3`（导出 `theorem Bridge : Subgoal_0 → ... → Subgoal_{m-1} → ParentGoal`，并复用 §5.1 统一上游 `Lemmarium.Stub.tx<up_cid>.*` 传递公理展开审计）；**所有沙盒名均不进入 `exported_decls`（恒为 `[]`）亦不写全局 `0x12/0x13` 锁，`used_dep_cids` 收集全部子题面与桥接文件直接引用上游根 CID 之升序去重并集**（不含父题面自身间接依赖，除非被子题面或桥接直接引用）；**多文件失败分类严格遵循 §3.2 全局优先级（解决 `B02`）**：无论错误出现在第几个子题面或桥接文件，先全量完成 Priority 1 语法/规范化解析（`reject_kind = 4`），再按 Priority 2 心跳超限（`1`）→ Priority 3 类型错（`2`）→ Priority 4 非法公理（`3`）→ Priority 5 题面非 `: Prop` 或桥接签名不匹配 `Subgoal_0 → ... → Subgoal_{m-1} → ParentGoal`（`5`）依次归类（解决 `C17 / L05 / B02`） | `0 (NONE)` | `None` |
| **`0x03 PROOF_PATCH`** | 无此字段 | 仅针对 `0x01 PROOF_SUBMIT` 原根交易（`C11` 方案 A）：校验 `exported_decls` 与 §4.2 **`StubInterfaceProjection`** 与原根交易 `Stub.lean` 100% 全等，独立审计新证明体 `transitive_axioms` 均在底座白名单内，且不依赖自身或未自愈污染闭包（继承原 `0x12/0x13` 锁，不受 `U_<hex16>.*` `sender` 前缀限制） | `0 (NONE)` | `None` |

### 6.2 `PROOF_PATCH` 资格、版本指针与有效依赖图多源污染解除规则（与 `SPEC-01 §6.1 / §6.4` 100% 统一，解决 `H11 / C01 / C03 / C11` 方案 A）
1. **发布者资格与目标前置（`C11` 方案 A）**：**全球任何钱包**均可提交 `0x03 PROOF_PATCH`（不限原作者，激励社区自主急救）；允许目标 `target_tx_cid` **严格限定为**当前处于 **`REVOKED_UNSOUND (3)` 或 `TAINTED (2)`** 态的原根 **`0x01 PROOF_SUBMIT`** 交易（若先前补丁日后再次被撤销，链式二次补丁仍以同一原根 `root_tx_cid` 为 `target_tx_cid`）。**明确禁止修补 `0x20 GOAL_CREATE` 题面与 `0x22 GOAL_DECOMPOSE` 桥接**（`0x22` 桥接因内核漏洞被撤销时路线直接置 `DEAD`，其已证子目标仍保持 `PROVED` 并由跨路线纯同比归一化补偿 [`100%` 上限] 自动保护！）。
2. **原始依赖与有效依赖图分离 + 全图固定点污染重算（彻底解决 `C03`）**：
   - 每个已确认交易在状态树 **`0x11 || tx_cid`** 唯一 12 元组内维护不可变的原始依赖 `used_dep_cids_sorted`、动态原因集 **`taint_reasons_sorted`**、活跃补丁指针 **`active_patch_cid_opt`** 与原件自身吊销标志 **`orig_revoked: bool`**（`0x14 || tx_cid` 严格专用于 DA 首次达标高度，全协议无 `0x16` 键）；
   - 定义有效版本 **`active_version(X) = P`（若 `0x11[X].active_patch_cid_opt == Some(P)`）否则 `X`**，以及**有效出边依赖 `effective_deps(X) = 0x11[active_version(X)].used_dep_cids_sorted`**（所有 `deps_lock` 锁定的上游根 CID 均经 `active_version` 解析！）；
   - 无论发生 `0x03 PROOF_PATCH` 生效，还是原根/历史补丁被撤销（注：撤销旧补丁 `P_old` 时仅当 `0x11[root].active_patch_cid_opt == Some(P_old)` 才将指针置 `None`，绝不抹掉已替换的更新补丁 `P_new`！），均对受影响反向闭包执行唯一确定性固定点重算：
     - `self_bad(X) = {X}` 若 `(0x11[X].orig_revoked && 0x11[X].active_patch_cid_opt == None)` 否则 `∅`；
     - **`taint_reasons_sorted(X) = sorted_dedup(self_bad(X) ∪ ⋃_{U ∈ effective_deps(X)} taint_reasons_sorted(U))`**；
     - `status(X)`：`self_bad(X) != ∅ → 3 (REVOKED_UNSOUND)` > `taint_reasons_sorted(X) != [] → 2 (TAINTED)` > `active_patch_cid_opt != None → 4 (HEALED)` > `1 (CONFIRMED)`！
     - 由此：受坏根 `R` 污染的下游 `D` 获得干净依赖补丁 `P` 后，`effective_deps(D) = P.used_dep_cids_sorted` 不再含 `R`，`D.taint_reasons_sorted` 精确清空为 `[]` 且 `D.status = 4 (HEALED)`，同块第二笔补丁确定性剔除；日后若 `P` 被撤销则 `D` 指针回 `None`、`effective_deps(D)` 回退至 `D` 原依赖（`R` 仍坏则 `D` 精确回 `TAINTED [R]`，`R` 已愈则回 `CONFIRMED []`）！
3. **重复补丁排序（`C11`）**：同块内针对同一 `target_tx_cid` 的多份合法补丁，按 `executed_tx_refs` 块内执行序**首笔生效**并清除目标的污染/撤销态；同块第二笔在阶段 4 实时前置检查中因目标已非 `REVOKED_UNSOUND / TAINTED` 而由提议人构块时剔除（严禁擅自改成收费 `REJECT`，硬塞入块则整块非法拒收）。
4. **跨底座移植（Porting）与全局名锁边界**：因 `0x12 / 0x13` 永久锁定原全限定模块/声明名且不随撤销释放，新底座下源码一字不改的移植须采用**新模块命名空间**（确保模块名与每个公开声明全限定名均不同于已锁定的 `0x12 / 0x13` 键，如包进 `namespace Port.v4_42 ... end Port.v4_42`，并在 `tags` 中标 `"port:<orig_short_cid>"`）以普通 `0x01 PROOF_SUBMIT` 提交。

---

## 7. `lemmarium shake` 裁剪契约、双样本准入基准与跨代 `loader_mode`

### 7.1 `lemmarium shake` 最小导入裁剪规范（Phase 0 实验 4 实证）
- **输入**：带 `import Mathlib`（或宽泛导入）且在本地已编译通过的 `.lean` 源文件；
- **核心算法（`Lemmarium.Shake` v3）**：
  1. 在 `withoutExporting` 上下文中遍历本文件全部声明的类型、计算体及**证明体（必须显式传 `cinfo.value? (allowOpaque := true)`）**，提取全部直接/间接引用常量所属的精确定义模块；
  2. 扫描 `Lean.Meta.simpExtension`（`global` 与 `scoped` 条目）、`norm_num` / `positivity` / `gcongr` 扩展注册表与策略伴随表，补齐被策略隐式命中的过路模块；
  3. 在 Mathlib 导入 DAG 上做最小反链归约（剔除已被其他保留模块传递导入的冗余模块），按字典序输出最小 `import` 清单并自动生成 `deps_lock`；
- **实测验收基线**：10 类典型 AI 证明 **10/10 (100%)** 干净重编通过、均值 `264.7 ms`、平均闭包由 `2,186.7 MB` 降至 `294.2 MB`（`-86.5%` vs Stripped / `-95.7%` vs Full）。

### 7.2 节点入网双样本单核准入自检（纯本地 `lemmarium-node` 启动门槛，移出链上 `0x11`）
为避免诚实老旧主机（“小霸王”）误并网后屡遭 `KILLED_EARLY` 赚 `0 QED` 并拖慢首轮速度，同时杜绝把可自报伪造的毫秒数写进链上共识，双样本单核测速统一作为 **`lemmarium-node` 本地启动与发单入册前自检**（与 WSL2 `networkingMode=mirrored`、`≥ 12 GiB RAM` 自检并列，**不再进入链上 `0x11 NODE_BOND` 或 `mathlib-manifest.json`**；对改客户端强行绕过本地自检的慢机，由 `25 → 100 QED` 底仓成本、`KILLED_EARLY` 零收益与 30 块租约过期从经济学上自然淘汰）。官方 `lemmarium-node` 内置两项固定基准并于 §2.2 沙盒内绑定单核冷启动执行：
1. **`S7_HeavyRingPoly`**（重策略代表：5 元 4 次多项式 `by ring`，`54,500 maxHB`）；
2. **`S9_DecideKernel_2500`**（内核归约代表：素数计数 2500 `decide +kernel`，`3,179 maxHB`）；
- **本地准入红线**：两项验证结果正确且单核总墙钟耗时 **`≤ 8.0 s`**（参考机 i5-13400 实测合计 `3.92 s`，`8.0 / 3.92 ≈ 2.04×`；跨 8 台真实服务器微基准已验证可稳过 AMD EPYC Milan [`~6.6 s`]，Ice Lake Xeon 6330 与 AWS `8259CL`/`8175M` [`~8.1–8.2 s`] 位于红线边缘，老旧 `E5-2697A v4` [`~12.3 s`] 与争抢 `Gold 6148` [`~11.4 s`] 被拦截；后续待 validator 实现后采集社区真实 Lean 遥测再校准）；未达标主机由官方客户端拦截阻止发送 `0x11 NODE_BOND` 并提示硬件不足。

### 7.3 多底座 `loader_mode` 分派规范（Phase 0 实验 6 实证）
因不同 Lean 4 版本的零 `.olean.private` 加载接口存在不兼容演进，`lemmarium-node` 必须按 `mathlib-manifest.json` 中对应 `target_triple` 的 **`loader_mode`** 字段分派加载方式：
- **`"lean_path"`**（如 `mathlib-v4.30.0`）：通过环境变量 `LEAN_PATH` 指向只读 Stripped 闭包目录启动 `lean`；
- **`"setup_json_v436"`**（如 `mathlib-v4.36.0`）：生成隔离 `--setup=<json>` 文件，在 `importArts` 中仅填入 `.olean`、`.olean.server`、`.ir` 与 `.ir.sig` 路径并显式省略 `.olean.private`；
- 收到未知 `loader_mode` 时节点必须拒绝激活对应新底座并告警提示升级 `lemmarium-node`。
