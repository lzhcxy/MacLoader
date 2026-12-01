# MacLoader 源码分析报告（PROJECT_ANALYSIS）

- 分析对象：`/Users/sys0ne/Desktop/red_tools/AV/Macloader`
- 版本：v1.4.1（`Cargo.toml` / `tauri.conf.json` / `README` 三处一致）
- 分析日期：2026-11-16
- 分析方式：全量静态阅读（Rust 11,269 行 + 前端 2,724 行 + loader.cpp 1,936 行 + 脚本 6 个），
  并实测基线编译与单元测试
- **当前状态（2026-11-17）**：按需求已移除变体矩阵 / Webshell / 产物自审 / 环境检测 / 完整性五个模块与其 UI，
  详见 `DEVELOPMENT_REPORT.md` §11；本报告的模块清点与缺陷清单保留为**历史快照**。
- 基线状态（原始 v1.4.1）：`cargo test --release` **158 passed / 0 failed / 4 ignored**；
  `cargo test --release -- --ignored --test-threads=1` **4 passed**（3.27s）；
  `cargo tauri build` 通过，二进制 8.6MB

---

## 1. 结论摘要

**这个项目不是半成品。** 它已经完成了大多数红队工具最容易忽略的三件事：

1. **职责已拆分**：`builder/` 下 21 个子模块，各自单一职责，`main.rs` 只剩 PATH 补全 + CLI 解析 + Tauri 命令注册。
2. **有不依赖外部 crate 的核心算法**：SHA-256、ChaCha20、xorshift64*、PE 解析、UUID/Base32 编码全部手写，零第三方依赖，
   交叉编译和离线分发都不受生态影响。
3. **有可复现性设计**：`MACLOADER_SEED` + thread-local PRNG + `fork_for(label)`，变体矩阵并行构建仍可逐字节对比。

因此二次开发的技术路线应该是 **扩展而不是重写**。真正的瓶颈不在算法，而在三处结构性耦合：

| 瓶颈 | 具体表现 | 影响的新功能 |
|---|---|---|
| `GenOpts` 是全能结构体（38 字段） | 同时充当 CLI 解析结果、GUI 参数、方案存储、实验记录、矩阵输入 | 任何新功能都要改 6 处：结构体 + serde default + `Default::default()` + `validate()` + CLI 解析 + 前端表单 |
| 错误一律 `Result<_, String>` | 无法编程式区分「缺依赖 / 参数非法 / 编译失败 / 签名失败」 | 前端只能靠字符串包含判断，无法做结构化提示；新增模块无法复用统一的错误通道 |
| 日志是 `String` 累加 | `GenResult.log` 单字符串，前端整块渲染 | 无级别、无阶段、无耗时、无落盘、无结构化输出，运行状态监控只能重写 |

这三处正好是用户计划新增的「模块化架构 / 统一日志 / 统一异常 / 配置管理 / 运行监控」要解决的问题 —— 也就是
**必须先把数据平面（config + error + trace）立起来，再挂新模块**，否则每加一个功能成本都在上涨。

---

## 2. 技术栈与依赖

| 层 | 技术 | 版本/位置 |
|---|---|---|
| 外壳 | Tauri 2（WKWebView） | `tauri 2.12.1`、`tauri-plugin-dialog 2.8.1` |
| 后端 | Rust 2021 | 1,239 行 `main.rs` + 10,030 行 `builder/` |
| 前端 | 原生 JS + 手写 CSS，无框架无构建 | `dist/` 966 + 720 + 783 + 255 行 |
| 载荷编译 | mingw-w64 g++ / windres / strip | 子进程调用，`builder/tools.rs::compiler` |
| 签名 | osslsigncode + openssl | `builder/sign.rs` |
| 产物运行时 | C++ 无 CRT 依赖加载器 | `assets/loader.cpp` 1,936 行 |
| 前端嵌入 | `tauri-codegen` 递归嵌入 `dist/` | 改前端必须重新 `cargo tauri build` |

**第三方依赖只有 4 个**（tauri ×2、serde、serde_json）。crypto、PE、编码、随机数全部自实现 —— 这是刻意选择，
好处是离线可编译、无供应链面；代价是没有审计过的加密实现（见 §6.4）。

`tauri.conf.json` 现状：`csp: null`、`withGlobalTauri: true`、capabilities 只开 `core:default` + dialog + 窗口拖拽。
即前端可以 `eval`，但只能调用 `invoke_handler` 注册过的 24 个命令，没有 fs/shell 插件权限 —— 攻击面小，
但新增「配置导入导出」「插件目录扫描」这类功能时需要重新审视 CSP 与 capability（见架构文档 §5）。

---

## 3. 目录结构与职责

```
Macloader/
├── MacLoader-build/            ← 唯一源码树
│   ├── src-tauri/
│   │   ├── src/main.rs         ← PATH 补全 / CLI(68 参数) / 24 个 Tauri 命令
│   │   ├── src/builder/        ← 21 个模块，10,030 行
│   │   ├── src/e2e.rs          ← 端到端测试（默认 #[ignore]，需 mingw）
│   │   ├── assets/loader.cpp   ← 产物加载器（C++，编译期 include_str! 进二进制）
│   │   └── icons/library/*.ico ← 7 个内置图标（编译期 include_bytes!）
│   ├── dist/                   ← 前端静态页（被 codegen 嵌入）
│   ├── tools/                  ← verify.sh / ci_local.sh / build_windows.sh / sync_preview.sh / ws_docker_test.sh / extract.py
│   └── dist-windows/           ← 交叉编译产物 WinLoader.exe
├── ui-preview/                 ← 浏览器预览（mock.js 顶掉 __TAURI__），不参与构建
├── docs/                       ← CLI.md / 开发.md / 风格模板.md / assets
├── _backup/                    ← 原始 .app 备份（gitignore）
└── _ui-review/                 ← 改前改后截图
```

### 3.1 `builder/` 模块矩阵（行数 / 职责 / 外部依赖）

| 模块 | 行 | 职责 | 调外部进程 |
|---|---:|---|---|
| `webshell.rs` | 1791 | PHP/ASP/ASPX/JSP 生成 + AES 通道 + 自审 + 连通性测试 | php |
| `main.rs` | 1239 | CLI/GUI 入口、命令注册、依赖安装 | brew / open / cmd / sh |
| `wrap.rs` | 1147 | 已有脚本混淆（去注释/编码链/拆串/垃圾码） | php（语法自检） |
| `generate.rs` | 713 | PE 主流程编排 | g++ / strip |
| `encode.rs` | 817 | 6 种编码形态的 C 源码生成 + ChaCha20 | — |
| `inspect.rs` | 769 | 静态自审（熵/RWX/导入/PDB/YARA/基线 diff） | osslsigncode / yara |
| `pe.rs` | 539 | PE 解析、时间戳改写、文件时间、熵 | — |
| `emit.rs` | 443 | DLL / HTA 输出形态 | g++ / strip |
| `mod.rs` | 440 | `GenOpts` 定义、枚举值、`validate` | — |
| `variants.rs` | 431 | 16 变体矩阵 + WS 矩阵，2-4 线程并行 | 间接 |
| `platform.rs` | 378 | macOS/Windows 差异抽象 | sips / magick |
| `resource.rs` | 317 | 图标库 / VERSIONINFO / manifest / 诱饵 PDF | windres |
| `verify.rs` | 306 | wine/native/command 三档动态验证 + marker 协议 | wine / sh |
| `payload.rs` | 287 | 二进制/文本/C 转义/hex 载荷解析 | — |
| `sign.rs` | 274 | 自签证书缓存 + osslsigncode 签名/回读 | openssl / osslsigncode |
| `experiments.rs` | 262 | JSONL 实验库 + 分组统计 + 归因 | — |
| `convert.rs` | 170 | msfvenom / donut / base64 载荷转换 | msfvenom / donut |
| `profile.rs` | 203 | 方案持久化（`~/.macloader/profiles/*.json`） | — |
| `tools.rs` | 145 | PATH+Homebrew 目录探测 | which 语义 |
| `hash.rs` | 155 | 无依赖 SHA-256 | — |
| `rng.rs` | 192 | thread-local xorshift64* + 种子派生 | — |

---

## 4. 启动流程与主链路

### 4.1 进程启动

```
main()
 ├─ platform::bootstrap_path()        // macOS 注入 /opt/homebrew/bin 等
 ├─ argv 含 --cli/--help/--version ? → run_cli(argv) → exit(code)
 └─ tauri::Builder
     ├─ plugin(tauri_plugin_dialog)
     ├─ invoke_handler![24 个命令]
     └─ run(generate_context!())      // dist/ 已编译期嵌入
```

判定入口是**参数嗅探**而不是子命令：`--cli` 只是显式标记，`--help`/`--version` 也会进 CLI 分支（`main.rs:1129`）。
后果：GUI 进程无法接收 `--inspect` 之类参数，CLI 与 GUI 是同一二进制但完全不同的两条路径，
CLI 侧没有复用 GUI 的命令层，而是各自拼 `GenOpts`（`run_cli` 与前端表单两套映射，见 §6.2）。

### 4.2 PE 主生成链路（`generate.rs::generate`，10 步）

```
0  emit::emit()        dll/hta 直接分流，不走 PE 主链
1  load_payload()      msf:/donut: 转换 或 payload::parse_payload()
2  编码规划            encoding=auto 时从 [chunk, chunk_r] 抽；决定 key / cipher / uuid
3  tools::compiler()   缺 mingw 直接失败
4  输出路径规范化      out_name 强制 .exe + validate_output_file_name() 防路径穿越
5  写临时工程          loader.cpp + embed_payload.cpp + obf_random.cpp + app.rc(windres→.o)
6  组装 g++ 参数        -O2 -w -s -static … + 每个 harden/inject/mode/protect 对应一个 -D 宏
7  Command::output()   编译
7b tools::strip()      --strip-all
8  patch_timestamp()   custom/random（固定种子时用 1_760_000_000 基准，避免时钟漂移）
8b clear_checksum()    必须在签名之前
9  sign::ensure_cert + sign_exe_ex（外部 pfx 优先，TSA 支持 | 分隔多地址重试）
10 set_file_time()     签名之后改 mtime/atime，否则签名失效
→ GenResult{ok, log, output, sha256, payload_sha256, …} + experiments::append()
```

**顺序约束是这个项目最值钱的隐性知识**，代码里用注释固定下来了：时间戳在签名前、CheckSum 归零在签名前、
文件时间在签名后。二次开发新增任何「改写 PE 字节」的功能，都必须插进这条序列的正确位置，
否则签名/可复现性一起崩。

### 4.3 产物运行时链路（`loader.cpp::loader_main`）

```
1~2  PEB 遍历 + DJB2 哈希解析 API（不落 IAT 明文）
3    RW 分配：stomp 优先踩白 DLL 可执行节 → 否则 x64 直系统调用 NtAllocateVirtualMemory → 否则 VirtualAlloc
4    原地解密：uuid / b64 / b32 / chunk(变密钥,可倒序) / raw / remote / 文件
5    XOR 层（key!=0）+ ChaCha20 层（ENC_CHACHA）
6    VirtualProtect：默认 RX；rwx 直接 RWX；auto 注册 VEH 写违规升级
7    verify_only() / anti_analysis() → 抖动 Sleep(300..1000)
8    INJECT_REMOTE/APC/EARLYBIRD 优先注入，失败回退本地
9    exec_payload(mode)：direct / fiber / callback / auto
```

anti_analysis 现状（`loader.cpp:1009`）：`BeingDebugged`、`IsDebuggerPresent`、RAM<2GB、CPU≤1 核、
CPUID hypervisor 位、26 个进程名黑名单、14 个窗口标题黑名单、空闲>10min 且开机>10min。
**检测项齐全但只有两种动作**：`strict=0` 记录并继续，`strict=1` 退出。没有分级、没有按项加权、
没有「检测 → 上报 → 决定」的决策层 —— 这正是用户新增需求 1（环境检测模块）的落点，
但必须注意：**产物侧（Windows）与宿主侧（macOS 构建机）是两个完全不同的检测平面**，不能混成一个模块（见 §6.6）。

---

## 5. 状态与数据流

```
                 ┌─────────────── GUI 表单 ───────────────┐
                 │ invoke(command, GenOpts)                │
                 ▼                                         │
  main.rs 命令层 ── spawn_blocking ──► builder::* ──────────┤
                 │        │                              │
                 │        ├─ 临时目录 (temp/macloader_*) │
                 │        ├─ 证书缓存 (~/.macloader/)     │
                 │        ├─ 方案 (~/.macloader/profiles) │
                 │        └─ 实验库 (~/.macloader/experiments.jsonl)
                 │        ▼
                 │   GenResult{log:String} / MatrixEvt 事件 / InspectReport
                 └─────────────── 前端渲染 ───────────────┘
```

**没有数据库、没有服务、没有网络**（除 TSA 时间戳与 remote URL 载荷下载）。全部状态落在三个位置：

1. 进程内：`GenOpts`、`rng::STATE`（thread-local）、`CALL_SEQ`（atomic）
2. `~/.macloader/`：证书、方案、实验 JSONL（可用 `MACLOADER_CONFIG_DIR` 重定向 —— 这点对测试很关键）
3. 输出目录：exe/dll/hta/payload/混淆脚本

---

## 6. 发现的问题（按严重度）

### 6.1 严重：同进程内「同种子同配置」不可复现

`rng::STATE` 是 thread-local 且 `generate()` **不重置**（这是为了让矩阵的 `fork_for` 生效，见 `e2e.rs` 注释）。
但 `spawn_blocking` 复用线程池：GUI 里连续点两次「生成」（`MACLOADER_SEED=1` 固定），第二次会接着第一次的随机流走，
产物 hash 不同。CLI 单次进程、矩阵（每个变体前 `fork_for`）都没问题，**只有 GUI 连续构建 / `--batch` 连续 item 受影响**
（`run_cli` 的 batch 循环直接调 `generate()`，没有 `fork_for`）。

影响：用户「同种子对比两次改动」的实验方法在 GUI 下失效，归因结论会飘。
修法（低侵入）：`generate()` 入口按 `（out_name + 输入摘要）` 派生并 `fork_for`，或显式提供
`GenOpts.seed` 字段；同时给 batch 每个 item 加 `fork_for(format!("{name}:{i}"))`。

### 6.2 严重：CLI 与 GUI 两套参数映射，已出现漂移

`run_cli` 手工拼 `GenOpts`（`main.rs:940-1010`），前端 `app.js` 手工拼另一套同名 JSON。两处都在
`validate()` 之外各自处理默认值与语义，已经能观察到不一致：

- CLI 未指定 `--cert-subj` 时用 `resource::preset_subject(icon)` 推导（`main.rs:996`），前端则留空、由 Rust 在生成时推导；
- CLI 的 `--ws-*` 分支硬编码 `rename_vars: true, junk: true, split_strings: true`（`main.rs:836-845`），GUI 侧可关；
- `--encrypt` 与 `--encoding` 是同一字段的两个 flag（`main.rs:948`），但 `KNOWN_FLAGS` 里都登记，语义靠 `or_else` 隐式决定。

影响：任何新增字段都要在 3 处（CLI / 前端 / GenOpts）同步，漏一处就是「界面上有、命令行没有」。
这是「统一配置管理」需求必须解决的问题，方案见架构文档 §3。

### 6.3 严重：错误通道无法编程化消费

全项目 `Result<_, String>`（约 60 处签名）。前端拿到的是中文句子，只能靠 `includes("mingw")` 这类匹配
决定是否弹依赖引导页。`emit.rs`/`generate.rs` 各自写了一份 `fail(...)` 构造函数（重复代码），
`GenResult.log` 里错误与正常输出混在一个字符串里，`experiments::Record.note` 只能存最后一行。

影响：新增「环境检测失败」「配置校验失败」「完整性校验失败」后，无法区分处理；运行监控拿不到错误分类统计。

### 6.4 中：自实现密码学与编码的边界

`hash.rs` 手写 SHA-256、`encode.rs` 手写 ChaCha20（`chacha20_block/chacha20_xor`）、`rng.rs` 手写 xorshift64*。
自实现的正确性靠单元测试兜（有 round-trip 测试），但：

- ChaCha20 的 counter 从 0 起、nonce 12 字节随机 —— 每次构建随机，OK；但**没有关联数据/MAC**，载荷可被原地篡改；
- `rand_byte()` 刻意避开 0（`rng.rs:126`），XOR key=0 表示「无加密层」，这个约定在 `generate.rs:82`、`emit.rs:59`
  两处各写了一遍，未来加第三种输出形态时容易漏；
- `hash.rs` 逐字节实现，处理大文件（>100MB 的 DLL/HTA 输入）时是纯软件 SHA-256，会比硬件加速慢一个数量级。

不建议替换（会破坏零依赖与可复现性），但应在文档里明确「这些实现只用于完整性与混淆，不是安全边界」。

### 6.5 中：资源与临时目录清理不完整

`generate.rs` 13 条失败路径里 9 条调了 `fs::remove_dir_all(&tmp)`，但 `emit.rs`（DLL/HTA）与 `convert.rs`
各有自己的临时目录，失败时部分路径不清理；`panic = "abort"`（`Cargo.toml`）意味着任何 panic 都会跳过清理。
长期使用会在 `$TMPDIR` 留下 `macloader_*` 目录与明文中间源码（`embed_payload.cpp` 含编码后载荷）。

修法：统一的 `TempWorkspace` RAII 结构（`Drop` 里清理，`MACLOADER_KEEP=1` 时保留），替换现有 6 处手写建目录。

### 6.6 中：宿主侧完全没有环境自检

现有自审（`inspect.rs`）只针对**产物 PE**；`check_env()`（`main.rs:43`）只报 6 个工具的路径字符串。
构建机本身的环境（是否在 VM/CI 容器里、依赖版本是否满足、`~/.macloader` 权限、磁盘空间、临时目录是否 noexec、
目标文件是否存在且完整）没有任何检测，也没有结构化报告。这是用户需求 1 的真空区。

**关键区分**（原需求容易混淆）：
- **宿主检测**（macOS 构建机）：可自由实现，结果进报告，属于本项目自己的运行时可靠性；
- **产物检测**（Windows 样本侧）：已有 anti_analysis，改动要谨慎，因为它直接决定产物行为；
- 两者共享「规则表 + 判定 + 报告」的抽象，但**执行位置、可用 API、风险完全不同**，不能共用一个实现。

### 6.7 中：`reveal()` 硬编码 macOS

`main.rs:445` `Command::new("open")` 无平台分支。Windows 版 WinLoader 点「打开目录」会静默失败
（`spawn` 的错误被 `let _ =` 丢弃）。同类问题：`platform.rs` 已抽象了 PATH/图标转换/包管理器，
但 `reveal`、`install_deps` 的 brew 分支、`openssl_candidates` 的 Linux 分支仍散在各处。

### 6.8 低：自审打分口径不稳

`inspect.rs:467` `score = pass 数 × 10`，`max = findings 数 × 10`，百分比取整。问题：
- YARA 命中会**动态增加** findings 数量（有时加、有时不加），导致同一文件两次自审分母不同；
- 各维度等权，「RWX 节」与「目标架构」价值完全不同；
- `inspect_with` 对未知 machine 直接返回 `score:0` 的空报告（`inspect.rs:508`），会误导成「极差」。

### 6.9 低：实验库无上限、无并发保护

`experiments::append` 用 `static LOCK: Mutex<()>` 保护写（好），但文件只增不减，`read_all(limit)` 是**全量读入后截断**；
矩阵 16 变体 + 验证会产生 32+ 行/次，长期使用后 `--history` 会变慢。缺少轮转/归档/按 sha 去重。

### 6.10 低：版本号三处手工同步

`Cargo.toml`、`tauri.conf.json`、`README` badge 各写一次 `1.4.1`。`APP_VERSION` 取自 `CARGO_PKG_VERSION`，
但 `tauri.conf.json` 是独立 JSON，改版本漏一处不会报错（只会在关于页/包名上显示不一致）。

### 6.11 低：前端 CSP 关闭 + 全局 Tauri 对象

`csp: null` + `withGlobalTauri: true`。当前命令面很小，风险可控；一旦新增「读任意文件」「执行插件」
这类命令（配置导入、插件机制、脚本调试），前端任意 XSS（哪怕是 devtools 粘贴）就能直接调这些命令。
属于「新功能的前置约束」而非现有漏洞。

### 6.12 低：CI 的 fmt/clippy 是可见不拦路

`docs/开发.md` 自己写明 `hygiene` job `continue-on-error: true`。存量告警不清零，新代码就没有风格基线 ——
多人/多模块并行开发（正是本次二次开发的形态）会放大这个问题。

---

## 7. 模块级质量评估（含实测基线）

> 本节数据来自基线运行，作为后续回归对照。

| 维度 | 现状 | 评价 |
|---|---|---|
| 测试数量 | 167 处 `#[test]`/`#[ignore]` 标记 | 覆盖编码往返、PE 解析、方案读写、Webshell 语法、CLI 参数表 |
| 单元测试 | 见 §7.1 实测 | 逻辑层回归有网 |
| 端到端 | `e2e.rs` 6 组，默认 `#[ignore]`，需 mingw + `--test-threads=1` | 编译链、跨进程可复现都有覆盖 |
| 错误处理 | `Result<_, String>` 全项目 | 无法分类，见 §6.3 |
| 日志 | `String` 拼接 + `logf_`（产物侧，默认关闭） | 无级别/无落盘 |
| 并发 | `thread::scope` + atomic 取任务 + Mutex 收结果（`variants.rs:79`） | 写法正确，2-4 worker 上限合理 |
| 全局状态 | `CALL_SEQ` atomic、`STATE` thread-local、`MACLOADER_CONFIG_DIR` env | thread-local 已解决矩阵竞态；env 依赖使测试必须串行 |
| 依赖管理 | 4 个直接依赖，`Cargo.lock` 入库 | 极稳 |
| 文档 | README 详尽、`docs/开发.md` 有模块表与回退方式、`docs/CLI.md` 68 参数 | 高于同类项目平均 |
| 代码风格 | 注释解释「为什么」而非「做什么」，关键顺序约束有据可查 | 好；但未统一 rustfmt |

### 7.1 基线实测（原始版本，作为回归对照）

| 项 | 结果 |
|---|---|
| `cargo test --release --no-run` | 通过，增量 15.48s |
| `cargo test --release` | **208 passed / 0 failed / 4 ignored**（当前版本；原始版本为 158 passed） |
| `cargo test --release -- --ignored --test-threads=1` | 4 passed（含跨进程可复现） |
| `cargo tauri build --no-bundle` | 通过（26s 增量），二进制 8.6 MB |
| `--version` 启动 | < 10 ms |
| `--env-check` 峰值内存 | 25.9 MB（含 sysctl/ps 子进程） |

---

## 8. 哪些模块功能不足（相对它的定位）

| 模块 | 不足 | 可做的最小增强 |
|---|---|---|
| `inspect.rs` | 只读 PE 静态特征；无字符串提取、无导入序列表、无证书链细节、无「与上一次产物」的稳定 diff（只能与指定 baseline 比） | 加 `--against-last`（用实验库最近同 label 的 sha 做基线） |
| `verify.rs` | 三档后端但无「批量验证 + 汇总」，marker 依赖产物自身写文件；无 VM 编排（只给命令模板） | 加 `verify_batch` + 结构化结果回落实验库 |
| `experiments.rs` | 无轮转、无索引、`stats` 只支持 4 个 facet 硬编码（encoding/mode/protect/harden） | facet 表驱动 + 结果按 sha 去重 |
| `profile.rs` | 只存 `GenOpts`；无版本字段、无迁移、无导入导出、无 schema 校验；`safe_name` 会把中文名截断成拼音？不 —— 保留 CJK 但会丢空格与点 | 加 `schema_version` + 迁移函数 + 导入导出 |
| `convert.rs` | 依赖外部 msfvenom/donut，无版本探测、无超时 | 加超时与版本记录 |
| `platform.rs` | 抽象不完整（`reveal`/brew 分支在外） | 补齐 `open_path`、`install_package` 两个 trait 方法 |
| `wrap.rs` | 手写词法扫描（无 AST），注释/字符串边界靠启发式；对嵌套 heredoc、PHP 8 attribute 无处理 | 加「变换前后 php -l 必过」的门禁（已有 `syntax_check`，但只在 CLI 分支调用） |
| `webshell.rs` | 4 语言 × 4 形态 + AES 通道，功能完整；缺口在「生成后自动自审 + 连通性测试」没有串成一条命令 | 加 `--ws-all`（生成→自审→本地连通→出报告） |
| `variants.rs` | 16 个 C2 变体 + WS 变体硬编码在函数里；加维度必须改代码 | 变体描述改为数据驱动（TOML/常量表） |
| `main.rs` | CLI 与 GUI 双份映射；`run_cli` 单函数 520 行 | CLI 拆到 `cli.rs`，与 GUI 共用同一个「参数→GenOpts」入口 |

---

## 9. 技术债清单（按修复成本排序）

| # | 债务 | 成本 | 风险 |
|---|---|---|---|
| 1 | 版本号三处手工同步 | 10 分钟 | 低 |
| 2 | `reveal` 平台分支 | 20 分钟 | 低（Windows 版功能缺失） |
| 3 | 自审打分口径 | 1 小时 | 中（误导判断） |
| 4 | 临时目录 RAII 化 | 2 小时 | 中（明文残留） |
| 5 | 实验库轮转与去重 | 2 小时 | 低 |
| 6 | `Result<_, String>` → 结构化 `Error` | 1 天（渐进） | 中（一次性改会伤所有调用点） |
| 7 | 日志从 `String` → `Trace` 事件流 | 1-2 天 | 中（要兼顾 CLI 文本与 GUI 渲染） |
| 8 | CLI/GUI 参数映射合一 | 1-2 天 | 中（回归面大） |
| 9 | `GenOpts` 拆分（通用/PE/WS/校验四个子结构） | 2-3 天 | 高（破坏 serde 兼容，需迁移方案） |
| 10 | rustfmt + clippy 清零并设为门禁 | 1-2 天 | 低（纯机械，但 diff 巨大） |

**建议顺序**：1→2→3→4→5（一天内可清完的低风险项），再做 6→7（新功能的前置），
8→9 放到「模块化升级」阶段和插件机制一起做，10 放最后单独一个提交。

---

## 10. 值得引入的新技术/组件（评估过的，附取舍）

| 候选 | 用途 | 取舍 |
|---|---|---|
| `thiserror` | 结构化错误枚举 | **建议引入**。零运行时开销，能把 §6.3 一次性解决；比手写 `impl Display` 省一半代码 |
| `tracing` + `tracing-subscriber` | 阶段化日志、耗时、结构化 | **建议引入**。`Span` 天然对应「执行阶段」，能直接产出运行监控所需的时间线；CLI 用 fmt layer、GUI 用事件转发 |
| `serde` + `toml` | 配置文件（人可读、可注释） | **建议引入 `toml`**（约 100KB），方案/配置用 TOML 存，JSON 保留兼容读取 |
| `jsonschema` | 配置校验 | 不必要。字段级 `validate()` 已够，引入会带来额外依赖树 |
| `proptest` | 编码器/解析器属性测试 | **建议按需**（`wrap.rs` 的手写词法器最需要：随机输入不 panic、变换后语法仍合法） |
| `cargo-fuzz` | `pe.rs` / `wrap.rs` 模糊测试 | 可选。PE 解析器吃不受信输入，值得一条 fuzz target |
| `tauri-plugin-store` | 配置持久化 | 不必要。`profile.rs` 已能用，引插件反而多一层权限模型 |
| `wasmtime` / 脚本插件 | 插件机制 | **不建议**。插件跑在同进程，WASM 的隔离收益抵不过「插件要调 mingw/文件系统」的现实需求；用「清单 + 子进程」更稳（见架构文档 §6） |
| `notify` | 配置文件热加载 | 可选，价值低于「配置校验 + 版本迁移」 |
| `indicatif` | CLI 进度条 | 可选，矩阵构建有进度感知价值 |
| `os_info` / `sysinfo` | 宿主环境检测 | **建议引入 `sysinfo`**（跨平台内存/CPU/进程/磁盘），比自己解析 `sysctl`/`vm_stat` 稳；沙箱特征仍需自写规则表 |

---

## 11. 分析范围与限制

- 未执行任何产物样本；`loader.cpp` 只做静态阅读，未在 Windows/wine 上运行（本机无 wine）。
- 未做 4.3GB `target/` 与 `_backup/` 内二进制产物的逐字节比对（与源码分析无关）。
- 未审计 git 历史中被删除的 `maloader-src/`（旧反编译树）；`docs/开发.md` 说明其已废弃。
- 模块级细读（webshell/wrap/variants/encode + 前端/脚本）由并行子分析补充，结论已并入本报告；
  其原始输出保留在本次会话中，未单独落盘。

---

## 12. 模块级细读补充（并行审计，按文件给出可复现证据）

以下为对 5 个前端/构建器模块的二次细读结果，按「已在本轮修复（✅）/ 仍待处理（⬜）」标注。

### 12.1 前端（`dist/`，966 + 720 + 783 + 255 行）

结构事实：6 个视图靠 `body.view-*` 类互斥切换（`shell.js:18-45`），19 张手写 `.card`，
144 个 id（原始版本有 **1 处重复**），44 处 `addEventListener`、0 处内联 `onclick`，
18 处 `innerHTML`，20 个 invoke + 2 个事件通道（后端共 25 个命令）。
状态是「DOM 即状态」：`collectOpts()`（`app.js:323-360`）与 `applyOpts()`（`863-908`）双向手写，
新增字段要同步改 5 处（HTML id / collect / apply / `SUMMARY_FIELDS` / 绑定列表）。

| # | 缺陷 | 证据 | 状态 |
|---|---|---|---|
| F1 | **实测预设整条链路失效** | `index.html:574` 与 `676` 同为 `id="preset"`；`shell.js:57` 用 `querySelector` 命中前一个（元数据预设），写入 `std/b32/...` 后 `value` 变空串 → `applyPreset("")` 提前 return。5 个预设按钮只改高亮与文案 | ✅ 已修（隐藏 select 改名 + 直接调用 `applyPreset`，浏览器实测 `chunk → b32`） |
| F2 | `esc()` 不转义引号，2 处属性上下文注入 | `app.js:11-12` 只处理 `& < >`；`834-835` 拼 `data-load="${esc(name)}"`；`306` 的图标名来自目录扫描且完全未转义 | ✅ 已修（补 `" '`；图标网格改 DOM API） |
| F3 | 非 C2 视图下日志/结果不可见 | `#log`/`#result` 在 `.main` 内，而 `body:not(.view-c2) .main{display:none!important}`；「验证」「混淆」失败无任何页面反馈 | ⬜ 待处理（需把日志提为全局抽屉，属结构改动） |
| F4 | 矩阵查杀结果写进再被清空 | `app.js:462-464` 三个 `.mxv` 输入无读取点；`renderMatrix()` 每次 `innerHTML=""` 重建，而 `matrix-progress` 每完成一个变体就触发一次 | ⬜ 待处理（需受控行模型） |
| F5 | 方案保存丢字段 | `collectOpts` 发 `sign_alg/pfx/pfx_pass/yara_dir`，`applyOpts` 不回填 | ✅ 已修（补 setv；控件缺失时为空操作） |
| F6 | `list_dir` UI 不可达 | `#listDir` 等在 `.history-hidden`（CSS `left:-9999px`），且只返回 `.exe` | ⬜ 待处理 |
| F7 | CSP 关闭 + 全局 Tauri 对象 | `csp: null`、`withGlobalTauri: true`，配合 F2 的注入面直通 25 个命令 | ⬜ 待处理（新增命令后攻击面略增，建议随 F2/F3 一起收紧） |
| F8 | 可访问性缺口 | 48 个 input 仅 23 个有 label，`for=` 数量 0；tablist 无 `role=tab`；`aria-live` 0 处 | ⬜ 记录在案 |
| F9 | 有效断点只有 1 个 | `@media (max-width:860px)` 在 `minWidth:1024` 下永不可达 | ⬜ 记录在案 |

### 12.2 构建器模块（`webshell` / `wrap` / `variants` / `experiments` / `encode`）

| # | 缺陷 | 证据 | 状态 |
|---|---|---|---|
| B1 | `encode::gen_parts_c` 可能死循环 | `encode.rs:115-124` 回退切点时写 `i += 1`，循环条件却看 `e` → 切点落在多字节字符中间时永不退出（当前只喂 ASCII，属潜伏） | ✅ 已修（改 `e -= 1` + `is_char_boundary`） |
| B2 | `encode::gen_random_tu` C 侧越界读 | 数组元素数 `(dn/16)*16`，C 循环 `i < dn`，最多读越 15 字节（UB） | ✅ 已修（dn 向下对齐 16） |
| B3 | `experiments::stats` 平均分被腰斩 | `avg_score = score_sum / total`，分子只累加有分数的记录 | ✅ 已修（分母改为有分数条数） |
| B4 | `webshell` 的 PHP shellcode 产出垃圾 | `body_php` 把「已解码的二进制」又当十六进制文本 `hexdec` | ✅ 已修（明确降级为不执行，与 ASP 一致） |
| B5 | JSP 生成后必然报「语法未通过」 | `syntax_check` 用 `javac <x>.jsp`，javac 不接受 JSP | ✅ 已修（明确跳过并给出原因） |
| B6 | `run_ws` 同种子不可复现 | 10 个 WS 变体没有 `fork_for`，串行随机流连续消费 | ✅ 已修（每变体前 fork） |
| B7 | `wrap::wrap` 用 `from_utf8_lossy` 读源 | `wrap.rs:637`：GBK 编码的 PHP/ASP 马会被 U+FFFD 污染后按 UTF-8 写回；而整体编码路径用字节（`612`），两条路径安全性不一致 | ⬜ **最高优先级待修**（数据破坏） |
| B8 | `wrap` 手写词法的边界缺口 | 字符字面量 `'"'` 未处理；PHP8 `#[Attr]` 被当注释删；heredoc 无感知；只认小写 `<?php`；删所有 `?>`；ASP 多块 `<% %>` 被合并 | ⬜ 待修（建议配 proptest + `php -l` 门禁） |
| B9 | `inspect_code` 规则全 PHP | 17 条规则里 JSP/ASPX/ASP 命中 0；`longline` 对 >63 字节载荷恒真 | ⬜ 待修 |
| B10 | `test_php` 无超时、端口不探测、固定 sleep | `webshell.rs:1207-1248` | ⬜ 待修 |
| B11 | 变体矩阵只覆盖 40 字段中的 9 个 | 未覆盖 `cipher/inject/emit/preset/manifest/harden/decoy/pfx` | ⬜ 记录在案（属功能扩展而非缺陷） |

**对上一版报告的修正**：§6.9 中「`read_all` 遇坏行截断」不准确 —— `map_while(Result::ok)` 只对 IO 错误终止，
坏 JSON 行由 `filter_map` 跳过。真实风险是「跨进程无锁 + 半行写入」，量级远小于原判断。

### 12.3 本轮实测验证过的行为

| 场景 | 命令 | 结果 |
|---|---|---|
| 模块表 | `--modules` / `--modules envcheck.host` | 27 个模块，分类统计正确 |
| 宿主检测 | `--env-check` | pass 13 / info 2 / warn 1 / fail 0，识别出 `Mac17,3`、CPU 10、RAM 24 GB、磁盘 167 GB |
| 自定义规则 | `--env-check --env-rules rules.toml` | 规则「体积偏小 512 < 1024」按 warn 上报 |
| 运行追踪 | 构建 + `--trace` | 落盘 JSONL 23 事件，`stages` 恰好 10 个，总耗时 676 ms |
| 完整性清单 | `--manifest-out` → `--manifest-verify` | 3 条目通过；篡改 1 个文件后 `changed=1`、退出码 1 |
| 诊断包 | `--doctor` | 生成 6 个文件的目录（report.md / env.json / env.txt / config.toml / modules.json / experiments-tail.jsonl） |
| 配置导入导出 | `--config-export` → 改值 → `--config-import` → `--config` | `log_level` 从 info 变 debug，摘要表正确 |
| 预设修复 | 浏览器点「b32」 | `encoding: chunk → b32`，`protect` 复位 `rx`（预览态） |
