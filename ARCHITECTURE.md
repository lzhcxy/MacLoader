# MacLoader 架构文档（ARCHITECTURE）

> 依据：`src-tauri/src/**` 全量阅读、`dist/*.js` 全量阅读、`assets/loader.cpp` 全量阅读、`tauri.conf.json`/`capabilities`/`Cargo.toml` 核对。
> 所有链路均带 `文件:行号`。标注 **[实测]** 者为本轮真实执行验证过。

---

## 一、整体架构

### 1.1 形态判定

MacLoader **不是** 前后端分离的服务，也**不是**微服务/多端同步架构。它是一个**单进程桌面应用 + 子进程编译编排器**：

```
┌─────────────────────────────────────────────────────────────────────┐
│ 进程：MacLoader.app（Rust 单进程，panic=abort）                       │
│                                                                     │
│  ┌───────────────────────────┐   IPC（Tauri 2 invoke / emit）        │
│  │ 表现层  WKWebView          │ ◄──────────────────────────────┐    │
│  │ dist/index.html+app+shell  │     20 个 command / 1 个 event   │    │
│  └───────────────────────────┘                                │    │
│                                                               │    │
│  ┌────────────────────────────────────────────────────────────┴──┐ │
│  │ 应用层  main.rs                                                │ │
│  │   · PATH 补齐（bootstrap_path）                                 │ │
│  │   · CLI 分支（--cli 等 5 个入口 flag）→ run_cli                │ │
│  │   · Tauri Builder + 20 个 #[tauri::command]                    │ │
│  └───────────────┬────────────────────────────────────────────────┘ │
│                  │ 全部构建逻辑同步调用（generate 内 spawn_blocking）  │
│  ┌───────────────▼────────────────────────────────────────────────┐ │
│  │ 领域层  builder/（21 个模块，纯函数 + 文件 IO + 子进程）          │ │
│  │   generate 编排 → encode 生成 C 源 → resource 生成 .rc           │ │
│  │   → 调 g++/windres/strip/openssl/osslsigncode → pe/sign 后处理   │ │
│  └───────────────┬────────────────────────────────────────────────┘ │
└──────────────────┼──────────────────────────────────────────────────┘
                   │ Command::new(...).args(...) —— 无 shell
      ┌────────────▼─────────────┐        ┌──────────────────────────┐
      │ 外部工具链（子进程）        │        │ 本地持久化（文件系统）      │
      │ mingw-g++ / windres       │        │ ~/.macloader/            │
      │ strip / openssl           │        │   config.toml            │
      │ osslsigncode              │        │   profiles/*.json        │
      │ (wine / msfvenom / donut) │        │   experiments.jsonl      │
      └────────────┬─────────────┘        │   runs/*.jsonl|summary   │
                   │                      │   codesign-*.pfx/.key/…  │
                   ▼                      └──────────────────────────┘
           产物：*.exe / *.dll / *.hta (+ *.payload)
```

### 1.2 架构模式

| 模式 | 是否采用 | 证据 |
|---|---|---|
| 分层架构（表现/应用/领域/基础设施） | ✅ | `dist` → `main.rs` → `builder/*` → `tools/platform`（外部工具） |
| 管道式（Pipeline）处理 | ✅ 但只在 `generate()` 内部 | `trace::Stage` 定义 11 阶段，`generate.rs:53-634` 顺序执行 |
| 端口-适配器（六边形） | ⚠️ 部分 | `platform.rs` 抽象了 OS 差异（配置目录/PATH/ICO 转换）；但 CLI/GUI 两套入口各自拼 `GenOpts`，未共用"输入适配器" |
| 插件化 | ❌ | `registry.rs` 是 `static &[ModuleDesc]` 描述表，无 trait/注册/调度（`registry.rs:76-98`）；真实分发仍是 `match opts.emit`（`emit.rs:20-26`） |
| 事件驱动 | ❌（仅 1 处） | 唯一 `app.emit("dep-install")`（`main.rs:262-309`）；构建日志是一次性 `String` 返回，非流式 |
| 依赖注入 | ❌ | 全部直接 `Command::new` / `fs::write`，无 trait 抽象，因此外部进程路径不可 mock（这直接导致测试空白） |
| 状态机 | ⚠️ 仅前端视图 | `body.view-c2/.view-settings/.view-about` 三态（`style.css:470-492`、`shell.js:18-45`）；后端无显式状态机，状态即 `GenOpts` + 文件系统 |

### 1.3 关键架构决策（含代价）

| 决策 | 理由（代码注释证据） | 代价 |
|---|---|---|
| 加载器用 C++ 模板 + 编译期宏，而非运行期解释 | 免杀需要真实的 Windows API 调用链，脚本解释器特征太强 | 新增能力必须改 C++ + 宏 + Rust 三处；无类型安全网（`-w` 关掉全部告警，`generate.rs:389`） |
| 数据用 `extern "C"` 符号跨翻译单元传递，而非文本替换 | 避免在 C++ 源码里做字符串替换（易破、易错） | 20 个符号名/类型/顺序构成隐式契约，靠人肉保持（`loader.cpp:37-104` ↔ `encode.rs`） |
| 加密/HMAC 全自研，不引 crypto crate | 零依赖、可审计、免编译期依赖膨胀 | 必须是常数时间/正确实现；`hash.rs` 无流式接口（`hash.rs:25`） |
| 私钥/证书按 subject 缓存 | 避免每次构建都生成新证书（`sign.rs:3-5`） | 私钥长期驻留磁盘（详见 SECURITY_REVIEW） |
| 构建在主线程池 `spawn_blocking` | Tauri 命令不能阻塞 UI | 无进度回调、无取消、无并发上限（`main.rs:54-61`） |
| `panic = "abort"` | 减小体积、避免 unwind | `Drop` 不执行 → 必须另设 `TempWorkspace::cleanup_stale`（`temp.rs:45-79`） |

---

## 二、模块划分与依赖

### 2.1 依赖方向（DAG，箭头 = 依赖）

```
main.rs
 ├─► builder::generate ──┬─► emit ──────────┬─► encode ──► rng
 │                       │                  ├─► resource ─► platform ─► tools
 │                       │                  ├─► sign
 │                       │                  ├─► pe
 │                       │                  └─► temp
 │                       ├─► encode        （同上）
 │                       ├─► payload ──► convert
 │                       ├─► resource ──► platform, tools
 │                       ├─► pe
 │                       ├─► sign ──► hash, resource, platform
 │                       ├─► hash
 │                       ├─► rng
 │                       ├─► temp ──► secure_fs
 │                       ├─► secure_fs
 │                       ├─► trace
 │                       ├─► experiments ──► platform
 │                       └─► error
 ├─► builder::config ──► error, platform
 ├─► builder::profile ──► platform, mod(GenOpts)
 ├─► builder::registry ──► (无)
 ├─► builder::verify ──► tools
 ├─► builder::experiments
 ├─► builder::tools ──► platform  ◄──┐
 ├─► builder::platform ──► tools  ───┘  （循环依赖，见下）
 └─► builder::mod（GenOpts / validate / collect_loader_macros / LIB_ICONS / LOADER_SRC）
```

**已知的结构问题**：

1. **`tools` ↔ `platform` 循环依赖**：`tools.rs:10` 依赖 `platform`，而 `platform.rs:129,154,221,257` 反调 `tools::find`（见 `builder-support` 审计 §2.2）。Rust 允许同 crate 内互引，但破坏了分层，且 `tools::brew()`（`tools.rs:100-102`）与 `platform::package_manager()`（`platform.rs:127-133`）是同一查找的重复实现。
2. **`generate` 是唯一的编排中心**：所有阶段串联都写死在一个 798 行函数里（`generate_inner`），没有中间表示（IR），无法单独复用某段流水线。`emit.rs` 因此**复制**了一份流程（见 §2.3）。
3. **`mod.rs` 承担 4 种角色**：类型定义（`GenOpts`）、白名单常量、校验、宏映射（`collect_loader_macros`）、内嵌资源（`LIB_ICONS`/`LOADER_SRC`）。是"单一事实源"策略的收益点，也是耦合点。

### 2.2 分层职责表

| 层 | 模块 | 允许做的事 | 实际越界 |
|---|---|---|---|
| 表现 | `dist/*` | DOM + invoke | 硬编码 `sign_alg/pfx`（`app.js:352-354`）；用 `/` 切路径（`app.js:123`） |
| 应用 | `main.rs` | 参数映射、命令注册 | 直接拼 `GenOpts`（40 字段，`main.rs:838-909`）与命令层重复 |
| 领域 | `builder/*` | 生成、编码、签名 | `generate.rs` 里出现 `Command::new`（编排 + 执行混合） |
| 基础设施 | `tools/platform/*` | 探测、OS 差异 | `platform::convert_to_ico` 直接起 `sips`/`magick` 子进程 |

### 2.3 EXE / DLL / HTA 三条链路的关系（重要）

```
generate()                                    emit()
   │                                            │
   ├─ validate                                  ├─ dll: validate（重复）→ 自己的 plan() 密钥派生
   ├─ emit::emit() ── Some ────────────────►    ├─      gen_payload_src_ex → 编译 → strip → 时间戳
   │        │                                   │      → checksum → sign_exe(sha256) → 文件时间
   │        └─ None（exe）                       └─ hta: **不 validate**、单字节 XOR、纯文本
   └─ EXE 全流程
```

差异（已确认，非推测）：

| 项 | EXE（`generate.rs`） | DLL（`emit.rs:69-300`） | HTA（`emit.rs:302-387`） |
|---|---|---|---|
| `validate()` | 调用（`:59`） | 再调一次（`:71`） | **不调用** |
| 密钥派生 | 按编码形态区分，`raw` 无 key 时 `key=0`（`:139-147`） | `raw` 无 key 时**随机 key**（`:52-66`） | 恒随机单字节（`:310`） |
| `cipher=chacha20` | 生效 | 生效 | **静默降级为 XOR**（`:308-312`） |
| `payload_hmac` | 生成 `g_hmac_key` | 生成（`:108-113`） | 忽略 |
| `pfx`/`pfx_pass` | 生效（`:587-593`） | **忽略**（`:259-277` 只用 `ensure_cert`） | 忽略 |
| `sign_alg` | 生效（`:606`） | **忽略**（固定 `sign_exe`→sha256） | 忽略 |
| `preset`/`manifest` | 生效（`resource::build_res_obj_ext`） | **忽略**（用 `build_res_obj`） | 忽略 |
| `console` | 生效（`-mconsole`） | 无意义 | 无意义 |
| `verify_signature` 回读 | 有（`:609-616`） | **无** | 无 |
| `load_mode`（remote/local） | 生效 | **被忽略** | 忽略 |
| 失败路径清理临时目录 | RAII `TempWorkspace` | RAII `TempWorkspace`（2026-11 已统一） | 无临时目录 |
| `time_ts` 回报 | 真实值 | 真实值 | 恒 0（`:382`） |

→ **二次开发若要统一，最短路径是抽出一个 `BuildPlan`（编码+密钥+宏+资源+签名策略）结构，让三条链路都从它生成**，而不是继续在 `emit.rs` 里复制。

---

## 三、核心调用链

### 3.1 GUI 主链（最常用）

```
用户点「生成 exe」
  dist/app.js:360  collectOpts()            # 现读 DOM → 40 字段 JSON
  dist/app.js:361-385  前端前置校验（5 条，只写日志后 return）
  dist/app.js:393  invoke("generate", {opts})
        │
        ▼ Tauri IPC
  main.rs:53  async fn generate(opts) → spawn_blocking
  main.rs:55  builder::generate::generate(&opts)
  main.rs:57  成功后 profile::save_last(&opts)       # 下次启动恢复
        │
        ▼
  generate.rs:27  generate()                # 包一层 Trace
  generate.rs:39  generate_inner(opts, &mut trace)
        ├─ Stage::Precheck   :53-63   validate + temp::cleanup_stale
        ├─ emit::emit(opts)  :66      dll/hta 时提前返回（自己的链路）
        ├─ Stage::Payload    :72-88   load_payload → convert::resolve 或 payload::parse
        ├─ 参数互斥检查      :101-117 stomp × protect!=rx 阻断
        ├─ 编码规划          :122-161 encoding=auto 随机、cipher、hmac_key 派生
        ├─ 编译器探测        :175-179 tools::compiler(arch)
        ├─ 输出路径          :182-202 validate_output_file_name + create_dir_all
        ├─ TempWorkspace     :209-216 写 loader.cpp / embed_payload.cpp / obf_random.cpp
        ├─ Stage::Encode     :217-264 gen_payload_src_ex / gen_local_src_ex / gen_remote_src_ex
        ├─ Stage::Resource   :275-311 resource::build_res_obj_ext → app_icon.o
        ├─ 外置载荷          :333-373 remote/local 时写 <stem>.payload（MLP1+HMAC 封装）
        ├─ 编译命令组装      :376-471 宏（collect_loader_macros）+ 额外 .cpp（beacon/guard/inject）
        ├─ Stage::Compile    :475-495 Command::new(g++).args(...).output()
        ├─ Stage::Strip      :503-524 strip --strip-all
        ├─ Stage::Timestamp  :526-561 pe::patch_timestamp（PE 头 + Debug 目录）
        ├─ Stage::Checksum   :573-577 pe::clear_checksum（保证种子复现）
        ├─ Stage::Sign       :580-624 resolve_subject → ensure_cert → sign_exe_ex → verify_signature
        ├─ Stage::FileTime   :627-634 pe::set_file_time（必须在签名后）
        └─ 汇总              :636-662 sha256/size → log_experiment → GenResult
        │
        ▼
  dist/app.js:396-413  setLog(r.log) + 结果条 + 自动展开日志抽屉
```

**[实测]** 这条链在本机完整跑通（247,296 字节 PE32+，时间戳改写 1 处，strip 生效）。

### 3.2 CLI 主链

```
macloader --cli --payload X [flags]
  main.rs:967-972  argv 命中 "--cli|--help|--version" → run_cli()
  main.rs:531      run_cli
    ├─ :532-539   --version / --help 早退
    ├─ :542-554   未知 --flag 硬报错（exit 2）★防拼错静默忽略
    ├─ :563-615   --verify 分支（独立于构建）
    ├─ :619-651   --modules
    ├─ :653-694   --config-export / --config-import
    ├─ :696-716   --config
    ├─ :719-778   --history / --stats / --attribution / --clear-history
    ├─ :781-830   --batch（JSON 数组 或 {base,items}，逐项 merge + generate）
    └─ :832-925   单次构建：flag → GenOpts(40 字段) → validate → generate
```

**注意**：`--modules` 单独使用**不会**进入 CLI，因为早退判定只认 `--cli/--help/--version`（`main.rs:967-969`）。本轮实测 `./macloader --modules` 直接启动了 GUI 并阻塞；必须写 `--cli --modules`。建议在文档或入口处修正。

### 3.3 依赖安装链（唯一的异步事件流）

```
shell.js:238  #obInstall.click
  → invoke("has_brew")                     main.rs:198-201
  → invoke("install_deps", {pkgs:[…]})     main.rs:242-314
      ├─ validate_brew_packages()          :244  白名单仅 mingw-w64 / osslsigncode
      ├─ platform::install_command()       :251  → (brew, ["install"])
      └─ spawn_blocking: 逐个包
            Command::new(brew).arg(pkg)    :264-270
            两个线程读 stdout/stderr       :276-291
            emit("dep-install", {phase,…}) :262,296,301,307,309
  ← shell.js:200 listen("dep-install") → 进度条 → done 后 location.reload()
```

这是全项目**唯一**的 `emit/listen` 事件对（`main.rs:262-309` ↔ `shell.js:200-222`）。构建过程本身**没有**进度事件。

---

## 四、数据流

### 4.1 配置数据流（三种持久化并存，职责易混）

```
                    ┌──────────────────────────────┐
   AppConfig ──────►│ ~/.macloader/config.toml     │  应用级：日志级别/trace/工具路径/默认值
   (config.rs)      │  原子写(tmp+rename)           │  未知顶层键 → [extra] 原样保留
                    │  schema_version 迁移           │
                    └──────────────────────────────┘

                    ┌──────────────────────────────┐
   GenOpts ────────►│ ~/.macloader/profiles/*.json │  命名方案（Profile{name,opts,saved_at}）
   (profile.rs)     │ ~/.macloader/last.json       │  上次成功配置（裸 GenOpts）
                    └──────────────────────────────┘

                    ┌──────────────────────────────┐
   Record ─────────►│ ~/.macloader/experiments.jsonl│ 构建/验证历史（append + flock）
   (experiments.rs) │  每行一个 Record              │  opts 字段内含完整 GenOpts ★
                    └──────────────────────────────┘

                    ┌──────────────────────────────┐
   RunSummary ─────►│ ~/.macloader/runs/{id}.jsonl  │ 阶段事件流
   (trace.rs)       │ ~/.macloader/runs/{id}.summary.json│ 摘要，保留 200 组
                    └──────────────────────────────┘
```

**关键事实**：`AppConfig` 里的 `build.default_arch/default_encoding/default_protect/out_dir`（`config.rs:70-87`）**后端从未读取**——既不在 `main.rs` 的 CLI 映射里，也不在 `gen opts` 构造里（全仓 grep 仅有定义与 `summary()`）。因此"配置中心的默认值"当前对构建**无效**，前端也只改 `general.trace`/`general.log_level`（`app.js:623-627`）。这是二开前必须确认的"半成品地带"。

### 4.2 载荷数据流

```
用户输入（5 种形态，payload.rs:87-166）
  ├─ 原始二进制（默认）
  ├─ C 转义文本 "\\xNN"
  ├─ C 数组 "0xNN,"
  ├─ 纯 hex 文本
  └─ base64 文本
        │
        ▼  Vec<u8>（无大小上限，全量入内存）
   [可选] 加密：XOR 单字节  或  ChaCha20(key32+nonce12)
        │
        ▼  按 encoding 渲染成 C 源码
  ┌──────────────────────────────────────────────────────────┐
  │ uuid     → g_embed_uuids[] + g_embed_uuid_len             │
  │ b64      → g_parts[]（随机长度切段）                        │
  │ b32      → g_parts[] + g_b32_alpha[33]（乱序字母表）        │
  │ chunk    → g_chunks[]/lens[]/keys[]/flags[]（每块独立密钥） │
  │ raw      → g_embed_data[]                                 │
  │ remote   → g_remote_url（不内嵌载荷）                       │
  │ local    → g_local_path + g_hmac_key（不内嵌载荷）          │
  └──────────────────────────────────────────────────────────┘
        │  写入 $TMPDIR/macloader_gen_<ms>_<pid>_<seq>/embed_payload.cpp
        ▼
     mingw g++ 编译 → PE
        ▼
   [remote/local] 另写 <stem>.payload = "MLP1" + u64LE(密文长) + HMAC32(密文) + 密文
                   （hash.rs:120-127）
```

### 4.3 运行期数据流（产物内部，`loader.cpp`）

```
loader_main(argc, argv)                                  :1947
  ├─ mode 解析（编译期宏优先，argv 可覆盖）                 :1951-1979
  ├─ kernel32 定位 + MessageBoxA 动态解析                   :1981-1987
  ├─ [0] 门禁 guard_check → 反分析 anti_analysis → beacon   :1989-1999
  ├─     诱饵 PDF 释放（异步打开）                          :2002-2006
  ├─ [1] 取密文：内嵌符号 / 远程下载 / 本地读文件             :2008-2055
  │        └─ PAYLOAD_HMAC 时校验 MLP1+len+HMAC             :1340-1353 / :1479-1493
  ├─ [2] ntdll + SSN + stub（HARDEN_* 时）                  :2057-2097
  ├─ [3] 分配：stomp → syscall → VirtualAlloc              :2099-2129
  ├─ [4] 原地解码（编码 → 明文，无堆副本）                   :2131-2195
  ├─ [5] XOR / ChaCha20                                    :2196-2210
  ├─ [6] 保护 RX（或 RWX / VEH 升级）                       :2213-2258
  ├─ [7] 抖动 Sleep(300-999ms)                             :2260-2268
  └─ [8] 注入（可选）或 exec_payload(direct/fiber/callback)  :2270-2288
```

---

## 五、接口与协议

### 5.1 Rust ↔ C++ 契约（本项目最关键、最易漂移的接口）

**不是文本替换**：`loader.cpp` 里不存在 `{{...}}`/`@@...@@`（全文件匹配数 0）。契约由两部分构成：

**(A) 编译宏**（`-D` 注入，决定编译哪些分支）— 唯一事实源 `mod.rs:461-528`：

| 配置字段 | 取值 → 宏 | 定义点 |
|---|---|---|
| `mode` | `fiber/callback/auto/其它` | `mod.rs:463-470` |
| `protect` | `rwx→PROT_RWX`、`auto→PROT_AUTO`、`rx→无宏` | `mod.rs:471-476` |
| `harden[]` | 7 项 → `HARDEN_*` | `mod.rs:478-489` |
| `inject` | `remote/apc/earlybird` → `INJECT_*` | `mod.rs:491-497` |
| `cipher` | `chacha20 → ENC_CHACHA` | `mod.rs:498-500` |
| `payload_hmac` | → `PAYLOAD_HMAC` | `mod.rs:502-504` |
| `anti_action` | `exit/weighted/delay-exit → ANTI_STRICT_DEFAULT=1/2/3`，≥2 再加 `ANTI_THRESHOLD` | `mod.rs:506-522` |
| `decoy` 非空 | → `DECOY_PDF` | `mod.rs:523-525` |
| `show_errors` | → `SHOW_ERRORS` | `generate.rs:456-458` |
| `console=false` | → `-mwindows -DGUI_MODE` | `generate.rs:391-397` |
| 载荷来源 | → `-DENC_*` 或 `-DUSE_REMOTE` / `-DUSE_LOCAL` | `generate.rs:236,376-380` |
| `emit=dll` | → `-DLOADER_DLL` | `emit.rs:156` |

**(B) 链接期数据符号**（`extern "C"`，由生成器提供的额外翻译单元）：

| 符号 | 生产者 | 消费者 |
|---|---|---|
| `g_embed_uuids/_uuid_count/_uuid_len` | `encode.rs:548-551` | `loader.cpp:38-40` |
| `g_parts[]/_n`、`g_b32_alpha[33]` | `encode.rs:495,507-510` | `loader.cpp:43-45,68` |
| `g_chunks[]/lens/keys/flags/_n` | `encode.rs:205-209` | `loader.cpp:48-52` |
| `g_embed_data[]`、`g_embed_len`、`g_embed_key` | `encode.rs:534-538` | `loader.cpp:55-57` |
| `g_remote_url` / `g_local_path` | `encode.rs:661` / `:427` | `loader.cpp:59,63` |
| `g_hmac_key[32]` | `generate.rs:227-231`、`encode.rs:440`、`emit.rs:108-113` | `loader.cpp:100` |
| `g_chacha_key[32]` / `g_chacha_nonce[12]` | `encode.rs:560-573` | `loader.cpp:95-96` |
| `g_guard_rules[]` / `g_guard_rule_n` | `encode.rs:354-373`（独立定义同名 struct） | `loader.cpp:90-91` |
| `g_beacon_delay_ms` | `generate.rs:411-415` | `loader.cpp:104` |
| `g_inject_target` | `generate.rs:444-456`、`emit.rs:186-199` | `loader.cpp:1677` |
| `g_stomp_dll` | `encode.rs:448-456` | `loader.cpp:72` |

**契约健康度**：宏映射已收敛为单一函数（好）；但 `ANTI_W_*` 7 个权重与 `ANTI_EXIT_DELAY` **无 Rust 入口**，只能手工 `-D`（`loader.cpp:1209-1254`）；`g_guard_rules` 的 struct 布局在两个翻译单元里**各自定义一遍**（`encode.rs:355-357` vs `loader.cpp:84-89`），字段顺序错误不会被编译期发现。

### 5.2 Tauri IPC 契约

- **命令 20 个**，全部由 `main.rs:976-1000` 的 `generate_handler!` 注册；前端实际使用 18 个（`check_env` 被两个文件各用一次）。
- **参数命名**：后端 snake_case，前端调用 `config_reset{keepBackup}`（`app.js:639`）依赖 Tauri 2 默认 camelCase↔snake_case 映射（未端到端实测）。
- **事件 1 个**：`dep-install`（`main.rs:178-195` 定义 payload 结构）。
- **权限**：`capabilities/default.json` 仅给 `core:default`（含 `core:event:default`、`core:window:allow-start-dragging`）。
- **CSP**：`tauri.conf.json:26` = `null`（无 CSP），而前端有 7 处 `innerHTML`（当前均经 `esc()` 转义）。

### 5.3 网络协议

**构建器自身不联网**。唯一的网络行为发生在**产物内部**：

- 远程加载：WinHTTP GET（`loader.cpp:1361-1544`），支持 `|` 分隔多 URL、每个重试 2 次、3 个浏览器 UA 轮换、无自定义头、无超时设置、无重定向处理、无证书 pinning。
- 签名时间戳：`osslsigncode -ts <tsa>`（`sign.rs:150-186`），默认 `http://tsa.wotrus.com`（`mod.rs:267-269`），多 TSA 逐个尝试，全失败则降级为无时间戳签名。

---

## 六、启动、初始化与关闭

### 6.1 启动（`main()`，`main.rs:948-1003`）

```
1. restore_sigpipe()                    #:949  Unix 恢复默认 SIGPIPE，避免管道截断 panic
2. platform::bootstrap_path()           #:954-964  非 Windows 时给 PATH 前置 homebrew 目录
3. argv 判定                            #:966-972  --cli/--help/--version → run_cli 并 exit
4. tauri::Builder::default()
     .plugin(dialog)                    #:975
     .invoke_handler(20 个命令)          #:976-1000
     .run(generate_context!())          #:1001  → 前端由 codegen 从 ../dist 嵌入
     .expect("MacLoader 启动失败")       #:1002
```

**初始化顺序的特点**：无显式"启动钩子"。所有惰性初始化都在首次使用时发生（配置首次 `load()`、证书首次 `ensure_cert()`、临时目录首次 `new()`）。

### 6.2 前端启动（`boot()`，`app.js:578-597`）

```
checkEnv()          → invoke("check_env")      → 顶栏环境胶囊 + 设置页明细
refreshProfiles()   → invoke("profile_list")
app_version()       → #abVer / #abBuild（用 UA 猜架构）
last_opts()         → applyOpts（自动恢复上次配置）
loadAppConfig()     → config_load（设置页）
shell.js obMaybeShow() → 首次启动检测依赖 → 引导页
```

全部包在 `try/catch` 里静默降级（`app.js:589-596`），因此"某项检测失败"在 UI 上表现为"空白/默认值"，而不是错误。

### 6.3 关闭

- 无退出钩子、无 flush、无清理。`TempWorkspace` 依赖 `Drop`（`temp.rs:97-103`），但 `panic="abort"` 时 `Drop` 不执行 → 靠下次构建时的 `cleanup_stale()` 兜底（1 小时阈值，`temp.rs:70-72`）。
- GUI 关闭时，正在 `spawn_blocking` 里跑的构建**不会被取消**（无取消令牌），进程随主线程退出被杀，可能留下半个 exe 与临时目录。

---

## 七、核心业务流程图（文字版，可直接转时序图）

### 7.1 一次完整构建（含所有可选阶段）

```
┌──────────┐   ┌──────────┐   ┌──────────┐   ┌───────────┐   ┌──────────┐
│ 前端收集  │──►│ 前端校验  │──►│ IPC 生成  │──►│ 10 阶段    │──►│ 后处理    │
│ 40 字段   │   │ 5 条规则  │   │ spawn_   │   │ 流水线     │   │ strip/ts/ │
│          │   │          │   │ blocking │   │           │   │ cksum/sign│
└──────────┘   └──────────┘   └──────────┘   └───────────┘   └──────────┘
                    │              │              │                │
                    │ 校验失败      │ join 失败     │ 任一阶段失败     │ 签名失败
                    ▼              ▼              ▼                ▼
              仅写日志返回     Err(String)    GenResult{ok:false,   仅记日志
              （不调后端）                    error:AppError,     继续出包
                                             log 末行 [ERROR] ..}
```

### 7.2 阶段与产物的对应关系

| Stage | 输入 | 输出 | 失败是否致命 |
|---|---|---|---|
| `Precheck` | `GenOpts` | 校验结论 + 清理陈旧临时目录 | ✅ 致命 |
| `Payload` | 路径/规格 | `Vec<u8>` + sha256 | ✅ |
| `Encode` | 载荷 + 编码/加密参数；同时**对 `loader.cpp` 做生成期改写**（API 名→哈希常量、私有标识符多态、黑名单/URL 密文化） | `embed_payload.cpp` + `strob.cpp` + 改写后的 `loader.cpp` + 宏名 | ✅ |
| `Resource` | 图标/预设/manifest/诱饵 | `app_icon.o` | ✅ |
| `Compile` | 所有 `.cpp` + 宏 | `out.exe` | ✅ |
| `Strip` | exe | 更小的 exe | ❌ 跳过 |
| `Timestamp` | exe + 时间模式 | 改写的 PE 头 | ❌ 记日志 |
| `Checksum` | exe | CheckSum=0 | ❌ 记日志 |
| `Sign` | exe + 证书 | 签名后的 exe | ❌ 记日志（"已跳过"） |
| `FileTime` | exe + ts | mtime/atime | ❌ 记日志 |

**设计要点**：只有"能否产出可执行文件"是致命的；所有"伪装"环节失败都降级。这导致**产物可能成功但完全没有签名/时间戳**，而 `GenResult.ok` 仍为 `true`（`generate.rs:647-660`）。

---

## 八、架构层面的主要问题（摘要，详见 SECURITY_REVIEW）

| # | 问题 | 影响 |
|---|---|---|
| A1 | `generate` 与 `emit` 两套流水线并行且已漂移（§2.3 表） | 同一份配置在 exe/dll 下行为不同，用户无感知 |
| A2 | `registry.rs` 是描述表，被误当作模块化机制 | 新增模块仍需手改 3 处；表内数据已与代码漂移 |
| A3 | 无构建进度/取消/并发控制 | 长构建 UI 假死；GUI 关闭丢中间状态 |
| A4 | 前端 40 字段硬编码、后端 40 字段硬编码，无共享 schema | 新增字段要改 4 处（`GenOpts`/`main.rs` CLI/`app.js` collectOpts/`app.js` applyOpts） |
| A5 | `AppConfig.build.*` 默认值无消费点 | "配置中心"对构建无效，属半成品 |
| A6 | `GenResult.error` / `summary` 前端不消费 | 结构化错误与阶段耗时白算 |
| A7 | 私钥/口令/证书在一个目录长期驻留 | 见 SECURITY_REVIEW §1 |
| A8 | 无 trait 抽象 → 外部进程不可 mock | 编译/签名/验证链路零单测 |
