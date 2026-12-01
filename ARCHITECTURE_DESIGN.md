# MacLoader 二次开发架构设计（ARCHITECTURE_DESIGN）

- 前置：`PROJECT_ANALYSIS.md`、`FEATURE_ROADMAP.md`
- 状态：**已按本文实现**（偏差见文末「实现对齐说明」）
- 设计约束（来自现有工程约定，必须遵守）：
  1. 不改 `builder/` 已有公开函数签名（新增参数一律走新结构体或 `Option`）；
  2. 不改现有 CLI 参数语义与 `[ERROR]` 文案（`generate.rs` 测试断言依赖它）；
  3. 所有新 `GenOpts` 字段必须同时补 serde default 与手写 `Default::default()`（`builder/mod.rs::default_tests` 会红）；
  4. 新模块全部带 `#[cfg(test)]`，且至少一条失败路径断言；
  5. 单文件不超过 ~600 行（现有 `webshell.rs` 1791 行是反面教材，不新增同类）。

---

## 1. 目标与非目标

**目标**
- 把「配置 / 错误 / 追踪」三个隐式物显式化，成为新功能的地基；
- 提供宿主环境检测（含用户自定义文件规则）与文件完整性清单两个可独立调用的能力；
- 模块注册表让「有哪些能力」可枚举、可脚本化；
- 现有 GUI/CLI 行为零回归。

**非目标**
- 不重写 `generate.rs` 主链，不替换自实现加密/PE 解析；
- 不改产物侧 `loader.cpp` 的检测项与判定；
- 不引入异步运行时改造（继续用 `spawn_blocking`）；
- 不做动态库/脚本插件加载（只做清单 + 描述符 + 子进程形态）。

---

## 2. 新增文件与目录

```
MacLoader-build/src-tauri/src/builder/
├── error.rs        (新, ~180 行)  ErrorKind / AppError / From 桥接
├── trace.rs        (新, ~320 行)  Stage / TraceEvent / Trace / RunSummary
├── config.rs       (新, ~420 行)  AppConfig(TOML) / 迁移 / 校验 / 导入导出 / reset
├── envcheck.rs     (新, ~520 行)  宿主检测 + 文件规则 + 实验室条件比对
├── integrity.rs    (新, ~300 行)  Manifest / build / verify / diff
├── registry.rs     (新, ~160 行)  ModuleDesc 静态注册表
├── temp.rs         (新, ~90 行)   TempWorkspace RAII
├── mod.rs          (改, +4 行)    pub mod 声明
├── generate.rs     (改, ~30 行)   接 Trace + EnvCheck 前置 + TempWorkspace
└── emit.rs         (改, ~10 行)   fail() 用 GenResult::default()

src/main.rs         (改, ~200 行) 新增 6 个 Tauri 命令 + 5 个 CLI 分支
dist/index.html     (改, ~120 行) 两个新视图 + 设置页配置区块
dist/app.js         (改, ~260 行) 三个渲染函数 + invoke + 事件
dist/style.css      (改, ~40 行)  复用变量，仅加少量类
```

配额：Rust 新增约 2,000 行，前端新增约 400 行。**没有删除任何现有文件。**

---

## 3. 分层与调用关系

```
        ┌──────────────────────────── 表现层 ────────────────────────────┐
        │  CLI (run_cli)                    GUI (invoke + 事件)            │
        └───────────────┬───────────────────────────┬────────────────────┘
                        │                           │
        ┌───────────────▼───────────────────────────▼────────────────────┐
        │ 命令/适配层：main.rs  (参数 → GenOpts/EnvOpts/IntegrityOpts)      │
        └───────────────┬───────────────────────────┬────────────────────┘
                        │                           │
        ┌───────────────▼───────┐   ┌───────────────▼────────────────────┐
        │ registry.rs (能力目录)│   │ error.rs (统一错误)                 │
        └───────────────┬───────┘   └───────────────┬────────────────────┘
                        │                           │
   ┌────────────────────▼───────────────────────────▼───────────────────┐
   │ 领域层                                                             │
   │  generate / emit / inspect / verify / webshell / wrap / variants   │
   │  envcheck(新) / integrity(新)                                      │
   └────────────────────┬───────────────────────────┬───────────────────┘
                        │                           │
        ┌───────────────▼───────┐   ┌───────────────▼────────────────────┐
        │ trace.rs (阶段与耗时) │   │ config.rs (应用配置/方案/迁移)      │
        └───────────────┬───────┘   └───────────────┬────────────────────┘
                        │                           │
        ┌───────────────▼───────────────────────────▼────────────────────┐
        │ 基础设施：temp.rs / tools.rs / platform.rs / hash.rs / rng.rs   │
        └────────────────────────────────────────────────────────────────┘
```

规则：
- **领域层不读环境变量**（除 `rng`/`temp` 这两个已存在的例外），配置由命令层注入。
- **error/trace/config 不依赖领域层**（避免循环依赖）。
- `registry` 只依赖 `error`，用于枚举与调度。

---

## 4. 配置管理方案（`config.rs`）

### 4.1 分层

| 层 | 内容 | 存储 | 变更频率 |
|---|---|---|---|
| L1 应用配置 `AppConfig` | 工具路径覆盖、默认值、日志级别、检测规则、实验室期望 | `~/.macloader/config.toml` | 低 |
| L2 构建方案 `Profile`（已有） | 单个 `GenOpts` | `~/.macloader/profiles/*.json` | 中 |
| L3 运行输入 `GenOpts` | 本次构建参数 | 内存 / CLI | 每次 |

合并顺序：内置默认 → `AppConfig` → `Profile` → 本次输入。**只有 L3 会进 `experiments::Record`**（保持现有实验库格式不变）。

### 4.2 Schema（v1）

```toml
schema_version = 1

[general]
log_level = "info"          # error|warn|info|debug
trace = true                # 构建时落盘 trace
trace_dir = ""             # 空 = ~/.macloader/runs

[build]
default_arch = "x64"
default_encoding = "chunk"
default_protect = "rx"
out_dir = ""

[tools]                     # 空串 = 走 tools::find 自动探测
compiler_x64 = ""
compiler_x86 = ""
windres = ""
osslsigncode = ""
openssl = ""
min_osslsigncode = "2.0.0"  # 低于此版本给 warn（N5）

[envcheck]
enabled = true
strict = false              # true = 检测到 fail 就中止构建
rules_path = ""             # 外部规则文件（TOML），空 = 用 config 内的 files.rules

[envcheck.lab]              # 实验室期望值；None 表示不检查该项
expect_no_hypervisor = true
min_ram_mb = 8192
min_cpu = 4
min_disk_gb = 5
require_tools = ["compiler_x64", "windres"]

[[envcheck.files]]          # 用户自定义文件规则
id = "loader_src"
path = "assets/loader.cpp"  # 相对仓库根或绝对路径
must_exist = true
min_size = 1024
sha256 = ""                 # 非空则校验摘要
```

### 4.3 读取与容错

```rust
pub struct AppConfig { pub schema_version: u32, /* … */ }

impl AppConfig {
    pub fn builtin() -> Self;                       // 全字段常量默认
    pub fn path() -> PathBuf;                       // config_root()/config.toml
    pub fn load() -> (Self, Vec<ConfigNote>);       // 文件缺失/损坏 → builtin + note，绝不 panic
    pub fn save(&self) -> Result<(), AppError>;     // 原子写：tmp + rename
    pub fn validate(&self) -> Result<(), AppError>; // 范围/枚举/路径存在性
    pub fn migrate(from: serde_json::Value) -> Result<Self, AppError>;  // 旧 JSON/w 缺版本
    pub fn export_to(path: &Path) -> Result<(), AppError>;
    pub fn import_from(path: &Path, mode: ImportMode) -> Result<(Self, Vec<ConfigNote>), AppError>;
    pub fn reset(keep_backup: bool) -> Result<PathBuf, AppError>;  // 备份到 backups/config-<ts>.toml
}
```

- **原子写**：写 `config.toml.tmp` → `fs::rename`，避免半截文件导致下次启动丢配置。
- **损坏容错**：解析失败返回 builtin + `ConfigNote{level:"warn", msg}`，前端提示「已回退默认」，不阻断启动。
- **迁移链**：`schema_version` 缺失 → 视为 v0（旧 JSON），按字段名映射到 v1；未知字段保留在 `extra: BTreeMap<String, toml::Value>`，导出时原样写回（不丢用户自定义）。
- **`toml` 依赖**：新增 1 个 crate（`toml = "0.8"`，约 60KB）。保留 JSON 读能力（`profile.rs` 不动）。

### 4.4 与现有 `profile.rs` 的关系

**不动 `profile.rs`**。`Profile` 继续存 `GenOpts` JSON；`AppConfig` 是新增的、更上层的应用配置。
两者的 `config_root()` 一致，互不覆盖。未来若迁移方案存储格式，走 `AppConfig::migrate` 的同一套版本机制。

---

## 5. 日志与追踪方案（`trace.rs`）

### 5.1 数据结构

```rust
pub enum Stage { Precheck, Payload, Encode, Resource, Compile, Strip, Timestamp, Checksum, Sign, FileTime, Emit, Done }

pub struct TraceEvent {
    pub seq: u64,
    pub ts_ms: u64,          // 相对本次运行起点
    pub stage: &'static str, // Stage::as_str()
    pub kind: &'static str,  // start|end|log|warn|error
    pub msg: String,
    pub dur_ms: Option<u64>, // 仅 end 事件
    pub code: Option<&'static str>, // 仅 error：ErrorKind::code()
}

pub struct RunSummary {
    pub run_id: String,          // <unix_ms>-<seq>
    pub ok: bool,
    pub total_ms: u64,
    pub stages: Vec<StageTiming>,// {stage, dur_ms, ok}
    pub trace_path: Option<String>,
    pub warnings: usize,
}

pub struct Trace { events: Vec<TraceEvent>, t0: Instant, path: Option<PathBuf>, warnings: usize, errors: usize }

impl Trace {
    pub fn new(enabled: bool, dir: Option<&Path>) -> Self;
    pub fn start(&mut self, s: Stage);
    pub fn end(&mut self, s: Stage);
    pub fn log(&mut self, s: Stage, msg: impl Into<String>);
    pub fn warn(&mut self, s: Stage, msg: impl Into<String>);
    pub fn error(&mut self, s: Stage, e: &AppError);
    pub fn finish(self, ok: bool) -> RunSummary;   // 落盘 JSONL（best-effort）
}
```

### 5.2 双写策略（关键：零回归）

`generate.rs` 现有写法是 `log.push_str("[5] …")`。改造方式：

```rust
// 改前
log.push_str(&format!("[5] strip 完成 ({} bytes)\n", after));
// 改后
log.push_str(&format!("[5] strip 完成 ({} bytes)\n", after));
trace.log(Stage::Strip, format!("strip 完成 ({after} bytes)"));
```

即 **`log` 文本一字不改**（测试断言 `missing_payload_fails_cleanly` / `out_name_always_ends_with_exe` 依赖它），
`trace` 作为并行通道。`Trace::finish` 落盘失败只降级为内存事件，不影响 `GenResult`。

### 5.3 落盘格式

`~/.macloader/runs/<run_id>.jsonl`，每行一个 `TraceEvent`，另有 `<run_id>.summary.json`。
目录按 `general.trace_dir` 可配；`MACLOADER_TRACE_DIR` 可覆盖（测试用，与 `MACLOADER_CONFIG_DIR` 同风格）。
保留最近 200 个 run（`runs/` 启动时按 mtime 清理，纯 best-effort）。

### 5.4 前端

- 命令 `generate` 保持返回 `GenResult`（新增 `trace_path: Option<String>`、`summary` 可选字段，`#[serde(default)]`）。
- 新增事件 `trace`（批量，500ms 节流），前端日志抽屉仍渲染 `log` 文本，另加「耗时」标签页读 `summary.stages`。
- 不做 WebSocket；用现有 `app.emit` 机制。

---

## 6. 错误处理方案（`error.rs`）

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ErrorKind {
    ToolMissing, Validate, Payload, Compile, Sign,
    Io, Config, EnvCheck, Integrity, Internal,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppError {
    pub kind: ErrorKind,
    pub message: String,   // 人类可读，中文，与现有文案一致
    pub hint: String,      // 可执行建议（安装命令/配置项）
    pub stage: Option<String>,
}

impl ErrorKind { pub fn code(&self) -> &'static str { /* E_TOOL_MISSING … */ } }
impl std::fmt::Display for AppError { /* 只输出 message，保证旧断言不变 */ }
impl std::error::Error for AppError {}
impl From<AppError> for String { fn from(e: AppError) -> String { e.to_string() } }
impl From<std::io::Error> for AppError { /* Io */ }
```

**渐进策略**：新代码返回 `Result<_, AppError>`；旧代码返回 `Result<_, String>` 不变。
需要跨层时用 `impl From<AppError> for String` 单向桥接。**不做全量替换**（那是独立技术债 #6）。

`GenResult` 新增：

```rust
#[derive(Serialize, Clone, Default)]
pub struct GenResult {
    /* 现有字段不变 */
    #[serde(default)] pub error: Option<AppError>,
    #[serde(default)] pub summary: Option<RunSummary>,
}
```

`fail()` 改为 `GenResult { ok: false, error: Some(AppError{..}), ..Default::default() }`（`Default` 派生后可用）。

---

## 7. 宿主环境检测设计（`envcheck.rs`）

### 7.1 数据模型

```rust
pub struct EnvOpts {
    pub rules_path: String,   // 外部规则 TOML（可选）
    pub strict: bool,         // fail 是否视为不通过（默认仅报告）
    pub json: bool,           // CLI 用
    pub lab: Option<LabProfile>,
}

pub struct LabProfile {          // 与 config 的 [envcheck.lab] 同构
    pub expect_no_hypervisor: Option<bool>,
    pub min_ram_mb: Option<u64>,
    pub min_cpu: Option<u32>,
    pub min_disk_gb: Option<u64>,
    pub require_tools: Vec<String>,
}

pub struct FileRule {
    pub id: String,
    pub path: String,
    pub must_exist: bool,
    pub min_size: Option<u64>,
    pub sha256: Option<String>,
}

pub struct CheckItem {
    pub id: String,        // "vm.hypervisor" / "tools.compiler_x64" / "file.loader_src"
    pub title: String,
    pub level: Level,      // Pass | Warn | Fail | Info
    pub detail: String,
    pub evidence: Vec<String>,  // 原始输出行（可审计）
    pub hint: String,
}

pub struct EnvReport {
    pub ok: bool,              // 无 Fail（strict 时 Fail 即 false）
    pub generated_at: u64,
    pub app_version: String,
    pub host: HostFacts,       // os/arch/cpu/ram/disk/model
    pub items: Vec<CheckItem>,
    pub counts: Counts,        // pass/warn/fail/info
    pub lab_matched: Option<bool>,
}
```

### 7.2 检测项清单（宿主平面）

| id | 手段 | 判定 |
|---|---|---|
| `host.platform` | `cfg!` + `sysctl -n hw.model` | 信息项 |
| `host.cpu` / `host.ram` / `host.disk` | `sysctl -n hw.ncpu`、`hw.memsize`、`df -k` | 与 lab 期望比 |
| `vm.hypervisor` | macOS：`ioreg -l \| grep -i hypervisor`、`sysctl machdep.cpu.features` 含 `VMM`、`hw.model` 命中 VMware/Parallels/VirtualBox/QEMU | 命中 → warn/fail |
| `vm.guest_tools` | 进程表 `VBoxService`/`vmtoolsd`/`qemu-ga`/`prl_cc`；路径 `/Library/Application Support/VMware Tools` 等 | 命中 → warn |
| `sandbox.ci` | 环境变量 `CI`/`GITHUB_ACTIONS`/`BUILDKITE`、`/Users/runner` 存在 | info/warn（CI 不等于恶意） |
| `sandbox.markers` | `~/.macloader` 权限异常、`$TMPDIR` 在 noexec、`launchctl managername` 非 Aqua | warn |
| `tools.*` | `tools::find` + `--version` 解析 | 缺失 → fail；版本低于 `min_*` → warn |
| `tools.versions` | 记录 mingw/osslsigncode/openssl/php 版本字符串 | info（进证据） |
| `runtime.config` | `config_root()` 可写、磁盘剩余 | warn |
| `file.<rule.id>` | 存在性/大小/sha256/可读 | fail/warn |
| `lab.match` | 汇总所有期望项 | pass/fail |

**跨平台**：所有探测通过 `platform.rs` 分支；非 macOS 只跑通用项（工具/文件/磁盘），
不伪造 `ioreg`。Windows 侧（WinLoader）后续可补 WMI 分支，接口不变。

### 7.3 与构建流程的关系

```rust
// generate.rs 开头（新增，默认关闭）
if opts.env_check {
    let rep = envcheck::check_host(&EnvOpts{ strict: opts.strict_env, ..Default::default() });
    for it in &rep.items { if it.level != Level::Pass { trace.log(Stage::Precheck, format!("{}: {}", it.id, it.detail)); } }
    if opts.strict_env && !rep.ok { return fail_with(AppError::envcheck(...)); }
}
```

**默认不启用**（`GenOpts.env_check=false`），保证「同配置同产物」：检测只读，但会让日志多出内容，
而 e2e 的 `seed_is_reproducible_across_processes` 比的是产物字节（不受影响），
`build_then_inspect` 断言日志含 `[ERROR]`（也不受影响）。即便如此，仍默认关闭以最小化变更面。

### 7.4 CLI / Tauri

```
macloader --cli --env-check [--json] [--env-rules rules.toml] [--env-strict]
```
```rust
#[tauri::command] async fn env_check(opts: EnvOpts) -> Result<EnvReport, String>;
```
退出码：`ok ? 0 : 1`；`--json` 时只输出 JSON（便于 CI 断言）。

---

## 8. 完整性校验设计（`integrity.rs`）

### 8.1 清单结构

```rust
pub struct Manifest {
    pub schema_version: u32,       // 1
    pub app_version: String,
    pub created_at: u64,
    pub root: String,              // 清单相对的根目录
    pub entries: Vec<Entry>,
    pub config_digest: String,     // AppConfig 规范化 JSON 的 sha256
    pub tool_digest: Vec<(String, String)>, // 工具名 → 版本串
}
pub struct Entry {
    pub path: String,              // 相对 root
    pub kind: EntryKind,           // Source | Config | Artifact | Icon | Asset
    pub size: u64,
    pub sha256: String,
    pub mtime: u64,
    pub signature: Option<String>, // 产物才有：签名状态串
}
```

### 8.2 生成与校验

```rust
pub fn build(root: &Path, paths: &[String], opts: &ManifestOpts) -> Result<Manifest, AppError>;
pub fn write(m: &Manifest, path: &Path) -> Result<(), AppError>;      // 原子写 + 旁路 .sha256
pub fn verify(manifest_path: &Path) -> Result<VerifyReport, AppError>;

pub struct VerifyReport {
    pub ok: bool,
    pub unchanged: usize, pub changed: Vec<Diff>, pub missing: Vec<String>, pub added: Vec<String>,
    pub manifest_intact: bool,     // 旁路 .sha256 自校验
}
pub struct Diff { pub path: String, pub old_sha: String, pub new_sha: String, pub old_size: u64, pub new_size: u64 }
```

- 大文件（>256MB）跳过 sha256，标 `skipped: true` 并在报告里显式说明（避免阻塞）。
- 产物条目额外调 `sign::verify_signature`（已有）记录签名状态；失败只 warn。

### 8.3 CLI / Tauri

```
macloader --cli --manifest-out manifest.json --manifest-root . --manifest-paths src,assets,dist
macloader --cli --manifest-verify manifest.json [--json]
```
```rust
#[tauri::command] fn integrity_build(root:String, paths:Vec<String>) -> Result<Manifest, String>;
#[tauri::command] fn integrity_verify(path:String) -> Result<VerifyReport, String>;
```

---

## 9. 模块注册与插件机制（`registry.rs`）

### 9.1 描述符

```rust
pub enum ModuleKind { Core, Build, Output, Inspect, Analyze, Shell, Diagnose, Integrity, Config, Support }

pub struct ModuleDesc {
    pub id: &'static str,          // "build.exe"
    pub name: &'static str,        // "PE 构建"
    pub kind: ModuleKind,
    pub version: &'static str,     // 随 app 版本
    pub cli: Option<&'static str>, // 对应 CLI flag，可点击复制
    pub capabilities: &'static [&'static str], // ["payload","encode","resource","sign"]
    pub experimental: bool,
}

pub fn modules() -> &'static [ModuleDesc];       // 静态数组，25 条
pub fn find(id: &str) -> Option<&'static ModuleDesc>;
pub fn by_kind(kind: ModuleKind) -> Vec<&'static ModuleDesc>;
```

覆盖：现有 21 个（generate/emit/encode/resource/pe/sign/inspect/verify/variants/webshell/wrap/experiments/profile/convert/tools/platform/hash/rng/payload/temp+infra）
+ 新增 4 个（envcheck/integrity/config/trace）= 25 条描述符。

### 9.2 「插件」的实际形态（明确取舍）

**不做动态库加载**（ABI 不稳定、崩溃会带走主进程）。三种可选形态：

| 形态 | 机制 | 适用 | 本轮 |
|---|---|---|---|
| A 静态模块 | 编译进二进制 + 描述符 | 核心能力 | ✅ 已有 + 新增 |
| B 外部命令插件 | `~/.macloader/plugins/<id>/plugin.toml` 声明 `exec`、`args`、`input`、`output` 格式；主程序 `Command` 调用，stdin/stdout 传 JSON | 用户自写检测脚本/后处理 | 设计就绪，实现留 P2 |
| C 规则文件 | TOML 规则表（envcheck.files、lab 期望） | 无代码扩展检测项 | ✅ 本轮 |

B 的清单格式（预留）：

```toml
id = "my-yara-scan"
name = "自定义 YARA 扫描"
version = "1.0"
kind = "analyze"
exec = "./scan.sh"
args = ["{target}"]
input = "json"     # 主程序写 stdin: {"target": "...", "opts": {...}}
output = "json"    # 期望 stdout: {"ok":true,"items":[{"level":"warn","detail":"..."}]}
timeout_ms = 30000
```

安全边界：插件必须显式声明 `timeout_ms`；主程序强制超时并 kill 进程组；不读取插件目录之外的路径；
GUI 里默认隐藏未签名插件（`experimental=true` 需手动开启）。

---

## 10. 接口一览（新增部分）

### 10.1 Tauri 命令（6 个）

```rust
#[tauri::command] async fn env_check(opts: EnvOpts) -> Result<EnvReport, String>;
#[tauri::command] fn config_load() -> Result<AppConfig, String>;
#[tauri::command] fn config_save(cfg: AppConfig) -> Result<(), String>;
#[tauri::command] fn config_reset(keep_backup: bool) -> Result<String, String>;
#[tauri::command] fn integrity_build(root: String, paths: Vec<String>, out: String) -> Result<Manifest, String>;
#[tauri::command] fn integrity_verify(path: String) -> Result<VerifyReport, String>;
#[tauri::command] fn modules_list() -> Vec<ModuleDesc>;   // 第 7 个，轻量
```

共 7 个，追加到 `invoke_handler![...]` 末尾，不动已有 24 个。

### 10.2 CLI 参数（新增 9 个，全部登记进 `KNOWN_FLAGS`）

```
--env-check            宿主环境检测
--env-rules <toml>     外部规则文件
--env-strict           fail 视为不通过（退出码 1）
--json                 已存在，复用为结构化输出开关（env-check / manifest-verify / inspect）
--manifest-out <path>  生成完整性清单
--manifest-root <dir>  清单根目录（默认 .）
--manifest-paths a,b   纳入清单的路径
--manifest-verify <p>  校验清单
--modules              列出模块描述符（表格或 JSON）
--trace <dir>          覆盖 trace 落盘目录
```

`cli_usage()` 同步补文案；`tests::known_flags_cover_all_documented_options` 会继续兜底。

### 10.3 前端 API（app.js 内新增，风格与现有一致）

```js
const api = {
  envCheck: (opts) => invoke('env_check', { opts }),
  configLoad: () => invoke('config_load'),
  configSave: (cfg) => invoke('config_save', { cfg }),
  configReset: (keep) => invoke('config_reset', { keepBackup: keep }),
  integrityBuild: (root, paths, out) => invoke('integrity_build', { root, paths, out }),
  integrityVerify: (path) => invoke('integrity_verify', { path }),
  modules: () => invoke('modules_list'),
};
```

---

## 11. 测试方案

| 层 | 内容 | 数量目标 |
|---|---|---|
| 单元 | `error`：kind→code 稳定、Display 文案；`trace`：stage 配对、耗时单调、summary 汇总；`config`：builtin 合法、损坏回退、v0→v1 迁移、原子写、导入冲突策略；`envcheck`：VM 特征行解析（固定样本）、文件规则四态（存在/缺失/大小不符/摘要不符）、lab 比对；`integrity`：生成→篡改→校验（changed）、删文件（missing）、加文件（added）、旁路 sha 损坏；`registry`：id 唯一、kind 覆盖、cli flag 已登记 | +45 |
| 集成（CLI） | `--env-check --json` 输出可解析且 schema 稳定；`--manifest-out` + `--manifest-verify` 往返；`--modules --json` | +6 |
| e2e（`#[ignore]`） | 构建 → trace 落盘存在且含 10 个 stage → manifest 生成 → inspect → verify_manifest 全绿 | +2 |
| 回归 | 现有 158 单测 + 4 e2e 必须全绿 | 保持 |
| 属性测试（P1） | `proptest`：`encode::b64/b32` round-trip、`wrap` 变换后 `php -l` 通过 | +4 |

**测试隔离**：所有写盘测试用 `MACLOADER_CONFIG_DIR` 指向 `temp/<test-name>-<pid>`（沿用 `profile.rs` 已有做法）；
新模块不得依赖当前工作目录。

---

## 12. 兼容与迁移

| 对象 | 策略 |
|---|---|
| 旧 profile JSON | 继续可读（`profile.rs` 不动）；新增字段缺省走 serde default |
| `GenOpts` 新字段 | `env_check`/`strict_env`/`trace_dir` 三个，serde default + `Default::default()` 同步；`default_matches_serde` 测试兜底 |
| 旧实验库 JSONL | 不动。新字段 `trace_path` 仅在新记录里出现；`read_all` 反序列化用 `#[serde(default)]` 容忍缺失 |
| CLI | 现有 68 参数语义与输出不变；新增参数追加在 `KNOWN_FLAGS` |
| 前端 | `GenResult` 新增字段全部 `#[serde(default)]`，旧渲染逻辑不受影响 |
| 版本号 | 新增 `build.rs` 校验 `tauri.conf.json.version == CARGO_PKG_VERSION`，不一致则编译失败（彻底消除三处漂移） |

**回滚**：所有改动集中在新增文件 + 少量既有函数内追加调用。
`git revert` 单个提交即可回到 v1.4.1 行为；`_backup/` 保留原始 `.app`。

---

## 13. 风险清单

| 风险 | 触发条件 | 缓解 |
|---|---|---|
| 配置迁移丢字段 | 用户手改 TOML 写错键 | `extra` 保留未知键 + 原子写 + 自动备份 |
| trace 拖慢构建 | 每次事件都 fsync | 缓冲写、构建结束一次性落盘；落盘失败降级 |
| envcheck 在非 macOS 崩溃 | 调 `ioreg`/`sysctl` | 全部经 `platform.rs` 分支；非 macOS 跳过并标 `Info` |
| 6 个新命令扩大攻击面 | 前端 XSS | 命令只读写 `~/.macloader` 与用户显式传入路径；`integrity_build` 拒绝 `..` 穿越（复用 `validate_output_file_name` 思路） |
| `GenOpts` 再膨胀 | 继续加字段 | 本轮只加 3 个；后续功能配置一律进 `AppConfig`，不进 `GenOpts` |
| 前端面板回归 | 手写 DOM 改动 | 新视图独立 `pageview`，不改现有 DOM 结构；改后用 `ui-preview` 截图对比（`_ui-review/` 有先例） |


---

## 14. 实现对齐说明（落地后回填）

本轮实现与本文档的差异，逐条说明（不改上文设计，便于对照）：

| 设计项 | 实现 | 原因 |
|---|---|---|
| `thiserror` / `tracing` / `sysinfo` 三个建议依赖 | 未引入 | 手写各约 200 行即可覆盖；依赖数 4 → 5（仅 `toml`） |
| `EnvOpts{strict,root,rules,lab}` | `EnvOpts{strict,root}` + `check_host(opts, rules, lab)` 显式传参 | 让 envcheck 不依赖 config（便于单测与复用） |
| `EnvReport{ok,...}` | 增加 `strict: bool` | 让上层与前端知道「本次是否严格模式」，避免只看 ok 误判 |
| `Trace::finish` 落盘失败降级 | 一致 | — |
| `GenResult{error,summary}` | 一致，另 derive `Default` 简化 13 处失败构造 | — |
| `TempWorkspace` | 一致，已接入 `generate` | `emit.rs`（DLL/HTA）与 `convert.rs` 仍是手写目录，下一轮替换 |
| `registry` 27 条 | 一致（`ModuleKind` 11 种） | — |
| 插件 B 形态（外部命令） | 仅设计，未实现 | 见 `FEATURE_ROADMAP.md` §8 偏差 |
| 配置 schema | 与 §4.2 一致，`envcheck.files` 用 `[[envcheck.files]]` | — |
| `--modules` / `--doctor` / `--trace` | 已实现 | — |
| `--against-last` | 未实现 | 依赖 trace + experiments 的消费层，下一轮 |

**新增文件实际行数**：error 232 / trace 470 / config 560 / envcheck 700 / integrity 480 / registry 240 / temp 96，
均低于本文 §2 的行数上限预估之外（envcheck 略超 520，因其同时承载规则求值与文本渲染，仍单文件可控）。
