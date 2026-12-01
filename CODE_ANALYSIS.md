# MacLoader 核心代码分析（CODE_ANALYSIS）

> 所有结论均来自实际代码阅读（非文件名推测），标注 `文件:行号`。
> 覆盖：`main.rs`、`builder/` 21 个模块、`assets/loader.cpp`、`dist/app.js`、`dist/shell.js`。

---

## 一、核心数据结构

### 1.1 `GenOpts` —— 全系统的单一输入结构（`builder/mod.rs:64-184`）

40 个字段，全部 `#[serde(default = ...)]`，构成"前端 / CLI / 方案文件 / 批量 JSON / 配置导入"五个入口的共同契约。

| 分组 | 字段 | 默认值 | 语义 / 取值域 |
|---|---|---|---|
| 载荷 | `payload` | `""` | 文件路径，或 `msf:` / `donut:` 规格 |
| 输出 | `out_dir` / `out_name` | `""` / `""` | 空则 `.` / `loader.exe`（`generate.rs:182-196`） |
| 目标 | `arch` | `x64` | `x64|x86`（`mod.rs:346`） |
| 编码 | `encoding` | `chunk` | `auto|uuid|b64|b32|chunk|chunk_r|raw`（`mod.rs:347`） |
| | `obfuscate` | `true` | 是否追加随机垃圾翻译单元 |
| | `cipher` | `xor` | `xor|chacha20`（`mod.rs:357`） |
| | `xor_key` | `None` | `Option<u32>`，取低 8 位 |
| 执行 | `mode` | `direct` | `direct|fiber|callback|auto`（`mod.rs:348`） |
| | `protect` | `rx` | `rx|rwx|auto`（`mod.rs:351`） |
| | `inject` / `inject_target` | `none` / `""` | `none|remote|apc|earlybird`（`mod.rs:358`） |
| 加载 | `load_mode` | `embed` | `embed|remote|local`（`mod.rs:349`） |
| | `remote_url` / `local_path` | `""` | 远程 URL / 外置载荷相对路径 |
| | `payload_hmac` | `true` | 外置/远程载荷完整性 |
| | `beacon_delay_ms` | `0` | 首连前 sleep，上限 3,600,000（`mod.rs:407-412`） |
| 规避 | `harden` | `[]` | 7 项子集（`mod.rs:355`） |
| | `stomp_dll` | `""` | 空则 `winhttp.dll`（`generate.rs:95-100`） |
| | `anti_action` | `off` | `off|exit|weighted|delay-exit`（`mod.rs:364`） |
| | `anti_threshold` | `60` | 0-100（`mod.rs:404-406`） |
| | `guard_file` / `guard_mode` | `""` / `require` | 门禁规则串，最多 8 条 |
| 伪装 | `icon` | `lib:notepad` | `lib:<name>` / 路径 / 空 |
| | `preset` | `""` | 8 种（`mod.rs:365-367`） |
| | `manifest` | `""` | `""|asInvoker|requireAdministrator` |
| | `decoy` | `""` | 诱饵 PDF 路径 |
| | `res_full` | `true` | 是否写 VERSIONINFO + manifest |
| | `time_mode` / `time_value` | `random` / `2024-11-15T08:30` | `none|custom|random` |
| 签名 | `sign` | `true` | Authenticode |
| | `cert_subject` / `tsa_url` | `""` / `http://tsa.wotrus.com` | 空 subject 按图标推导 |
| | `pfx` / `pfx_pass` | `""` | 外部证书；**明文口令字段** |
| | `sign_alg` | `sha256` | `sha256|sha1` |
| 形态 | `emit` | `exe` | `exe|dll|hta`（`mod.rs:356`） |
| | `console` | `false` | 控制台子系统 |
| | `show_errors` | `true` | `-DSHOW_ERRORS` |
| 诊断 | `trace` | `false` | 落盘 JSONL |
| | `verify_backend` / `verify_cmd` / `verify_timeout` | `""` / `""` / `30000` | **构建链路从不读取**，仅 CLI `--verify` 用 |

**健壮性设计（值得保留）**：手写 `Default`（`mod.rs:186-241`）而非 `derive`，并用 `default_matches_serde` 测试（`mod.rs:611-620`）钉住"`{}` 反序列化结果 == `Default::default()`"。这是本项目质量最高的设计之一。

### 1.2 `GenResult` —— 输出结构（`builder/mod.rs:303-323`）

```rust
pub struct GenResult {
    ok: bool, log: String, output: String, size: u64,
    uuid_count: usize, key: u8, payload_file: String, time_ts: u32,
    sha256: String, payload_sha256: String,
    error: Option<AppError>,        // #[serde(skip_serializing_if)]
    summary: Option<RunSummary>,    // #[serde(skip_serializing_if)]
}
```

**不一致点**：`summary` 注释写"未启用追踪时为 None"（`mod.rs:320-322`），但 `generate()` 无条件 `r.summary = Some(trace.finish(...))`（`generate.rs:35`），即使 `opts.trace == false`。前端也完全不消费 `sha256`/`payload_sha256`/`error`/`summary`（只读 8 个字段）。

### 1.3 `AppError` / `ErrorKind`（`builder/error.rs:15-153`）

- 10 个 `ErrorKind`：`ToolMissing / Validate / Payload / Compile / Sign / Io / Config / EnvCheck / Integrity / Internal`。
- 双映射：`code()` → `E_TOOL_MISSING`（CLI 稳定码，`error.rs:42-55`）；`as_str()` → `tool_missing`（serde，`error.rs:57-70`）。
- `Display` 只输出 `message`（`error.rs:149-153`），`full_text()` 才拼 `hint`。

**实际生产路径只产生 `Internal`**：`generate.rs:43-51` 的 `failk`/`fail` 一律用 `ErrorKind::Internal`，`emit.rs:31-32` 同。因此 `ToolMissing/Validate/Payload/Compile/Sign/Integrity` 六个变体**从未被生产**——前端若按 `E_TOOL_MISSING` 分支永远走不到。

### 1.4 `AppConfig`（`builder/config.rs:162-201`）

`schema_version` + `general` + `build` + `tools` + `envcheck` + `extra`（未知顶层键保留）。

三个值得保留的工程实践：
1. **损坏即回退**，绝不阻断启动（`config.rs:225-277`），并返回 `Vec<ConfigNote>` 而非 `Err`。
2. **原子写**：`tmp` 写完后 `rename`（`config.rs:286-290`）。
3. **未知键不静默丢弃**：进 `[extra]` 并 warn（`config.rs:253-260`）。

**但有半成品**：`build.default_arch/default_encoding/default_protect/out_dir` 无任何消费点；`envcheck`（含 `LabCfg`/`FileRuleCfg`）整块无消费点（`main.rs:897` 注释自认"模块已移除，字段保留兼容"）；`tools.compiler_x64` 等覆盖路径也无人读取（`tools.rs` 只按名字查 PATH）。

### 1.5 `Record`（`experiments.rs:20-52`）与 `RunSummary`（`trace.rs:111-121`）

- `Record.opts` 存**完整 `GenOpts`**；`pfx_pass` 在落盘前被替换为 `"***"`（`experiments::append`，
  2026-11 修复）。历史行不回改，仍可能含旧明文。
- `RunSummary.stages: Vec<StageTiming{stage,dur_ms,ok}>`，`trace.rs:89-94`。

---

## 二、关键函数逐个分析

### 2.1 `generate()` / `generate_inner()`（`generate.rs:27-663`，798 行）

**这是全项目最长、最核心、也最需要重构的函数。**

签名：`fn generate_inner(opts: &GenOpts, trace: &mut Trace) -> GenResult`

执行过程见 ARCHITECTURE §3.1。这里补充**代码级要点**：

1. **错误处理模式**：闭包 `failk(kind, msg, log)` 统一构造失败结果，`log` 末尾追加 `"[ERROR] {msg}"`（`generate.rs:43-48`）。所有失败点都是 `return fail(...)`，无 `?` 传播 → 无法用 `?` 串联，也无法自动带 kind。
2. **随机消费顺序即协议**：`auto` 编码（`:122-128`）→ chacha key/nonce（`:130-134`）→ hmac_key 随机种子（`:137-138`）→ key（`:139-147`）。顺序一旦调整，`MACLOADER_SEED` 的可复现产物就变了（`encode.rs:154` 注释也强调"切分与随机数的消费顺序固定"）。
3. **`stomp × protect` 互斥**在 Rust 侧强制（`:101-114`），理由写在注释里（改已签名 DLL 页属性 + RWX 行为扎眼）。
4. **`local` 模式强制 HMAC**：`:355-360` 与实际宏注入 `:402-407` 两处，注意 `collect_loader_macros` 只看 `payload_hmac`，local 需额外补 `-DPAYLOAD_HMAC`。
5. **临时目录用 RAII**（`:209-213`），`keep` 时 `into_path()` 交出所有权（`:496-500`）。
6. **后处理顺序有强约束**：`patch_timestamp` → `clear_checksum` → `sign` → `set_file_time`（`:526-634`）。注释解释了为什么 CheckSum 必须归零才能种子复现（`:563-572`）。
7. **签名失败不致命**（`:619-621`），只写"已跳过"。

**可拆分点**（对二开有用）：`prepare_payload` / `plan_encoding` / `write_sources` / `build_args` / `postprocess` 五段几乎是线性独立的，可无痛抽函数。

### 2.2 `collect_loader_macros()`（`mod.rs:461-528`）

**这是全项目最重要的"防漂移"设计**：EXE（`generate.rs:401`）与 DLL（`emit.rs:168`）共用同一份 `GenOpts → -D` 映射。

但仍有 3 处漏网（已在 ARCHITECTURE §2.3 列出）：`load_mode`、`pfx`/`sign_alg`、`preset`/`manifest` 不在宏里，而在各自链路里手写，于是 DLL 链路整段缺失。

### 2.3 编码器族（`encode.rs`）

| 函数 | 行 | 输入 → 输出 | 关键点 |
|---|---|---|---|
| `b64_encode` | 10-32 | `&[u8]` → `String` | 标准字母表，RFC 4648 向量测试（`:725-733`） |
| `rand_alphabet` | 37-46 | — → `[u8;32]` | Fisher-Yates 洗牌标准 base32 字母表，用于抹掉"标准 base32 串"特征 |
| `b32_encode_custom` | 48-84 | — → `String` | 5 字节 → 8 字符，`keep` 表处理 padding |
| `c_escape` | 93-107 | `&str` → `String` | 转义 `" \ \n \r \t`，其余非可打印走 `\NNN` 八进制。**这是修过一个真实 bug 的地方**（注释 `:88-92`：旧实现直接塞引号导致 C 源码编译失败） |
| `gen_parts_c` | 111-146 | — → C 源码 | 随机 28-96 字符切段，避免长连续串。注释记录了旧版"切点回退写成 `i += 1` 导致死循环"的 bug（`:117-119`） |
| `plan_chunks` | 155-182 | `&[u8]` → `Vec<ChunkPlan>` | 3-7 块，每块独立 key（1..=254），可选倒序 |
| `gen_chunks_c` | 184-213 | — → C 源码 | 生成 `g_chunks/lens/keys/flags/_n` 五组符号 |
| `to_uuids` | 218-231 | `&[u8]` → `Vec<String>` | 按 Windows GUID 小端字段序排版（`b[3],b[2],b[1],b[0]`…） |
| `gen_random_tu` | 237-272 | — → C 源码 | 4-12 个随机算术函数 + 静态构造器调用 + 256-2048 字节随机数组（**元素数强制 16 的倍数**，修过越界读，注释 `:255-256`） |
| `gen_payload_src_ex` | 469-577 | 载荷 + 参数 → `(源码, 宏名)` | 6 种形态的统一出口；chacha 时强制 `key=0`（`:480`） |
| `chacha20_block` / `chacha20_xor` | 601-641 | — | RFC 7539 完整实现，有官方向量测试（`:684-699`） |
| `gen_guard_src` | 286-377 | 规格串 → C 源码 | 手写 `:` 转义解析器（`\:`），4 种 kind，最多 8 条 |
| `gen_local_src_ex` / `gen_remote_src_ex` | 418-446 / 651-675 | — | 分离加载的最小源码 |

**编码器的共性设计**：每个 `gen_*` 都返回"一段 C 源码 + 一个宏名"，宏名由 loader.cpp 的 `#if defined(ENC_*)` 消费。测试 `every_encoding_emits_a_macro`（`encode.rs:979-990`）保证六种形态都产出宏与长度符号。

### 2.4 `resource::build_res_obj_ext()`（`resource.rs:134-241`）

签名：`(icon: Option<&str>, tmp: &Path, arch: &str, full: bool, decoy: Option<&str>, preset: &str, manifest_level: &str) -> Result<PathBuf, String>`

流程：写 `app.ico` → （`full` 时）生成 `VERSIONINFO`（双语 040904B0 / 080404B0，7 个 VALUE）→ manifest（提权级别白名单，仅 `requireAdministrator` 透传）→ 诱饵 PDF（仅校验前 5 字节 `%PDF-`）→ 写 `app.rc` → `windres app.rc -O coff -o app_icon.o`。

**调用方式安全**：`Command::new(wr).current_dir(tmp).args(["app.rc","-O","coff","-o"])`（`:232-237`），源文件用相对名，无 shell，`.rc` 文本只插入固定文件名与常量元数据 → **无路径/参数注入**。

**两处一致性问题**：
1. `PRESET_VALUES` 白名单（`mod.rs:365-367`）不含 `pdf`/`word`/`excel`/`ppt`，但 `resource.rs:35-40` 为它们定义了预设 → 只能经 `icon=lib:pdf` 走图标推导分支生效。
2. `resource.rs:64-67` 的 `match company { "Adobe Inc." => "US", _ => "US" }` 是**恒等分叉的死代码**。

### 2.5 `pe::patch_timestamp()`（`pe.rs:71-126`）

手写 PE 解析：`e_lfanew`（`0x3c`）→ `IMAGE_FILE_HEADER.TimeDateStamp`（`e+8`）→ 判断 `magic==0x20b`（PE32+）→ 定位 DataDirectory[6]（DEBUG）→ RVA→文件偏移（遍历节表）→ 按 28 字节步长改每个 `IMAGE_DEBUG_DIRECTORY.TimeDateStamp`。

**风险点**：`while p + 28 <= end`（`:115`）不校验该 RVA 是否真指向 debug 目录数组（若 DataDirectory[6] 指向别的结构，会按 28 字节硬改），但 `size` 字段限制了上界，实际影响有限。返回值 `patched` 用于日志"改写 N 处"（**[实测] 一次构建报 1 处**）。

### 2.6 `sign::ensure_cert()` / `sign_exe_ex()` / `verify_signature()`（`sign.rs`）

> 2026-11 更新：证书目录/文件权限、口令传递方式、可信判定均已修复（见 `SECURITY_REVIEW.md` §〇）。
> `SigCheck` 现为四字段：`signed` / `integrity` / `trusted` / `detail`，判定逻辑抽成纯函数
> `classify(text, completed, current, calculated)`，有 7 条回归测试覆盖自签/真链/未签名/摘要不符/缺摘要行/链失败。

细节与风险见 SECURITY_REVIEW §1。代码要点：

- 缓存键 `codesign-{safe(subject)}-{sha256(subject)[..12]}`（`:28-40`），四个文件 `.pfx/.key/.crt/.pass`。
- 口令：32 随机字节 → hex，写 `.pass`，**仅 Unix 才 chmod 0600 且错误被吞**（`:44-51`）。
- `openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -addext …`（`:76-99`）。
- `openssl pkcs12 -export -passout pass:<PW>`（`:110-124`）→ **口令进 argv**。
- `osslsigncode sign -pass <PW> … -ts <tsa>`（`:157-186`），多 TSA 逐个试，全失败降级无时间戳。

### 2.7 `verify::verify()`（`verify.rs:84-246`）

三后端（wine / native / command），超时用 `try_wait` 50ms 轮询 + `kill`（`:175-203`），stdout/stderr 并发读防管道死锁（`:156-173`），尾部截断 8KB/4KB（`:213-214`）。

**核心缺陷**：`ok = marker_seen && !timed_out`（`:235`）——**完全不看退出码**。退出码非 0 时写 `error` 但仍 `ok=true`（`:227-231`）；被信号杀死时 `code()==None`，marker 存在即判通过。

### 2.8 `Trace`（`trace.rs:140-346`）

`start/end` 用 `open: Vec<(Stage, Instant)>` 栈式配对；`end` 找不到配对时**伪造 0ms 记录**（`:188-193`）；`finish` 把未闭合阶段按 `ok:false` 补齐（`:243-251`）。落盘两份：`{run_id}.jsonl`（事件流）+ `{run_id}.summary.json`，保留 200 组（`:312,323-346`）。

**未接线**：`run_id()/events()/total_ms()` 全部 `#[allow(dead_code)]`，前端也拿不到流式进度。

### 2.9 `secure_fs`（`secure_fs.rs`，176 行，2026-11 新增）

把「敏感文件必须 0600、目录必须 0700、写入必须原子」收敛成 4 个函数，替换原先散落各处的
`fs::write`：

```rust
pub fn ensure_dir_private(dir: &Path) -> io::Result<()>;  // create_dir_all + 0700
pub fn restrict(path: &Path);                             // chmod 0600（非 Unix 空操作）
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()>; // tmp(0600) → rename
pub fn redact_secrets(value: &mut serde_json::Value);     // pfx_pass → "***"
```

接入点与理由：

| 调用方 | 位置 | 修的是什么 |
|---|---|---|
| `sign::ensure_cert` | 目录 0700；`.crt/.key/.pfx/.pass` 全 0600；缓存命中路径也修正历史文件 | 私钥是**未加密 PEM**，0600 是唯一防线 |
| `sign_exe_ex` | 自签改用 `-certs/-key`，口令不进 argv | 进程列表可见问题 |
| `temp::TempWorkspace::new` | `create_dir`（排他）+ 0700 | 防止复用预置目录；工作区含明文编码载荷与密钥 |
| `profile::save/save_last` | 0700 目录 + 0600 文件（保留真实口令，否则载入方案要重输） | 方案文件含 `pfx_pass` |
| `experiments::append` | 落盘前 `redact_secrets` + 文件 0600 | 历史记录无回放需求，不该存口令 |

设计取舍：非 Unix 上权限位无意义，函数退化为普通写入但**接口保持一致**，避免调用方到处 `#[cfg]`。

### 2.10 `stealth`（`stealth.rs`，生成期字符串/标识符改造）

不是运行期模块，而是**构建产物之前对 `loader.cpp` 源码做的两道变换**，由 `generate.rs` 与
`emit.rs` 在写临时源码时调用：

| 函数 | 作用 | 保证 |
|---|---|---|
| `harden_strings` | `R(k32,"VirtualAlloc")` → `R_H(k32,H_VIRTUALALLOC)`；`djb2("x")` → `H_X`；`resolve_ssn("Nt…")` → `resolve_ssn_h(H_NT…)`；并插入 `#define H_*` 数值表 | 与 `loader.cpp` 的 `djb2`（ASCII 大写转小写）逐位一致；有 10 条单测 |
| `polymorph` | 把 `RENAMEABLE` 里的私有标识符整体换成每构建随机的 `fXXXXXXXX` | 跳过字符串/字符字面量与注释；不动 `extern "C"` 符号、`guard_rule_t`、`obf_wstr_t`、入口函数 |
| `gen_strob` | 生成 `strob.cpp`：进程名/窗口/VM 痕迹/用户名四张 `obf_wstr_t` 表 | 布局与 loader 侧同名 struct 一致；每条独立 4 字节轮换密钥 |
| `gen_remote_obf` | 把远程 URL 生成为密文符号 | loader 在 `#if defined(STROB)` 分支解码到栈缓冲 |

**实测**：默认构建的产物里 `loader` 自身贡献的 API 名字面量为 0（`strings` 中仅剩 mingw CRT 自带的 3 条）；
`--no-obf` 对照组仍有 12 处；UTF-16 黑名单串在 `--no-obf` 下可检出、开启后为 0。

### 2.11 `registry::modules()`（`registry.rs:76-98`）

17 条静态描述（`core.*6 / build.*3 / encode.*2 / sign.*2 / verify.*1 / analyze.*1 / config.*1 / trace.*1`）。**[实测] `--cli --modules` 输出确认 17 条，且中文列宽错位**（`{:<22}` 按字符而非显示宽度）。

**定性**：文件头自认"本表是**描述**，不是调度器"（`:7-8`）。新增模块仍需改 `pub mod`（`mod.rs:21-40`）+ `invoke_handler`（`main.rs:976-1000`）+ `KNOWN_FLAGS`（`main.rs:397-462`）三处。

---

## 三、`loader.cpp` 核心逻辑（2,337 行）

### 3.1 入口三分支

| 形态 | 入口 | 行 |
|---|---|---|
| `-mconsole`（默认） | `main(argc, argv)` → `loader_main(argc, argv)` | `:2300-2305` |
| `-mwindows -DGUI_MODE` | `WinMain` → `loader_main(__argc, __argv)` | `:2294-2299` |
| `-shared -DLOADER_DLL` | 导出 `Run()`/`Load()`；`DllMain` 在 `DLL_PROCESS_ATTACH` 起线程跑 | `:2312-2337` |

GUI 形态有编译期防呆：无任何载荷宏时 `#error`（`:109-113`）。

### 3.2 `loader_main` 九步（`:1947-2289`）

| 步 | 内容 | 行 |
|---|---|---|
| 0 | mode 解析（**编译期宏优先**，修过"GUI 双击 argc==1 导致 fiber/callback 成死选项"的 bug） | `:1951-1979` |
| 0a | kernel32 定位 + `MessageBoxA` 动态解析 | `:1981-1987` |
| 0b | 门禁 `guard_check` → 反分析 `anti_analysis` → `beacon_delay`（**在下载之前**，避免沙箱先看到回连） | `:1989-1999` |
| 0c | 诱饵 PDF 释放并 `ShellExecuteA("open")` | `:2002-2006,1857-1941` |
| 1 | 取密文：内嵌符号 / 远程 WinHTTP / 本地文件；HMAC 校验 | `:2008-2055,1331-1544` |
| 2 | ntdll / SSN / syscall stub（`HARDEN_*` 时） | `:2057-2097` |
| 3 | 分配：stomp → syscall → `VirtualAlloc` 三级回退 | `:2099-2129` |
| 4-5 | 原地解码 + XOR/ChaCha20 | `:2131-2210` |
| 6 | 保护 RX（或 RWX / VEH 升级） | `:2213-2258` |
| 7-8 | 抖动 300-999ms → 注入或本地执行 | `:2260-2288` |

### 3.3 技术实现清单（判定：真实现 / 打折 / 未实现）

**真实现**：PEB 遍历 + DJB2 哈希解析（不用 `GetProcAddress`，全文件 0 次）、x64 直接系统调用（SSN 扫描 + Halo's Gate + 磁盘 ntdll 兜底）、ntdll unhook、ETW patch、ETW-TI 七函数 patch、模块踩踏、原地解密、ChaCha20、分块变密钥、执行前抖动、诱饵 PDF、反分析加权评分。

**打折**：
- API/DLL 名以**明文字面量**存在于 `.rdata`（`djb2("VirtualAlloc")` 在运行时计算），"字符串加密"只覆盖 3 处（`winhttp.dll`、`payload.url`、`payload.path`）。
- **全部 harden 调用点在 `#ifdef _WIN64` 内**（`:2058-2095`）→ 32 位产物的 unhook/ETW/AMSI/indirect/diskssn **一行都不执行**。
- AMSI patch 实现在 `:688-710`，但调用点也在 `_WIN64` 块内，且注释自认对 shellcode 场景意义有限（`:689-690`）。
- 默认 `ANTI_STRICT_DEFAULT=0`（只记录不拦），Rust 侧默认 `anti_action="off"`。

**未实现**（不要按名字期待）：持久化（无注册表/计划任务/服务）、单实例互斥体、父进程检查、进程镂空、调用栈伪造、sleep 混淆、自身签名校验、`VirtualFree` 清理、`CreateMutex`。

### 3.4 已确认的实现缺陷（可修）

| # | 缺陷 | 行 | 影响 |
|---|---|---|---|
| 1 | `ot(THREAD_SET_CONTEXT, …)` 失败后回退 `ot(0x0002, …)` 并注释为 `THREAD_SET_CONTEXT`，但 **0x0002 是 `THREAD_TERMINATE`**（正确值 0x0010） | `:1790` | 首次 OpenThread 失败时，APC 注入必失败 |
| 2 | `idle_suspicious` 用 64 位 `GetTickCount64()` 减 32 位 `LASTINPUTINFO.dwTime` | `:1181-1190` | uptime > 49.7 天时差值失真 → 误判空闲 → 误触发反分析动作 |
| 3 | `api_by_hash` 不处理**转发导出**（forwarder）：拿到指向导出段内字符串的伪指针 | `:273-294` | 若命中转发项（如某些系统的 `kernel32!MessageBoxA`），`fatal()` 会跳飞。**是否真实命中无法确认**（需目标系统 dumpbin） |
| 4 | `fatal()` 内 `exit(1)` | `:151` | DLL 形态下会杀掉宿主进程（rundll32/侧载宿主） |
| 5 | `make_stub` 在 `vp == NULL` 时留 `PAGE_READWRITE` 代码页 | `:386,406` | 随后执行 → DEP 崩溃 |
| 6 | DLL + 无编码宏时 `loader_main(0, NULL)` 后 `argv[0]` 解引用 | `:1975` | 空指针崩溃（需手工错误编译才触发） |
| 7 | `log_open()` 恒 `g_log = NULL` | `:120` | 文件日志分支是死代码；`-mwindows` 下日志全部丢失 |
| 8 | 注入路径 `OpenProcess` 句柄在非 EarlyBird 分支不关 | `:1751,1817-1820` | 句柄泄漏 |
| 9 | `stomp_alloc` 改页保护后不恢复、不复核实际可用空间 | `:750-757` | 破坏目标 DLL 其他代码页 |
| 10 | 解码无输出容量校验 | `:2150-2173` | 仅在 `embed_payload.cpp` 被第三方篡改时越界写 |

---

## 四、状态管理

**后端无状态机**。整个系统的"状态"分布在四处：

| 状态 | 载体 | 一致性 |
|---|---|---|
| 当前构建参数 | 前端 DOM（`collectOpts()` 现读，`app.js:313-356`） | 唯一真实源；`applyOpts` 反向填充（`:469-532`） |
| 上次成功配置 | `~/.macloader/last.json` | 由 `main.rs:57-59` 在成功后写 |
| 命名方案 | `~/.macloader/profiles/*.json` | 手动保存 |
| 实验/追踪历史 | `experiments.jsonl` / `runs/*` | append-only |

**前端也是"DOM 即状态"**：无响应式框架，无状态容器。全局变量只有 `pickedIcon`（`app.js:266`）与 `appConfigCache`（`:601`）。

**由此产生的具体问题**：
1. 隐藏占位控件承担状态：`#xorKey`（`index.html:448`）值恒 `""` → `xor_key` **恒为 null**（`app.js:322`）；`#h_msg`（`:449`）`checked` 恒 true → `show_errors` 恒 true（`app.js:343`）。
2. `applyOpts` 与条件显隐逻辑**手工同步两份**（`app.js:137-146` vs `:521-527`）。
3. 方案载入时 `setv("signAlg"/"pfxPath"/"pfxPass")` 指向**不存在**的元素（`app.js:488-492`）→ 外部证书签名在 GUI 上不可用，且方案会静默丢这三个字段。

---

## 五、异常处理、日志与错误反馈

### 5.1 三道错误通道（互不统一）

| 通道 | 载体 | 缺陷 |
|---|---|---|
| `GenResult.error: Option<AppError>` | 结构化 | 前端不消费；kind 恒 `Internal` |
| `GenResult.log: String` | 人类可读全文 | **事实上是主通道**；前端用正则着色（`app.js:25-32`） |
| `Err(String)` | Tauri 命令失败 | 只覆盖 `spawn_blocking` join 失败（`main.rs:63`） |

**日志是隐式协议**：前端 `lineClass()`（`app.js:25-32`）用 5 条正则匹配日志文本（`失败|无法|警告|已跳过|不像载荷|不一致`、`^\[(\d+|R|E\d|T6|5c|10)\]` 等）来着色。任何后端日志文案改动都会静默破坏着色——**这是最脆弱的一处隐式契约**。

### 5.2 日志编号体系（后端 → 前端）

`[0]` 清理 / `[1]` 载荷 / `[2]` 编码 / `[2b]` harden / `[3]` 编译器 / `[4]` 内嵌源码 / `[4b]` 外置载荷 / `[4c]` 资源 / `[4d]` 门禁 / `[5]` 命令行 / `[5b]` 反分析动作+警告数 / `[5c]` strip / `[7]` 时间戳 / `[7b]` CheckSum / `[8]` 签名 / `[9]` 文件时间 / `[10]` 完成（`generate.rs` 各段）。

缺口：**没有 `[6]`**（历史遗留编号跳过）。

### 5.3 前端错误展示三层

1. `#log` 日志区（唯一能给出具体原因）；
2. `#result` 结果条（ok/bad 底色，只有概括）；
3. 静态红字警告（`#encWarn/#modeWarn/#protWarn/#stompWarn`），不阻断提交。

**缺失**：无"重试"、无"打开日志文件"、无错误码提示（`E_*` 从不展示）。

---

## 六、隐式依赖与耦合关系（二开时最容易踩的）

| # | 隐式契约 | A 端 | B 端 | 破坏后的表现 |
|---|---|---|---|---|
| C1 | 宏名与分支 | `mod.rs:461-528` | `loader.cpp:37-113` | 编译通过但功能静默缺失（`-D` 拼错不会报错） |
| C2 | 符号名/类型/顺序 | `encode.rs` 各 `gen_*` | `loader.cpp:37-104` | 链接失败（还能发现） |
| C3 | `guard_rule_t` 布局 | `encode.rs:355-357` | `loader.cpp:84-89` | 编译链接都过，运行期读错字段（**最危险**） |
| C4 | `MLP1` 封装字节布局 | `hash.rs:120-127` | `loader.cpp:1341-1352,1481-1492` | 载荷被拒 → "载荷校验失败" |
| C5 | 日志文案 → 着色正则 | `generate.rs` 各段 | `app.js:25-32` | 日志变白，无报错 |
| C6 | 前端元素 id | `index.html` | `app.js` 的 `$()`/`setv()` | 静默失效（`on()` 判空吞掉） |
| C7 | `GenOpts` 字段名（snake_case） | `mod.rs:64-184` | `app.js:313-356` | serde 用默认值，用户设置被忽略 |
| C8 | `safe_name()` 归一化 | `profile.rs:35-48` | 文件名 | `a/b`、`a b`、`a.b` 全部映射到 `ab`，互相覆盖 |
| C9 | `last.json` 格式 | `profile.rs:95-101`（裸 GenOpts） | `profile.rs:71-84`（list 按 Profile 解析） | `list()` 遇 `last.json` 解析失败并静默跳过 |
| C10 | 随机消费顺序 | `generate.rs:122-161` | `MACLOADER_SEED` 复现契约 | 种子复现失效（不报错） |

**C3 与 C10 是最值得在二开时加防护的两处**：前者可加 `static_assert(sizeof(guard_rule_t))` / 共享头文件，后者可加"随机消耗计数器"断言。

---

## 七、重复代码与冗余逻辑

| # | 重复内容 | 位置 | 建议 |
|---|---|---|---|
| D1 | EXE 与 DLL 两套流水线（~300 行近似逻辑） | `generate.rs` vs `emit.rs:69-300` | 抽 `BuildPlan` + `compile_and_postprocess()` |
| D2 | `stomp × protect` 互斥的**两段不同文案** | `generate.rs:101-114` / `emit.rs:86-88` | 合并为一个校验函数 |
| D3 | 密钥派生规则分裂（`raw` 无 key：EXE=0，DLL=随机） | `generate.rs:139-147` / `emit.rs:52-66` | 移到 `mod.rs`（与 `collect_loader_macros` 同级） |
| D4 | 时间戳伪造逻辑两遍 | `generate.rs:526-561` / `emit.rs:236-256` | 同上 |
| D5 | 输出名规范化两遍 | `generate.rs:182-191`（仅 .exe） / `emit.rs:119-131,343-355` | 抽 `normalize_out_name(ext)` |
| D6 | `inject_target` 转义手写，未用 `encode::c_escape` | `emit.rs:190-196` vs `encode.rs:93-107` | 统一用 `c_escape`（当前含换行会编译失败） |
| D7 | 读整个文件三处各写一遍 | `loader.cpp:429-455,593-603,835-849` | 合并 |
| D8 | 进程名匹配两处近逐行相同 | `loader.cpp:1111-1143` vs `1686-1710` | 合并 |
| D9 | `tools::brew()` 与 `platform::package_manager()` 同一查找 | `tools.rs:100-102` / `platform.rs:127-133` | 保留一个 |
| D10 | `tools`/`platform` 循环依赖 | `tools.rs:10` / `platform.rs:129,154,221,257` | 下沉 `find` 到独立 `which.rs` |
| D11 | `data.to_vec()` 使 SHA-256 内存≈2× 输入 | `hash.rs:25` | 改增量 `update/final` |

---

## 八、可独立扩展 vs 改则影响全局

### 8.1 可独立扩展（低风险，推荐二开入口）

| 模块 | 理由 | 注意 |
|---|---|---|
| `encode.rs` 新增编码形态 | 纯函数 + 单测齐备（RFC 向量、roundtrip） | 必须同步改 `loader.cpp` 的解码分支与 `ENC_VALUES` |
| `resource.rs` 预设/图标 | 数据表驱动（`preset_meta_ex`） | 需同步 `PRESET_VALUES` 白名单 |
| `pe.rs` 后处理 | 无外部依赖，有单测 | 顺序约束（ts→cksum→sign→filetime） |
| `experiments.rs` 新增统计维度 | 已有 facet 白名单框架 | 只有 6 个 facet 参与 `attribution` |
| `trace.rs` 新增 Stage | 枚举 + `as_str` + `pipeline()` | 三处同步 |
| `verify.rs` 新增后端 | 已是 `match backend` | `ok` 判定逻辑建议同时修 |
| 新增**独立后处理阶段**（如产物自审） | 只需在 `generate()` 的 Stage 序列插一段 | 不碰宏契约，风险最低 |

### 8.2 改则影响全局（高风险）

| 位置 | 影响范围 |
|---|---|
| `mod.rs:64-184` `GenOpts` 加字段 | 前端 `collectOpts`/`applyOpts`、CLI 映射、`KNOWN_FLAGS`、`profile` 兼容、`experiments` 记录、`Default`+serde 一致性测试 |
| `mod.rs:461-528` `collect_loader_macros` | EXE + DLL 两条链路全部宏 |
| `loader.cpp` 的宏/符号契约 | 所有构建产物；必须重新验证 7 种编码 × 4 种注入 × 7 种 harden 的组合 |
| `generate.rs` 阶段顺序 | 签名有效性、种子复现、日志格式（前端着色） |
| `sign.rs` 证书缓存策略 | 已签发产物的可信链、用户既有证书文件 |
| `error.rs` `code()` 字符串 | 声明为稳定契约（`error.rs:41`），外部脚本可能依赖 |
| `config.rs` `schema_version` | 需写迁移，否则用户配置回退默认 |

---

## 九、值得保留的工程实践（二开时不要推翻）

1. **单一事实源**：`collect_loader_macros`（`mod.rs:461`）消除 EXE/DLL 宏漂移；`chacha_meta`（`mod.rs:441`）消除两处重复的密钥生成。
2. **默认值双写 + 测试钉死**：手写 `Default` 并用 `default_matches_serde` 保证与 serde 一致（`mod.rs:611-620`）。
3. **RAII 临时目录 + 陈旧清理**：`TempWorkspace` + `cleanup_stale`（`temp.rs`），针对 `panic=abort` 的兜底。
4. **配置损坏不阻断启动**：`AppConfig::load` 返回 `(Self, Vec<ConfigNote>)` 而非 `Err`（`config.rs:225`）。
5. **未知配置键保留**：`[extra]` 机制（`config.rs:253-260`）。
6. **文件名穿越校验**：`validate_output_file_name`（`mod.rs:424-436`）+ 6 条测试。
7. **brew 安装白名单**：`ALLOWED_BREW_PACKAGES`（`main.rs:222-235`）+ 测试。
8. **CLI 未知参数硬报错**（`main.rs:542-554`），避免"拼错被静默忽略"。
9. **SIGPIPE 恢复**（`main.rs:933-946`），避免管道截断时 panic。
10. **种子复现的完整闭环**：固定种子 + CheckSum 归零 + 固定时间基准（`generate.rs:536-543`、`pe.rs:141-161`）。
