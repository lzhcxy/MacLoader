# MacLoader 安全审查与代码质量报告（SECURITY_REVIEW）

> 分级原则：**已确认**＝代码可直接证明且有明确行号；**潜在风险**＝代码事实成立、危害取决于环境/权限；**待验证**＝需要目标环境实测才能定性。不把推测写成漏洞。
> 审查范围：`MacLoader-build/src-tauri/src/**`、`assets/loader.cpp`、`dist/*`、`tools/*`、`make_app.sh`、`tauri.conf.json`、`Cargo.toml`、`.github/workflows/ci.yml`、`.gitignore`。

---

## 〇、本轮修复状态（2026-11-22）

P0 批次已落地，全部经实测验证。改动集中在 6 个文件 + 1 个新模块，**产物字节未变**（5/5 EXE 与改动前逐字节一致，见 §〇.3）。

| 编号 | 问题 | 状态 | 改动位置 | 验证证据 |
|---|---|---|---|---|
| S-1 | 私钥未加密落盘、权限未收紧 | ✅ 已修 | `sign.rs`（`ensure_dir_private` + `restrict` on `.crt/.key/.pfx`，缓存命中路径也修正历史文件） | `stat` 输出 `.crt/.key/.pass/.pfx` 全为 `-rw-------`，`~/.macloader` 为 `drwx------` |
| S-2 | PFX 口令进 argv / 明文落盘三处 | ✅ 已修 | `sign.rs:120-125`（openssl 改 `-passout env:MACLOADER_PFX_PASS`）、`sign.rs:170-185`（自签改用 `-certs/-key` 签名，**口令完全不进 argv**；仅外部 pfx 保留 `-pass`）、`experiments.rs`（落盘前 `redact_secrets` + 文件 0600）、`profile.rs`（0700 + 0600，保留真实口令以保证方案可用） | `grep SUPERSECRET experiments.jsonl` → 0；记录里为 `"pfx_pass":"***"`；`profiles/` 0700、`last.json` 0600 |
| S-3 | 临时工作区无权限收紧（含明文密钥） | ✅ 已修 | 新模块 `builder/secure_fs.rs`；`temp.rs` 改用 `create_dir`（排他）+ `0700` | 构建后 `stat` 工作区 → `drwx------` |
| S-4 | `make_app.sh` 对 `$1` 执行 `rm -rf` | ✅ 已修 | `make_app.sh:17-29`（规范化后强制位于源码根之下）、`:95-97`（拒绝符号链接 + `rm -rf --`） | `./make_app.sh /Applications` → exit 2；`./make_app.sh ../build_escape` → exit 2 |
| S-5 | `verify_signature` 可信判定反向 | ✅ 已修 | `sign.rs`：`SigCheck` 拆为 `signed/integrity/trusted/detail`，抽 `classify()` 纯函数；不再把 `Signing certificate chain verified` 当自签 | 6 条 `classify` 单测；实测自签产物输出 `signed=true integrity=true trusted=false` |
| S-6 | `verify.ok` 不看退出码 | ✅ 已修 | `verify.rs:216-236`（`exit_ok = status.success()`，并区分"信号终止"） | 新增 3 条测试：非 0 退出判失败、marker 文件 + 退出 0 判通过 |
| S-7 | `emit_dll` 失败路径泄漏明文源码 | ✅ 已修 | `emit.rs`：改用 `TempWorkspace`（RAII），删除手写 `tmp_dir`/`remove_dir_all`；顺带用 `c_escape` 统一 `g_inject_target` 转义 | 强制失败（`--icon /no/such.ico`）后临时目录计数 before=after=0 |

**同批顺带完成的裁剪收尾**（删除 4 个模块后的残留清理，详见 `SECONDARY_DEVELOPMENT.md` §一）：

- `experiments.rs`：`kind` 白名单去掉 `webshell`，统计只聚合 `build`；
- `dist/index.html` / `dist/style.css`：删除 `#mxBtn`/`#wsBtn` 与 5 个已删视图的路由样式、`.phbox` 占位样式；
- `ui-preview/mock.js`：仅保留 23 个真实命令（删 9 个已下线命令 + 3 个专用常量，补上 `host_info`）；
- `tools/ws_docker_test.sh`：删除（全部用例指向不存在的 `--ws*` 参数）；
- `builder/mod.rs`：模块表更新为真实 22 个模块（去掉 `inspect`）。

### 〇.1 新增测试（133 → 147，+14，全部通过）

`secure_fs`（5 条：原子写、0600、0700、脱敏正/负例）、`sign::classify`（6 条：自签/真链/未签名/摘要不符/缺摘要行/进程失败）、`verify`（2 条：非 0 退出、marker 文件协议）。全仓 `cargo test --bins`：**147 passed / 0 failed / 4 ignored**。

### 〇.2 行为变化（用户可见）

1. 自签产物签名日志从 `(verify: integrity=… trusted=…)` 变为 `(verify: signed=… integrity=… trusted=…)`，且详细诊断行进 trace。
2. `experiments.jsonl` 里 `pfx_pass` 变为 `***`（**历史行不回改**，仍可能含旧明文，建议手动清理）。
3. `profiles/*.json` 与 `last.json` 权限变为 0600；`~/.macloader` 变为 0700。
4. `make_app.sh` 现在只接受源码根之下的输出目录，版本号改从 `Cargo.toml` 读取（不再是 1.1.0）。

### 〇.3 未变的证据（回归基线）

以 `MACLOADER_SEED` 固定随机流，覆盖 5 组 EXE 配置（默认 / b32+chacha20+unhook,fiber,rwx / uuid+guard / raw / chunk_r+adobe+chacha20）：

```
d1.exe  fa70502b589f705c8b9928b6c9cc71bda8d14313bb430a2447614499fd53620e   ✅ 一致
b2.exe  3a16697ebaa6ff41d0d47940b62a6161cea694fa1376b32eb71eafe3fdea0d10   ✅ 一致
g3.exe  7683c61b3951f7e3497c2487df1e5903adeb4e0a3479ea8c6b40876d87721ab5   ✅ 一致
r4.exe  af2aa3eefcd1779429daae91b3dd7615167bdcf81662daf11179e8150e0601ef   ✅ 一致
d6.exe  09cff4f19355ef29d547c35bb46084312ea036f9fe16656cbcf88a3cece356ce   ✅ 一致
```

**DLL 产物不可字节对比**——这不是缺陷回归，而是 GNU ld 对共享库默认启用 `--enable-auto-image-base`（每次链接随机选 image base）。实测 4 个 DLL 的 `.text` 节 SHA-256 完全相同（`daed1117488077ef…`），仅 image base 及 `.pdata/.rdata` 中的绝对指针不同（251 字节）。→ **"同种子逐字节相同"这一承诺只对 EXE 成立**，文档与 UI 应据此表述。

### 〇.4 仍未处理（下一批）

S-8 载荷解析静默截断、S-9/S-10 x86 与 harden 组合、S-11 loader 三处缺陷、S-12 CSP、S-13 临时目录所有权 —— 见 §五。

---

## 一、已确认问题（按严重度）

### S-1【严重】自签私钥以未加密形式落盘，且权限未收紧 —— ✅ 本轮已修（§〇）

**证据**

| 事实 | 位置 |
|---|---|
| `openssl req -x509 -newkey rsa:2048 **-nodes** … -days 3650` | `sign.rs:76-99` |
| 私钥写 `~/.macloader/codesign-<safe>-<tag>.key` | `sign.rs:35,76-99` |
| **只有 `.pass` 做了 `chmod 0600`，且仅 `#[cfg(unix)]`，错误被 `let _` 吞掉** | `sign.rs:44-51` |
| `.key` / `.pfx` / `.crt` 无任何权限收紧 → 受 umask 控制（典型 0644） | `sign.rs:34-40,76-124` |
| 缓存命中不校验有效期/主题一致性/文件完整性 | `sign.rs:54-56` |

**后果**：同机任意用户可读取私钥明文；`.pass` 的 0600 保护被"私钥本身无口令"完全抵消。**自签名身份可被他人直接复用/仿冒**（虽然自签本身不受信任，但可用于生成与被审样本"同证书"的对照样本，破坏归因可信度）。

**修复建议**
1. 去掉 `-nodes`（用 `-passout pass:<随机>`），或至少 `set_permissions(0o600)` 覆盖 `.key`/`.pfx`/`.crt`，且在非 unix 上明确标注"无权限保护"。
2. 把证书目录设为 `0o700`（`create_dir_all` 后 chmod）。
3. 缓存命中时用 `openssl x509 -checkend 0` + `-subject` 比对，避免复用陈旧/错误证书。
4. 考虑"用后即焚"模式（临时目录 + `Drop` 清理），与 §S-2 一并解决。

---

### S-2【严重】PFX 口令出现在命令行（进程列表可见）并落盘三处 —— ✅ 本轮已修（§〇）

**证据**

| 路径 | 位置 | 说明 |
|---|---|---|
| `openssl pkcs12 -export … -passout pass:<PW>` | `sign.rs:110-124` | 口令进 argv |
| `osslsigncode sign … -pass <PW>` | `sign.rs:157-186` | 口令进 argv |
| `~/.macloader/codesign-*.pass` | `sign.rs:46` | 明文 hex，0600（唯一做对的一处） |
| `~/.macloader/profiles/*.json`、`last.json` | `profile.rs:59-60,95-101` | `GenOpts.pfx_pass` 被整体序列化，**无 0600** |
| `~/.macloader/experiments.jsonl` | `generate.rs:698` → `experiments.rs:71-75` | 每次构建把完整 `GenOpts`（含 `pfx_pass`）写入，**无 0600** |

**后果**：任何同机进程可通过 `ps` 看到口令；口令在磁盘上明文存三份（其中两份在 `~/.macloader` 根目录、默认权限）。用户使用**外部商业证书**时风险最高。

**修复建议**
1. `osslsigncode` 支持 `-pass` 读环境变量/文件的替代方案不存在时，改用 `PKCS12` 无口令 + 单独 `-key`/`-crt`（osslsigncode 支持 `-certs/-key`），避免口令进 argv。
2. `GenOpts` 序列化前对 `pfx_pass` 做 `skip_serializing` 或替换为 `"***"`（`experiments.rs`/`profile.rs` 两侧都要）。
3. 三处产物的写入统一 chmod 0600（集中到一个 `secure_write()` 工具函数）。

---

### S-3【高】临时工作区无权限收紧，内含明文编码载荷与密钥 —— ✅ 本轮已修（§〇）

**证据**

- `TempWorkspace::new` 用 `fs::create_dir_all`，**无 0700**（`temp.rs:22-37`；注释未提及权限）。
- 目录内写入：`embed_payload.cpp`（XOR 后的载荷 + **明文 `g_embed_key`**、`g_hmac_key`、`g_chacha_key`/`nonce`）——`generate.rs:244-251`、`encode.rs:496-573`。
- 对比：同一项目在 `sign.rs:49` 对 `.pass` 做了 `0o600`，说明作者知道该模式但未应用到临时目录。

**后果**：构建期间（以及 `MACLOADER_KEEP=1` 或 `panic=abort` 残留时）同机其他用户可读取载荷密文与全部密钥（`g_hmac_key` 可直接用于伪造"合法"外置载荷）。

**修复建议**：`create_dir` + `set_permissions(0o700)`；`cleanup_stale` 同时清理"权限不对"的旧目录；`MACLOADER_KEEP` 下打显式警告。

---

### S-4【高】`make_app.sh` 对用户可控路径执行 `rm -rf` —— ✅ 本轮已修（§〇）

**证据**：`OUT="${1:-$ROOT/build}"`（`make_app.sh:17`）→ `APP="$OUT/$NAME.app"`（`:75`）→ **`rm -rf "$APP"`（`:76`）**，无确认、无备份、无路径校验。

**后果**：`./make_app.sh /Applications` 会删除 `/Applications/MacLoader.app`（已安装的正版/上一版）。

**修复建议**：限制 `OUT` 必须在 `$ROOT` 之下（`case "$OUT" in "$ROOT"/*) …`），或改为"只删 `Contents/` 子目录 + 拒绝符号链接"。

---

### S-5【高】`verify_signature` 的可信判定逻辑反向 —— ✅ 本轮已修（§〇）

**证据**（`sign.rs:199-247`）

```rust
let self_signed = text.contains("self-signed certificate")
    || text.contains("Signing certificate chain verified")   // ← 正面文案被当成自签
    || text.contains("PKCS7_verify error");
let trusted = !self_signed && !text.contains("Failed");
```

- `"Signing certificate chain verified"` 是**验证成功**的输出文案，却被归入 `self_signed` → 真链验证反而 `trusted=false`。
- 完全不看进程退出码（`:201-205`），只做英文子串匹配。
- 未签名文件若输出既无 `Failed` 也无上述串 → `trusted=true`。
- `detail` 字符串算完被丢弃（`:227-245`，`let _ = ...`）。

**后果**：签名自检结论不可信；`generate.rs:609-616` 会把该结论写进日志 `(verify: integrity=… trusted=…)`。

**修复建议**：改用退出码 + `osslsigncode verify` 的结构化输出（`-in` 后解析 `Number of verified signatures` / `Failed` 段落），并把 `detail` 回传。

---

### S-6【高】动态验证的 `ok` 不看退出码 —— ✅ 本轮已修（§〇）

**证据**：`verify.rs:235` `ok: marker_seen && !timed_out`；退出码非 0 时虽写 `error`（`:227-231`）但仍 `ok=true`；被信号杀死（`code()==None`）也判通过。

**后果**：崩在半路的产物被判"验证通过"，污染 `experiments.jsonl` 的通过率统计（而通过率正是"归因"的依据）。

**修复建议**：`ok = marker_seen && !timed_out && status.map(|s| s.success()).unwrap_or(false)`；把"标记已写但进程崩溃"作为独立结论。

---

### S-7【高】`emit_dll` 失败路径泄漏明文源码，且与 EXE 语义分裂 —— ✅ 泄漏已修；语义分裂见 §〇.4（未修）

**证据**

- `emit.rs` 用裸 `temp_dir("dll")` + `create_dir_all`（`:114-117`），**仅在成功路径** `remove_dir_all`（`:286`）。十余条 `return fail(...)` 早退路径都留下 `loader.cpp`/`embed.cpp`（含载荷密文与密钥）。
- 与 `generate.rs` 的 RAII `TempWorkspace`（`:209-213`）形成对比。
- 语义分裂（详见 ARCHITECTURE §2.3）：`pfx`/`pfx_pass`/`sign_alg`/`preset`/`manifest`/`load_mode`/`console` 全部被忽略；`raw` 无 key 时 EXE 用 `key=0`、DLL 用**随机 key**（`emit.rs:52-66` vs `generate.rs:139-147`）。

**修复建议**：改用 `TempWorkspace`；把密钥派生上移到 `mod.rs`；两条链路共用 `BuildPlan`。

---

### S-8【中】载荷解析存在"静默产出错误字节"的路径

**证据**（`payload.rs`）

1. `is_c_escape_text` 只要求"出现过至少一次 `\xNN`/`0xNN`"（`:41-61`），不要求全文匹配 → 含 ASCII `0x41` 字面量的**二进制** payload 会被当文本解析，其余字节静默丢弃。
2. `.txt` 扩展名 + base64 内容：先走"纯 hex 兜底"（`:142-155`），把 base64 里的 `a-f0-9` 两两拼成垃圾字节，`out` 非空 → base64 分支（`:157-161`）永不触发，**不报错**。
3. 格式不完整的转义（如 3 字节）→ 退化为"原样二进制"，无警告。

**修复建议**：解析后校验"还原长度 == 期望长度"，并在多形态同时可解析时**报错要求用户显式指定**（或加 `--payload-format` 参数）。这也是项目自己在文件头（`payload.rs:3-10`）声称已修复的同类问题，说明该风险面易复发。

---

### S-9【中】32 位产物中全部 harden 为死代码

**证据**：`unhook_ntdll`/`patch_etw`/`patch_etwti`/`patch_amsi`/`find_syscall_gadget` 的**唯一调用点**都在 `#ifdef _WIN64` 块内（`loader.cpp:2058-2095`）。

**后果**：`arch=x86` + `harden=unhook,etw,amsi` 时，用户以为开启了 7 项增强，实际**一项都不执行**，且日志/`GenResult` 无任何提示。

**修复建议**：编译期 `#if !defined(_WIN64) && (defined(HARDEN_UNHOOK)||…) #warning/#error`；或在 Rust 侧 `validate()` 拒绝"x86 + 部分 harden"组合并给出明确文案。

---

### S-10【中】`arch=x86` 不保证产出 32 位

**证据**：`tool_names("x86", …)` 在 i686 前缀缺失时回退 `x86_64-w64-mingw32-*`（`tools.rs:54-60`，注释声称"都能产出 32 位"），但编译参数里**没有任何 `-m32`**（`generate.rs:389` 的固定参数列表）。

**后果**：只装了 x86_64 工具链的机器上，`arch=x86` 静默产出 64 位 exe。现有单测 `tools.rs:130-134` 对此完全无效（其断言在未装 mingw 时恒真）。

**修复建议**：显式加 `-m32`（当 arch=x86），或在选择 x86_64 编译器时直接报错。

---

### S-11【中】`loader.cpp` 三处确定的实现缺陷

| # | 缺陷 | 行 | 后果 |
|---|---|---|---|
| 1 | APC 注入回退值 `0x0002` 注释为 `THREAD_SET_CONTEXT`，实际是 `THREAD_TERMINATE`（正确 0x0010） | `:1790` | 首次 `OpenThread` 失败时 APC 注入必失败（静默） |
| 2 | `GetTickCount64()` 减 32 位 `LASTINPUTINFO.dwTime` | `:1181-1190` | uptime > 49.7 天时误判"无人值守" |
| 3 | `fatal()` 内 `exit(1)` | `:151` | DLL 形态杀掉宿主进程 |

---

### S-12【中】前端无 CSP 且大量使用 `innerHTML`

**证据**：`tauri.conf.json:26` `"csp": null`；`app.js` 7 处 `innerHTML`（`:80,98,253,432,435,558,564`，当前均经 `esc()` 或纯常量拼接）。

**后果**：当前无直接 XSS 入口，但"任何一次遗漏 `esc()`"会直接升级为可执行面（Tauri webview 内可调 `invoke`）。

**修复建议**：设置严格 CSP（`default-src 'self'`），并优先用 `textContent`/DOM API 替代 `innerHTML`（`list_icons` 已经这么做了，`app.js:291`，可作为范例）。

---

### S-13【中】`temp::cleanup_stale` 的误删与 TOCTOU 面

**证据**（`temp.rs:45-79`）

- 判定只看：目录名前缀 `macloader_` + mtime ≥ 1 小时 → `remove_dir_all`（`:59-74`）。
- 会删掉 `MACLOADER_KEEP=1` 的调试目录（作者在 `:69` 注释承认）。
- **会删掉另一并发实例正在进行的、超过 1 小时的构建工作区**。
- `create_dir_all` 非排他（`:32`）：目录名含 `ms + pid + seq`，若被预先创建/符号链接，会复用并写入攻击者指定位置（概率低但非零）。

**修复建议**：`create_dir`（排他）+ 目录内写 `.owner` 标记（含 pid/启动时间）；`cleanup_stale` 仅删"`.owner` 进程已不存在"的目录。

---

## 二、潜在风险（代码事实成立，危害取决于环境）

| # | 风险 | 证据 | 说明与实际影响 |
|---|---|---|---|
| P-1 | **PATH 劫持** | `tools.rs:13-44`、`platform.rs:81-95` 命中即执行，无绝对路径锁定/签名校验 | 能写 `$PATH` 前段目录的本地进程可替换 `g++`/`windres`/`strip`/`openssl` 被本工具调用。属本地工具常见面，但值得加"路径必须为绝对路径且可执行"的校验 |
| P-2 | **符号链接/目录误判** | `tools.rs:21,37` 只判 `Path::exists()` | 同名目录会被当作工具返回，`Command::new(dir)` spawn 失败（可用性问题，非安全问题） |
| P-3 | **marker 路径可预测 + TOCTOU** | `verify.rs:70-77`（`pid + 单调 seq`）、`:90,233` | 共享 `/tmp` 下可抢建同名文件伪造"验证通过"；若为符号链接可截断任意文件 |
| P-4 | **超时只杀直接子进程** | `verify.rs:183-184` | wine 场景下 wineserver 内的真实进程继续运行并可能写 marker |
| P-5 | **command 后端不强制引用 `{exe}`** | `verify.rs:108-114` | `--verify-cmd "echo VERIFY_OK"` 即通过（单测正依赖此行为），验证与产物解耦 |
| P-6 | **convert 参数走私** | `convert.rs:51-53`（`contains('=')` 挡不住 `--k=v`）、`:83-85`（donut 剩余 token 零校验） | 无 shell，故非任意命令执行；但可改变 msfvenom/donut 行为，或让 donut 写到 `tmp` 之外 |
| P-7 | **转换无超时** | `convert.rs:58,60,86`（`output()` 阻塞） | msfvenom 首次初始化可能阻塞数十秒至分钟，UI 假死 |
| P-8 | **转换临时目录不用 RAII** | `generate.rs:669-677`（裸 `temp_dir` join，成功/失败都删但 panic 时残留） | `panic=abort` 时残留；不受 `MACLOADER_KEEP` 管理 |
| P-9 | **远程下载无上限、无超时** | `loader.cpp:1462-1475`（`cap *= 2` 无封顶）、未调 `WinHttpSetTimeouts` | 恶意/错误服务器可致产物内存膨胀或长时间挂起 |
| P-10 | **HMAC 比较非常量时间** | `loader.cpp:1350,1490`（`memcmp`） | 理论时序侧信道（低危，需本地高精度测量） |
| P-11 | **`experiments::append` 的 flock 阻塞无超时** | `experiments.rs:77-85` | 另一进程持锁时构建线程挂死；Windows 分支无 flock（注释 `:76` 误以为 append 即独占） |
| P-12 | **`profile::safe_name` 静默碰撞** | `profile.rs:35-48` | `a/b`、`a b`、`a.b` 全变 `ab`；macOS 大小写不敏感 → `Foo`/`foo` 互相覆盖；`save("last")` 会破坏 `last.json`（`:86-91,95-107`） |
| P-13 | **`config_reset` 覆盖式写入** | `config.rs:422-439` | 有备份（`keep_backup` 时），但备份无限增长、无轮转 |
| P-14 | **日志注入** | `generate.rs:472-473` 直接把 `args.join(" ")` 打日志 | 路径含换行可伪造日志行（低危） |
| P-15 | **`ws_docker_test.sh` 假阳性** | `tools/ws_docker_test.sh:47`（`pass/fail` 在管道子 shell 自增，统计丢失）、`:89`（scp 失败仍打印 `[OK] 已上传`）、`:123`（就绪轮询写死 `18080` 而容器映射 `$TC_PORT`） | 测试脚本结论不可信；**但该脚本测试的 webshell 模块已从工作区删除**，当前不可用 |
| P-16 | **`.gitignore` 遗漏敏感产物类型** | `.gitignore` 全文 | 无 `*.pfx`/`*.p12`/`*.pem`/`*.key`/`*.log`/`*.jsonl`/`runs/`；无 `*.dmg`/`*.pkg`/`*.dSYM/` |

---

## 三、待验证（无法从代码定论）

| # | 问题 | 为何无法确认 | 验证方式 |
|---|---|---|---|
| V-1 | `api_by_hash` 命中**转发导出**导致 `fatal()` 跳飞 | 取决于目标系统 `kernel32!MessageBoxA` 是否为 forwarder | 在目标 Windows 上 `dumpbin /exports kernel32.dll \| findstr MessageBoxA` |
| V-2 | `osslsigncode verify` 对**未签名 PE** 是否必含 `Failed` | 影响 `trusted` 是否会对未签名文件返回 `true` | 在无签名产物上跑一次，抓 stdout |
| V-3 | wine 下 `LDR_VERIFY_MARKER` 的路径映射 | 未实机跑 wine（本机未安装） | 装 wine 后按 DEVELOPMENT_GUIDE §5.3 执行 |
| V-4 | 现代 Windows 上 `mshta` + `ActiveXObject` 是否被策略禁用 | 取决于目标环境策略 | 目标机实测 HTA 产物 |
| V-5 | `donut` 对重复 `-o` 的取舍顺序 | 依赖 donut 实现 | 构造 `donut:… -o /tmp/x` 观察输出位置 |
| V-6 | `hiddenTitle`+`Overlay` 与 `data-tauri-drag-region` 的实际拖拽区、`#collapseBtn` 是否与红绿灯重叠 | 未真机截图对比 | GUI 手工验证 |
| V-7 | `config_reset{keepBackup}` 的 camelCase↔snake_case 映射 | 依赖 Tauri 2 默认行为，未端到端实测 | GUI 点一次"恢复默认"，观察 `~/.macloader/backups/` |
| V-8 | `dist-windows/WinLoader.exe`（11.4 MB）是否与当前 `dist/` 同源 | 二进制未分析；mtime 早于 dist | 比对嵌入字符串或重新构建后比 sha256 |

---

## 四、代码质量与一致性缺陷

### 4.1 文档/注释与实现漂移（已确认）

| # | 漂移 | 位置 |
|---|---|---|
| D-1 | `mod.rs` 的模块表仍列 `[inspect]`，但该文件已删除（HEAD 中有 769 行） | `mod.rs:18-19` |
| D-2 | `GenResult.summary` 注释"未启用追踪时为 None"，实际永远 `Some` | `mod.rs:320-322` vs `generate.rs:35` |
| D-3 | `registry` 表 17 条只覆盖 21 个 `pub mod` 中的 17 个；`encode.payload` 能力缺 `auto/chunk_r`；`build.dll/hta` 的 `cli` 写成 `"--emit dll"` 而 `KNOWN_FLAGS` 只有 `--emit` | `registry.rs:76-98` vs `mod.rs:21-40,347`、`main.rs:433` |
| D-4 | `registry::table()` 用 `{:<22}` 按字符宽度对齐，中文按双宽渲染 → **CLI 输出必然错位**（[实测] 已复现） | `registry.rs:114-123` |
| D-5 | `style.css` 注释描述三列 `flex-basis`，实际已是单列 `max-width:760px` | `style.css:271-288` vs `:290-297` |
| D-6 | `main.rs:897` 注释"环境检测模块已移除"，但 `config.rs` 的 `EnvCheckCfg`/`LabCfg`/`FileRuleCfg` 完整保留且无消费点 | `config.rs:101-160` |
| D-7 | `make_app.sh` Info.plist 版本硬编码 `1.1.0`，与 `Cargo.toml`/`tauri.conf.json` 的 `1.4.1` 不一致；`verify.sh` 不校验 | `make_app.sh:100-101` |
| D-8 | `verify.sh` 找 `Contents/MacOS/macloader`，`make_app.sh` 产出 `MacLoader` → 两路径产物互不满足 | `verify.sh:19` vs `make_app.sh:20,79` |
| D-9 | `platform.rs:80` 注释提 Scoop，列表内无 Scoop 路径 | `platform.rs:80-90` |
| D-10 | `resource.rs:64-67` `match company { "Adobe Inc." => "US", _ => "US" }` 恒等死分支 | `resource.rs:64-67` |

### 4.2 裁剪未完成（删除 4 个模块后的残留）

| 残留 | 位置 | 说明 |
|---|---|---|
| `kind == "webshell"` 纳入统计，但全仓无生产者 | `experiments.rs:25,146` | 死分支 |
| `#mxBtn`（变体矩阵）/`#wsBtn`（Webshell）按钮仍在 DOM | `dist/index.html:60-61` | 无处理器 |
| 5 个已删视图的 CSS 仍在 | `dist/style.css:480-492` | `view-matrix/view-ws/view-inspect/view-envcheck/view-integrity` |
| `mock.js` mock 30+ 个已不存在的命令 | `ui-preview/mock.js:99-403` | 预览与后端严重脱节 |
| `app.js` 引用不存在元素 `insPath`/`mxUseCurrent`，`applyOpts` 回填不存在的 `signAlg/pfxPath/pfxPass` | `app.js:407,488-492,595` | 静默失效（`setv` 判空） |
| `ui-preview/*` 是 `dist/*` 的旧副本却入库 | `ui-preview/` | 生成物入库，必然漂移 |

### 4.3 重复代码

见 CODE_ANALYSIS §7（D1-D11）。要点：EXE/DLL 两套流水线（~300 行近似）、时间戳/输出名/互斥校验各两遍、`loader.cpp` 读文件三遍、进程名匹配两遍、`tools::brew` 与 `platform::package_manager` 重复。

### 4.4 测试覆盖缺口（已确认）

133 个单测全绿（[实测]），但**风险最高的路径覆盖为零**：

| 模块 | 测试数 | 零覆盖的关键路径 |
|---|---|---|
| `sign.rs` | 3（全是纯函数复刻） | `ensure_cert` / `sign_exe_ex` / `verify_signature` **全部** |
| `emit.rs` | 2 | `emit_dll` 全流程、`plan()` 派生分歧 |
| `convert.rs` | 3 | `run_msf` / `run_donut` / `resolve` 全部 |
| `experiments.rs` | 2 | `stats()`（测试把逻辑抄了一遍，**没调用它**）、`append/read_all/clear/attribution` |
| `temp.rs` | 3 | `cleanup_stale` 全分支（因会动真实 `$TMPDIR` 被回避） |
| `resource.rs` | 6 | `build_res_obj_ext` 全链路、VERSIONINFO 文本、诱饵三分支 |
| `payload.rs` | 13 | base64 放进 `.txt`、`.b64` 失败分支、`0xNN` 误判（**恰是 §S-8 的三个缺陷**） |
| `platform.rs` | 7 | `convert_to_ico` 全分支、`install_command` |
| `rng.rs` | 4 | **跨线程同种子同流**（§4.5） |

**根因**：无 `dev-dependencies`、无 trait 抽象 → 外部进程无法 mock。建议二开时优先补 `sign`/`convert`/`emit_dll` 的可注入封装。

### 4.5 可复现性的边界（易被误宣传）

`rng.rs` 的 thread-local 状态**生产路径从不 `reset`**（`reset` 标注 `dead_code`，`rng.rs:56-59`），因此：

1. **同进程内连续两次构建不可复现**（随机流接着用）。`generate()` 不重置流（`e2e.rs:14-15` 注释也承认），GUI 长时间运行时 `spawn_blocking` 会复用线程。
2. **不同线程首次使用会得到完全相同的序列**（`init_value` 的 seeded 分支不含 pid/线程熵，`rng.rs:47-50`）→ 并行构建时密钥可能重复，而非"独立随机"。
3. 启用 TSA 时间戳会引入外部时间，破坏字节级复现。

→ "同种子同配置逐字节相同"**仅在**「跨新进程 + 关闭签名时间戳 + 同工具链版本」下成立。当前 e2e 只测了跨进程（`e2e.rs:137`）。建议在文档和 UI 上写清约束。

---

## 五、修复优先级建议

| 优先级 | 项 | 理由 |
|---|---|---|
| **P0（立即）** | S-1 私钥权限、S-2 口令 argv/落盘、S-4 `rm -rf` | 直接影响用户资产安全；改动局部、风险低 |
| **P0** | S-5 `verify_signature` 判定、S-6 `verify.ok` | 结论错误会污染全部归因数据，且修复成本极低 |
| **P1** | S-3 临时目录权限、S-7 DLL 链路 RAII + 语义统一 | 减少明文外泄面；顺带消除 EXE/DLL 漂移 |
| **P1** | S-9/S-10 x86 组合校验 | 避免"用户以为开了防护其实没有" |
| **P1** | S-11 loader 三处缺陷 | 各 1-3 行改动 |
| **P2** | S-8 载荷解析严格化、S-12 CSP、S-13 临时目录所有权 | 需要设计取舍（兼容性/体验） |
| **P2** | §4.1 文档漂移、§4.2 裁剪残留 | 影响后续开发认知，纯清理 |
| **P3** | §4.4 补测试（sign/convert/emit） | 需要先做可注入改造 |
| **P3** | P-1 ~ P-16 | 按实际使用场景取舍 |

---

## 六、结论

**总体评价**：这是一个**工程素养明显高于同类工具平均水平**的项目——分层清晰、默认值有测试钉死、配置损坏不阻断、CLI 未知参数硬报错、种子复现有完整闭环、注释普遍解释"为什么"而非"是什么"。

**但它的安全短板集中在"密钥与身份的落盘"这一条线上**：私钥不加密、口令进 argv、口令进三份明文文件、临时目录权限不收紧。这四个问题同源（缺少一个统一的 `secure_fs` 抽象），修一处就能同时解决大半。

**第二个系统性问题是"两条生成链路已经漂移"**：EXE 与 DLL 在密钥派生、pfx、sign_alg、preset、load_mode 上行为不同，且 DLL 链路泄漏临时文件。这不是安全漏洞，但会让"同一份配置产出不同样本"成为常态，直接削弱实验归因的可信度——而实验归因正是这个工具的核心价值主张之一。
