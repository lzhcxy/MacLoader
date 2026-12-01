# MacLoader 开发指南（DEVELOPMENT_GUIDE）

> 本文所有环境信息均为**本轮在本机实测**得到（macOS / Apple Silicon），不是从 README 抄录。
> 命令可直接复制执行。标注 **[实测]** 者有真实输出。

---

## 一、当前环境核查结果

### 1.1 已具备（[实测]）

| 项 | 版本 / 路径 | 用途 |
|---|---|---|
| `rustc` | 1.98.1 (48a229cea 2026-09-01) | 编译宿主 |
| `cargo` | 1.98.1 (797e8a9bc 2026-08-05) | 构建 |
| 已装 target | `aarch64-apple-darwin`、`x86_64-pc-windows-gnu` | 宿主 + 交叉 |
| `x86_64-w64-mingw32-g++` / `-windres` / `-strip` | `/opt/homebrew/bin/` | PE 编译/资源/strip |
| `i686-w64-mingw32-g++` / `-windres` / `-strip` | `/opt/homebrew/bin/` | 32 位 PE |
| `openssl` | `/opt/homebrew/bin/openssl` (OpenSSL 3) | 证书生成 |
| `osslsigncode` | `/opt/homebrew/bin/osslsigncode` | Authenticode |
| `brew` | `/opt/homebrew/bin/brew` | 依赖安装 |
| `tauri-cli` | 2.12.2 | `cargo tauri` |
| cargo 镜像 | `.cargo/config.toml` → rsproxy.cn (sparse) | 加速 crate 下载 |
| crate 缓存 | `~/.cargo/registry/cache/{index.crates.io,rsproxy.cn}` | 支持 `--offline` |

### 1.2 缺失（影响特定功能，不影响主构建）

| 项 | 影响 | 补齐方式 |
|---|---|---|
| `wine` | `--verify` 的默认后端不可用（本机 `which wine` 无输出） | `brew install --cask wine-stable`，或改用 `--verify-backend native / command` |
| `msfvenom` | `--payload msf:…` 不可用 | 需 Metasploit；不做载荷转换则不必要 |
| `donut` | `--payload donut:…` 不可用 | 自行编译 donut |
| `magick` | 仅 Windows 分支用；macOS 走 `sips` | macOS 无需 |

### 1.3 构建可行性结论

**可以在当前环境完整构建并运行。** 证据：

```bash
$ cd MacLoader-build/src-tauri
$ cargo check --offline --all-targets
    Checking macloader v1.4.1 (...)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 2.45s      # [实测]

$ cargo test --offline --bins
test result: ok. 147 passed; 0 failed; 4 ignored; 0 measured; 0 filtered out  # [实测]
```

4 个 `ignored` 是 `e2e.rs` 里需要 mingw 的端到端测试（`e2e.rs:97,136,191,216`），本机其实**具备** mingw，可用 `--ignored` 打开。

---

## 二、环境准备（从零开始）

### 2.1 必需

```bash
# 1) Rust（若未安装）
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# 2) mingw-w64：交叉编译器 + windres + strip（约 1.4 GB）
brew install mingw-w64

# 3) 签名工具链
brew install osslsigncode openssl

# 4) Tauri CLI（二选一）
cargo install tauri-cli --version "^2"     # 提供 `cargo tauri`
# 或
npm install -g @tauri-apps/cli@^2          # 提供 `tauri`（CI 走这条，ci.yml:105）
```

### 2.2 验证

```bash
x86_64-w64-mingw32-g++ --version
i686-w64-mingw32-g++ --version      # 只在需要 arch=x86 时必需
x86_64-w64-mingw32-windres --version
osslsigncode --version
cargo tauri --version
```

也可在应用内验证：**启动 GUI → 设置页「编译环境」**，等价于 `invoke("check_env")`（`main.rs:38-50`），返回 6 个工具的探测结果；缺失项显示 `"未找到"`（`tools.rs:105`）。或 CLI：

```bash
cd MacLoader-build/src-tauri
cargo run -- --cli --config      # 打印生效配置 + 路径
```

### 2.3 注意：GUI 进程的 PATH 陷阱

从 Finder 启动的 `.app` 拿不到 `/opt/homebrew/bin`。项目有两层补救：

1. `platform::bootstrap_path()` 在非 Windows 返回固定串，`main()` 前置到 PATH（`main.rs:954-964`、`platform.rs:98-105`）；
2. `tools::find()` 除 PATH 外还扫硬编码目录（`platform.rs:81-95`：`/opt/homebrew/bin`、`/usr/local/bin`、`/usr/bin`、`/bin`）。

**从终端启动时不需要额外设置**；若你自己写脚本调用二进制，建议显式带 PATH。

---

## 三、本地开发

### 3.1 目录约定

```
cd MacLoader-build          # 工程根（不是仓库根）
src-tauri/                  # Rust crate（cargo 命令都在这里跑）
dist/                       # 前端（改这里，不要改 ui-preview/）
ui-preview/                 # 浏览器预览副本，由 tools/sync_preview.sh 从 dist 同步
tools/                      # 开发/CI 脚本
```

**重要**：`tauri.conf.json:8` 的 `frontendDist` 指向 `../dist`，没有 `devUrl`、没有前端构建步骤。所以前端是"源码即产物"——改完 `dist/*` 后需要**重新编译 Rust**（codegen 会把 dist 内嵌进二进制），纯刷新页面不会更新。

### 3.2 常用命令

```bash
# 类型检查（最快反馈，~2.5s 增量）
cd MacLoader-build/src-tauri && cargo check --offline

# 单元测试（147 个，~0.07s）
cargo test --offline --bins

# 端到端测试（需要 mingw，串行，会真编译 PE）
cargo build --release
cargo test --release -- --ignored --test-threads=1

# 跑 CLI（无需 GUI）
cargo run --offline -- --cli --help
cargo run --offline -- --cli --payload /tmp/p.bin --out-dir /tmp/out --no-sign

# 跑 GUI（开发模式，直接加载 dist）
cargo tauri dev            # 首次会编译 Tauri 全套（数分钟）

# 打包 .app（Tauri 官方路径）
cargo tauri build          # 产物：src-tauri/target/release/bundle/macos/MacLoader.app

# 打包 .app（项目自带脚本，绕过 bundle）
cd MacLoader-build && ./make_app.sh          # 产物：build/MacLoader.app
```

### 3.3 前端预览（不启动 Tauri）

```bash
cd Macloader
./MacLoader-build/tools/sync_preview.sh   # dist → ui-preview，并注入 mock.js
python3 -m http.server 8000 --directory ui-preview
# 浏览器打开 http://127.0.0.1:8000
```

`mock.js` 用假数据替换 `window.__TAURI__`（因为 `app.js:5` 直接解构 `window.__TAURI__.core`，没有它会立刻抛错）。**注意 mock.js 已与后端脱节**（mock 了 30+ 个已删除的命令，见 SECURITY_REVIEW §4.4），预览只用于看样式，不能验证逻辑。

---

## 四、构建与发布

### 4.1 两条打包路径（产物不兼容，务必区分）

| | `cargo tauri build` | `./make_app.sh` |
|---|---|---|
| 机制 | Tauri bundle | 手写 `Info.plist` + 复制二进制 |
| 产物路径 | `src-tauri/target/release/bundle/macos/MacLoader.app` | `build/MacLoader.app`（可用 `$1` 指定） |
| 可执行文件名 | **`macloader`** | **`MacLoader`** |
| 版本号来源 | `tauri.conf.json`（1.4.1） | `Cargo.toml`（脚本内解析，`make_app.sh:36-37`） |
| 签名 | 无（需自行 codesign） | ad-hoc `codesign --sign -`（`make_app.sh:130`） |
| 前端嵌入 | 由 tauri-codegen 编译期嵌入 | 依赖同一份二进制，故同样嵌入 |
| 被 `tools/verify.sh` 认可 | ✅（`verify.sh:19` 找 `macloader`） | ❌（找 `macloader`，实际是 `MacLoader`） |
| 输出目录限制 | 无 | 必须在源码根之下（`make_app.sh:17-29`），否则 exit 2 |

**[实测] 结论**：用 `make_app.sh` 打出的 app 跑 `tools/verify.sh` 会报"缺少可执行文件"。版本号已修（现从 `Cargo.toml` 读取，`[实测]` `./make_app.sh /Applications` 与 `./make_app.sh ../x` 均被拒绝并 exit 2）。**发布仍建议用 `cargo tauri build`**。

### 4.2.1 `make_app.sh` 的两条安全约束（2026-11 修复）

- `OUT` 先 `mkdir -p` → `cd && pwd -P` 规范化 → 必须位于 `$ROOT` 之下，`../` 无法绕出；
- 删除前拒绝符号链接，并用 `rm -rf --`。

### 4.2 版本号需要同步的三处

1. `src-tauri/Cargo.toml:3`（`version = "1.4.1"`）——`APP_VERSION` 来自 `env!("CARGO_PKG_VERSION")`（`mod.rs:60`）
2. `src-tauri/tauri.conf.json:4`
3. ~~`make_app.sh` 的 Info.plist~~ —— 已改为运行时从 `Cargo.toml` 读取（`make_app.sh:36-37`），不再手改

`tools/verify.sh:87-94` 只校验 1 与 2 一致；第 3 项已无硬编码可漂移。

### 4.3 Windows 侧构建（实验性）

```bash
cd MacLoader-build
./tools/build_windows.sh
# 产物：dist-windows/WinLoader.exe
```

脚本行为（`tools/build_windows.sh`）：
- `rustup target add x86_64-pc-windows-gnu`（`:26-32`）
- 缺 `src-tauri/icons/icon.ico` 时用 **`sips` 生成六个尺寸 PNG 再手拼 ICO**（`:34-66`）—— **这一步依赖 macOS，在 Windows 上跑不通**
- `cargo build --release --target x86_64-pc-windows-gnu`（裸 cargo，不经 tauri 打包）（`:68-69`）
- 复制到 `dist-windows/WinLoader.exe`（`:71-80`）
- 提示需要 `makensis` 做安装包，但**未实现**（`:79-80`）

在 Windows 上开发时，`platform.rs:86-90` 会额外扫 `C:\msys64\mingw64\bin`、`C:\msys64\ucrt64\bin`、`C:\tools\msys64\mingw64\bin`、Chocolatey；`tools.rs:62` 还会回退到**无前缀名** `g++`/`windres`（MSYS2 场景）。

### 4.4 CI

`.github/workflows/ci.yml` 4 个 job：

| job | runner | 内容 |
|---|---|---|
| `unit` | macos-14 + windows-latest | `cargo test --release`（`:22-42`） |
| `e2e` | 同上 | 装 mingw/osslsigncode → `cargo build --release` → `cargo test --release -- --ignored --test-threads=1`（`:45-82`） |
| `bundle` | macos-14 | 装 node 20 + `@tauri-apps/cli` → `tauri build` → `./tools/verify.sh` → 上传 artifact（`:85-119`） |
| `hygiene` | macos-14 | `cargo fmt --check` + `cargo clippy -D warnings`，**但 `continue-on-error: true`（永不阻塞）**（`:124-146`） |

本地等价：`./tools/ci_local.sh`（三闸，`--fast` / `--e2e-only` 可选）。

---

## 五、调试方法

### 5.1 环境变量（全部实测选项）

| 变量 | 作用 | 证据 |
|---|---|---|
| `MACLOADER_SEED=<u64>` | 固定随机序列，同配置产物逐字节相同 | `rng.rs:28-53` |
| `MACLOADER_KEEP=1` | 保留临时源码目录（**存在即真，`=0` 也保留**） | `temp.rs:35` |
| `MACLOADER_CONFIG_DIR=<path>` | 重定向配置/方案/实验/证书目录（多实例隔离） | `config.rs:210-212`、`profile.rs:22-24` |
| `MACLOADER_TRACE_DIR=<path>` | 重定向追踪目录 | `trace.rs:274-276` |
| `LDR_VERIFY_MARKER=<path>` | **产物**运行期写阶段性标记（`"ready"`） | `loader.cpp:168-180` |
| `LDR_VERIFY_ONLY=1` | **产物**只写标记不执行载荷（验证专用） | `loader.cpp:182-186` |
| `LDR_MSG=1` | GUI 形态下强制弹错误框 | `loader.cpp:142-146` |
| `LDR_STRICT=1` | 反分析命中即退（覆盖编译期值） | `loader.cpp:1257-1259` |

**[推荐调试组合]**：保留中间产物 + 固定种子 + 落盘追踪

```bash
cd MacLoader-build/src-tauri
MACLOADER_KEEP=1 MACLOADER_SEED=42 \
  cargo run --offline -- --cli \
  --payload /tmp/p.bin --out-dir /tmp/dbg --name t.exe \
  --harden unhook,etw --encoding chunk_r --trace
# 日志里 [keep] 一行给出中间源码目录；~/.macloader/runs/ 有 jsonl + summary
```

### 5.2 读构建日志

后端把**完整命令行**打进日志 `[5] {cc} {args}`（`generate.rs:468-469`）——这是排查宏组合问题的第一手材料。想复现某个产物的编译，直接把这一行复制到终端即可。

**注意**：编译时 `-w` 关掉了全部告警（`generate.rs:389`），只统计"警告 N 条（已忽略）"（`:483-489`）。要看真实告警，从日志里拿出命令行，去掉 `-w` 手动重编。

### 5.3 排查产物行为

```bash
# 1) 结构确认
file out.exe
objdump -p out.exe | head -40          # 看 Subsystem / DLL Name / TimeDateStamp

# 2) 特征自查（项目已无内置自审模块，只能靠工具）
strings -a out.exe | grep -E 'VirtualAlloc|NtAllocate|kernel32'   # 明文 API 名仍存在

# 3) 动态验证（不引爆载荷）
LDR_VERIFY_ONLY=1 LDR_VERIFY_MARKER=/tmp/m.marker wine out.exe
cat /tmp/m.marker

# 4) 项目自带的验证入口
cargo run --offline -- --cli --verify /tmp/out/t.exe --verify-backend command \
  --verify-cmd 'LDR_VERIFY_ONLY=1 {exe}'
```

### 5.4 签名调试

```bash
# 看缓存了哪些证书
ls -la ~/.macloader/codesign-*
# 手工验证某个产物
osslsigncode verify -in out.exe
# 清理缓存强制重签（换 subject 或证书损坏时）
rm ~/.macloader/codesign-<safe>-<tag>.{pfx,key,crt,pass}
```

### 5.5 常见问题速查

| 现象 | 原因 | 处理 |
|---|---|---|
| `[3] 未找到 mingw-w64 g++` | PATH / 未安装 | `brew install mingw-w64`；从终端启动而非 Finder |
| `arch=x86` 产出的却是 64 位 | 代码**从不传 `-m32`**，仅靠选 i686 编译器前缀；i686 缺失时回退 x86_64（`tools.rs:54-60`） | 必须装 `i686-w64-mingw32-g++`；产物用 `file` 确认 |
| 签名"已跳过" | 无 openssl 或 osslsigncode | 检查 `check_env` |
| 同种子产物仍不同 | ①启用了 TSA 时间戳 ②同进程二次构建（随机流不从零开始）③工具链版本不同 | 关签名 + 起新进程 |
| `--modules` 卡住（无输出） | `--modules` 单独用**不会**进 CLI（早退只认 `--cli/--help/--version`，`main.rs:967-969`），会启动 GUI | 写 `--cli --modules` |
| Linux 上 png→ico 失败 | `convert_to_ico` 非 Windows 全部走 `sips`（`platform.rs:183-188,217-244`） | 只挂现成 `.ico` |
| `dist` 改了但界面没变 | 前端在编译期被 codegen 嵌入 | 重新 `cargo build` / `cargo tauri build` |
| 临时目录残留 | `panic=abort` 跳过 Drop | 下次构建自动清理 >1 小时的（`temp.rs:70-72`）；或手工删 `$TMPDIR/macloader_*` |

---

## 六、代码规范与提交前检查

项目自身的 CI 约定（`.github/workflows/ci.yml:124-146`）：

```bash
cargo fmt --all -- --check
cargo clippy --release --all-targets -- -D warnings
cargo test --release
```

**当前状态提示**：`hygiene` job 是 `continue-on-error: true`，因此 fmt/clippy 问题**不会**阻塞 CI。若要提 PR，建议本地先跑一遍；代码风格以"中文注释 + 解释 why 而非 what"为显著特征（几乎每个非平凡函数都有解释历史 bug 的注释，如 `encode.rs:88-92`、`pe.rs:128-140`、`rng.rs:4-11`），**新增代码建议沿用这一惯例**——这是本项目可读性的主要来源。

---

## 七、开发环境的已知限制（务必先读）

| 限制 | 影响 | 依据 |
|---|---|---|
| 未提交改动多达 28 个文件 | 直接开发会与既有改动冲突；先把"裁剪 4 个模块"这件事定案 | `git status` |
| 前端 40 字段硬编码在后端 `main.rs:838-909` 与前端 `app.js:313-356` 两处 | 加字段要改 4 处 | 见 CODE_ANALYSIS §1.1 |
| `ui-preview/` 是生成物却入库 | 改 `dist` 后忘记同步会让预览与真实界面分叉 | `tools/sync_preview.sh:24` |
| `.DS_Store` **刻意入库** | Finder 任何浏览都会改工作区、并改变产物字节（被 codegen 嵌入） | `.gitignore:17-24`、`verify.sh:76-79` |
| `dist-windows/WinLoader.exe`（11.4 MB，gitignore）与当前 dist 可能不同源 | 无法确认其对应源码版本 | mtime `Oct 21 15:58` vs `dist/*` `Nov 18` |
| 无 `[dev-dependencies]` | 想写需要 mock 外部进程的测试，需自行引入（如 `assert_cmd`/`tempfile`） | `Cargo.toml` 全量 |
