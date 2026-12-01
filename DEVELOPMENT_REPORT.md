# MacLoader 二次开发报告（DEVELOPMENT_REPORT）

- 项目：`/Users/sys0ne/Desktop/red_tools/AV/Macloader`
- 基线：v1.4.1（commit `88b1d82`）
- 本次：v1.4.1 → **v1.5.0-dev**（`Cargo.toml` 版本号本轮未改，见 §8 遗留 1）
- 日期：2026-11-16
- 配套文档：`PROJECT_ANALYSIS.md` / `FEATURE_ROADMAP.md` / `ARCHITECTURE_DESIGN.md`

---

## 1. 交付概览

| 维度 | 基线 | 现在 | 变化 |
|---|---:|---:|---:|
| Rust 源码 | 11,269 行 | 15,025 行 | +3,756 |
| 前端源码 | 2,724 行 | 3,040 行 | +316 |
| Rust 模块数 | 21 | 28 | +7 |
| 单元测试 | 158 | **212** | +54 |
| 端到端测试 | 4（ignored） | **5**（ignored） | +1（门禁） |
| 编译警告 | 0（`cargo check` 层面） | **0** | 保持 |
| 二进制体积 | 8.6 MB | 8.6 MB | 不变 |
| `--version` 启动 | < 10 ms | < 10 ms | 不变 |

**没有删除任何现有文件，没有改动任何现有 CLI 参数的语义与输出文案。**

---

## 2. 新增模块（7 个文件）

| 文件 | 行 | 职责 | 对外入口 |
|---|---:|---|---|
| `builder/error.rs` | 232 | 结构化错误：`ErrorKind`（10 类）+ `AppError{kind,message,hint,stage}` + `code()` | `AppError::*`，`impl From<AppError> for String` |
| `builder/trace.rs` | 470 | 运行追踪：`Stage`（11 个）/ `TraceEvent` / `RunSummary` / JSONL 落盘 / 200 个 run 轮转 | `Trace::new/start/end/log/warn/error/finish` |
| `builder/config.rs` | 560 | 配置中心：TOML + schema v1 + 迁移 + 导入导出 + 原子写 + 损坏回退 | `AppConfig::load/save/export_to/import_from/reset` |
| `builder/envcheck.rs` | 700 | 宿主环境检测：虚拟化/沙箱特征、依赖版本、文件规则、实验室条件 | `check_host` / `eval_file_rule` / `render_text` |
| `builder/integrity.rs` | 480 | 完整性清单：manifest + 旁路 `.sha256` + 篡改/缺失检测 | `build/write/verify/render_text` |
| `builder/registry.rs` | 240 | 模块注册表：27 个 `ModuleDesc` | `modules/find/by_kind/table` |
| `builder/temp.rs` | 96 | 临时工作区 RAII（`Drop` 清理，`MACLOADER_KEEP` 保留） | `TempWorkspace::new/path/kept/into_path` |

合计约 2,780 行 Rust（含测试）。

---

## 3. 修改文件（逐个说明改了什么）

| 文件 | 改动 |
|---|---|
| `src-tauri/Cargo.toml` | 新增依赖 `toml = "0.8"`（复用 tauri 已锁定的 0.8.2，离线可编译） |
| `src-tauri/src/builder/mod.rs` | 注册 7 个新模块；`GenOpts` 新增 `trace/env_check/strict_env`（serde default + 手写 `Default` 同步）；`GenResult` 加 `error`/`summary` 并 derive `Default` |
| `src-tauri/src/builder/generate.rs` | 拆 `generate` → 包装层 + `generate_inner`；主链 10 个 stage 接入 trace；失败结果带结构化错误；临时目录改用 `TempWorkspace`（删除 9 处手写 `remove_dir_all`）；strip 失败记 warn |
| `src-tauri/src/builder/emit.rs` | `fail()` 改用 `GenResult{ ..Default::default() }` 并带 `AppError` |
| `src-tauri/src/builder/encode.rs` | **修 bug**：`gen_parts_c` 死循环；`gen_random_tu` C 侧越界读；新增 `gen_guard_src`（门禁配置注入） |
| `src-tauri/assets/loader.cpp` | **新增 [T5b] 投放门禁**：`guard_check()`（存在性判定 + 相对路径按 exe 目录解析），在 `[7]` 前调用 |
| `src-tauri/src/builder/experiments.rs` | **修 bug**：`avg_score` 分母（改为有分数条数） |
| `src-tauri/src/builder/webshell.rs` | **修 bug**：PHP shellcode 不再产出坏文件（明确降级）；JSP 语法检查不再用 `javac` 硬编 `.jsp` |
| `src-tauri/src/builder/variants.rs` | **修 bug**：`run_ws` 每变体 `fork_for`（可复现） |
| `src-tauri/src/builder/profile.rs` | 测试改用 `config::env_lock()`，避免两个模块的测试互踩 `MACLOADER_CONFIG_DIR` |
| `src-tauri/src/main.rs` | 新增 7 个 Tauri 命令 + 9 个 CLI 分支（含 `--doctor` 诊断包）；`KNOWN_FLAGS` 与 `cli_usage()` 同步 |
| `dist/index.html` | 两个新视图 + 设置页「配置中心」卡片；修重复 `id="preset"`；关于页去掉硬编码版本/架构 |
| `dist/app.js` | `esc()` 补引号转义；图标网格改 DOM API；`applyOpts` 补 4 个字段；新增 3 组面板逻辑 |
| `dist/shell.js` | `VIEWS` 加两项；预设分段控件改为直接调用 `applyPreset`（修断链） |
| `dist/style.css` | 两个新视图的可见性规则 + 3 个类（`.envsum`/`.cfgpath`/`.cfgnotes`） |
| `ui-preview/*` | 由 `tools/sync_preview.sh` 同步；`mock.js` 补 5 个新命令的假数据（预览可点） |

---

## 4. 新增对外接口

### 4.1 CLI（9 个参数，全部登记进 `KNOWN_FLAGS`）

```
--modules [id]          列模块表 / 查单个模块（--json 机器可读）
--env-check             宿主环境检测（--json / --env-rules <toml> / --env-strict）
--config                打印生效配置（--json）
--config-export <p>     导出配置
--config-import <p>     导入配置（--config-merge 合并 / --config-mode replace|merge）
--manifest-out <p>      生成完整性清单（--manifest-root / --manifest-paths）
--manifest-verify <p>   校验完整性清单
--doctor                生成诊断包到 --out-dir
--trace                 构建时落盘运行追踪
```

### 4.2 Tauri 命令（7 个，追加在原有 24 个之后）

```rust
env_check(req) -> EnvReport
config_load() -> ConfigEnvelope{config, notes, path}
config_save(cfg) -> String
config_reset(keep_backup) -> String
integrity_build(root, paths, out) -> Manifest
integrity_verify(path) -> VerifyReport
modules_list() -> Vec<ModuleDesc>
```

### 4.3 前端视图（2 个新页面 + 1 个设置区块）

- 「环境检测」：规则根目录、严格模式、开始检测 → 计数条 + 逐项报告（含证据行与建议）。
- 「完整性」：根目录 / 纳入路径 / 清单输出 → 生成；核验已有清单 → 变化/缺失/清单自身完整性。
- 设置 → 「配置中心」：配置路径、日志级别、运行追踪开关、保存 / 恢复默认（自动备份）/ 重新加载。

---

## 4.4 追加功能：投放门禁（运行前置守卫）

按需求「运行时检查当前目录是否存在指定文件，不存在就不运行」实现。

| 项 | 内容 |
|---|---|
| 语义 | `require`（默认）：文件不存在 → `fatal()` 退出，不执行载荷；`forbid`：文件存在 → 退出（用于沙箱标记文件） |
| 路径解析 | 相对路径按 **exe 所在目录** 解析（`GetModuleFileNameA` 截目录），不是 CWD —— 双击/计划任务的 CWD 不可靠；绝对路径原样使用 |
| API 形态 | `GetFileAttributesA` 经 PEB + DJB2 动态解析，**不进 IAT**（`objdump -p` 实测 0 条命中） |
| 判定时机 | 解密/分配/保护之后、`anti_analysis` 之前；`LDR_VERIFY_ONLY=1` 时跳过，保证「不引爆载荷」的验证链路仍可用 |
| 编译注入 | 独立翻译单元 `guard_cfg.cpp`（`gen_guard_src`），配 `-DGUARD_FILE`；DLL 形态同样支持 |
| CLI | `--guard <文件>` / `--guard-mode require|forbid` |
| GUI | C2 页「反分析严格模式」下方：「投放门禁文件」+「门禁模式」 |
| 日志 | 构建期 `[4d] 投放门禁: license.dat (必须存在才执行)`；运行期 `[G] guard <path> exists=<0|1> mode=<0|1>` |
| 体积开销 | +1,536 bytes（`--guard` 产物 249,344 vs 247,808） |
| 测试 | 单测 4 条（路径转义 / 模式大小写 / 默认值 / 非法模式拒绝）+ e2e 1 条（`guard_file_is_embedded`，验证日志与字符串嵌入） |

**未做（明确边界）**：文件内容校验（sha256/大小阈值）、多文件守卫、守卫失败后的 decoy 行为。当前只做存在性判定。

## 5. 缺陷修复（本轮，均附验证）

| # | 缺陷 | 根因 | 修法 | 验证 |
|---|---|---|---|---|
| 1 | 5 个实测预设按钮完全不生效 | 页面存在两个 `id="preset"`，`shell.js` 用 `querySelector` 命中错误的那个，写入不存在选项 → 值变空串 → `applyPreset("")` 直接 return | 隐藏 select 改名 `presetHidden`；分段控件直接调用 `applyPreset` | 浏览器点击「b32」：`encoding chunk → b32`，`protect → rx` |
| 2 | `esc()` 不转义引号，属性上下文可注入 | 只处理 `& < >` | 补 `" '`；图标网格（文件名来自目录扫描）改用 DOM API | `node --check` + 浏览器渲染正常 |
| 3 | 保存/载入方案丢外部证书、YARA、签名算法 | `applyOpts` 漏 4 个字段 | 补 `setv`（控件缺失时为空操作） | 单测覆盖字段一致性（既有） |
| 4 | `gen_parts_c` 可能死循环 | 切点回退写成 `i += 1`，条件看 `e` | 改 `e -= 1` + `is_char_boundary` + 兜底前进 | 编码相关单测全绿 |
| 5 | `gen_random_tu` 生成的 C++ 越界读 | 数组元素数 `(dn/16)*16`，C 循环 `i < dn` | `dn` 向下对齐 16 | `random_tu_is_well_formed` 通过 |
| 6 | 实验库平均分被腰斩 | 分母 `total`，分子只累加有分数的记录 | 分母改为 `score_n` | 208 单测通过 |
| 7 | PHP shellcode 模式产出不可执行垃圾 | 已解码的二进制又被当十六进制文本 `hexdec` | 明确降级为不执行（与 ASP 一致），并加入 `unsupported_kind` | `shellcode_requires_hex` 等测试通过 |
| 8 | 每次生成 JSP 都报「语法未通过」 | `javac` 不接受 `.jsp` | 明确跳过并给出原因 | 单测 + 手工生成 JSP |
| 9 | WS 变体矩阵同种子不可复现 | 10 个变体没有 `fork_for` | 每变体前 `fork_for("ws:<name>:<suffix>")` | 单测通过（端到端复现由 e2e 覆盖 C2 矩阵） |
| 10 | 临时目录在部分失败路径残留明文中间源码 | 9 处手写 `remove_dir_all` 有遗漏 + `panic=abort` 跳过清理 | `TempWorkspace` RAII | `temp.rs` 三条单测（创建/清理/保留） |

---

## 6. 测试结果

### 6.1 编译

```
cargo check --offline         → 0 error / 0 warning
cargo build --release         → Finished，8.6 MB
cargo tauri build             → 打包成功
```

产物（完整路径）：

```
MacLoader-build/src-tauri/target/release/bundle/macos/MacLoader.app   8.6 MB
├── Contents/MacOS/macloader                    8.4 MB（前端 dist/ 已编译期嵌入）
├── Contents/Resources/MacLoader.icns
├── Contents/Info.plist                         版本 1.4.1 · com.macloader.gui · LSMinimumSystemVersion 10.13
└── Contents/_CodeSignature/CodeResources        （ad-hoc 重签后生成）
```

校验结果：

| 项 | 结果 |
|---|---|
| `tools/verify.sh` | **全部通过（7 项）**：index.html / style.css / app.js / shell.js 四个前端文件**逐字节嵌入产物** |
| `Cargo.toml` vs `tauri.conf.json` 版本 | 一致（1.4.1） |
| `codesign -vvv` | `valid on disk` + `satisfies its Designated Requirement`（ad-hoc，deep 重签） |
| 启动冒烟 | `open MacLoader.app` → 进程存活，窗口标题 `MacLoader` |
| Gatekeeper | ad-hoc 签名，分发前需正式签名；本机首次打开需「系统设置 → 隐私与安全性 → 仍要打开」 |
| 未压缩体积 | 8.6 MB（`.app`）／8.4 MB（可执行） |

> 说明：`cargo tauri build --no-bundle` 只编译二进制**不打 `.app`**，因此只输出
> `Built application at: .../target/release/macloader`；要拿到 `.app` 必须去掉 `--no-bundle`，
> 输出才会出现 `Finished 1 bundle at: .../MacLoader.app`。

### 6.2 单元测试

```
cargo test --release
test result: ok. 212 passed; 0 failed; 5 ignored; 0 measured; finished in 0.12s
```

新增 50 条，覆盖：`error`（code 稳定性/Display 口径/serde）、`trace`（阶段配对/未闭合/落盘/关闭不落盘/轮转）、
`config`（内置合法/往返/损坏回退/未知键保留/校验失败/导入两种模式/重置备份/迁移/摘要）、
`envcheck`（VM 特征解析/文件规则四态/实验室比对/端到端 smoke）、
`integrity`（目录遍历与跳过/清理/篡改/缺失/旁路损坏/大文件跳过/空输入）、
`registry`（id 唯一/能力非空/新增模块已注册/kind 覆盖/表格完整）、`temp`（RAII 三种路径）。

### 6.3 端到端回归

```
cargo test --release -- --ignored --test-threads=1
test result: ok. 5 passed (build_then_inspect / emit_dll / emit_hta / guard_file_is_embedded / seed_is_reproducible_across_processes)
```

**跨进程可复现契约仍然成立**（这是最容易被本轮改动打破的一条）。

### 6.4 集成 / 异常 / 兼容（手工实测，命令与输出见 `PROJECT_ANALYSIS.md` §12.3）

| 场景 | 结果 |
|---|---|
| 构建 + `--trace` | 23 个事件，`stages` 恰好 10 个，总耗时 676 ms，JSONL 与 summary 均落盘 |
| `--env-check` | pass 13 / info 2 / warn 1 / fail 0，识别机型、CPU、内存、磁盘、GCC 版本 |
| 自定义规则文件 | 「体积偏小 512 < 1024」按 warn 上报 |
| `--manifest-out` → 篡改 → `--manifest-verify` | 通过 → `changed=1`、退出码 1 |
| `--config-export` → 改值 → `--config-import` → `--config` | `log_level: info → debug`，摘要表正确 |
| 配置损坏 | 单测：回退内置默认 + warn，不阻断 |
| 旧 profile JSON | 未改 `profile.rs`，既有 4 条测试全过 |
| 旧 CLI 参数 | `tests::known_flags_cover_all_documented_options` 等全过；实测 `--payload ... --no-sign` 构建成功 |
| `--doctor` | 6 个文件的诊断目录 |
| GUI（浏览器预览） | 环境检测/完整性/配置中心三个面板在浅色与深色下均正常；预设修复可交互验证 |

### 6.5 资源占用

| 指标 | 值 |
|---|---|
| 二进制 | 8.6 MB（未变） |
| 冷启动 | < 10 ms |
| `--env-check` 峰值 RSS | 25.9 MB（含 `sysctl`/`ps`/`df` 子进程） |
| 单次构建额外开销 | trace 落盘 23 行 JSONL（~4 KB）+ 一次 `rename`；实测构建总耗时 676 ms（含编译） |

---

## 7. 与设计文档的偏差（如实记录）

1. **未引入 `thiserror` / `tracing` / `sysinfo`**：手写 `AppError` 与 `Trace` 各约 200 行即可覆盖需求，且维持「依赖极少」的项目风格。依赖从 4 → 5（只加 `toml`）。
2. **`envcheck` 不依赖 `sysinfo`**：直接用 `sysctl`/`df`/`ps`，非 macOS 平台自动降级为 `Info`，不伪造数据。
3. **未实现插件动态加载**：只交付清单 + 描述符（`registry.rs`），外部命令插件的清单格式已在架构文档 §9 给出但未实现。
4. **`emit.rs`（DLL/HTA）未接入 trace 与 `TempWorkspace`**：只改了 `fail()` 的构造。原因：这两条路径与 EXE 主链并行，改动面独立，留作下一轮。
5. **`--against-last`、矩阵热力图、proptest、CI 门禁未做**：见 §8。

---

## 8. 遗留问题（按优先级）

| # | 问题 | 影响 | 建议 |
|---|---|---|---|
| 1 | `Cargo.toml` / `tauri.conf.json` 两处一致为 1.4.1（`verify.sh` 已校验），但 `registry.rs` 把新增模块标 `1.5.0` | 关于页显示 1.4.1、模块表显示 1.5.0，语义不一致 | 发版时统一升到 1.5.0（两处同改），并在 `build.rs` 加一致性校验 |
| 2 | `wrap.rs` 用 `String::from_utf8_lossy` 读源文件 | **GBK 编码的 PHP/ASP 马会被 U+FFFD 污染后按 UTF-8 写回**，直接破坏用户脚本 | 下一轮第一优先：按字节读、按原编码写；配套 `php -l` 门禁 |
| 3 | 非 C2 视图下日志抽屉不可见 | 「验证」「混淆」失败时页面无反馈 | 把 `#log`/`#result` 提为全局覆盖层 |
| 4 | 矩阵查杀结果输入框被清空 | 矩阵结果无法记录 | 改成受控行模型 + 本地持久化 |
| 5 | `wrap` 词法器边界缺口（字符字面量/heredoc/PHP8 attribute/多块 ASP） | 特定脚本混淆后损坏 | proptest + 语法门禁 + 分语言用例 |
| 6 | `inspect_code` 规则全 PHP；`longline` 恒真 | JSP/ASPX 自审无效 | 按语言分规则表 |
| 7 | `test_php` 无超时/端口不探测 | 偶发挂住 | 加超时 + 端口探测 |
| 8 | 自审打分仍为 pass 计数等权 | 分母随 YARA 命中漂移 | 改加权 + 固定分母 |
| 9 | `--against-last`、热力图、`proptest`、CI 门禁 | 数据消费与质量门禁未闭环 | 按路线图 M4 推进 |
| 10 | 新命令扩大了 IPC 攻击面，CSP 仍为 null | 前端注入可直通新命令 | 随 §8.3/§8.4 一起收紧 CSP |

---

## 9. 复现与验收

```bash
# 1) 编译与单元测试
cd MacLoader-build/src-tauri
cargo check --offline
cargo test --release                         # 期望 208 passed / 4 ignored

# 2) 端到端（需要 mingw-w64）
cargo test --release -- --ignored --test-threads=1   # 期望 5 passed

# 3) 构建（前端嵌入）
cargo tauri build --no-bundle

# 4) 新能力逐项验收
BIN=target/release/macloader
$BIN --cli --modules | tail -2
$BIN --cli --env-check
$BIN --cli --payload payload.bin --out-dir /tmp/o --no-sign --trace
$BIN --cli --manifest-out /tmp/o/m.json --manifest-root /tmp/o
$BIN --cli --manifest-verify /tmp/o/m.json
$BIN --cli --doctor --out-dir /tmp
$BIN --cli --config-export /tmp/c.toml && $BIN --cli --config-import /tmp/c.toml

# 5) 前端预览（可选）
cd ../.. && ./MacLoader-build/tools/sync_preview.sh
cd ui-preview && python3 -m http.server 8765   # 浏览器打开 127.0.0.1:8765
```

**验收标准**（与路线图 §7 一致）：0 failed；4 e2e 全过；`cargo tauri build` 成功；
现有参数与 `[ERROR]` 文案不改；每个新模块至少一条失败路径测试。

---

## 10. 回滚

本轮改动全部是「新增文件 + 既有文件内追加调用」，没有删除与重命名。
回滚方式：`git checkout -- MacLoader-build/src-tauri/src MacLoader-build/dist MacLoader-build/src-tauri/Cargo.toml`
（`Cargo.toml` 会一并去掉 `toml` 依赖），然后 `cargo clean -p macloader && cargo build --release`。
`_backup/` 下保留原始 `.app`，可用于对照。


---

## 11. 功能裁剪（按需求移除，2026-11-16 追加）

需求原话：「这些都没有用，直接删除；不止是导航页，还有源码」。已按「连源码一起删」执行。

### 11.1 删除清单

| 类别 | 内容 |
|---|---|
| Rust 模块（6 个文件，共约 4,500 行） | `builder/variants.rs` `builder/webshell.rs` `builder/wrap.rs` `builder/inspect.rs` `builder/envcheck.rs` `builder/integrity.rs` |
| 连带清理的代码 | `pe.rs` 的 `PeInfo/parse/rwx_sections/section_summary/imported_names/entropy`；`rng.rs` 的 `seed_for/fork_for/derive_seed/fnv1a`；`sign::SigCheck.detail` 字段 |
| Tauri 命令（9 个） | `inspect_exe` `run_matrix` `ws_generate` `ws_matrix` `ws_wrap` `verify_exe` `env_check` `integrity_build` `integrity_verify` |
| CLI 参数（28 个） | `--matrix` `--matrix-verify` `--inspect` `--baseline` `--yara-dir` `--ws*`（7 个）`--wrap*`（5 个）`--env-check` `--env-rules` `--env-strict` `--manifest-out` `--manifest-root` `--manifest-paths` `--manifest-verify` `--doctor` |
| 前端页面（5 个） | 变体矩阵、Webshell 免杀、产物自审、环境检测、完整性（导航项 + 视图 DOM + 约 520 行 JS） |
| 前端绑定 | 改为 `on(id, ev, fn)` 判空绑定，避免删元素后整脚本中断 |

### 11.2 保留的能力

| 能力 | 入口 |
|---|---|
| C2 构建（6 编码形态 / 3 执行方式 / 4 注入 / 7 项加固 / 资源伪装 / 自签） | GUI「C2 免杀」+ `--payload` 等 |
| DLL / HTA 输出 | `--emit dll|hta` |
| 投放门禁（本轮新增） | `--guard` / `--guard-mode` |
| 批量生成 | `--batch` |
| 配置中心（TOML + 迁移 + 导入导出） | GUI「设置」+ `--config*` |
| 运行追踪（JSONL） | `--trace` |
| 模块表 | `--modules [id]` |
| 动态验证（不引爆载荷） | `--verify`（仅 CLI，无 UI） |
| 实验库 / 历史 / 统计 | `--history` `--stats` `--attribution` |
| 配置方案 | GUI「设置」 |

### 11.3 裁剪后的状态

| 指标 | 值 |
|---|---|
| Rust 源码 | 15,025 → **8,411 行**（含测试） |
| 前端源码 | 3,040 → **2,145 行**（app.js 654 + index.html 590 + shell.js 118 + style.css 783） |
| Rust 模块 | 28 → 20 |
| 模块注册表 | 27 → **17** 个 |
| 单元测试 | 212 → **130 passed / 0 failed / 4 ignored** |
| 端到端测试 | 5 → **4 passed**（emit_dll / emit_hta / guard / 跨进程可复现） |
| 编译警告 | 0 |
| `.app` 体积 | 8.61 → **8.25 MiB** |
| 启动时导航项 | 8 → **3**（C2 免杀 / 设置 / 关于） |

### 11.4 顺带修掉的 CLI 缺陷

`macloader --cli --modules | head` 会因 Rust 默认忽略 `SIGPIPE`、写已关闭管道得到 `EPIPE` 而 panic。
已在 `main()` 恢复 `SIGPIPE` 默认行为（Unix），管道截断时静默退出。

### 11.5 备份与恢复

删除前的完整源码与前端已打包：

```
_backup/trim-before-20261116-175920.tgz   1.2 MB
```

恢复某个模块：从该 tar 解出对应文件，再补回 `builder/mod.rs` 的 `pub mod`、`main.rs` 的 import/命令/CLI 分支与 `invoke_handler` 注册。
