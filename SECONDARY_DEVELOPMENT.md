# 二次开发方案（SECONDARY_DEVELOPMENT）

> 目标：让后续功能扩展、架构优化有明确落点。每条建议都给出**具体文件 / 函数 / 改动原因 / 影响面 / 风险**。
> 前置事实：工作区有 28 个文件未提交（删除了 4 个模块共 4,138 行），**第一件事是先把这堆改动定案**，见 §1。

---

## 〇、已完成（2026-11-22，第一批）

上一轮 P0 批次已落地并通过回归验证（详见 `SECURITY_REVIEW.md` §〇）：

| # | 项 | 落点 | 状态 |
|---|---|---|---|
| 1 | 裁剪收尾（4 模块删除后的残留清理） | `experiments.rs`、`dist/index.html`、`dist/style.css`、`ui-preview/mock.js`、`tools/ws_docker_test.sh`（删除）、`builder/mod.rs` 模块表 | ✅ |
| 2 | `secure_fs` 统一私有文件 IO | 新 `builder/secure_fs.rs`；`sign.rs`、`temp.rs`、`profile.rs`、`experiments.rs` 接入 | ✅ |
| 3 | `verify.ok` 与 `verify_signature` 判定 | `verify.rs`、`sign.rs::classify`（新增纯函数 + 6 条单测） | ✅ |
| 4 | `make_app.sh` 的 `rm -rf` 与版本号 | `make_app.sh:17-29,95-97,36-37`（版本改读 `Cargo.toml`） | ✅ |
| 5 | `emit_dll` 改用 `TempWorkspace` | `emit.rs`（RAII 替代裸临时目录；`g_inject_target` 统一 `c_escape`） | ✅ |

**回归证据**：5 组 EXE 配置产物与改动前**逐字节一致**；`cargo test --bins` 147 passed。DLL 产物不可字节对比（GNU ld 随机 image base，`.text` 节 SHA 一致）。

**决策落地**：4 个被删模块按"确认删除"处理（不恢复），因此本文件下文凡涉及 `inspect`/`variants`/`webshell`/`wrap` 的"恢复"建议，均需先重新决策。

---

## 〇之二、G1–G5 隐蔽性增强（2026-11-22，第二批）

按"对当前 loader 的实际收益"排序落地了 5 组能力，全部经编译矩阵 + 静态验证；**运行期行为未在本机验证**
（无 wine / Windows），需在隔离环境实测后再定默认值。

| # | 能力 | 落点 | 状态 |
|---|---|---|---|
| G1 | 字符串去明文：API 名 → 编译期哈希常量；黑名单/远程 URL → XOR 密文表 | 新 `builder/stealth.rs`；`generate.rs`/`emit.rs` 生成期改写；`loader.cpp` 的 `R_H`/`deobf_*`/`obf_wstr_t` | ✅ |
| G2 | section 映射注入（无 `WriteProcessMemory`，`PAGE_EXECUTE_READ` 直落） | `loader.cpp::inject_section`（x64）；`inject=section` | ✅ |
| G3 | AMSI/ETW 硬件断点式屏蔽（不写代码字节） | `loader.cpp::hwbp_arm/amsi_hwbp/etw_hwbp`；`harden=amsi_hwbp,etw_hwbp` | ✅ |
| G4 | 每构建多态：私有标识符改名 + 抖动区间/退出延迟随机化 | `stealth::polymorph`；`collect_loader_macros` 注入 `-DJITTER_*`/`-DANTI_EXIT_DELAY` | ✅ |
| G5 | 反沙箱扩展 5 项（用户名/磁盘/时钟/注册表/鼠标），并入加权框架 | `loader.cpp` 的 `#if defined(ANTI_EXT)` 段；`harden=antiext` | ✅ |

**静态验证结果**（本机 macOS + mingw-w64）：

| 检查 | 结果 |
|---|---|
| 编译矩阵 10 组（默认/`--no-obf`/antiext/hwbp/section/remote/dll/x86/全 harden/b32+chacha） | 全部 PASS |
| 同种子两次构建 | sha256 完全一致（确定性保持） |
| `strings` 中 loader 自身贡献的 API 名 | **0**（仅剩 mingw CRT 自带的 `VirtualProtect`/`Sleep` 等 3 条，空程序同样存在） |
| `--no-obf` 对照 | 12 处 API 名 + UTF-16 黑名单可检出 |
| 黑名单/VM 痕迹（UTF-16 扫描） | 开启后 **0**；`--no-obf` 下可检出 |
| 导入表（antiext / section 构建） | 与默认构建相同（12 个 DLL，全部动态解析，无新增 IAT） |
| `NtCreateSection/NtMapViewOfSection/...` 明文 | **0** |

**尚未验证 / 需注意**：

1. **运行期未跑**：`inject_section` 的目标进程兼容性、`hwbp_*` 的 DR 寄存器可用性、`antiext` 各项的误报率，都需要在 Windows 隔离环境实测。建议先用 `--anti-action off` 只记录，看 `[T6]` 日志里的 score 分布，再用 `--anti-action weighted --anti-threshold 60`。
2. **HWBP 的代价**：DR0–DR3 非零本身可被枚举；且断点只对**当前线程**生效。
3. **仍有明文的地方**（已知、暂未处理）：`amsi.dll`/`advapi32.dll`/`shell32.dll` 等 DLL 名、注册表键路径 `L"SYSTEM\…\Disk\Enum"`、所有 `[T6]`/`[E*]` 日志文案。DLL 名与日志属低价值特征，注册表路径是 `antiext` 开启才存在。
4. **产物字节已改变**（G1/G4 必然）：旧的种子基线作废，需重新建立回归基线。
5. **版本号未动**（仍 1.4.1）：这批属功能新增，建议下次发版统一提到 1.6.0 并写 CHANGELOG。

---

## 一、动手前必须先决定的三件事

### 决策 1：被裁剪的 4 个模块 —— 恢复还是彻底删除？

| 模块 | HEAD 中的行数 | 能力 | 现状 | 残留代码 |
|---|---|---|---|---|
| `builder/inspect.rs` | 769 | 产物静态自审（节熵、IAT 特征、PDB 路径、YARA 目录、两产物节级 diff） | 已删 | `mod.rs:18-19` 文档仍提及；前端 `#insPath`（`app.js:407`）、`view-inspect` 样式（`style.css:480-492`） |
| `builder/variants.rs` | 431 | 变体矩阵（每个变体只改一处，并行 4 worker，`rng::fork_for` 重播种） | 已删 | `#mxBtn`（`index.html:60`）、`#mxUseCurrent`（`app.js:595`）、`mock.js` 的 `run_matrix` |
| `builder/webshell.rs` | 1791 | PHP/ASP/ASPX/JSP webshell 生成 + 混淆 | 已删 | `experiments.rs:25,146` 的 `kind=="webshell"`；`#wsBtn`；`mock.js` 的 `ws_*`；`tools/ws_docker_test.sh` 整个脚本 |
| `builder/wrap.rs` | 1147 | 已有脚本混淆（保持语义的编码链 + 解码器） | 已删 | 同上 |

**判断依据**：这四块与 PE 构建主链**完全解耦**（`webshell.rs` 文件头自述"不碰 mingw，只做文本变换"）。它们是"能力广度"的组成部分，删掉后工具从"PE + Web 双线"退化为"仅 PE"。

**建议**：
- 若确实不需要 → **彻底删干净**（清 `experiments` 死分支、前端按钮/样式、`mock.js`、`ws_docker_test.sh`、`mod.rs` 文档），并把 `registry.rs` 中不存在的条目一并移除。
- 若要恢复 → 从 `git show HEAD:MacLoader-build/src-tauri/src/builder/{inspect,variants,webshell,wrap}.rs` 取回，按 §3.1 的方式挂回（**它们都是"纯函数 + 返回结构体"形态，挂回成本低**）。

**这件事不定，后面所有前端/命令表/实验统计的改动都可能白做。**

### 决策 2：`AppConfig` 的半成品字段 —— 接通还是删除？

`config.rs` 里 `build.default_*`/`build.out_dir`/`envcheck.*`/`tools.*`（覆盖路径）**全部无消费点**（`config.rs:70-160`；唯一读取是 `summary()` 展示与 `general.trace/log_level`）。前端也只改 `general.trace`/`general.log_level`（`app.js:623-627`）。

- **接通**（推荐，工作量小）：在 `main.rs:838` 构造 `GenOpts` 前，用 `AppConfig` 的值填充未显式指定的字段；在 `tools.rs` 的 `find()` 前优先查 `tools.compiler_x64` 等覆盖路径。
- **删除**：从 `AppConfig` 移除 `build`/`envcheck`/`tools`，写 `schema_version` 迁移（`config.rs:335-340` 已有迁移框架）。

### 决策 3：可复现性的对外承诺口径

当前"同种子逐字节相同"只在「跨新进程 + 关 TSA + 同工具链」下成立（见 SECURITY_REVIEW §4.5）。二开若要做"变体矩阵/批量归因"，必须先把这条约束写进 UI 与文档，否则归因结论不可信。

**建议改动**：`generate()` 入口处若检测到 `seeded()` 且 `opts.sign && !opts.tsa_url.is_empty()`，在 log 加一行 `[!] 启用 TSA 会破坏种子复现`；并在 `rng.rs` 加"本进程已消费随机数"计数，供测试断言。

---

## 二、适合直接扩展的位置（低风险，优先做）

### 2.1 在 `generate()` 流水线插入新阶段（最佳切入点）

**为什么最优**：`trace::Stage` 已经是显式阶段模型（`trace.rs:22-50`），`generate_inner` 是线性顺序（`generate.rs:53-634`）。新增"独立后处理"不需要碰 `loader.cpp` 宏契约，也不需要改前端就能用 CLI 验证。

**落点**：`generate.rs:626-634`（`FileTime` 之后、返回之前）或 `:634` 之后。

**示例（产物静态自审，即恢复 `inspect` 的核心能力）**：

```
1. trace.rs:22-50   加 Stage::Inspect
2. trace.rs:73-86   pipeline() 末尾加 Inspect
3. generate.rs      在 Stage::FileTime 后插入：
                     trace.start(Stage::Inspect);
                     let report = audit::audit(&out_exe)?;   // 新模块
                     log.push_str(&report.render());
                     trace.end(Stage::Inspect);
4. mod.rs:21-40     pub mod audit;
5. mod.rs:303-323   GenResult 加字段 pub audit: Option<AuditReport>
6. dist/app.js:396  （可选）渲染 report
```

**影响面**：仅 `generate.rs` 的 log 与 `GenResult` 新字段（`serde(default)` 保证旧前端不炸）。**不影响**宏、符号、产物字节、种子复现（只读产物）。

**同类可插入点**：变体矩阵（一次构建多个变体）、批量归因报告、产物哈希入库、外部 AV 查询（离线模式下跳过）。

### 2.2 新增编码形态

**落点（4 处必须同步，缺一不可）**：

| # | 文件 | 具体位置 | 改动 |
|---|---|---|---|
| 1 | `mod.rs:347` | `ENC_VALUES` 加值 | 白名单（`validate` 会校验） |
| 2 | `encode.rs:491-558` | `gen_payload_src_ex` 的 `match enc` 加分支 | 产出 C 源码 + 返回宏名 |
| 3 | `loader.cpp:37-65` | 加 `#elif defined(ENC_XXX)` 的 extern 声明 | 符号契约 |
| 4 | `loader.cpp:2131-2195` | 解码分支 | 实际解码 |
| 5 | `dist/index.html:230` + `app.js:230` | `<select id="encoding">` 选项 | UI（可由 `option_values` 驱动，见 §3.4） |

**风险**：`encode.rs:979-990` 的 `every_encoding_emits_a_macro` 测试会在第 1、2 步不一致时变红（好事）；但第 3、4 步漏改只会在运行时表现为"载荷为空/崩溃"，**无声失败** → 建议加 e2e 用例（`e2e.rs` 已有 `assert_is_pe` 模板）。

**影响面**：不改变既有形态；但 `encoding="auto"` 的候选池（`generate.rs:123-126`）若要加入新形态，会改变随机流消费顺序 → **破坏历史种子的可复现性**（这点必须写进 CHANGELOG）。

### 2.3 新增资源预设 / 图标

**落点**：

| # | 文件 | 位置 | 改动 |
|---|---|---|---|
| 1 | `resource.rs:23-55` | `preset_meta_ex` 的 match | 加 `(company, product, orig_name, version)` |
| 2 | `mod.rs:365-367` | `PRESET_VALUES` | 加同名键（否则 `validate` 拒绝） |
| 3 | `mod.rs:48-56` | `LIB_ICONS` | 若加内置图标 |
| 4 | `src-tauri/icons/library/*.ico` + `dist/icons/*.png` | 文件 | 图标资源（两套，`list_icons` 用 png，windres 用 ico） |

**注意既存不一致**：`resource.rs:35-40` 为 `pdf/word/excel/ppt` 定义了预设，但 `PRESET_VALUES` 不含它们 → 只能经 `icon=lib:pdf` 生效。新增预设时**两侧都要加**，否则重复这个坑。

**影响面**：纯数据驱动，无逻辑风险。

### 2.4 新增追踪阶段 / 统计维度

- `trace.rs:22-50` 加 `Stage` → 同步 `as_str()`（`:52-68`）、`pipeline()`（`:73-86`）、测试（`:364-374`）。
- `experiments.rs:147-184` 加 facet → 同步 `attribution()` 的 6 个 facet 列表（`:226`，**新增 facet 默认不参与归因**，需手加）。

**影响面**：只影响新数据，旧 jsonl 兼容（未知 facet 归 `"?"`，`experiments.rs:184`）。

### 2.5 新增验证后端

**落点**：`verify.rs:93-126` 的 `match backend.as_str()` 加分支。

**注意**：`ok` 的判定逻辑（`:235`）当前不看退出码，建议在做新后端时一并修（否则新后端继承同一缺陷）。

---

## 三、需要重构的位置（中高风险，但收益最大）

### 3.1 统一 EXE / DLL 两条生成链路（**最高收益重构**）

**问题**：`generate.rs:39-663` 与 `emit.rs:69-300` 是两份近似流水线，已发生 6 处语义分裂（ARCHITECTURE §2.3 表）+ 3 处重复实现（CODE_ANALYSIS §7 D1-D5）。

**目标结构**（最小可行改造，不追求大重构）：

```
新增 builder/plan.rs
  pub struct BuildPlan {
      pub enc: String,              // 实际生效的编码
      pub key: u8,                  // 生效的 XOR key（含 raw 的 0/随机决策）
      pub cipher: String,
      pub chacha: Option<([u8;32],[u8;12])>,
      pub hmac_key: Option<[u8;32]>,
      pub macros: Vec<String>,      // = collect_loader_macros + 链路专属
      pub stomp_dll: Option<String>,
      pub out_name: String,         // 已规范化（含扩展名）
      pub out_path: PathBuf,
      pub extra_tus: Vec<PathBuf>,  // guard/inject/beacon/obf 生成的 .cpp
  }
  pub fn plan(opts: &GenOpts, target: Target) -> Result<BuildPlan, String>;
  // Target = Exe | Dll | Hta

  pub fn compile_and_postprocess(plan, opts, trace, log) -> Result<PostOutcome, String>;
  // 编译 → strip → 时间戳 → checksum → 签名 → 文件时间
```

**改造步骤（可分批提交）**：

1. 把 `emit.rs:52-66` 的 `plan()` 与 `generate.rs:139-147` 的密钥派生**合并**到 `plan.rs`，二选一（建议以 EXE 语义为准，因为 `raw` 无 key 时 EXE 的 `key=0`（明文）是文档承诺的行为，DLL 的随机 key 更像 bug）。
2. 把 `generate.rs:526-634`（时间戳/checksum/签名/文件时间）抽成 `postprocess()`，`emit_dll` 复用。
3. 把 `emit.rs` 的裸 `temp_dir` 改成 `TempWorkspace`（顺带修 SECURITY_REVIEW S-7 的泄漏）。
4. `generate.rs` 变成：`validate → plan → (emit 分支) → payload → sources → compile_and_postprocess`。

**影响面（必须回归测试）**：

| 影响项 | 验证方式 |
|---|---|
| 既有 EXE 产物字节是否变化 | `MACLOADER_SEED=42` 前后对比 sha256（**唯一可靠的等价性判据**） |
| DLL 语义变化（key/pfx/sign_alg） | 用户可见行为变化，需写 CHANGELOG |
| 签名/时间戳顺序 | 只跑一次 `osslsigncode verify` |
| `emit_dll` 的临时目录清理 | 跑一次失败用例（如 `stomp + protect=rwx`）后检查 `/tmp` |

**风险**：EXE 侧改动会改变产物字节 → 所有"已知可用"的配置需要重测。**建议先做 1+3（低风险），把 2 留到有回归基线之后。**

### 3.2 `GenOpts` 的单一 schema（消除 5 处手写映射）

**问题**：加一个字段要改 5 处：
1. `mod.rs:64-184` 定义
2. `mod.rs:186-241` 手写 `Default`
3. `main.rs:838-909` CLI 映射 + `main.rs:397-462` `KNOWN_FLAGS`
4. `dist/app.js:313-356` `collectOpts`
5. `dist/app.js:469-532` `applyOpts`

**可行方案（不引入新依赖）**：

- **A（最小改动）**：把 CLI 映射改成"从 `serde_json::Value` 合并"——`--flag` 名 → 字段名的映射表只写一次（`snake_case` 与 flag 名本就近似），复用 `GenOpts` 的 `Deserialize`。可消掉 `main.rs:838-909` 的 40 行 × 2。
- **B（推荐）**：加一个 `#[tauri::command] fn option_schema() -> Value`，由 Rust 侧输出字段名/类型/默认值/可选值（`option_values` 已经是这个思路的雏形，`main.rs:164-174`），前端据此**动态生成表单**。代价是前端要大改，但从此加字段只改 Rust 两处。

**影响面**：B 方案会重写 `index.html` 的表单区（`:170-408`）与 `app.js` 的 `collectOpts`/`applyOpts`，是**真正的架构级改动**，建议放在其他功能稳定之后。

### 3.3 前端状态管理（消除隐藏占位控件）

**问题（已确认的具体 bug）**：
- `#xorKey`（`index.html:448`）值恒 `""` → `xor_key` **永远为 null**（`app.js:322`），`--key` 在 GUI 上不可用。
- `#h_msg`（`:449`）`checked` 恒 true → `show_errors` 恒 true（`app.js:343`）。
- `applyOpts` 回填 `signAlg/pfxPath/pfxPass` 到**不存在的元素**（`app.js:488-492`）→ 外部证书签名在 GUI 上不可用，方案会丢字段。
- 条件显隐逻辑写了两份（`app.js:137-146` vs `:521-527`）。

**改造建议**：
1. 引入一个 `state` 对象（普通 JS 对象即可，无需框架）+ `render()`，让"读 DOM"变成"读 state"。
2. 删掉 `#xorKey`/`#h_msg`/`#insPath`/`#mxUseCurrent` 这些占位控件，把 `xor_key`/`show_errors` 做成真实可编辑项（或从 `GenOpts` 中移除）。
3. 补 `#signAlg`/`#pfxPath`/`#pfxPass` 三个控件（或从 `GenOpts` 移除这三字段，承认"GUI 不支持外部证书"）。

**影响面**：纯前端，不动后端；但 `app.js` 是 646 行单文件，建议先按功能切分为 3-4 个文件（当前靠函数提升给 `shell.js` 调用，切分需保持全局函数名或改用 `window.Xxx` 显式导出）。

### 3.4 `registry.rs` 从"描述表"升级为"模块机制"（可选，视需求）

**现状**：`static &[ModuleDesc]` + 硬编码 `match`（`emit.rs:20-26`）。文件头自认"是描述，不是调度器"（`registry.rs:7-8`）。

**若要做真模块化**，最小改动是：

```rust
// builder/registry.rs
pub trait Module {
    fn desc(&self) -> ModuleDesc;
    fn applies(&self, opts: &GenOpts) -> bool;          // 是否接管本次构建
    fn run(&self, ctx: &mut BuildCtx) -> Result<(), AppError>;
}
pub fn modules() -> &'static [&'static dyn Module];
```

然后 `generate.rs:66` 的 `emit::emit(opts)` 改成"遍历 modules，第一个 `applies()` 的接管"。这样 DLL/HTA/未来形态都能插拔。

**代价**：`BuildCtx` 需要把 `trace`/`log`/`tmp` 打包传递，是 `generate_inner` 的一次实质重构。**收益**：新增输出形态只写一个文件。

**建议**：**除非确实要加第 4、5 种输出形态，否则不要做**。当前 3 种用 `match` 完全够，强行抽象会引入生命周期与静态分发的复杂度。

### 3.5 统一"安全文件写入"（修四个安全问题）

**问题同源**：`.pass` 做了 0600（`sign.rs:49`），但 `.key`/`.pfx`（`sign.rs:76-124`）、临时工作区（`temp.rs:32`）、`profiles/*.json`（`profile.rs:59-60`）、`experiments.jsonl`（`experiments.rs:71-75`）都没做。

**改造**：新增 `builder/secure_fs.rs`：

```rust
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()>;   // 原子 + 0600
pub fn ensure_dir_private(path: &Path) -> io::Result<()>;            // create_dir + 0700
pub fn redact_opts(v: &mut serde_json::Value);                        // pfx_pass → "***"
```

**落点（6 处调用替换）**：`sign.rs:44-51,76-124`、`temp.rs:32`、`profile.rs:59-60,99-100`、`experiments.rs:71-75`、`config.rs:286-290`。

**影响面**：只影响文件权限与落盘内容，不改业务逻辑；`redact_opts` 会改变 `experiments.jsonl` 与 `profiles/*.json` 的内容（**旧文件仍可读**，因为 `pfx_pass` 有 `serde(default)`）。

---

## 四、新增功能应放在哪里（目录/模块映射表）

| 新功能 | 放哪 | 复用现有 |
|---|---|---|
| 产物自审 / 特征清单 | 新 `builder/audit.rs` + `generate.rs` 插阶段 | `pe.rs` 的 PE 解析、`hash.rs` |
| 变体矩阵（一次多产物） | 新 `builder/variants.rs`（可从 HEAD 取回） | `generate()` 全链、`rng::fork_for`（需先恢复） |
| 批量/CI 集成 | `main.rs` 的 `--batch`（已有，`main.rs:781-830`）扩展 | `serde_json` |
| 新增输出形态（如 .lnk/.iso） | 新 `builder/emit_xxx.rs` + `EMIT_VALUES` | `emit.rs` 的骨架 |
| 新增注入技术 | `loader.cpp` 新 `INJECT_*` + `INJECT_VALUES` + `collect_loader_macros` | — |
| 新增反沙箱检测项 | `loader.cpp:1230-1303` + 新 `ANTI_W_*` 宏（**需同时在 `mod.rs:461-528` 加 Rust 入口**，当前 7 个权重全无入口） | `anti_analysis()` |
| 外部 AV 查询 / 云端检测 | **不建议**（违背"完全离线"定位）；若要做，新 `builder/cloud.rs` + `config.rs` 加开关 + 明确的"会上传样本"提示 | — |
| 新的持久化/历史查询 | 现有 `experiments.rs` 的 JSONL 足够到万级；超过再考虑 SQLite（文件头 `experiments.rs:1-10` 已解释为何选 JSONL） | — |
| UI 新增页面 | `dist/index.html` 加 `.pageview` + `style.css` 加 `body.view-xxx` + `shell.js:18-45` 的 `setView` 白名单（三处同步） | — |

---

## 五、数据结构 / 配置 / 存储变更清单

**无数据库**。四处持久化，改动影响如下：

| 存储 | 文件 | 加字段的方式 | 兼容性注意 |
|---|---|---|---|
| `GenOpts` | `profiles/*.json`、`last.json`、`experiments.jsonl` 内嵌、`--batch` JSON | `#[serde(default = "d_xxx")]` + 同步手写 `Default`（`mod.rs:186-241`）+ `default_matches_serde` 测试会自动校验 | **必须加 default**，否则旧方案文件解析失败。`GenOpts` 未 `deny_unknown_fields`，删字段是安全的 |
| `AppConfig` | `config.toml` | 同上 + 提升 `SCHEMA_VERSION`（`config.rs:23`）并写迁移（`config.rs:335-340` 的 `migrate` 目前只改版本号，需补实际搬迁逻辑） | 旧版本读到新字段 → 进 `[extra]` 并 warn（`config.rs:253-260`），不会丢 |
| `Record` | `experiments.jsonl` | 加 `#[serde(default)]` | 旧行缺字段 → 默认值；坏行会被静默丢弃（`experiments.rs:99-101`，建议改为计数告警） |
| `RunSummary` | `runs/*.json` | 加 `#[serde(default)]` | 保留 200 组（`trace.rs:312`），无兼容压力 |

**注意**：`GenOpts` 的 `Default` 与 serde 默认值必须一致（`default_matches_serde` 测试会抓），所以**加字段要改两处**：字段的 `#[serde(default = ...)]` 和 `impl Default`。

---

## 六、现有架构对插件化/模块化的支持程度（结论）

| 维度 | 支持度 | 依据 |
|---|---|---|
| 构建阶段可插拔 | **中** — 有 Stage 枚举，但流水线是硬编码顺序 | `trace.rs:22-50`、`generate.rs:53-634` |
| 输出形态可插拔 | **低** — `match opts.emit` 硬编码，`emit.rs` 复制流水线 | `generate.rs:66`、`emit.rs:20-26` |
| 编码形态可插拔 | **低** — 需同时改 Rust + C++ 两处 | `encode.rs:491-558` ↔ `loader.cpp:37-65,2131-2195` |
| 配置可扩展 | **中高** — `GenOpts` 全字段有默认，`AppConfig` 有 `[extra]` 与迁移框架 | `mod.rs:64-184`、`config.rs:253-340` |
| 前端可扩展 | **低** — 无组件化，字段硬编码，id 靠字符串约定 | `app.js:313-356` |
| 模块注册 | **无** — `registry.rs` 只是文档表 | `registry.rs:76-98` |
| 依赖注入/可测试性 | **无** — 直接 `Command::new`/`fs::*` | `generate.rs:476`、`sign.rs:157` |

**一句话结论**：**"按职责分层"做得好，"按接口插拔"基本没有**。二开时不要指望"插个文件就生效"，应预期"每加一项要改 2-4 处"，并在 §3.2/§3.4 的改造完成前把改动点写进提交说明，避免下一个人再踩。

---

## 七、如何最大程度复用现有代码

| 需求 | 复用什么 | 不要重写什么 |
|---|---|---|
| 需要一个新的二进制后处理 | `pe.rs` 的 PE 头定位模式（`0x3c` → `e_lfanew`）、`TempWorkspace`、`Trace` 阶段 | 不要重写 PE 解析（`pe.rs:71-126` 已处理 PE32/PE32+） |
| 需要新的加密/编码 | `encode.rs` 的 `gen_*` 命名约定与"返回 (src, macro)"模式；`hash.rs` 的 `sha256`/`hmac` | 不要引入 crypto crate（会破坏"零依赖"定位，且 `chacha20_block` 已有 RFC 向量测试） |
| 需要新的"文件/路径"逻辑 | `mod.rs:424-436` `validate_output_file_name`、`profile.rs:35-48` 的净化思路 | 不要再用 `Path::join(用户输入)` |
| 需要新的"子进程"调用 | `Command::new(...).args([...])`（无 shell）的现成模式；`verify.rs:156-173` 的并发读管道防死锁 | 不要用 `sh -c`（除 `verify` 的 command 后端，那是设计上的能力） |
| 需要新的"配置项" | `AppConfig` 的"损坏回退 + [extra] 保留 + schema_version"三件套 | 不要另起一个 `xxx.json`（已有 4 个存储面，够乱了） |
| 需要新的 CLI 参数 | `KNOWN_FLAGS`（`main.rs:397-462`）+ `cli_usage()`（`:464-529`）+ 4 条测试（`:1011-1069`） | 不要绕过白名单（`main.rs:542-554` 是防拼错的关键设计） |
| 需要新的 Tauri 命令 | `main.rs` 的薄命令 + `generate_handler!` + 前端 `on()`/`invoke` 的判空包装（`app.js:10-13`） | 不要在命令里塞业务逻辑（现有命令都只做转发） |
| 需要新的图标/预设 | `resource.rs:23-55` 的表 + `LIB_ICONS`（`mod.rs:48-56`，编译期嵌入） | 不要运行时读外部图标库（会破坏单文件分发） |

---

## 八、需要预留的扩展接口（建议现在加，成本低）

| # | 接口 | 位置 | 为什么现在加 |
|---|---|---|---|
| E-1 | `Stage` 加 `Inspect` / `Audit` / `Variants` 占位 | `trace.rs:22-50` | 后加会改变 `pipeline()` 的测试断言（`:364-374`） |
| E-2 | `GenResult` 加 `audit: Option<serde_json::Value>`（`skip_serializing_if`） | `mod.rs:303-323` | 前端与 CLI 都能扩展，旧客户端不受影响 |
| E-3 | `BuildPlan` 结构（§3.1 第 1 步） | 新 `builder/plan.rs` | 后续所有输出形态都从它取参数，避免继续复制 |
| E-4 | `secure_fs` 模块（§3.5） | 新 `builder/secure_fs.rs` | 四个安全问题同源，越早统一越好 |
| E-5 | `experiments` 的 facet 表从硬编码改为 `register_facet()` | `experiments.rs:147-184,226` | 现在加 facet 要改两处，且归因默认不含 |
| E-6 | `option_schema()` 命令（§3.2 B） | `main.rs` + `dist` | 为"前端动态表单"留口，即使现在不做 |
| E-7 | `ANTI_W_*` / `ANTI_EXIT_DELAY` 的 Rust 入口 | `mod.rs:461-528` | 目前只能手工 `-D`，是宏契约里唯一的"半暴露"缺口 |
| E-8 | `guard_rule_t` 的共享定义（生成的头文件） | `encode.rs:355-357` ↔ `loader.cpp:84-89` | 两处各自定义同名 struct，字段顺序错了编译期发现不了（CODE_ANALYSIS C3） |

---

## 九、新功能对现有功能的影响矩阵

| 改动 | 产物字节 | 种子复现 | 前端 | CLI | 旧方案文件 | 签名 | 32/64 位 |
|---|---|---|---|---|---|---|---|
| 加 Stage（只读产物） | 不变 | 不变 | 可选 | 不变 | 不变 | 不变 | 不变 |
| 加编码形态 | 仅新形态变 | **若进 `auto` 池则破坏** | 需加选项 | 自动可用 | 兼容 | 不变 | 不变 |
| 加 harden 项 | 变（新宏） | 破坏（历史种子） | 需加勾选 | 自动可用 | 兼容 | 不变 | 需注意 x86 死代码 |
| 加资源预设 | 变（资源段） | 破坏 | 需加选项 | 自动可用 | 兼容 | **证书主题随之变** | 不变 |
| 统一 BuildPlan | **EXE 可能变** | 需重测 | 不变 | 不变 | 兼容 | DLL 行为变化 | 不变 |
| 改日志文案 | 不变 | 不变 | **着色正则失效** | 脚本可能 grep | 不变 | 不变 | 不变 |
| 加 `GenOpts` 字段 | 不变 | 不变 | 需 2 处 | 需 3 处 | **必须加 default** | 不变 | 不变 |
| 改证书缓存策略 | 不变 | 不变 | 不变 | 不变 | 不变 | **已签产物链变化** | 不变 |

---

## 十、推荐开发优先级

### P0 —— ✅ 已完成（见 §〇）

1. ~~定案工作区 + 清残留~~ → 已完成，4 模块按删除处理。
2. ~~`secure_fs` 统一~~ → 已完成（`builder/secure_fs.rs`）。
3. ~~`verify.ok` 与 `verify_signature` 判定~~ → 已完成（`classify()` + 6 条单测）。
4. ~~`make_app.sh` 的 `rm -rf` 收敛 + 版本号对齐~~ → 已完成（且版本改由 `Cargo.toml` 单一来源）。
5. ~~`emit_dll` 改用 `TempWorkspace`~~ → 已完成。

**遗留待补（原 P0 范围内的工程性遗留）**：
- `~/.macloader` 的历史 `experiments.jsonl` 里仍有旧明文 `pfx_pass` —— 不回改历史，建议提供 `--redact-history` 或在下次 `clear` 时提示；
- `sign::cert_dir()` 走 `platform::config_root()`，**不响应 `MACLOADER_CONFIG_DIR`**（与 `config::dir()` 不一致），多实例隔离时证书仍写家目录；属 P1。

### P1 —— 下一步（1 周量级，功能补齐）

6. **统一密钥派生**（`emit.rs:52-66` ↔ `generate.rs:139-147`）——EXE/DLL 语义分裂中最容易被用户踩到的一条。
7. **x86 组合校验**（`mod.rs:370-417` 的 `validate` 加规则）+ `loader.cpp` 的 `#warning`。
8. **`loader.cpp` 三处确定缺陷**（`THREAD_SET_CONTEXT`、idle tick、DLL `exit`）。
9. **`AppConfig` 半成品接通或删除**（决策 2）。
10. **`registry.rs` 数据与代码对齐**（`registry.rs:76-98`），`table()` 中文对齐修复。
11. **`sign::cert_dir()` 与 `MACLOADER_CONFIG_DIR` 对齐**（见 §〇 遗留）。

### P2 —— 再做（2-4 周量级，架构改造）

11. **`BuildPlan` + `compile_and_postprocess` 抽取**（§3.1），带种子回归基线。
12. **产物自审模块**（`builder/audit.rs`，可参考 HEAD 的 `inspect.rs`）。
13. **前端状态管理**（§3.3），修掉 `xor_key`/`show_errors`/`pfx` 三个"隐藏占位"缺陷。
14. **载荷解析严格化**（§S-8）+ 补 `payload`/`sign`/`convert`/`emit_dll` 的内核测试。

### P3 —— 视需求

15. `BuildPlan` 之后再做 `Module` trait（§3.4）。
16. 前端动态表单（`option_schema`，§3.2 B）。
17. 变体矩阵恢复（若要重做归因体系，这是核心工具）。

---

## 十一、兼容性注意事项（发布前检查清单）

- [ ] **`GenOpts` 新字段必须有 `serde(default)`**，且同步 `impl Default`（`mod.rs:186-241`），否则 `default_matches_serde`（`:611-620`）会红，且旧方案文件解析失败。
- [ ] **`ENCODING` 相关改动若影响 `auto` 候选池**（`generate.rs:123-126`），必须声明"历史种子不再复现"。
- [ ] **日志文案改动**会静默破坏前端着色（`app.js:25-32` 的 5 条正则）——要么不改前缀 `[n]`，要么同步改正则。
- [ ] **新增资源预设**必须同时改 `resource.rs:23-55` 与 `mod.rs:365-367`，否则 `validate` 会拒绝。
- [ ] **新增 `Stage`** 要同步 `as_str()`、`pipeline()`、测试三处（`trace.rs:52-68,73-86,364-374`）。
- [ ] **`ErrorKind::code()` 字符串是稳定契约**（`error.rs:41` 注释明确），外部脚本可能依赖；改它要提版本。
- [ ] **`AppConfig` 加字段**要提 `SCHEMA_VERSION`（`config.rs:23`）并补迁移，否则新字段在旧配置上取默认（可接受），但反向（新配置给旧程序）会进 `[extra]`。
- [ ] **`guard_rule_t` 布局**（`encode.rs:355-357` ↔ `loader.cpp:84-89`）两侧必须一起改。
- [ ] **签名后不能再改 PE**：`clear_checksum` 与 `patch_timestamp` 必须在 `sign` 之前，`set_file_time` 之后签名会失效（`generate.rs:563-577,626-634`）。
- [ ] **`.DS_Store` 入库**导致任何 Finder 操作都可能改变产物字节（`.gitignore:17-24`）；CI 上要注意不要依赖字节稳定的构建。
- [ ] **`dist/` 与 `ui-preview/` 是两份**，改前端后要跑 `tools/sync_preview.sh`，否则预览分叉。
- [ ] **`make_app.sh` 与 `cargo tauri build` 产物不兼容**（`verify.sh:19` vs `make_app.sh:20`），发布只用前者之外的官方路径。

---

## 十二、一句话建议

先花半天把"裁剪未完成"这件事收尾，再花 1-2 天做 §P0 的五项修复（都是局部、可验证、不带架构风险），然后用 `MACLOADER_SEED` 建立一份**产物字节回归基线**——没有这个基线，后面所有"统一两条链路"的改动都无法证明自己没有破坏既有产物。
