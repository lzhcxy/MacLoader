# MacLoader 二次开发功能路线图（FEATURE_ROADMAP）

- 前置文档：`PROJECT_ANALYSIS.md`（本仓库根目录）
- 目标版本：v1.5.0（基础设施 + 环境检测）/ v1.6.0（配置中心 + 运行监控 + 完整性）
- 原则：**先数据平面（config/trace/error），后功能模块；能加文件就不改签名；旧行为默认不变**

---

## 1. 现有架构对新功能的适配度

| 需求 | 适配度 | 判断依据 |
|---|---|---|
| 1 沙箱/虚拟化检测 | **中**（宿主侧从零，产物侧已有） | `check_env()` 只报工具路径（`main.rs:43`）；`loader.cpp:872-1050` 已有 8 项产物侧检测但无报告结构 |
| 2 模块化架构 | **中高** | `builder/` 已按职责拆 21 个模块，但 `GenOpts` 与 `invoke_handler` 是硬编码中心 |
| 3 文件完整性校验 | **高** | `hash.rs` 已有 SHA-256，`sign.rs::verify_signature` 已能回读签名；缺的是「清单 + 比对」这一层 |
| 4 运行状态监控 | **低** | 只有 `GenResult.log` 单字符串与 `matrix-progress` 事件；无 stage、无耗时、无结构化 |
| 5 配置管理 | **低** | `profile.rs` 只是 `GenOpts` 的 JSON 落盘：无版本、无校验、无导入导出、无默认恢复 |

**结论**：需求 2/3/4/5 是同一件事的四个切面 —— 都是「把隐式状态显式化」。需求 1 是唯一引入新领域知识（宿主取证）的模块。

---

## 2. 用户需求逐条评估

### 需求 1：沙箱与虚拟化环境检测模块

**必须拆成两个平面，不能合并：**

| 平面 | 执行位置 | 检测对象 | 可用手段 | 风险 |
|---|---|---|---|---|
| A. 宿主检测 | macOS 构建机（本 app 进程内） | 构建环境是否可信/可复现 | `sysctl`、`ioreg`、`system_profiler`、文件系统检查、进程表、`MACHLOADER_*` 环境变量 | 无（只读本机） |
| B. 产物检测 | Windows 目标机（loader.cpp） | 样本是否处于分析环境 | 已有 8 项（CPUID/进程/窗口/空闲/RAM/CPU/调试器） | **高**：改错会改变样本行为，属破坏性变更 |

**需求原文里的「指定文件检测」属于 A 平面**，且是纯工程能力（路径存在性/属性/摘要/规则表），没有行为副作用。
「与预设实验室条件比对」也是 A 平面：给一组期望值（内存≥N、CPU≥N、无 hypervisor、必需工具存在），输出符合/不符合。

| 项 | 结论 |
|---|---|
| 可行性 | 高。全部只读，无外部依赖（`sysctl`/`ioreg` 是系统自带） |
| 适配点 | 新增 `builder/envcheck.rs`，与 `inspect.rs` 平级；配置走新增的 `config` 层；输出结构化 `EnvReport` |
| 工作量 | 2-3 天（含规则表、报告、CLI、GUI 面板、单测） |
| 不做 | 不在产物侧新增检测项（B 平面保持冻结），不改 anti_analysis 判定逻辑 |
| 验收 | `--env-check --json` 输出稳定 schema；规则文件可配；每条检测有 `id/level/detail/evidence/hint`；单测覆盖 VM 特征解析的纯函数 |

### 需求 2：模块化架构升级

| 子项 | 评估 | 方案 |
|---|---|---|
| 功能模块独立化 | 已是半成品（21 模块） | 补「模块描述符」：每个模块声明 `id/name/kind/capabilities/version`，集中注册 |
| 统一配置管理 | 缺 | 见需求 5 |
| 模块注册与调用机制 | 缺 | `builder/registry.rs` 静态注册表 + `Module` trait（`run(&Ctx) -> ModuleOutcome`），Tauri 侧加 `modules_list` / `module_run` |
| 统一日志 | 缺 | 见需求 4 |
| 统一异常 | 缺 | `ErrorKind` 枚举 + `AppError`（`Code` 供前端分支） |
| 可增删模块 | 部分 | 注册表 + 描述符后，删模块只需删文件与一行注册 |

工作量：3-4 天（不含把现有 21 个模块全部套进 trait —— 那件事**不做**，只让新模块走新接口，旧模块加描述符即可）。

### 需求 3：文件完整性与安全校验

| 子项 | 现状 | 方案 |
|---|---|---|
| SHA256 | 已有 `hash::sha256_hex` | 复用 |
| 文件签名验证 | 已有 `sign::verify_signature`（osslsigncode） | 复用 |
| 文件修改检测 | 无 | `integrity.rs`：生成 `manifest.json`（路径/大小/sha256/mtime/可选签名链），另存 `manifest.sha256` 自校验 |
| 配置文件完整性 | 无 | 配置目录整体入清单 |
| 来源与版本记录 | 部分（`experiments::Record` 有 seed/sha） | 清单里记录 `app_version`/`config_schema`/`tool_versions` |

工作量：1.5-2 天。风险低（纯读 + 比对）。

### 需求 4：运行状态监控

| 子项 | 现状 | 方案 |
|---|---|---|
| 当前执行阶段 | 日志文本 `[1]…[10]` | `Stage` 枚举 + `Trace` 事件流（`stage_start/stage_end`，带耗时） |
| 模块运行状态 | 无 | 每个 stage 关联 `module_id` |
| 执行耗时 | 无（只有 `verify.elapsed_ms`） | 每 stage `Instant` 计时，汇总到 `RunSummary` |
| 异常信息 | 混在 log 文本 | `TraceEvent{kind:"error", code, message}` |
| 运行日志 | 内存字符串 | JSONL 落盘（`~/.macloader/runs/<id>.jsonl`）+ CLI 文本 + GUI 流式事件 |
| 结果统计 | `experiments` 有部分 | `RunSummary{stages:[], durations, ok, outputs}`，与实验库关联 |

工作量：2-3 天（要改 `generate.rs` 的日志写法但不改其返回结构 —— 用 `Trace` 双写）。

### 需求 5：配置管理

| 子项 | 现状 | 方案 |
|---|---|---|
| 自定义配置文件 | 只有 profile（GenOpts 全量 JSON） | `config.rs`：应用级配置（工具路径、默认值、检测规则路径、日志级别）+ 构建方案（GenOpts）分层 |
| 多环境配置 | 无 | profile 目录支持 `env` 维度 / 或 `[profiles.<name>]` 分节 |
| 导入导出 | 无 | `config_export` / `config_import`（带 schema 校验与冲突合并策略） |
| 配置校验 | 只有枚举校验 | schema 校验 + 语义校验（互斥项、路径存在性、依赖可用性） |
| 版本管理 | 无 | `schema_version` 字段 + 迁移链（v0 JSON → v1 TOML） |
| 默认恢复 | 无 | `config_reset`（先备份到 `backups/`） |

工作量：3 天。这是所有新模块的地基，**优先级最高**。

---

## 3. 我主动建议新增的功能（不含用户列表）

按「价值/成本」排序。P0 = 本轮做，P1 = 下轮，P2 = 记录在案。

| # | 功能 | 价值 | 成本 | 优先级 |
|---|---|---|---|---|
| N1 | **构建指纹基线库**：每次构建自动存「配置 + 产物 sha + 各 stage 耗时 + 自审分数」，支持 `--against-last` 直接对比上一版 | 解决「改了一个参数，到底哪里变了」；替代现在手工 `--baseline` | 1 天（experiments 已有一半） | **P0** |
| N2 | **结构化错误码 + 前端分支**：`E_TOOL_MISSING / E_VALIDATE / E_COMPILE / E_SIGN / E_CONFIG / E_ENVCHECK` | 依赖引导、重试、提示全部可编程；新模块直接复用 | 1.5 天 | **P0** |
| N3 | **统一 TempWorkspace（RAII）** | 消除明文中间源码残留（`embed_payload.cpp`）与 `$TMPDIR` 垃圾 | 0.5 天 | **P0** |
| N4 | **诊断包导出 `--doctor`**：一键收集 工具版本/宿主特征/配置/最近 20 条实验/自审摘要 为 zip | issue 排查、跨机复现；红队交付时也常要「环境证明」 | 1 天 | **P0** |
| N5 | **依赖版本探测与最低版本校验** | 现在只判断「有没有」，不判断「够不够新」（osslsigncode 1.x 与 2.x 参数差异会静默失败） | 0.5 天 | P1 |
| N6 | **矩阵结果可视化（热力图）** | 16 变体 × 5 维度的通过率现在是终端表格；GUI 里没有承载位 | 1.5 天 | P1 |
| N7 | **`--ws-all` 一键流水线**：生成 → 语法检查 → 自审 → 本地 `php -S` 连通性 → 报告 | 现在四步分散在四个命令里 | 0.5 天 | P1 |
| N8 | **配置 schema 版本迁移 + 旧 JSON 兼容读** | 保护老用户 profile（当前 `GenOpts` 38 字段，删改任何字段都会静默丢配置） | 1 天 | **P0**（与需求 5 绑定） |
| N9 | **自审打分改为加权 + 稳定分母** | 现在 pass 计数 × 10，YARA 命中会改分母（`inspect.rs:467`） | 0.5 天 | P1 |
| N10 | **`proptest` 属性测试**（编码器 round-trip、wrap 变换后 `php -l` 必过） | `wrap.rs` 1,147 行手写词法器是最高风险区，现在只有 12 条示例测试 | 1 天 | P1 |
| N11 | **CI 门禁化**：`fmt --check` + `clippy -D warnings` 去掉 `continue-on-error` | 多人并行开发必须有风格基线 | 1 天（机械） | P2 |
| N12 | **模块级性能基线**：`--bench-build`（单次构建各阶段耗时，跑 3 次取中位） | 现在没人知道 16 变体矩阵到底慢在哪 | 0.5 天 | P2 |
| N13 | **产物「特征清单」导出 Markdown**：自审结果 + 环境检测 + 完整性 → 一份可交付报告 | 报告目前只能在 GUI 里看 | 0.5 天 | P2 |
| N14 | **插件目录约定**（`~/.macloader/plugins/<id>/plugin.toml + 可执行`） | 见架构文档 §6：清单 + 子进程，不做动态库加载 | 2 天 | P2 |

**明确不做的**（避免范围蔓延）：
- 不做在线规则更新/云查杀对接（违背「本地、不联网」的项目定位）；
- 不引入 Web 框架重写前端（Tauri + 原生 JS 已够，重写收益 < 回归风险）；
- 不把 `builder/` 拆成多 crate（当前单 crate 编译 15s，拆 crate 会显著增加维护成本）；
- 不改产物侧 anti_analysis 的判定与动作（B 平面冻结）；
- 不做 WASM 插件沙箱（插件需要调 mingw/文件系统，隔离收益不成立）。

---

## 4. 功能依赖关系

```
                 ┌──────────────────────────────┐
                 │ F5 配置中心 (config.rs)       │  ← 地基：所有新模块读它
                 │ schema_version + migrate      │
                 └───────┬──────────────┬───────┘
                         │              │
        ┌────────────────▼───┐   ┌──────▼─────────────────┐
        │ F0 错误码 (error.rs)│   │ F4 追踪 (trace.rs)      │
        │ E_* + AppError      │   │ Stage/TraceEvent/JSONL  │
        └───────┬────────────┘   └──────┬─────────────────┘
                │                       │
      ┌─────────▼──────────┐   ┌────────▼──────────────┐
      │ F1 宿主环境检测     │   │ F3 完整性清单          │
      │ envcheck.rs + 规则  │   │ integrity.rs + manifest│
      └─────────┬──────────┘   └────────┬──────────────┘
                │                       │
        ┌───────▼───────────────────────▼───────┐
        │ F2 模块注册表 registry.rs             │
        │ Module trait + descriptors + 命令     │
        └───────┬───────────────────────────────┘
                │
        ┌───────▼──────────────┐
        │ F6 GUI 面板 + CLI 参数│
        └──────────────────────┘
```

硬依赖：F1/F3/F4 都要读 F5 的配置与 F0 的错误类型；F2 要能枚举 F1/F3/F4；F6 最后做。
**F5 与 F0 必须先行**，否则新模块会各自发明配置读取与错误字符串，重复现有债务。

---

## 5. 优先级与里程碑

### M0（0.5 天）—— 无行为变更的清账
- 版本号单一来源（`build.rs` 注入或用 `include_str!` 解析 `tauri.conf.json` 校验一致）
- `reveal()` 平台分支
- 临时目录 RAII（N3）
- 自审打分口径（N9，可放 M2）

### M1（2 天）—— 数据平面
- F5 配置中心（TOML + schema_version + 迁移 + 导入导出 + 默认恢复）
- F0 错误码（`ErrorKind` + `AppError`，`Display` 输出保持现有中文文案，**不破坏现有 log 断言**）
- F4 追踪骨架（`Trace` + `Stage`，先只接 `generate` 主链 10 个阶段）

### M2（2.5 天）—— 检测与完整性
- F1 宿主环境检测（VM/沙箱特征、依赖版本、指定文件规则、实验室条件比对）
- F3 完整性清单（manifest 生成/校验/差异）
- N1 构建指纹基线（`--against-last`）
- N4 `--doctor` 诊断包

### M3（2 天）—— 模块化与 UI
- F2 注册表 + `Module` trait + `modules_list` / `module_run`
- F6 前端：新增「环境检测」「完整性」两个视图 + 设置页里的配置管理区块
- N6 矩阵热力图（可选）

### M4（1 天）—— 收口
- N5 依赖版本校验
- N10 proptest（wrap/encode）
- N11 CI 门禁
- 回归：158 单测 + 4 e2e + 新增测试全绿；`cargo tauri build` + `tools/verify.sh`

合计约 **8 人日**。本轮交付目标：M0 + M1 + M2 的 Rust 侧与 CLI（GUI 面板在 M3）。

---

## 6. 成本与风险评估汇总

| 项 | 成本 | 风险 | 缓解 |
|---|---|---|---|
| F5 配置中心 | 3 天 | 中：改 `profile.rs` 存储格式会丢老配置 | 只**新增** `config.rs`，`profile.rs` 保持读 JSON 不变；新格式双读 |
| F0 错误码 | 1.5 天 | 中：`Result<_, String>` 全项目，一次性替换面太大 | 只对新模块用 `AppError`；旧路径用 `From<AppError> for String` 桥接 |
| F4 追踪 | 2.5 天 | 中：`generate.rs` 13 条失败路径都要带 stage | 在 `fail()` 里补 `stage` 参数；log 文本格式**保持不变**（测试有断言） |
| F1 环境检测 | 2.5 天 | 低 | 全部只读；`sysctl` 解析用纯函数 + 固定样本单测 |
| F3 完整性 | 2 天 | 低 | 清单只读；写盘失败不影响主流程（降级为 warn） |
| F2 注册表 | 2 天 | 低 | 静态注册，不引入动态加载 |
| N10 proptest | 1 天 | 低 | 只加 dev-dependency，不进产物 |

---

## 7. 验收标准（每个里程碑）

1. `cargo test --release`：0 failed，用例数只增不减（基线 158 + 4 e2e）。
2. `cargo test --release -- --ignored --test-threads=1`：4 项 e2e 全过（跨进程可复现必须仍然成立）。
3. `cargo tauri build` + `tools/verify.sh`：前端资源确实进了二进制。
4. 现有 CLI 参数与输出文案**逐字兼容**（除新增 `--xxx` 与 `--json` 的结构化输出）。
5. 新增功能各有一条「失败路径」测试（不是只测 happy path）。
6. 任何新增文件写盘失败都不得让主构建流程从「成功」变「失败」。

---

## 8. 交付状态（本轮实际完成）

> 对照 §5 里程碑。✅ 完成并实测 ｜ 🔶 部分 ｜ ⬜ 未开始（保留在路线图里）

### M0 清账

| 项 | 状态 | 说明 |
|---|---|---|
| 版本号单一来源 | ⬜ | 未做（`build.rs` 校验方案仍待实施） |
| `reveal()` 平台分支 | ⬜ | 未做 |
| 临时目录 RAII（N3） | ✅ | 新增 `temp::TempWorkspace`，`generate` 已接入；`emit.rs` 的 DLL/HTA 路径仍用手写目录（下一步） |
| 自审打分口径（N9） | ⬜ | 未做 |

### M1 数据平面

| 项 | 状态 | 说明 |
|---|---|---|
| F5 配置中心 | ✅ | `config.rs`：TOML + `schema_version` + 迁移 + 导入导出 + 原子写 + 损坏回退 + `[extra]` 保留未知键；`--config/--config-export/--config-import` 三个入口 |
| F0 错误码 | ✅ | `error.rs`：`ErrorKind` 10 类 + `code()` + `AppError`；`GenResult.error` 字段；**旧 `log` 文案逐字未变** |
| F4 追踪骨架 | ✅ | `trace.rs`：`Stage` 11 个 + `TraceEvent` + `RunSummary` + JSONL 落盘 + 200 个 run 轮转；`generate` 主链 10 阶段全部接入；失败时未闭合的 stage 即出错点 |

### M2 检测与完整性

| 项 | 状态 | 说明 |
|---|---|---|
| F1 宿主环境检测 | ✅ | `envcheck.rs`：机型/CPUID/guest 工具/CI 变量/TMPDIR/配置目录/7 类工具版本/文件规则/实验室条件；CLI + GUI |
| F3 完整性清单 | ✅ | `integrity.rs`：manifest + 旁路 `.sha256` + 篡改/缺失检测 + 大文件跳过 + 目录遍历（跳过 `.git`/`target`/`node_modules`） |
| N1 构建指纹基线 | 🔶 | `--against-last` 未做；但 trace + manifest + experiments 已具备前提 |
| N4 `--doctor` 诊断包 | ✅ | 6 个文件落盘（未压缩，避免新增 zip 依赖） |

### M3 模块化与 UI

| 项 | 状态 | 说明 |
|---|---|---|
| F2 模块注册表 | ✅ | `registry.rs`：27 个 `ModuleDesc`，`--modules [id]`、`modules_list` 命令 |
| F6 前端面板 | ✅ | 新增「环境检测」「完整性」两个视图 + 设置页「配置中心」；深浅色均实测 |
| N6 矩阵热力图 | ⬜ | 未做 |

### M4 收口与缺陷修复（超出原计划，见 `PROJECT_ANALYSIS.md` §12）

| 项 | 状态 | 说明 |
|---|---|---|
| 预设链路失效（F1） | ✅ | 浏览器实测已生效 |
| `esc()` 注入面（F2） | ✅ | 补引号转义 + 图标网格改 DOM API |
| 方案保存丢字段（F5） | ✅ | `applyOpts` 补 4 个字段 |
| `encode` 死循环 / 越界读 | ✅ | 两处 |
| `experiments` 平均分口径 | ✅ | 分母改为有分数条数 |
| `webshell` PHP shellcode / JSP 语法检查 | ✅ | 改为「明确不支持/跳过」，不再产出坏文件与假失败 |
| `run_ws` 可复现 | ✅ | 每变体 `fork_for` |
| `wrap` GBK 破坏（B7） | ⬜ | **列为下一轮第一优先** |
| 非 C2 视图日志不可见（F3） | ⬜ | 需结构调整 |
| 矩阵结果落地（F4 前端） | ⬜ | 需受控行模型 |
| proptest / CI 门禁 | ⬜ | 未做 |

### 与原计划的偏差（如实记录）

1. **没有引入 `thiserror` / `tracing` / `sysinfo`**：实现时发现 `AppError` 手写 `Display` 只有 10 行，`Trace` 就是最小的 tracing 替代，
   宿主事实用 `sysctl`/`df`/`ps` 已够且不增依赖。依赖数仍为 5（原 4 + `toml`）。
2. **没有做插件动态加载**：按设计文档 §9 的结论，先只交付「清单 + 描述符」，B 形态（外部命令插件）留设计。
3. **`--against-last`（N1）与前端热力图（N6）未做**：属于「有了数据才能做」的下游消费能力，本轮把数据先备齐。
