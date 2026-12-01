# MacLoader 项目概述（PROJECT_OVERVIEW）

> 本文基于对 `MacLoader-build/` 全部源码的逐文件阅读与实测复核形成：
> Rust 侧 23 个源文件（9,297 行，不含 `assets/loader.cpp`）、C++ 加载器模板 2,337 行、前端 2,170 行。
> 2026-11-22：已完成「裁剪收尾 + P0 五项修复」，见 `SECURITY_REVIEW.md` §〇。
> 代码基线：git `HEAD = 88b1d82 (release: v1.4.1)` + 工作区未提交改动（见 §6）。
> 结论均标注 `文件:行号`；无法确认处直接写明"无法确认"，不做推测性断言。
>
> 生成时间：2026-11-22 ｜ 本阶段仅分析与文档整理，未修改任何业务代码。

---

## 一、项目定位

**MacLoader 是一个运行在 macOS 上的桌面工具：把用户提供的 shellcode 二进制，封装成一个"看起来像正经软件"的 Windows PE 可执行文件（EXE / DLL），或一个 HTA 文本外壳。**

它解决的不是"如何写 shellcode"，而是"如何让一个 exe 在静态与动态检查下不被一眼看穿"。具体打包了四类工作：

| 类别 | 具体内容 | 关键实现 |
|---|---|---|
| 形态伪装 | 图标（7 个内置 ICO 库 + 任意图片转换）、中英双语 `VERSIONINFO`、`RT_MANIFEST` 提权级别、内嵌诱饵 PDF、PE 时间戳伪造、CheckSum 归零 | `builder/resource.rs`、`builder/pe.rs` |
| 身份伪装 | Authenticode 自签名（按证书主题缓存）、可选外部 pfx、SHA-1/SHA-256、多 TSA 重试 | `builder/sign.rs` |
| 载荷隐藏 | 6 种编码形态（UUID / Base64 / 自定义字母表 Base32 / 分块变密钥 / 分块倒序 / 明文数组）、ChaCha20 内层加密、编译期垃圾翻译单元随机化 | `builder/encode.rs` |
| 运行期规避 | 全动态 API 解析（PEB + DJB2，API 名以编译期哈希常量形式存在）、x64 直接/间接系统调用、ntdll unhook、ETW/ETW-TI/AMSI（代码 patch 或硬件断点）、模块踩踏、五种注入（含 section 映射）、反分析加权评分（7 内置 + 5 扩展）、投放门禁 | `src-tauri/assets/loader.cpp` |

**技术本质**：一个**本地代码生成器（code generator）+ 交叉编译器编排器**。前端只收集参数，Rust 侧把参数渲染成 C 源码，调 mingw-w64 交叉编译成 Windows PE，再对产物做二进制后处理（strip → 时间戳 → CheckSum → 签名）。

**产品边界（有代码依据）**：

- **完全离线**：全仓无 HTTP 客户端依赖（`Cargo.toml` 仅 tauri/dialog/serde/serde_json/toml，`src-tauri/Cargo.toml:11-17`），无遥测、无上传。
- **无服务端、无数据库**：持久化只有三个本地文件面（`~/.macloader/config.toml`、`profiles/*.json`、`experiments.jsonl`）。
- **不执行产物**：除可选的"动态验证"（`--verify`，需 wine/native/command 后端）外，构建过程不运行生成的 exe。
- **宿主平台**：macOS 主目标（`make_app.sh` 只产 `.app`），Windows 侧仅支持"在 MSYS2 下自行 `cargo build`"（`tools/build_windows.sh`，且该脚本本身依赖 macOS 的 `sips`）。

---

## 二、技术栈

### 2.1 运行时与框架

| 层 | 技术 | 版本（实测/锁定） | 证据 |
|---|---|---|---|
| 宿主语言 | Rust（edition 2021） | `rustc 1.98.1`、`cargo 1.98.1`（本机实测） | `src-tauri/Cargo.toml:5` |
| 桌面框架 | Tauri 2 | `tauri 2.12.1`（`Cargo.lock`） | `src-tauri/Cargo.toml:12` |
| 构建插件 | tauri-build | `2.7.1` | `src-tauri/Cargo.toml:10`、`build.rs:2` |
| 对话框插件 | tauri-plugin-dialog | `2.8.1` | `src-tauri/Cargo.toml:13` |
| 序列化 | serde / serde_json | `1.0.229` / `1.0.151` | `src-tauri/Cargo.toml:14-15` |
| 配置格式 | toml | `0.8.2` | `src-tauri/Cargo.toml:16` |
| WebView | wry 0.57.0 / tao 0.37.1（Tauri 传递依赖） | `Cargo.lock` | — |
| 依赖总数 | 431 个 crate（含传递依赖） | `Cargo.lock` 统计 | — |
| 前端 | 原生 HTML/CSS/JS，**零第三方库、零 CDN** | — | `dist/index.html:7,491-492` |
| 加载器模板 | C++（Windows API，无 C++ 标准库依赖） | 2,337 行 | `src-tauri/assets/loader.cpp` |

**刻意不引入的依赖**（属于设计决策，不是缺失）：

- 无 crypto crate：SHA-256 / HMAC / ChaCha20 全部自研（`builder/hash.rs:9-115`、`builder/encode.rs:581-641`）。
- 无 error crate：自定义 `AppError` / `ErrorKind`（`builder/error.rs:15-83`）。
- 无 `dirs`/`which` crate：手写 PATH 探测（`builder/tools.rs:13-44`、`builder/platform.rs:81-124`）。
- 无 React/Vue/打包器：单文件 `app.js` 646 行 + `shell.js` 264 行。

### 2.2 外部工具链（编译/签名期依赖，运行时探测）

| 工具 | 用途 | 探测位置 | 缺失时行为 |
|---|---|---|---|
| `x86_64-w64-mingw32-g++` / `i686-w64-mingw32-g++` | 交叉编译 PE | `builder/tools.rs:67-70` | 构建失败：`"未找到 mingw-w64 g++"`（`generate.rs:177`） |
| `…-windres` | 编译 `.rc` 资源 | `builder/tools.rs:73-76` | 资源阶段失败（`resource.rs:230`） |
| `…-strip` | 去符号表 | `builder/tools.rs:79-82` | 跳过（`generate.rs:504-523`） |
| `openssl` | 生成自签证书、打包 pfx | `builder/tools.rs:86-93` | 签名被跳过，仅记日志（`generate.rs:621`） |
| `osslsigncode` | Authenticode 签名/回读验证 | `builder/tools.rs:95-97` | 同上 |
| `brew` | 一键装依赖（白名单仅 2 个包） | `builder/tools.rs:100-102` | 仅 macOS 可用；Windows 走手工指引 |
| `wine` | 动态验证后端（可选） | `builder/verify.rs:94-101` | 本机未安装（实测 `which wine` 无输出） |
| `msfvenom` / `donut` | 载荷转换（`msf:` / `donut:` 前缀） | `builder/convert.rs:40-42,74-76` | 报错并给出 PATH 提示 |
| `sips`（macOS）/ `magick`（Windows） | PNG/JPG → ICO | `builder/platform.rs:217-288` | 报 `"图片转换失败"`；**Linux 无可用路径** |

### 2.3 构建与 CI

| 项 | 内容 | 证据 |
|---|---|---|
| 前端分发 | 静态目录 `../dist`，由 tauri-codegen 嵌入二进制 | `tauri.conf.json:8` |
| 打包目标 | 仅 `app`（macOS `.app`） | `tauri.conf.json:31-33` |
| release profile | `opt-level="s"`、`strip=true`、`panic="abort"` | `src-tauri/Cargo.toml:19-22` |
| crate 镜像 | rsproxy.cn（sparse） | `.cargo/config.toml:1-5` |
| CI | GitHub Actions 四 job：`unit`（macOS+Windows）、`e2e`（需 mingw）、`bundle`（macOS）、`hygiene`（fmt/clippy，`continue-on-error:true`） | `.github/workflows/ci.yml:22,45,85,124` |
| 本地 CI | `tools/ci_local.sh` 三闸：单测 → e2e → `tauri build` + `tools/verify.sh` | `tools/ci_local.sh:26-50` |

---

## 三、核心功能（逐项对应代码）

| # | 能力 | 取值域 | 实现位置 |
|---|---|---|---|
| 1 | 6 种载荷编码 | `auto/uuid/b64/b32/chunk/chunk_r/raw` | `builder/encode.rs:469-577`；`mod.rs:347` |
| 2 | 2 种载荷加密 | `xor`（单字节）/ `chacha20`（RFC 7539） | `encode.rs:632-641`、`encode.rs:601-630` |
| 3 | 3 种执行方式 | `direct/fiber/callback`（+`auto` 运行期选） | `loader.cpp:1552-1618` |
| 4 | 5 种注入 | `none/remote/apc/earlybird/section` | `loader.cpp`（`inject_payload` + `inject_section`） |
| 5 | 9 项免杀增强 + 反沙箱扩展 | `unhook/etw/etwti/amsi/indirect/stomp/diskssn` + `amsi_hwbp/etw_hwbp` + `antiext` | `loader.cpp` 的 `[E]`/`[E2d]`/`ANTI_EXT` 段；`mod.rs:478-489` |
| 6 | 3 种内存保护 | `rx`（默认）/`rwx`/`auto`（VEH 升级） | `loader.cpp:2213-2258`、`loader.cpp:1839-1854` |
| 7 | 反分析 7 维加权评分 | `off/exit/weighted/delay-exit` + 阈值 0-100 | `loader.cpp:1230-1303`；`mod.rs:506-522` |
| 8 | 投放门禁 v2 | `require`/`forbid`/`sha256:`/`minsize:`，最多 8 条 | `encode.rs:286-377`；`loader.cpp:1009-1054` |
| 9 | 3 种加载方式 | `embed` / `remote`（WinHTTP）/ `local`（分离文件 + HMAC） | `loader.cpp:1331-1544`；`generate.rs:217-252` |
| 10 | 3 种输出形态 | `exe` / `dll`（导出 `Run`/`Load`）/ `hta`（PowerShell `-enc`） | `generate.rs`、`emit.rs:69-387`、`loader.cpp:2312-2337` |
| 11 | 资源伪装 | 7 个内置 ICO、`VERSIONINFO`（双语）、manifest、诱饵 PDF（RCDATA） | `resource.rs:134-241` |
| 12 | 8 种元数据预设 | `adobe/office/chrome/edge/notepad/7zip/vscode` + 图标推导 | `resource.rs:23-55`；`mod.rs:365-367` |
| 13 | PE 时间戳伪造 | `none/custom/random`（近两年）+ Debug 目录 + 文件 mtime | `pe.rs:71-126,166-173` |
| 14 | Authenticode 签名 | 自签（10 年有效）/ 外部 pfx；sha1/sha256；多 TSA | `sign.rs:24-189` |
| 15 | 可复现构建 | `MACLOADER_SEED` + thread-local xorshift64* + CheckSum 归零 | `rng.rs:66-82`；`pe.rs:141-161` |
| 16 | 运行追踪 | 11 个 Stage，JSONL + summary.json，保留 200 组 | `trace.rs:22-50,240-346` |
| 17 | 实验库 | JSONL 追加、按参数分组统计通过率、归因排序 | `experiments.rs:58-238` |
| 18 | 配置中心 | `~/.macloader/config.toml`，schema 迁移、未知键保留、原子写 | `config.rs:203-453` |
| 19 | 方案管理 | 命名的 `GenOpts` JSON + `last.json` 自动恢复 | `profile.rs:50-107` |
| 20 | CLI 全对等 | 60+ flag，未知参数硬报错，`--batch` 批量 | `main.rs:397-926` |
| 21 | 动态验证 | wine / native / command 三后端 + marker 协议 | `verify.rs:84-246` |

**实测确认**（本轮实跑）：

```
$ cargo run --offline -- --cli --payload /tmp/ml_e2e/p.bin --out-dir /tmp/ml_e2e --name smoke.exe --no-sign
[1] payload: 512 bytes
[2] 加载方式 = 本地 (内嵌) · 编码形态 = chunk · 执行方式 = direct
[3] compiler: /opt/homebrew/bin/x86_64-w64-mingw32-g++
[4c] 资源: 图标 + 版本信息 + 清单
[5] ... -DENC_CHUNK -O2 -w -s -static -mwindows -DGUI_MODE -DMODE_DIRECT -DPAYLOAD_HMAC -DSHOW_ERRORS
[5c] strip 完成 (247296 bytes)
[7] PE 时间戳 -> 2024-10-28 06:43:46 UTC (改写 1 处)
[10] OK -> /tmp/ml_e2e/smoke.exe (247296 bytes)
$ file /tmp/ml_e2e/smoke.exe
PE32+ executable (GUI) x86-64 (stripped to external PDB), for MS Windows
```

---

## 四、目录结构与职责

```
Macloader/                          # 仓库根（含分析文档与历史快照）
├── MacLoader-build/                # ★ 唯一源码树（git 已固定）
│   ├── dist/                       # ★ 生产前端（tauri.conf.json frontendDist）
│   │   ├── index.html  494 行      #   单页三视图（C2 构建 / 设置 / 关于）
│   │   ├── app.js      646 行      #   全部业务交互 + 15 个 invoke
│   │   ├── shell.js    264 行      #   视图路由 / 主题 / 引导页 / 3 个 invoke
│   │   ├── style.css   790 行      #   CSS 变量令牌 + 深色覆盖
│   │   ├── logo.png / icons/*.png  #   界面图标（与 .ico 库不同源）
│   ├── src-tauri/                  # ★ Rust 后端
│   │   ├── src/
│   │   │   ├── main.rs        1071 #   入口：PATH 补齐 / CLI / 20 个 Tauri 命令
│   │   │   ├── e2e.rs          248 #   端到端测试（默认 #[ignore]）
│   │   │   └── builder/       8841 #   构建器（21 个子模块，见下）
│   │   ├── assets/loader.cpp  2337 # ★ C++ 加载器模板（include_str! 嵌入）
│   │   ├── icons/library/*.ico     #   7 个内置图标（include_bytes! 嵌入）
│   │   ├── capabilities/default.json # Tauri 权限（仅 core:default）
│   │   ├── tauri.conf.json         # 窗口/打包/安全（csp: null）
│   │   └── Cargo.toml / Cargo.lock
│   ├── tools/                      # 6 个开发/CI 脚本（见 DEVELOPMENT_GUIDE）
│   ├── make_app.sh                 # 手写 .app 打包（绕过 tauri bundle）
│   └── dist-windows/WinLoader.exe  # 11.4 MB，已 gitignore，疑似旧构建
├── ui-preview/                     # dist 的浏览器预览副本（含 mock.js）——生成物入库
├── _backup/                        # 裁剪前快照（trim-before-20261116.tgz 等）
├── _ui-review/                     # UI 改版前后截图（9 张 PNG）
├── docs/                           # CLI.md / 开发.md / 风格模板.md / assets
├── .github/workflows/ci.yml        # 唯一 workflow（4 job）
└── *.md                            # 分析文档（本文所在层）
```

### `builder/` 子模块职责（22 个 `pub mod`）

| 模块 | 行数 | 职责 | 被谁调用 |
|---|---|---|---|
| `generate.rs` | 798 | **主编排**：10 阶段流水线 | `main.rs:55,819,916` |
| `encode.rs` | 1040 | 6 种编码器 + ChaCha20 + 垃圾 TU + 守卫源码生成 | `generate.rs`、`emit.rs` |
| `config.rs` | 677 | 应用级配置（TOML，schema 迁移） | `main.rs` 3 个命令 + CLI |
| `mod.rs` | 621 | `GenOpts` 定义 / 枚举白名单 / `validate` / 宏映射单一事实源 | 全体 |
| `trace.rs` | 451 | 阶段追踪（JSONL） | `generate.rs` |
| `emit.rs` | 423 | DLL / HTA 两种外壳 | `generate.rs:66` |
| `platform.rs` | 378 | 平台差异（配置目录/PATH/ICO 转换/依赖安装） | `tools.rs`、`resource.rs`、`main.rs` |
| `resource.rs` | 317 | 图标解析、VERSIONINFO、manifest、诱饵、windres 调用 | `generate.rs:282` |
| `verify.rs` | 306 | 三后端动态验证 | CLI `--verify` |
| `sign.rs` | 290 | 证书缓存 + osslsigncode 签名/校验 | `generate.rs:597-609` |
| `payload.rs` | 287 | 载荷 5 种输入形态解析 | `generate.rs:679` |
| `experiments.rs` | 281 | 实验库 JSONL + 统计 | `generate.rs`、CLI |
| `error.rs` | 231 | `AppError` / `ErrorKind` | 全体的错误返回 |
| `hash.rs` | 212 | 自研 SHA-256 / HMAC / `MLP1` 封装 | `generate.rs`、`sign.rs` |
| `profile.rs` | 207 | 方案 JSON 持久化 | `main.rs` 5 个命令 |
| `pe.rs` | 208 | 时间戳/CheckSum/文件时间 | `generate.rs`、`emit.rs` |
| `registry.rs` | 202 | **静态模块描述表（非调度器）** | `main.rs:149,622,648` |
| `secure_fs.rs` | 176 | 私有目录 0700 / 文件 0600 / 原子写 / 敏感字段脱敏（2026-11 新增） | `sign`、`temp`、`profile`、`experiments` |
| `stealth.rs` | ~430 | 生成期字符串去明文（`harden_strings`）、每构建多态（`polymorph`）、混淆字符串表（`gen_strob`）、URL 密文化 | `generate`、`emit` |
| `convert.rs` | 170 | `msf:` / `donut:` 转化 | `generate.rs:668` |
| `tools.rs` | 145 | 外部工具探测 | `main.rs:41-48`、`generate.rs:175` |
| `rng.rs` | 143 | xorshift64* + 种子 | 全体 |
| `temp.rs` | 135 | RAII 临时工作区 + 陈旧清理 | `generate.rs:55,209` |

**注意**：`mod.rs` 的模块表已于 2026-11 修正为真实模块列表（原先仍列着已删除的 `[inspect]`）。

---

## 五、项目定位小结（给二次开发的判断）

| 维度 | 结论 |
|---|---|
| 架构成熟度 | **中上**。分层清晰（CLI/GUI 薄壳 + builder 按职责拆分）、宏映射有单一事实源（`mod.rs:461`）、错误类型化、配置有 schema 迁移、133 个单测全绿。 |
| 可测试性 | **中**。纯函数覆盖好（编码/哈希/PE 时间/ICO 布局），但所有涉及外部进程（g++/windres/openssl/osslsigncode/msfvenom）的路径几乎零单测。 |
| 扩展性 | **中低**。新增一个编码形态需改 4 处（`ENC_VALUES`、`encode.rs`、`loader.cpp`、前端 select）；`registry.rs` 是描述表而非插件机制；`emit`/`generate` 两条链路已出现语义分裂。 |
| 主要技术债 | ① EXE 与 DLL 两条生成链路重复且已漂移（密钥派生、pfx、sign_alg、preset 均不同）；② 私钥/口令落盘策略不安全；③ 32 位产物中全部 harden 为死代码；④ 被裁剪的 4 个模块（`inspect`/`variants`/`webshell`/`wrap`，共 4,138 行）留下前端残留与 `experiments` 死分支。 |
| 二次开发最佳切入点 | `builder/` 内的**新增独立阶段**（如产物自审、变体矩阵、批量归因）——它们只需挂到 `generate()` 的 Stage 序列上，不需要碰 `loader.cpp` 的宏契约。详见 `SECONDARY_DEVELOPMENT.md`。 |

---

## 六、代码基线状态（重要前提）

```
$ git log --oneline -3
88b1d82 release: v1.4.1
1fa3e44 新增 Windows 版（WinLoader.exe）：平台差异抽象 + 交叉编译支持
a8b1007 自审改为特征清单：命中项全部如实列出，不隐藏不可消除的特征

$ git status --short | wc -l
28 个文件有未提交改动
```

**工作区相对 HEAD 的实质变化**（`git diff --stat`）：

| 变化 | 行数 | 影响 |
|---|---|---|
| 删除 `builder/webshell.rs` | −1791 | Webshell 生成器（PHP/ASP/ASPX/JSP）整体下线 |
| 删除 `builder/wrap.rs` | −1147 | 已有脚本混淆模式下线 |
| 删除 `builder/inspect.rs` | −769 | 产物静态自审（含节熵、IAT 特征、YARA 目录）下线 |
| 删除 `builder/variants.rs` | −431 | 变体矩阵（单变量对照实验）下线 |
| 修改 `main.rs` / `generate.rs` / `mod.rs` 等 | +2206 | 对应入口/调用点清理与重构 |
| 修改 `dist/*`、`ui-preview/*` | — | 前端同步裁剪（仍有残留，见下） |

**残留证据（2026-11 已清理，保留原始记录供追溯）**：

- `experiments.rs:25,146` 仍把 `kind == "webshell"` 纳入统计，但**全仓已无生产者**。
- `dist/index.html:60-61` 仍有 `#mxBtn`（变体矩阵）/ `#wsBtn`（Webshell）按钮（`hidden`），`dist/style.css:480-492` 仍保留 5 个已删视图的样式。
- `ui-preview/mock.js:99-403` 仍 mock 了 `run_matrix`/`ws_generate`/`inspect_exe` 等 30+ 个已不存在的命令。
- `main.rs:897` 注释"宿主环境检测模块已移除；字段保留仅为配置/方案向后兼容"，但 `config.rs:138-160` 的 `EnvCheckCfg` 与 `LabCfg` 仍完整保留且**无任何消费点**。

→ **已定案（2026-11-22）：按彻底删除处理**。残留已清理：`experiments` 去掉 `webshell` 分支、
前端删除 `#mxBtn/#wsBtn` 与 5 个视图样式、`mock.js` 只保留 23 个真实命令、
`tools/ws_docker_test.sh` 已删除、`mod.rs` 模块表已对齐。详见 `SECURITY_REVIEW.md` §〇。
