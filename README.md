<div align="center">

<img src="docs/assets/logo.png" width="120" alt="MacLoader">

# MacLoader

### 在 macOS 上把一段 shellcode 编译成「看起来像正经软件」的 Windows exe。本地跑，不联网。

![macOS](https://img.shields.io/badge/macOS-11%2B-black?logo=apple)
![Universal](https://img.shields.io/badge/Universal-Apple_Silicon_%2B_Intel-black?logo=apple)
![Windows](https://img.shields.io/badge/Windows-10%2B-0078D6?logo=windows11)
![Version](https://img.shields.io/badge/version-1.4.1-brightgreen)
[![CI](https://github.com/lzhcxy/MacLoader/actions/workflows/ci.yml/badge.svg)](https://github.com/lzhcxy/MacLoader/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-CLI_%2B_%E5%BC%80%E5%8F%91-A9C4FF)](docs/CLI.md)

</div>

---

## 为什么做这个

写一个能落地的 Windows 载荷，难的从来不是 shellcode。

难的是 exe 本身：图标要像，版本信息要像，时间戳要对，签名要有，资源不能空着。
少一样，静态引擎就多一条命中。手工做一遍半小时，做十六遍就是一天。

MacLoader 把这些收进一个窗口，一分钟出一个能拿出去测的样本。

## MacLoader 做什么

给它一段 shellcode，它调 `mingw-w64` 交叉编译出 Windows PE：图标、版本信息、
证书主题三者自洽，双击后按你选的方式在内存里跑载荷，磁盘上不留明文件。

同一套界面里还有 Webshell 生成和产物自审。前者管落地，后者回答
「我这个样本到底暴露了哪些特征」，而不是给你一个看着舒服的分数。

构建逻辑全在 Rust 侧，界面是 Tauri 2 的 WKWebView。不联网，不上传样本，
证书、密钥、构建记录都留在本机。

---

## 功能

- 🎯 **六种编码形态。** `uuid`、`b64`、`b32`、分块变密钥、随机分块、原样，选完不用管 C 源码长什么样。
- 🧵 **三种执行方式。** `direct`、`fiber`、`callback`，配四组实测过组合的预设，一键套用。
- 🛡️ **内存保护默认 RX。** 写完立刻降权，产物里不留 RWX 节。
- 💉 **四种注入。** `none`、`remote`、`apc`、`earlybird`，目标进程可改，默认 `explorer.exe`。
- 📦 **三种输出形态。** exe；dll（侧载或 `rundll32`，导出 `Run`/`Load`）；hta（PowerShell 反射加载）。
- 🎨 **七个内置图标。** 记事本、Word、Excel、PPT、PDF 三款，也能丢进自己的 ico、png、jpg。
- 📄 **资源像真的。** 中英双语 `VERSIONINFO`、manifest 提权级别、元数据预设（adobe / office / chrome）、内嵌 PDF 诱饵。
- 🕰️ **时间戳可造。** 无、指定、随机近两年；PE 头和文件时间一起改，不会自相矛盾。
- ✍️ **Authenticode 自签名。** 证书按主题缓存；也支持外部 pfx、`sha1`/`sha256`、多 TSA 重试，签完回读验证。
- 🥷 **七项免杀增强。** unhook、间接系统调用、模块踩踏、etw、etwti、amsi、磁盘序列号，逐项独立开关。
- 👀 **反分析四类检测。** hypervisor、进程、窗口、空闲；严格模式全开。
- 🧬 **十六连发变体矩阵。** 一次出十六个 exe，每个相对基线只改一处，实测完直接归因到那个变量。
- 🔬 **静态自审。** 熵值、RWX 节、资源、时间戳、导入表、明文 API、Rich header、PDB、节名；签名回读、YARA、基线节级 diff。
- 🧪 **动态验证不引爆。** wine、本机、自定义命令三档后端，只验证 loader 链路走没走通。
- 📊 **实验库归因。** 每次构建与验证落 JSONL，按 encoding / mode / protect / harden 统计通过率。
- 🐚 **Webshell 四语言。** PHP、ASP、ASPX、JSP，`exec`/`cmd`/`shellcode`/`eval` 四种形态。
- 🔐 **PHP 带加密通道。** AES-256-CBC 加配套客户端脚本，另有编码链、变量随机化、字符串拆分。
- 🧹 **Webshell 自审与实测。** 模拟 D 盾 / 河马高频规则；起本地 `php -S` 跑端到端连通性。
- 💻 **无界面模式。** 68 个参数覆盖全部能力，批量、矩阵、自审、验证都能脚本跑。
- 🔁 **可复现构建。** `MACLOADER_SEED` 固定随机序列，同配置产出逐字节相同。

> 需要 macOS 11 或更新（Tauri 2 的下限）。构建 Windows exe 要装 `mingw-w64`，
> 签名要装 `osslsigncode`，两条 `brew install` 解决。Windows 上跑的是同一套代码，
> 产物叫 `WinLoader.exe`，依赖换成 MSYS2，界面与参数完全一致。

---

## 看起来什么样

<p align="center">
  <img src="docs/assets/01-main-light.png" width="820" alt="MacLoader 主界面">
</p>

<p align="center">
  C2 免杀：载荷、目标、编码与执行、资源与签名，单栏竖排，一屏一屏往下读；底栏常驻当前配置摘要。
</p>

<p align="center">
  <img src="docs/assets/02-main-dark.png" width="820" alt="深色主题">
</p>

<p align="center">
  深色主题：黑底、浅色主按钮，卡片靠 1px 边框分界而不是靠阴影。
</p>

<p align="center">
  <img src="docs/assets/03-log-drawer.png" width="820" alt="编译日志抽屉">
</p>

<p align="center">
  编译日志抽屉：右侧可收起，浅色底等宽字，跟整窗一个调子。
</p>

<p align="center">
  <img src="docs/assets/04-sidebar-collapsed.png" width="820" alt="侧栏收起">
</p>

<p align="center">
  侧栏收起后主内容区居中加宽，窄窗口下不挤压卡片。
</p>

---

## 装上

### 依赖

```bash
brew install mingw-w64 osslsigncode
```

第一个是交叉编译器（含 x64、x86、windres），第二个是签名与时间戳。
`osslsigncode` 不装也能用，只是跳过签名。缺依赖时 app 会自己弹引导页，
点「一键安装」走 Homebrew，装完点「重新检测」。

### 构建

```bash
cd MacLoader-build/src-tauri
cargo tauri build
# → src-tauri/target/release/bundle/macos/MacLoader.app
```

产物是 ad-hoc 签名的，第一次打开会被 Gatekeeper 拦。系统设置 → 隐私与安全性，
滚到底点「仍要打开」即可。想校验这次构建的前端资源真的进了二进制：

```bash
cd .. && ./tools/verify.sh
```

---

## 三步出一个样本

打开 app，左侧「C2 免杀」，载荷卡片点**浏览**选一个 `.bin`，顶栏点**生成 exe**。

右侧日志抽屉展开，从工具探测到编译到签名一步步写下来；底部摘要给出这次用的
编码、执行方式、保护级别、资源与签名状态。产物默认落在当前目录，文件名默认
`loader.exe`。

想换口味就点预设：标准组、b32、prot_auto、prot_rwx，四组都是实测过能跑的
组合，不是拍脑袋的默认值。

---

## 一次看十六个变量

单次构建只能回答「这个配置能不能过」，回答不了「为什么」。

变体矩阵把十六个 exe 一次摆出来，每个相对基线只改一处：编码、执行方式、
内存保护、注入、加固项。四个 worker 并行，每个变体有自己的随机流，
同种子下串行和并行的产物逐字节一致，所以横向对比是干净的。

跑完把产物丢进自审或动态验证，结果进实验库，`--stats` 和 `--attribution`
会告诉你哪一组参数稳定通过。归因到变量，再回去改配置。

---

## Webshell

四语言、四形态，密码、编码链、加密通道都能配。PHP 多一条 AES-256-CBC
通道和配套客户端脚本。

生成完不必凭感觉判断：`--ws-inspect` 拿 D 盾 / 河马的高频规则过一遍，
`--ws-test` 起本地 `php -S` 真连一次，确认解码链能还原、命令能回显。

已有脚本也能混淆，保功能：`--wrap --wrap-src old.php`，编码链、垃圾代码、
字符串拆分逐项可关。

---

## 命令行

界面之外的能力一样齐，适合批量和自动化。

```bash
# 变体矩阵
macloader --cli --payload p.bin --out-dir out --matrix

# DLL / HTA
macloader --cli --payload p.bin --out-dir out --emit dll --cipher chacha20 --inject earlybird
macloader --cli --payload p.bin --out-dir out --emit hta

# 静态自审（--json 机器可读，--baseline 做节级 diff）
macloader --cli --inspect out/loader.exe --yara-dir ./yara

# 动态验证，不执行载荷
macloader --cli --verify out/loader.exe --verify-backend wine

# 实验库
macloader --cli --history 20
macloader --cli --stats harden

# 批量：数组，或 {base, items}
macloader --cli --batch jobs.json
```

全部 68 个参数、取值域与默认值在 [docs/CLI.md](docs/CLI.md)，程序内 `macloader --help` 同源。

---

## 怎么工作的

macOS 上没有 mingw，也不该有。所以真正的编译发生在子进程里：app 把 payload
编码成 C 源码，生成 `.rc` 资源与 manifest，写一份临时工程，调 `mingw-w64`
交叉编译，再用 `osslsigncode` 签名，最后回读 PE 与签名摘要做一遍自检。

前端只负责收集参数和展示日志，参数结构直接映射到 Rust 侧的 `GenOpts`。
`tauri-codegen` 把 `dist/` 整个目录嵌进二进制，所以 app 是单文件分发，
改了前端要重新构建才会生效。

`builder/` 按职责拆成十九个模块：编码、资源、PE、签名、变体、自审、验证、
实验、输出形态、载荷转换、Webshell、混淆、配置。想改哪一块，读一个文件就够。

---

## 文档

- [使用手册](MacLoader-build/使用手册.md)：界面逐页说明、各模块参数、常见问题。
- [命令行参考](docs/CLI.md)：68 个参数、取值、默认值、组合示例。
- [开发须知](docs/开发.md)：源码树职责、构建校验、改前端的坑、`_backup` 回退。
- [WinLoader 说明](MacLoader-build/dist-windows/使用说明-Windows.md)：Windows 版依赖与差异。
- [排版模板](docs/风格模板.md)：这份 README 用的排版骨架，别的项目可复用。

---

## 免责声明

MacLoader 只用于已授权的安全测试、红队演练与防御研究。

- 只在你有明确书面授权的目标上使用。未授权使用可能触犯法律。
- 产物自带的自签名证书不会被任何系统信任，也不构成合法代码签名。
- 不要把生成的样本、凭证或实验记录外发。
- 使用本项目造成的任何后果由使用者自行承担。

---

Made by [sys0ne](https://github.com/lzhcxy). 有问题开 issue，或者直接提 PR。
