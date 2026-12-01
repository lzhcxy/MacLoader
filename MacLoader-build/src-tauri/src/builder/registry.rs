//! 模块注册表：把「这个程序具备哪些能力」变成可枚举的数据。
//!
//! 现状是「能力散落在 `builder/mod.rs` 的 `pub mod` 列表、`main.rs` 的
//! `invoke_handler!`、`cli_usage()` 三处」，加一个模块要改三层且容易漏。
//! 这里用一张静态表描述每个模块，供 GUI「能力」页、`--modules` 与文档核对。
//!
//! 注意：本表是**描述**，不是调度器 —— 现有模块的调用关系保持不变，
//! 避免为了「统一入口」重写已稳定的构建链路。

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleKind {
    /// 参数校验、配置、随机数、哈希等基础设施
    Support,
    /// 主构建链路
    Build,
    /// 输出形态（dll/hta）
    Output,
    /// 编码与混淆
    Encode,
    /// 签名与证书
    Sign,
    /// 动态验证与实验
    Analyze,
    /// 诊断与检测
    Diagnose,
    /// 配置
    Config,
}

impl ModuleKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ModuleKind::Support => "support",
            ModuleKind::Build => "build",
            ModuleKind::Output => "output",
            ModuleKind::Encode => "encode",
            ModuleKind::Sign => "sign",
            ModuleKind::Analyze => "analyze",
            ModuleKind::Diagnose => "diagnose",
            ModuleKind::Config => "config",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ModuleDesc {
    /// 稳定 id（`<域>.<能力>`），前端与脚本按它引用
    pub id: &'static str,
    pub name: &'static str,
    pub kind: ModuleKind,
    /// 对应 CLI 参数（无独立参数则为空）
    pub cli: &'static str,
    /// 能力标签，用于 UI 分组
    pub capabilities: &'static [&'static str],
    /// 是否为本次二次开发新增
    pub added_in: &'static str,
}

macro_rules! m {
    ($id:expr, $name:expr, $kind:expr, $cli:expr, [$($cap:expr),* $(,)?], $ver:expr) => {
        ModuleDesc {
            id: $id,
            name: $name,
            kind: $kind,
            cli: $cli,
            capabilities: &[$($cap),*],
            added_in: $ver,
        }
    };
}

/// 全量模块表。新增模块时在这里加一条 —— `--modules` 与 GUI 自动包含。
static MODULES: &[ModuleDesc] = &[
    // ---------- 基础设施 ----------
    m!("core.tools", "外部工具探测", ModuleKind::Support, "--help", ["path", "version"], "1.4.1"),
    m!("core.platform", "平台差异抽象", ModuleKind::Support, "", ["os", "path", "icon"], "1.4.1"),
    m!("core.rng", "可复现随机数", ModuleKind::Support, "", ["seed", "thread-local"], "1.4.1"),
    m!("core.hash", "SHA-256", ModuleKind::Support, "", ["digest"], "1.4.1"),
    m!("core.payload", "载荷解析", ModuleKind::Support, "--payload", ["bin", "text", "hex"], "1.4.1"),
    m!("core.convert", "载荷转换", ModuleKind::Support, "--payload", ["msfvenom", "donut", "base64"], "1.4.1"),
    // ---------- 构建 ----------
    m!("build.exe", "PE 构建", ModuleKind::Build, "--payload", ["encode", "resource", "sign"], "1.4.1"),
    m!("build.dll", "DLL 输出", ModuleKind::Output, "--emit", ["rundll32", "sideload", "Run/Load"], "1.4.1"),
    m!("build.hta", "HTA 输出", ModuleKind::Output, "--emit hta", ["powershell", "reflective"], "1.4.1"),
    m!("encode.payload", "编码形态", ModuleKind::Encode, "--encoding",
      ["auto", "uuid", "b64", "b32", "chunk", "chunk_r", "raw"], "1.4.1"),
    m!("encode.obfuscate", "源码随机化", ModuleKind::Encode, "--no-obf",      ["junk-tu", "string-strip", "polymorph"], "1.6.0"),
    m!("encode.stealth", "字符串去明文 / 多态", ModuleKind::Encode, "--no-obf",      ["api-hash", "xor-table", "rename"], "1.6.0"),
    m!("sign.cert", "自签证书缓存", ModuleKind::Sign, "--cert-subj", ["openssl", "cache"], "1.4.1"),
    m!("sign.authenticode", "Authenticode 签名", ModuleKind::Sign, "--sign",      ["osslsigncode", "tsa", "pfx"], "1.4.1"),
    // ---------- 分析与验证 ----------
    m!("verify.dynamic", "动态验证", ModuleKind::Analyze, "--verify",      ["wine", "native", "command"], "1.4.1"),
    m!("guard.gate", "投放门禁", ModuleKind::Build, "--guard",      ["require", "forbid", "sha256", "minsize"], "1.6.0"),
    m!("inject.method", "注入方式", ModuleKind::Build, "--inject",      ["remote", "apc", "earlybird", "section"], "1.6.0"),
    m!("load.split", "分离 / 远程加载", ModuleKind::Build, "--load",      ["remote", "local", "hmac", "beacon"], "1.6.0"),
    m!("harden.items", "免杀增强", ModuleKind::Encode, "--harden",      ["unhook", "etw", "etwti", "amsi", "indirect", "diskssn", "stomp", "hwbp"], "1.6.0"),
    m!("analyze.experiments", "实验库", ModuleKind::Analyze, "--stats", ["jsonl", "grouping"], "1.4.1"),
    // ---------- 本次新增 ----------
    m!("config.center", "配置中心", ModuleKind::Config, "--config", ["toml", "migrate", "import", "export"], "1.5.0"),
    m!("trace.run", "运行追踪", ModuleKind::Diagnose, "--trace", ["stage", "timing", "jsonl"], "1.5.0"),
    // ---------- 基础设施（补齐漏登记） ----------
    m!("core.securefs", "私有文件与脱敏", ModuleKind::Support, "", ["0600", "atomic", "redact"], "1.5.0"),
    m!("core.temp", "临时工作区", ModuleKind::Support, "MACLOADER_KEEP", ["raii", "cleanup"], "1.5.0"),
    m!("core.error", "结构化错误", ModuleKind::Support, "--json", ["kind", "stage", "hint"], "1.5.0"),
    m!("core.registry", "模块注册表", ModuleKind::Config, "--modules", ["enumerate", "json"], "1.5.0"),
];

pub fn modules() -> &'static [ModuleDesc] {
    MODULES
}

pub fn find(id: &str) -> Option<&'static ModuleDesc> {
    MODULES.iter().find(|m| m.id == id)
}

pub fn by_kind(kind: ModuleKind) -> Vec<&'static ModuleDesc> {
    MODULES.iter().filter(|m| m.kind == kind).collect()
}

/// 按终端显示宽度补齐（CJK 字符占 2 列）。
///
/// 旧实现用 `{:<22}` 按 *字符数* 对齐，中文双宽字符会让整张表错位 ——
/// `--modules` 的输出在等宽字体下直接歪掉。
fn pad(s: &str, width: usize) -> String {
    let w: usize = s
        .chars()
        .map(|c| {
            let u = c as u32;
            let wide = (0x1100..=0x115F).contains(&u)
                || (0x2E80..=0xA4CF).contains(&u)
                || (0xAC00..=0xD7A3).contains(&u)
                || (0xF900..=0xFAFF).contains(&u)
                || (0xFE30..=0xFE4F).contains(&u)
                || (0xFF00..=0xFF60).contains(&u)
                || (0xFFE0..=0xFFE6).contains(&u);
            if wide { 2 } else { 1 }
        })
        .sum();
    let mut out = s.to_string();
    for _ in w..width {
        out.push(' ');
    }
    out
}

/// 供 CLI `--modules` 输出的人读表格。
pub fn table() -> String {
    let mut out = format!(
        "{} {} {} {} {}\n",
        pad("模块 id", 22),
        pad("名称", 24),
        pad("类型", 11),
        pad("新增", 8),
        "CLI"
    );
    for m in MODULES {
        out.push_str(&format!(
            "{} {} {} {} {}\n",
            pad(m.id, 22),
            pad(m.name, 24),
            pad(m.kind.as_str(), 11),
            pad(m.added_in, 8),
            if m.cli.is_empty() { "-" } else { m.cli }
        ));
    }
    out.push_str(&format!("\n共 {} 个模块", MODULES.len()));
    for k in [
        ModuleKind::Support,
        ModuleKind::Build,
        ModuleKind::Output,
        ModuleKind::Encode,
        ModuleKind::Sign,
        ModuleKind::Analyze,
        ModuleKind::Diagnose,
        ModuleKind::Config,
    ] {
        let n = by_kind(k).len();
        if n > 0 {
            out.push_str(&format!(" · {} {}", k.as_str(), n));
        }
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_unique() {
        let mut seen = HashSet::new();
        for m in modules() {
            assert!(seen.insert(m.id), "重复模块 id: {}", m.id);
        }
    }

    #[test]
    fn every_module_has_name_and_capabilities() {
        for m in modules() {
            assert!(!m.name.is_empty(), "{} 缺名称", m.id);
            assert!(!m.capabilities.is_empty(), "{} 缺能力标签", m.id);
            assert!(!m.added_in.is_empty(), "{} 缺版本", m.id);
        }
    }

    #[test]
    fn new_modules_are_registered() {
        for id in ["config.center", "trace.run"] {
            assert!(find(id).is_some(), "{} 未注册", id);
            assert_eq!(find(id).unwrap().added_in, "1.5.0");
        }
    }

    #[test]
    fn lookup_and_kind_filter_work() {
        assert!(find("build.exe").is_some());
        assert!(find("no.such.module").is_none());
        assert!(!by_kind(ModuleKind::Analyze).is_empty());
        // 每个 kind 至少出现在表里一次（防止新增 kind 忘了挂模块）
        for k in [
            ModuleKind::Support,
            ModuleKind::Build,
            ModuleKind::Output,
            ModuleKind::Encode,
            ModuleKind::Sign,
            ModuleKind::Analyze,
            ModuleKind::Diagnose,
            ModuleKind::Config,
        ] {
            assert!(!by_kind(k).is_empty(), "kind {:?} 没有任何模块", k);
        }
    }

    #[test]
    fn table_contains_all_ids() {
        let t = table();
        for m in modules() {
            assert!(t.contains(m.id), "表格缺 {}", m.id);
        }
    }
}
