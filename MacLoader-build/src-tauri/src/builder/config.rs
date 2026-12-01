//! 应用级配置中心。
//!
//! 与 [`crate::builder::profile`] 的分工：
//! - `profile.rs`（已有，不动）：单个构建方案 `GenOpts` 的 JSON 落盘；
//! - 本模块：**应用级**配置（工具路径覆盖、默认值、日志/追踪、环境检测规则），
//!   存 `~/.macloader/config.toml`，人可读、可注释、可版本迁移。
//!
//! 三条硬约束：
//! 1. 文件损坏/缺失时**回退内置默认并提示**，绝不阻断启动；
//! 2. 写入是原子的（tmp + rename），避免半截文件；
//! 3. `schema_version` 变化走 [`AppConfig::migrate`]，旧字段不静默丢。
//!
//! 目录可用 `MACLOADER_CONFIG_DIR` 重定向（测试与多实例隔离用，与 `profile.rs` 同风格）。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::builder::error::AppError;

pub const SCHEMA_VERSION: u32 = 1;
pub const CONFIG_ENV: &str = "MACLOADER_CONFIG_DIR";

/// 非致命提示：加载/导入/迁移过程中发生、但用户需要知道的事。
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ConfigNote {
    /// info | warn
    pub level: &'static str,
    pub msg: String,
}

impl ConfigNote {
    pub fn info(msg: impl Into<String>) -> Self {
        Self {
            level: "info",
            msg: msg.into(),
        }
    }
    pub fn warn(msg: impl Into<String>) -> Self {
        Self {
            level: "warn",
            msg: msg.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct General {
    /// error | warn | info | debug
    pub log_level: String,
    /// 构建时是否落盘 trace
    pub trace: bool,
    /// trace 目录；空 = `~/.macloader/runs`
    pub trace_dir: String,
}

impl Default for General {
    fn default() -> Self {
        Self {
            log_level: "info".into(),
            // 与 `GenOpts.trace` 的默认值保持一致：默认不落盘，
            // 避免"只是构建一次"就在 ~/.macloader/runs 里堆 JSONL。
            // 旧配置默认 true，而 GenOpts 默认 false —— 两端不一致本身就是漂移源。
            trace: false,
            trace_dir: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BuildDefaults {
    pub default_arch: String,
    pub default_encoding: String,
    pub default_protect: String,
    /// 空 = 用当前目录
    pub out_dir: String,
}

impl Default for BuildDefaults {
    fn default() -> Self {
        Self {
            default_arch: "x64".into(),
            default_encoding: "chunk".into(),
            default_protect: "rx".into(),
            out_dir: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ToolPaths {
    /// 全部允许为空：空 = 走 tools::find 自动探测
    pub compiler_x64: String,
    pub compiler_x86: String,
    pub windres: String,
    pub osslsigncode: String,
    pub openssl: String,
    /// 低于此版本给 warn（不阻断）
    pub min_osslsigncode: String,
}

/// **保留字段（当前无消费点）**。
///
/// 原本服务于已删除的「宿主环境检测」模块。保留是为了不破坏既有
/// `config.toml`（删字段会让老配置在反序列化时丢数据），但没有任何构建
/// 路径读取它 —— 改这里不会改变产物行为。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LabCfg {
    /// None = 不检查该项
    pub expect_no_hypervisor: Option<bool>,
    pub min_ram_mb: Option<u64>,
    pub min_cpu: Option<u32>,
    pub min_disk_gb: Option<u64>,
    /// 必须存在的工具键（与 tools 表字段名一致）
    pub require_tools: Vec<String>,
}

impl Default for LabCfg {
    fn default() -> Self {
        Self {
            expect_no_hypervisor: Some(true),
            min_ram_mb: Some(8192),
            min_cpu: Some(4),
            min_disk_gb: Some(5),
            require_tools: vec!["compiler_x64".into(), "windres".into()],
        }
    }
}

/// 用户自定义文件规则。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileRuleCfg {
    pub id: String,
    pub path: String,
    #[serde(default = "d_true")]
    pub must_exist: bool,
    #[serde(default)]
    pub min_size: Option<u64>,
    /// 非空则校验摘要（大小写不敏感）
    #[serde(default)]
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnvCheckCfg {
    pub enabled: bool,
    /// true = 出现 fail 即视为检测不通过（构建前置检查时中止）
    pub strict: bool,
    /// 外部规则文件；空 = 用本文件的 `envcheck.files`
    pub rules_path: String,
    pub lab: LabCfg,
    #[serde(default)]
    pub files: Vec<FileRuleCfg>,
}

impl Default for EnvCheckCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            strict: false,
            rules_path: String::new(),
            lab: LabCfg::default(),
            files: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppConfig {
    #[serde(default = "d_schema")]
    pub schema_version: u32,
    #[serde(default)]
    pub general: General,
    #[serde(default)]
    pub build: BuildDefaults,
    #[serde(default)]
    pub tools: ToolPaths,
    #[serde(default)]
    pub envcheck: EnvCheckCfg,
    /// 未知的顶层键集中保留在这里（`[extra]` 表），导出时原样写回。
    #[serde(default)]
    pub extra: BTreeMap<String, toml::Value>,
}

fn d_true() -> bool {
    true
}

fn d_schema() -> u32 {
    SCHEMA_VERSION
}

/// 已知顶层键，用于识别「用户写了但我们不认识」的配置（进 extra）。
const KNOWN_TOP: &[&str] = &["schema_version", "general", "build", "tools", "envcheck", "extra"];

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            general: General::default(),
            build: BuildDefaults::default(),
            tools: ToolPaths::default(),
            envcheck: EnvCheckCfg::default(),
            extra: BTreeMap::new(),
        }
    }
}

impl AppConfig {
    /// 内置默认：不读磁盘，供 `reset` 与「文件损坏回退」使用。
    pub fn builtin() -> Self {
        Self::default()
    }

    pub fn dir() -> PathBuf {
        if let Some(p) = std::env::var_os(CONFIG_ENV) {
            return PathBuf::from(p);
        }
        crate::builder::platform::config_root()
    }

    pub fn path() -> PathBuf {
        Self::dir().join("config.toml")
    }

    pub fn backups_dir() -> PathBuf {
        Self::dir().join("backups")
    }

    /// 读取配置。任何失败都返回内置默认 + 提示，不 panic、不返回 Err。
    pub fn load() -> (Self, Vec<ConfigNote>) {
        let mut notes = Vec::new();
        let p = Self::path();
        let text = match fs::read_to_string(&p) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return (Self::builtin(), notes);
            }
            Err(e) => {
                notes.push(ConfigNote::warn(format!("读取配置失败，已回退默认: {e}")));
                return (Self::builtin(), notes);
            }
        };
        let value: toml::Value = match text.parse() {
            Ok(v) => v,
            Err(e) => {
                notes.push(ConfigNote::warn(format!("配置解析失败，已回退默认: {e}")));
                return (Self::builtin(), notes);
            }
        };
        let mut cfg: AppConfig = match value.clone().try_into() {
            Ok(c) => c,
            Err(e) => {
                notes.push(ConfigNote::warn(format!("配置字段不合法，已回退默认: {e}")));
                return (Self::builtin(), notes);
            }
        };
        // 收集未知顶层键，避免「用户写了但被静默丢弃」
        if let Some(t) = value.as_table() {
            for (k, v) in t {
                if !KNOWN_TOP.contains(&k.as_str()) {
                    cfg.extra.insert(k.clone(), v.clone());
                    notes.push(ConfigNote::warn(format!("未知配置键已保留到 [extra]: {k}")));
                }
            }
        }
        if cfg.schema_version > SCHEMA_VERSION {
            notes.push(ConfigNote::warn(format!(
                "配置 schema_version={} 高于本程序支持的 {}，未知字段按原样保留",
                cfg.schema_version, SCHEMA_VERSION
            )));
        } else if cfg.schema_version < SCHEMA_VERSION {
            let from = cfg.schema_version;
            cfg = cfg.migrate();
            notes.push(ConfigNote::info(format!(
                "配置已从 schema v{from} 迁移到 v{SCHEMA_VERSION}"
            )));
        }
        if let Err(e) = cfg.validate() {
            notes.push(ConfigNote::warn(format!("配置校验未通过: {e}")));
        }
        (cfg, notes)
    }

    /// 写入配置（原子：tmp + rename）。
    pub fn save(&self) -> Result<PathBuf, AppError> {
        self.validate()?;
        let dir = Self::dir();
        fs::create_dir_all(&dir).map_err(AppError::from)?;
        let path = Self::path();
        let tmp = dir.join("config.toml.tmp");
        let text = toml::to_string_pretty(self)
            .map_err(|e| AppError::config(format!("配置序列化失败: {e}")))?;
        fs::write(&tmp, text).map_err(AppError::from)?;
        fs::rename(&tmp, &path).map_err(AppError::from)?;
        Ok(path)
    }

    /// 字段级校验。空串一律允许（= 用默认/自动探测），避免把「未设置」判成非法。
    pub fn validate(&self) -> Result<(), AppError> {
        const LEVELS: &[&str] = &["error", "warn", "info", "debug"];
        if !LEVELS.contains(&self.general.log_level.as_str()) {
            return Err(AppError::config(format!(
                "general.log_level 无效: {} (允许: {})",
                self.general.log_level,
                LEVELS.join("|")
            )));
        }
        if !self.build.default_arch.is_empty() && !["x64", "x86"].contains(&self.build.default_arch.as_str()) {
            return Err(AppError::config(format!(
                "build.default_arch 无效: {}",
                self.build.default_arch
            )));
        }
        if !self.build.default_protect.is_empty()
            && !["rx", "rwx", "auto"].contains(&self.build.default_protect.as_str())
        {
            return Err(AppError::config(format!(
                "build.default_protect 无效: {}",
                self.build.default_protect
            )));
        }
        for r in &self.envcheck.files {
            if r.id.trim().is_empty() || r.path.trim().is_empty() {
                return Err(AppError::config("envcheck.files 的 id / path 不能为空"));
            }
            if !r.sha256.is_empty() && r.sha256.len() != 64 {
                return Err(AppError::config(format!(
                    "文件规则 {} 的 sha256 长度应为 64: {}",
                    r.id, r.sha256
                )));
            }
        }
        Ok(())
    }

    /// v0 → 当前版本的迁移。v0 指「没有 schema_version 的早期手写配置」。
    ///
    /// 早期字段名（`protect` / `encoding` / `arch` / `out`）在 v0 时是顶层键，
    /// 这里把它们搬进 `build`。未知项保持原样，不做猜测性转换。
    fn migrate(mut self) -> Self {
        // v0 的顶层键已在 `migrate_value` 里搬迁；能走到这里的都是结构已对齐、
        // 只是版本号偏低的文件，升级版本号即可（未知键仍留在 extra）。
        self.schema_version = SCHEMA_VERSION;
        self
    }

    /// 从任意 TOML/JSON 值迁移（供 `import_from` 与旧版本兼容）。
    pub fn migrate_value(value: toml::Value) -> Result<Self, AppError> {
        // 旧格式：顶层直接写 arch/encoding/protect/out_dir
        if let Some(t) = value.as_table() {
            let has_v0 = ["arch", "encoding", "protect", "out_dir"]
                .iter()
                .any(|k| t.contains_key(*k));
            if has_v0 && !t.contains_key("build") {
                let mut cfg = Self::builtin();
                let get = |k: &str| t.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
                if !get("arch").is_empty() {
                    cfg.build.default_arch = get("arch");
                }
                if !get("encoding").is_empty() {
                    cfg.build.default_encoding = get("encoding");
                }
                if !get("protect").is_empty() {
                    cfg.build.default_protect = get("protect");
                }
                cfg.build.out_dir = get("out_dir");
                cfg.validate()?;
                return Ok(cfg);
            }
        }
        let cfg: AppConfig = value
            .try_into()
            .map_err(|e| AppError::config(format!("配置结构不匹配: {e}")))?;
        Ok(cfg.migrate())
    }

    /// 导出到指定路径（TOML）。
    pub fn export_to(path: &Path) -> Result<PathBuf, AppError> {
        let (cfg, _) = Self::load();
        let text = toml::to_string_pretty(&cfg)
            .map_err(|e| AppError::config(format!("配置序列化失败: {e}")))?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(AppError::from)?;
            }
        }
        fs::write(path, text).map_err(AppError::from)?;
        Ok(path.to_path_buf())
    }

    /// 导入：`Replace` 整体替换；`Merge` 以导入值覆盖同名键，其余保留。
    pub fn import_from(path: &Path, mode: ImportMode) -> Result<(Self, Vec<ConfigNote>), AppError> {
        let text = fs::read_to_string(path)
            .map_err(|e| AppError::config(format!("读取导入文件失败: {e}")))?;
        let value: toml::Value = text
            .parse()
            .map_err(|e| AppError::config(format!("导入文件解析失败: {e}")))?;
        let mut notes = Vec::new();
        let imported = Self::migrate_value(value.clone())?;
        imported.validate()?;
        let cfg = match mode {
            ImportMode::Replace => imported,
            ImportMode::Merge => {
                let (current, cur_notes) = Self::load();
                notes.extend(cur_notes);
                let mut base = toml::Value::try_from(&current)
                    .map_err(|e| AppError::config(format!("当前配置序列化失败: {e}")))?;
                deep_merge(&mut base, &value);
                let merged = Self::migrate_value(base)?;
                merged.validate()?;
                merged
            }
        };
        cfg.save()?;
        notes.push(ConfigNote::info(format!(
            "已导入配置: {}（{}）",
            path.display(),
            match mode {
                ImportMode::Replace => "整体替换",
                ImportMode::Merge => "合并",
            }
        )));
        Ok((cfg, notes))
    }

    /// 恢复默认：先备份现有文件，再写内置默认。
    pub fn reset(keep_backup: bool) -> Result<(Self, Option<PathBuf>), AppError> {
        let mut backup = None;
        let path = Self::path();
        if keep_backup && path.is_file() {
            let dir = Self::backups_dir();
            fs::create_dir_all(&dir).map_err(AppError::from)?;
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let b = dir.join(format!("config-{stamp}.toml"));
            fs::copy(&path, &b).map_err(AppError::from)?;
            backup = Some(b);
        }
        let cfg = Self::builtin();
        cfg.save()?;
        Ok((cfg, backup))
    }

    /// 供界面显示的「生效值」摘录（不含敏感内容）。
    pub fn summary(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("schema_version".into(), self.schema_version.to_string());
        m.insert("log_level".into(), self.general.log_level.clone());
        m.insert("trace".into(), self.general.trace.to_string());
        m.insert("default_arch".into(), self.build.default_arch.clone());
        m.insert("default_encoding".into(), self.build.default_encoding.clone());
        m.insert("envcheck.enabled".into(), self.envcheck.enabled.to_string());
        m.insert("envcheck.strict".into(), self.envcheck.strict.to_string());
        m.insert("envcheck.files".into(), self.envcheck.files.len().to_string());
        m
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportMode {
    Replace,
    Merge,
}

impl ImportMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_lowercase().as_str() {
            "merge" | "合并" => ImportMode::Merge,
            _ => ImportMode::Replace,
        }
    }
}

/// 把 `overlay` 的键递归覆盖到 `base`（表内合并，标量替换）。
fn deep_merge(base: &mut toml::Value, overlay: &toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(b), toml::Value::Table(o)) => {
            for (k, v) in o {
                match b.get_mut(k) {
                    Some(slot) => deep_merge(slot, v),
                    None => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (slot, v) => *slot = v.clone(),
    }
}

#[cfg(test)]
pub(crate) fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::MutexGuard;

    /// 每个测试用独立配置目录，避免相互污染（`MACLOADER_CONFIG_DIR` 是进程级，
    /// 所以必须同时持有全局锁：并行测试会互相把目录切走）。
    struct Sandbox {
        dir: PathBuf,
        _guard: MutexGuard<'static, ()>,
    }

    impl Sandbox {
        fn new(tag: &str) -> Self {
            let guard = super::env_lock();
            let dir = std::env::temp_dir().join(format!(
                "macloader-cfg-{}-{tag}-{}",
                std::process::id(),
                crate::builder::rng::next_call_seq()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            std::env::set_var(CONFIG_ENV, &dir);
            Self {
                dir,
                _guard: guard,
            }
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            std::env::remove_var(CONFIG_ENV);
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn builtin_is_valid() {
        AppConfig::builtin().validate().expect("内置默认必须合法");
    }

    #[test]
    fn save_load_roundtrip() {
        let _sb = Sandbox::new("rt");
        let mut cfg = AppConfig::builtin();
        cfg.general.log_level = "debug".into();
        cfg.build.default_arch = "x86".into();
        cfg.envcheck.files.push(FileRuleCfg {
            id: "loader".into(),
            path: "assets/loader.cpp".into(),
            must_exist: true,
            min_size: Some(1024),
            sha256: String::new(),
        });
        cfg.save().expect("保存应成功");
        let (back, notes) = AppConfig::load();
        assert_eq!(back.general.log_level, "debug");
        assert_eq!(back.build.default_arch, "x86");
        assert_eq!(back.envcheck.files.len(), 1);
        assert!(notes.iter().all(|n| n.level == "info"), "{notes:?}");
    }

    #[test]
    fn missing_file_returns_builtin_without_error() {
        let _sb = Sandbox::new("missing");
        let (cfg, notes) = AppConfig::load();
        assert_eq!(cfg.schema_version, SCHEMA_VERSION);
        assert!(notes.is_empty(), "文件不存在不应产生提示");
    }

    #[test]
    fn corrupt_file_falls_back_to_builtin() {
        let _sb = Sandbox::new("corrupt");
        fs::write(AppConfig::path(), "这不是 TOML [[[").unwrap();
        let (cfg, notes) = AppConfig::load();
        assert_eq!(cfg.general.log_level, "info");
        assert!(notes.iter().any(|n| n.level == "warn"));
    }

    #[test]
    fn unknown_top_level_key_is_preserved_in_extra() {
        let _sb = Sandbox::new("extra");
        fs::write(
            AppConfig::path(),
            "schema_version = 1\n[general]\nlog_level = \"info\"\ntrace = true\ntrace_dir = \"\"\n[custom]\nfoo = 1\n",
        )
        .unwrap();
        let (cfg, notes) = AppConfig::load();
        assert!(cfg.extra.contains_key("custom"), "未知键应保留: {notes:?}");
    }

    #[test]
    fn validate_rejects_bad_log_level() {
        let mut cfg = AppConfig::builtin();
        cfg.general.log_level = "verbose".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_short_sha256() {
        let mut cfg = AppConfig::builtin();
        cfg.envcheck.files.push(FileRuleCfg {
            id: "a".into(),
            path: "b".into(),
            must_exist: true,
            min_size: None,
            sha256: "abc".into(),
        });
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn exports_toml_and_imports_replace() {
        let _sb = Sandbox::new("imp");
        let mut cfg = AppConfig::builtin();
        cfg.general.log_level = "warn".into();
        cfg.save().unwrap();
        let out = AppConfig::dir().join("export.toml");
        AppConfig::export_to(&out).expect("导出应成功");
        assert!(fs::read_to_string(&out).unwrap().contains("log_level = \"warn\""));

        // 改成 info 后导入导出文件，应恢复 warn
        let mut cur = AppConfig::builtin();
        cur.general.log_level = "info".into();
        cur.save().unwrap();
        let (back, notes) = AppConfig::import_from(&out, ImportMode::Replace).expect("导入应成功");
        assert_eq!(back.general.log_level, "warn");
        assert!(notes.iter().any(|n| n.msg.contains("已导入")), "{notes:?}");
    }

    #[test]
    fn import_merge_keeps_unset_fields() {
        let _sb = Sandbox::new("merge");
        let mut cur = AppConfig::builtin();
        cur.build.default_encoding = "uuid".into();
        cur.save().unwrap();

        let overlay = AppConfig::dir().join("overlay.toml");
        fs::write(&overlay, "schema_version = 1\n[general]\nlog_level = \"debug\"\ntrace = true\ntrace_dir = \"\"\n").unwrap();
        let (merged, _) = AppConfig::import_from(&overlay, ImportMode::Merge).expect("合并应成功");
        assert_eq!(merged.general.log_level, "debug");
        // overlay 未提供的键必须保留当前值（这里是 uuid，而不是内置默认 chunk）
        assert_eq!(
            merged.build.default_encoding, "uuid",
            "合并不能把未声明的字段重置为默认"
        );
    }

    #[test]
    fn reset_backs_up_previous_file() {
        let _sb = Sandbox::new("reset");
        let mut cfg = AppConfig::builtin();
        cfg.general.log_level = "error".into();
        cfg.save().unwrap();
        let (fresh, backup) = AppConfig::reset(true).expect("重置应成功");
        assert_eq!(fresh.general.log_level, "info");
        let b = backup.expect("应产生备份");
        assert!(b.is_file(), "备份文件应存在");
        let body = fs::read_to_string(&b).unwrap();
        assert!(body.contains("log_level = \"error\""), "备份应保留旧值");
    }

    #[test]
    fn migrate_v0_top_level_keys() {
        let v: toml::Value = "arch = \"x86\"\nencoding = \"b64\"\nprotect = \"rwx\"\nout_dir = \"/tmp/o\"\n"
            .parse()
            .unwrap();
        let cfg = AppConfig::migrate_value(v).expect("v0 应能迁移");
        assert_eq!(cfg.build.default_arch, "x86");
        assert_eq!(cfg.build.default_encoding, "b64");
        assert_eq!(cfg.build.default_protect, "rwx");
        assert_eq!(cfg.build.out_dir, "/tmp/o");
        assert_eq!(cfg.schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn summary_has_no_secret_placeholder() {
        let s = AppConfig::builtin().summary();
        assert_eq!(s.get("schema_version").map(|x| x.as_str()), Some("1"));
        assert!(s.contains_key("envcheck.files"));
    }
}
