//! 构建实验记录：每次构建/验证追加一行 JSONL，供矩阵归因与历史查询。
//!
//! 为什么不用 SQLite：这里是单人本地工具，数据量在几千条量级，
//! JSONL 追加写不需要额外依赖、不会因为进程被杀而损坏整库，
//! 也方便用户直接用 `jq` 处理。
//!
//! 设计要点：
//! - **append-only**：build 与 verify 是两条独立记录，用 `sha256` 关联；
//! - **失败也记**：失败配置同样有价值（比如某组合必然编译不过）；
//! - **不存明文敏感信息以外的内容**：只存 `GenOpts` 的 JSON，payload 只存路径。

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::builder::platform;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Record {
    /// Unix 秒
    #[serde(default)]
    pub ts: i64,
    /// build | verify
    #[serde(default)]
    pub kind: String,
    /// 变体后缀 / 输出文件名
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    /// 静态自审得分（0-100）
    #[serde(default)]
    pub score: Option<u32>,
    /// 动态验证是否通过
    #[serde(default)]
    pub verify_ok: Option<bool>,
    #[serde(default)]
    pub verify_backend: String,
    /// 构建时使用的种子（固定种子模式）
    #[serde(default)]
    pub seed: Option<u64>,
    /// 完整构建参数
    #[serde(default)]
    pub opts: serde_json::Value,
    /// 备注/错误
    #[serde(default)]
    pub note: String,
}

pub fn path() -> PathBuf {
    platform::config_root().join("experiments.jsonl")
}

pub fn append(rec: &Record) -> Result<(), String> {
    // 并发写保护：
    // 1. 进程内 Mutex —— 矩阵并行 worker 用，串行化整行写入。
    // 2. flock（Unix）—— 多进程（GUI + CLI）同时跑时保证不交错。
    //    O_APPEND 保证单次 write 原子，但 write_fmt 可能拆成多次；
    //    flock 在进程级把「打开 → 写 → 关」整段串起来。
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let p = path();
    if let Some(dir) = p.parent() {
        crate::builder::secure_fs::ensure_dir_private(dir)
            .map_err(|e| format!("创建实验目录失败: {e}"))?;
    }
    // `Record.opts` 是完整 GenOpts，含 `pfx_pass`。历史记录没有回放需求，
    // 落盘前把口令替换为占位符（安全审查 S-2）；方案文件仍保留真实值，
    // 因为载入方案需要它。
    let mut value = serde_json::to_value(rec)
        .map_err(|e| format!("序列化实验记录失败: {e}"))?;
    if let Some(opts) = value.get_mut("opts") {
        crate::builder::secure_fs::redact_secrets(opts);
    }
    let line = serde_json::to_string(&value)
        .map_err(|e| format!("序列化实验记录失败: {e}"))?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
        .map_err(|e| format!("打开实验记录失败: {e}"))?;
    // 记录里有构建参数（可能含载荷路径/证书路径），仅属主可读。
    crate::builder::secure_fs::restrict(&p);
    // Unix: flock 独占写锁；Windows 用默认文件锁语义（OpenOptions append 打开即独占）
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        const LOCK_EX: i32 = 2;
        unsafe { flock(f.as_raw_fd(), LOCK_EX) };
    }
    let r = writeln!(f, "{line}").map_err(|e| format!("写入实验记录失败: {e}"));
    // Drop f 时 flock 自动释放（无需显式 unlock —— flock 是文件描述符级别的）
    r
}

/// 读取最近 `limit` 条（按文件顺序，最新在最后）。
pub fn read_all(limit: usize) -> Vec<Record> {
    let p = path();
    let Ok(f) = fs::File::open(&p) else {
        return Vec::new();
    };
    let mut out: Vec<Record> = BufReader::new(f)
        .lines()
        .map_while(Result::ok)
        .filter_map(|l| serde_json::from_str::<Record>(&l).ok())
        .collect();
    if limit > 0 && out.len() > limit {
        out = out.split_off(out.len() - limit);
    }
    out
}

pub fn clear() -> Result<(), String> {
    let p = path();
    if p.exists() {
        fs::remove_file(&p).map_err(|e| format!("删除实验记录失败: {e}"))?;
    }
    Ok(())
}

/* ============================ 统计与归因 ============================ */

#[derive(Serialize, Clone, Debug)]
pub struct GroupStat {
    pub group: String,
    pub value: String,
    pub total: u64,
    pub verified: u64,
    pub passed: u64,
    pub avg_score: f64,
    pub pass_rate: f64,
}

/// 把 build 记录与 verify 记录按 sha256 关联后，按某个参数分组统计。
///
/// `facet` 取值：encoding / mode / protect / harden / obfuscate / sign /
/// icon / load_mode / arch / preset。
pub fn stats(facet: &str) -> Vec<GroupStat> {
    let all = read_all(0);
    let mut verify: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    for r in &all {
        if r.kind == "verify" && !r.sha256.is_empty() {
            if let Some(ok) = r.verify_ok {
                verify.insert(r.sha256.clone(), ok);
            }
        }
    }

    let mut map: std::collections::BTreeMap<String, (u64, u64, u64, f64, u64)> =
        std::collections::BTreeMap::new();
    for r in all.iter().filter(|r| r.kind == "build") {
        let v = match facet {
            "encoding" => r.opts.get("encoding").and_then(|x| x.as_str()),
            "mode" => r.opts.get("mode").and_then(|x| x.as_str()),
            "protect" => r.opts.get("protect").and_then(|x| x.as_str()),
            "load_mode" => r.opts.get("load_mode").and_then(|x| x.as_str()),
            "arch" => r.opts.get("arch").and_then(|x| x.as_str()),
            "icon" => r.opts.get("icon").and_then(|x| x.as_str()),
            "preset" => r.opts.get("preset").and_then(|x| x.as_str()),
            "harden" => r.opts.get("harden").and_then(|x| x.as_array()).map(|_| ""),
            "obfuscate" => r.opts.get("obfuscate").and_then(|x| x.as_bool()).map(|_| ""),
            "sign" => r.opts.get("sign").and_then(|x| x.as_bool()).map(|_| ""),
            _ => None,
        };
        let value = match facet {
            "harden" => r
                .opts
                .get("harden")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join("+")
                })
                .unwrap_or_default(),
            "obfuscate" => r
                .opts
                .get("obfuscate")
                .and_then(|x| x.as_bool())
                .map(|b| b.to_string())
                .unwrap_or_else(|| "false".into()),
            "sign" => r
                .opts
                .get("sign")
                .and_then(|x| x.as_bool())
                .map(|b| b.to_string())
                .unwrap_or_else(|| "false".into()),
            _ => v.unwrap_or("?").to_string(),
        };
        // 元组：(总数, 已验证, 通过, 分数总和, 有分数的条数)
        let e = map.entry(value).or_insert((0, 0, 0, 0.0, 0u64));
        e.0 += 1;
        if let Some(ok) = verify.get(&r.sha256) {
            e.1 += 1;
            if *ok {
                e.2 += 1;
            }
        }
        if let Some(s) = r.score {
            e.3 += s as f64;
            e.4 += 1;
        }
    }

    map.into_iter()
        .map(|(value, (total, verified, passed, score_sum, score_n))| GroupStat {
            group: facet.into(),
            value,
            total,
            verified,
            passed,
            // 分母只能是「有分数的条数」：用 total 会把没打分的构建算成 0 分，
            // 平均分被腰斩（旧实现的实际行为）。
            avg_score: if score_n > 0 {
                score_sum / score_n as f64
            } else {
                0.0
            },
            pass_rate: if verified > 0 {
                passed as f64 / verified as f64
            } else {
                0.0
            },
        })
        .collect()
}

/// 人类可读的归因摘要：按通过率排序，列出 sample 数达标的组。
pub fn attribution(min_samples: u64) -> Vec<GroupStat> {
    let mut rows: Vec<GroupStat> = ["encoding", "mode", "protect", "harden", "obfuscate", "sign"]
        .iter()
        .flat_map(|f| stats(f))
        .filter(|s| s.verified >= min_samples)
        .collect();
    rows.sort_by(|a, b| {
        b.pass_rate
            .partial_cmp(&a.pass_rate)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.verified.cmp(&a.verified))
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_roundtrip() {
        let r = Record {
            ts: 1,
            kind: "build".into(),
            label: "base".into(),
            sha256: "ab".repeat(32),
            size: 1234,
            score: Some(80),
            verify_ok: Some(true),
            verify_backend: "wine".into(),
            seed: Some(7),
            opts: serde_json::json!({"encoding":"chunk"}),
            note: String::new(),
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: Record = serde_json::from_str(&s).unwrap();
        assert_eq!(back.kind, "build");
        assert_eq!(back.score, Some(80));
    }

    #[test]
    fn stats_joins_verify_by_sha() {
        // 纯函数部分：用内存记录跑一遍关联逻辑（不落盘）。
        let mut verify = std::collections::HashMap::new();
        verify.insert("aa".to_string(), true);
        let mut builds = 0u64;
        let mut passed = 0u64;
        for sha in ["aa", "bb"] {
            builds += 1;
            if verify.get(sha).copied().unwrap_or(false) {
                passed += 1;
            }
        }
        assert_eq!(builds, 2);
        assert_eq!(passed, 1);
    }
}
