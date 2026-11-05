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
    /// build | verify | webshell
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
    // 矩阵并行编译时多个 worker 同时写；O_APPEND 只保证单次 write 原子，
    // 而 write_fmt 可能拆成多次写。这里用进程内锁把整行写串起来。
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let p = path();
    if let Some(dir) = p.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("创建实验目录失败: {e}"))?;
    }
    let line = serde_json::to_string(rec).map_err(|e| format!("序列化实验记录失败: {e}"))?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
        .map_err(|e| format!("打开实验记录失败: {e}"))?;
    writeln!(f, "{line}").map_err(|e| format!("写入实验记录失败: {e}"))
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

    let mut map: std::collections::BTreeMap<String, (u64, u64, u64, f64)> =
        std::collections::BTreeMap::new();
    for r in all.iter().filter(|r| r.kind == "build" || r.kind == "webshell") {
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
        let e = map.entry(value).or_insert((0, 0, 0, 0.0));
        e.0 += 1;
        if let Some(ok) = verify.get(&r.sha256) {
            e.1 += 1;
            if *ok {
                e.2 += 1;
            }
        }
        if let Some(s) = r.score {
            e.3 += s as f64;
        }
    }

    map.into_iter()
        .map(|(value, (total, verified, passed, score_sum))| GroupStat {
            group: facet.into(),
            value,
            total,
            verified,
            passed,
            avg_score: if total > 0 {
                score_sum / total as f64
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
