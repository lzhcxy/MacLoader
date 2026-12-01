//! 运行追踪：把「构建进行到哪一步、每步多久、哪步出错」变成结构化事件。
//!
//! 现有实现只有一个 `String` 日志（`GenResult.log`），前端整块渲染，
//! 既拿不到耗时，也没法按阶段过滤。`Trace` 与它**并行**存在：
//!
//! ```ignore
//! log.push_str("[5] strip 完成 (1234 bytes)\n");   // 旧通道，文案一字不改
//! trace.log(Stage::Strip, "strip 完成 (1234 bytes)"); // 新通道，结构化
//! ```
//!
//! 落盘是 best-effort：写失败只让 `trace_path` 变 `None`，绝不影响构建结果。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::builder::error::AppError;

/// 构建阶段。顺序即主链路顺序，`Done` 只用于收尾。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// 前置检查：参数校验、依赖探测、可选的环境检测
    Precheck,
    /// 载荷读取与转换（msf/donut/base64）
    Payload,
    /// 编码形态规划与 C 源码生成
    Encode,
    /// 图标 / VERSIONINFO / manifest / 诱饵资源
    Resource,
    /// 交叉编译（含 DLL/HTA 外壳）
    Compile,
    /// strip 符号表
    Strip,
    /// PE 时间戳改写
    Timestamp,
    /// CheckSum 归零（必须在签名前）
    Checksum,
    /// Authenticode 签名
    Sign,
    /// 文件 mtime/atime 同步（必须在签名后）
    FileTime,
    /// 非 EXE 形态（dll/hta）的额外收尾（emit 链路接入追踪时使用）
    #[allow(dead_code)]
    Emit,
    /// 结果汇总
    Done,
}

impl Stage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Stage::Precheck => "precheck",
            Stage::Payload => "payload",
            Stage::Encode => "encode",
            Stage::Resource => "resource",
            Stage::Compile => "compile",
            Stage::Strip => "strip",
            Stage::Timestamp => "timestamp",
            Stage::Checksum => "checksum",
            Stage::Sign => "sign",
            Stage::FileTime => "filetime",
            Stage::Emit => "emit",
            Stage::Done => "done",
        }
    }

    /// 主链路的完整顺序：测试据此断言「十步一个不少」，
    /// GUI 的耗时视图也按这个顺序展示（缺项即未执行）。
    #[allow(dead_code)]
    pub fn pipeline() -> &'static [Stage] {
        &[
            Stage::Precheck,
            Stage::Payload,
            Stage::Encode,
            Stage::Resource,
            Stage::Compile,
            Stage::Strip,
            Stage::Timestamp,
            Stage::Checksum,
            Stage::Sign,
            Stage::FileTime,
        ]
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StageTiming {
    pub stage: String,
    pub dur_ms: u64,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceEvent {
    pub seq: u64,
    /// 相对本次运行起点的毫秒数，便于前端画时间线
    pub ts_ms: u64,
    pub stage: String,
    /// start | end | log | warn | error
    pub kind: String,
    pub msg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dur_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RunSummary {
    pub run_id: String,
    pub ok: bool,
    pub total_ms: u64,
    pub stages: Vec<StageTiming>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_path: Option<String>,
    pub warnings: usize,
    pub errors: usize,
}

/// 一次运行的追踪器。`enabled=false` 时仍然收集事件（成本可忽略），
/// 只是不落盘 —— 这样 `GenResult.summary` 在任何模式下都有内容。
pub struct Trace {
    events: Vec<TraceEvent>,
    t0: Instant,
    open: Vec<(Stage, Instant)>,
    durations: Vec<StageTiming>,
    warnings: usize,
    errors: usize,
    seq: u64,
    enabled: bool,
    dir: Option<PathBuf>,
    run_id: String,
}

impl Trace {
    /// `dir` 为 `None` 时用 `MACLOADER_TRACE_DIR`，再退回 `~/.macloader/runs`。
    pub fn new(enabled: bool, dir: Option<&Path>) -> Self {
        let seq = crate::builder::rng::next_call_seq();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        Self {
            events: Vec::new(),
            t0: Instant::now(),
            open: Vec::new(),
            durations: Vec::new(),
            warnings: 0,
            errors: 0,
            seq: 0,
            enabled,
            dir: dir.map(|p| p.to_path_buf()),
            run_id: format!("{now}-{seq}"),
        }
    }

    /// 运行 id（前端打算用它把日志与 summary 关联起来；目前只在测试与落盘时用）。
    #[allow(dead_code)]
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    fn push(&mut self, stage: Stage, kind: &'static str, msg: String, dur: Option<u64>) {
        self.seq += 1;
        self.events.push(TraceEvent {
            seq: self.seq,
            ts_ms: self.t0.elapsed().as_millis() as u64,
            stage: stage.as_str().to_string(),
            kind: kind.to_string(),
            msg,
            dur_ms: dur,
            code: None,
        });
    }

    pub fn start(&mut self, stage: Stage) {
        self.open.push((stage, Instant::now()));
        self.push(stage, "start", String::new(), None);
    }

    pub fn end(&mut self, stage: Stage) {
        // 找到最近一次未配对的同名阶段；找不到就当作「未 start」，按 0ms 记。
        let pos = self
            .open
            .iter()
            .rposition(|(s, _)| *s == stage)
            .unwrap_or_else(|| {
                self.open.push((stage, Instant::now()));
                self.open.len() - 1
            });
        let (_, started) = self.open.remove(pos);
        let dur = started.elapsed().as_millis() as u64;
        self.durations.push(StageTiming {
            stage: stage.as_str().to_string(),
            dur_ms: dur,
            ok: true,
        });
        self.push(stage, "end", String::new(), Some(dur));
    }

    /// 阶段内的一条普通日志。
    pub fn log(&mut self, stage: Stage, msg: impl Into<String>) {
        self.push(stage, "log", msg.into(), None);
    }

    pub fn warn(&mut self, stage: Stage, msg: impl Into<String>) {
        self.warnings += 1;
        self.push(stage, "warn", msg.into(), None);
    }

    pub fn error(&mut self, stage: Stage, e: &AppError) {
        self.errors += 1;
        self.seq += 1;
        self.events.push(TraceEvent {
            seq: self.seq,
            ts_ms: self.t0.elapsed().as_millis() as u64,
            stage: stage.as_str().to_string(),
            kind: "error".to_string(),
            msg: e.message.clone(),
            dur_ms: None,
            code: Some(e.code().to_string()),
        });
    }

    /// 只读访问事件（预留给前端流式推送；当前由落盘与测试使用）。
    #[allow(dead_code)]
    pub fn events(&self) -> &[TraceEvent] {
        &self.events
    }

    /// 当前累计耗时（未 finish 时也能取，供进度事件使用）。
    #[allow(dead_code)]
    pub fn total_ms(&self) -> u64 {
        self.t0.elapsed().as_millis() as u64
    }

    /// 结束并落盘。返回的 `RunSummary` 无论落盘成败都可用。
    pub fn finish(mut self, ok: bool) -> RunSummary {
        // 收尾：把还开着的阶段按 0ms 记，避免 summary 缺项误导。
        while let Some((stage, started)) = self.open.pop() {
            let dur = started.elapsed().as_millis() as u64;
            self.durations.push(StageTiming {
                stage: stage.as_str().to_string(),
                dur_ms: dur,
                ok: false,
            });
            self.push(stage, "end", String::new(), Some(dur));
        }
        let total = self.t0.elapsed().as_millis() as u64;
        let mut trace_path = None;
        if self.enabled {
            if let Some(p) = self.persist(ok, total) {
                trace_path = Some(p.to_string_lossy().to_string());
            }
        }
        RunSummary {
            run_id: self.run_id.clone(),
            ok,
            total_ms: total,
            stages: self.durations.clone(),
            trace_path,
            warnings: self.warnings,
            errors: self.errors,
        }
    }

    fn resolve_dir(&self) -> PathBuf {
        if let Some(d) = &self.dir {
            return d.clone();
        }
        if let Some(d) = std::env::var_os("MACLOADER_TRACE_DIR") {
            return PathBuf::from(d);
        }
        crate::builder::platform::config_root().join("runs")
    }

    fn persist(&self, ok: bool, total: u64) -> Option<PathBuf> {
        let dir = self.resolve_dir();
        if fs::create_dir_all(&dir).is_err() {
            return None;
        }
        let path = dir.join(format!("{}.jsonl", self.run_id));
        let mut buf = String::with_capacity(self.events.len() * 96);
        for ev in &self.events {
            match serde_json::to_string(ev) {
                Ok(line) => {
                    buf.push_str(&line);
                    buf.push('\n');
                }
                Err(_) => return None,
            }
        }
        if fs::write(&path, buf).is_err() {
            return None;
        }
        // 摘要单独一份，前端不必读全量事件即可显示耗时
        let summary = RunSummary {
            run_id: self.run_id.clone(),
            ok,
            total_ms: total,
            stages: self.durations.clone(),
            trace_path: Some(path.to_string_lossy().to_string()),
            warnings: self.warnings,
            errors: self.errors,
        };
        if let Ok(s) = serde_json::to_string_pretty(&summary) {
            let _ = fs::write(dir.join(format!("{}.summary.json", self.run_id)), s);
        }
        prune_old(&dir, 200);
        Some(path)
    }
}

impl Default for Trace {
    fn default() -> Self {
        Self::new(false, None)
    }
}

/// 只保留最近 `keep` 个 run（按文件名里的时间戳排序，纯 best-effort）。
pub fn prune_old(dir: &Path, keep: usize) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut summaries: Vec<(String, SystemTime)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            let name = p.file_name()?.to_string_lossy().to_string();
            if !name.ends_with(".summary.json") {
                return None;
            }
            let m = e.metadata().ok()?.modified().ok()?;
            Some((name.trim_end_matches(".summary.json").to_string(), m))
        })
        .collect();
    if summaries.len() <= keep {
        return;
    }
    summaries.sort_by(|a, b| b.1.cmp(&a.1));
    for (id, _) in summaries.into_iter().skip(keep) {
        let _ = fs::remove_file(dir.join(format!("{id}.jsonl")));
        let _ = fs::remove_file(dir.join(format!("{id}.summary.json")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::error::ErrorKind;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "macloader-trace-{}-{tag}-{}",
            std::process::id(),
            crate::builder::rng::next_call_seq()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("建临时目录失败");
        d
    }

    #[test]
    fn pipeline_has_ten_stages() {
        assert_eq!(Stage::pipeline().len(), 10);
        let names: Vec<&str> = Stage::pipeline().iter().map(|s| s.as_str()).collect();
        assert_eq!(names.first(), Some(&"precheck"));
        assert_eq!(names.last(), Some(&"filetime"));
        // 顺序约束：checksum 必须在 sign 之前
        let ci = names.iter().position(|n| *n == "checksum").unwrap();
        let si = names.iter().position(|n| *n == "sign").unwrap();
        assert!(ci < si, "checksum 必须在 sign 之前");
    }

    #[test]
    fn start_end_pairs_and_records_duration() {
        let mut t = Trace::new(false, None);
        t.start(Stage::Compile);
        std::thread::sleep(std::time::Duration::from_millis(5));
        t.end(Stage::Compile);
        let s = t.finish(true);
        assert_eq!(s.stages.len(), 1);
        assert_eq!(s.stages[0].stage, "compile");
        assert!(s.stages[0].dur_ms >= 4, "耗时应被记录: {}", s.stages[0].dur_ms);
        assert!(s.ok);
        assert_eq!(s.errors, 0);
    }

    #[test]
    fn unclosed_stage_is_reported_as_not_ok() {
        let mut t = Trace::new(false, None);
        t.start(Stage::Sign);
        let s = t.finish(false);
        assert_eq!(s.stages.len(), 1);
        assert!(!s.stages[0].ok);
    }

    #[test]
    fn warning_and_error_are_counted() {
        let mut t = Trace::new(false, None);
        t.warn(Stage::Strip, "strip 跳过");
        t.error(Stage::Sign, &AppError::new(ErrorKind::Sign, "签名失败"));
        let s = t.finish(false);
        assert_eq!(s.warnings, 1);
        assert_eq!(s.errors, 1);
        assert!(!s.ok);
        assert_eq!(s.warnings + s.errors, 2);
    }

    #[test]
    fn persists_jsonl_when_enabled() {
        let dir = tmpdir("persist");
        let mut t = Trace::new(true, Some(&dir));
        t.start(Stage::Payload);
        t.log(Stage::Payload, "payload: 512 bytes");
        t.end(Stage::Payload);
        let s = t.finish(true);
        let p = s.trace_path.expect("应落盘");
        let body = fs::read_to_string(&p).expect("trace 文件应存在");
        assert!(body.contains("\"stage\":\"payload\""));
        assert!(body.contains("512 bytes"));
        assert!(dir.join(format!("{}.summary.json", s.run_id)).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_trace_does_not_touch_disk() {
        let dir = tmpdir("disabled");
        let mut t = Trace::new(false, Some(&dir));
        t.start(Stage::Compile);
        t.end(Stage::Compile);
        let s = t.finish(true);
        assert!(s.trace_path.is_none());
        assert_eq!(fs::read_dir(&dir).map(|d| d.count()).unwrap_or(1), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_keeps_newest_entries() {
        let dir = tmpdir("prune");
        for id in ["a", "b", "c"] {
            fs::write(dir.join(format!("{id}.summary.json")), "{}").unwrap();
            fs::write(dir.join(format!("{id}.jsonl")), "").unwrap();
        }
        prune_old(&dir, 2);
        let left = fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0);
        assert!(left <= 4, "应只保留 2 组文件，实际 {left}");
        let _ = fs::remove_dir_all(&dir);
    }
}
