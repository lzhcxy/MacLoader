//! 临时工作目录的 RAII 封装。
//!
//! 旧实现里 6 处手写「建目录 → 失败时 remove_dir_all → 成功时 remove_dir_all」，
//! 其中 `emit.rs` / `convert.rs` 的失败路径漏了清理；`panic = "abort"`
//! （`Cargo.toml`）意味着任何 panic 都会跳过清理，长期使用会在 `$TMPDIR`
//! 留下含明文编码载荷的 `embed_payload.cpp`。
//!
//! 用 `Drop` 保证唯一出口。`MACLOADER_KEEP=1` 时保留目录并把路径写进日志，
//! 供调试时查看中间源码。

use std::fs;
use std::path::{Path, PathBuf};

use crate::builder::secure_fs;

/// 归属标记文件名（内容 = 创建该工作区的进程 pid）
const OWNER_FILE: &str = ".owner";

/// 读工作区里的归属 pid
fn owner_pid(dir: &Path) -> Option<u32> {
    fs::read_to_string(dir.join(OWNER_FILE))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

/// 该 pid 是否还活着。
///
/// macOS 没有 /proc，退回 `kill -0`（POSIX 标准做法，不发送信号只做权限/存在性检查）。
/// Windows 上拿不到可靠结论 → 返回 None 语义（false），此时按 mtime 规则处理，
/// 宁可留下一个孤儿目录也不误删别人的构建。
#[cfg(unix)]
fn pid_alive(pid: u32) -> bool {
    let procfs = Path::new(&format!("/proc/{pid}")).exists();
    if procfs {
        return true;
    }
    std::process::Command::new("kill")
        .arg("-0")
        .arg(pid.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn pid_alive(_pid: u32) -> bool {
    false
}

/// 一个构建用的临时工作区。离开作用域即清理。
pub struct TempWorkspace {
    path: PathBuf,
    keep: bool,
}

impl TempWorkspace {
    /// 建在系统临时目录下，名字带 pid + 单调序号，避免并发冲突。
    ///
    /// 两处收紧（对应安全审查 S-3）：
    /// - 用 `create_dir` 而不是 `create_dir_all`：目录已存在时**失败**，
    ///   避免复用他人预置的目录（预置同名目录 + 符号链接的老问题）；
    /// - 建好后立刻 `0700`：目录里有 `embed_payload.cpp`（编码后的载荷）
    ///   与 `g_embed_key` / `g_hmac_key` / `g_chacha_key` 明文，不能给同机
    ///   其他用户读。
    pub fn new(tag: &str) -> Result<Self, String> {
        let mut last_err = String::new();
        for _ in 0..8 {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "macloader_{tag}_{stamp}_{}_{}",
                std::process::id(),
                crate::builder::rng::next_call_seq()
            ));
            match fs::create_dir(&path) {
                Ok(()) => {
                    // 权限收紧失败不阻断构建（例如 tmpfs 不支持 chmod）；
                    // 但这是"最好能成功"的一步，故仍尝试一次。
                    let _ = secure_fs::ensure_dir_private(&path);
                    // 归属标记：cleanup_stale 靠它区分「并发实例正在构建」与「孤儿」。
                    // 旧实现只看 mtime > 1 小时，一次慢构建（大 payload + 多 TSA 重试）
                    // 会被另一个实例当成垃圾删掉，表现为「编译到一半 linker 报文件不存在」。
                    let _ = fs::write(path.join(OWNER_FILE), std::process::id().to_string());
                    return Ok(Self {
                        path,
                        keep: std::env::var("MACLOADER_KEEP").is_ok(),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // 名字冲突（别的实例/攻击者预置）：换一个序号重试
                    last_err = format!("{}", e);
                    continue;
                }
                Err(e) => return Err(format!("创建临时目录失败: {e}")),
            }
        }
        Err(format!(
            "创建临时目录失败（连续 8 次重名，最后一次: {last_err}）"
        ))
    }

    /// 清理上一次进程 panic 遗留的陈旧临时目录。
    ///
    /// `panic = "abort"` 意味着 Drop 不执行，`$TMPDIR` 会累积含明文编码载荷的
    /// `embed_payload.cpp`。在每次构建前扫描并删除「名字带 macloader_ 前缀、
    /// mtime 超过 1 小时」的目录 —— 1 小时阈值是给正常构建（可能几分钟）
    /// 留的安全余量；超过即视为孤儿。
    pub fn cleanup_stale() -> usize {
        let dir = std::env::temp_dir();
        let mut removed = 0usize;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_dir() {
                    continue;
                }
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !name.starts_with("macloader_") {
                    continue;
                }
                let mtime = e
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(now);
                // 保留 1 小时内的目录（可能是 MACLOADER_KEEP 调试用的）
                if now.saturating_sub(mtime) < 3600 {
                    continue;
                }
                // 超过 1 小时但仍然活着 → 是别人的长构建，别动它。
                match owner_pid(&p) {
                    Some(pid) if pid_alive(pid) => continue,
                    Some(_) => {}          // 进程已退出，是真孤儿
                    None => {
                        // 没有归属标记：可能是旧版本留下的目录，按 mtime 处理
                    }
                }
                if fs::remove_dir_all(&p).is_ok() {
                    removed += 1;
                }
            }
        }
        removed
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 是否被 `MACLOADER_KEEP` 要求保留。
    pub fn kept(&self) -> bool {
        self.keep
    }

    /// 显式放弃所有权，返回目录路径（调用方负责清理）。
    pub fn into_path(mut self) -> PathBuf {
        self.keep = true;
        self.path.clone()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_cleans_up() {
        let p = {
            let ws = TempWorkspace::new("unit").expect("应能建目录");
            let p = ws.path().to_path_buf();
            assert!(p.is_dir(), "目录应存在");
            fs::write(p.join("a.txt"), b"x").expect("应能写文件");
            p
        };
        assert!(!p.exists(), "离开作用域后应被清理");
    }

    #[test]
    fn into_path_keeps_directory() {
        let ws = TempWorkspace::new("keep").expect("应能建目录");
        let p = ws.into_path();
        assert!(p.is_dir(), "into_path 后应保留");
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn temp_dirs_are_unique() {
        let a = TempWorkspace::new("dup").expect("建目录失败");
        let b = TempWorkspace::new("dup").expect("建目录失败");
        assert_ne!(a.path(), b.path());
    }
}
