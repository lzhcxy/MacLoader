//! 产物动态验证：把「生成 → 实测 → 归因」的实测环节补上。
//!
//! 三档后端，按可用性从轻到重：
//! - `wine`   : 本机 wine 直接跑，适合冒烟验证（loader 能走到执行前一步）；
//! - `native` : 本机直接执行（Windows 构建机）；
//! - `command`: 用户给一条命令模板，`{exe}` / `{marker}` 会被替换，
//!              用来接 SMB/WinRM/自定义 VM 脚本，stdout 含 `VERIFY_OK` 也算通过。
//!
//! 协议：loader 在「解密完成、准备执行」时写 `LDR_VERIFY_MARKER` 指定的文件，
//! 并打印 `VERIFY_OK <stage>`；设置 `LDR_VERIFY_ONLY=1` 后写完标记就返回，
//! **不会真的执行 payload**。这样验证的是 loader 链路本身，不引爆真实载荷。

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::builder::rng;
use crate::builder::tools;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VerifyOpts {
    /// wine | native | command
    #[serde(default = "d_backend")]
    pub backend: String,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    /// command 后端的命令模板
    #[serde(default)]
    pub command: String,
}

fn d_backend() -> String {
    "wine".into()
}
fn d_timeout() -> u64 {
    30_000
}

impl Default for VerifyOpts {
    fn default() -> Self {
        Self {
            backend: d_backend(),
            timeout_ms: d_timeout(),
            command: String::new(),
        }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct VerifyResult {
    pub ok: bool,
    pub backend: String,
    /// 进程是否真的启动并退出（false = 后端不可用/启动失败）
    pub ran: bool,
    /// 是否看到标记文件或 stdout 的 VERIFY_OK
    pub marker: bool,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub error: String,
    pub marker_path: String,
}

const MARKER_ENV: &str = "LDR_VERIFY_MARKER";
const ONLY_ENV: &str = "LDR_VERIFY_ONLY";

fn marker_path() -> PathBuf {
    let seq = rng::next_call_seq();
    std::env::temp_dir().join(format!(
        "macloader_verify_{}_{}.marker",
        std::process::id(),
        seq
    ))
}

fn tail(s: &[u8], n: usize) -> String {
    let start = s.len().saturating_sub(n);
    String::from_utf8_lossy(&s[start..]).to_string()
}

pub fn verify(exe: &str, opts: &VerifyOpts) -> Result<VerifyResult, String> {
    let p = Path::new(exe);
    if !p.is_file() {
        return Err(format!("产物不存在: {exe}"));
    }
    let marker = marker_path();
    let _ = std::fs::remove_file(&marker);

    let backend = opts.backend.trim().to_lowercase();
    let mut cmd = match backend.as_str() {
        "wine" => {
            let w = tools::find(&["wine64", "wine"]).ok_or_else(|| {
                "未找到 wine：macOS 可 `brew install --cask wine-stable`，或用 --verify-backend command 接 VM".to_string()
            })?;
            let mut c = Command::new(w);
            c.arg(p);
            c
        }
        "native" => {
            let mut c = Command::new(p);
            c.current_dir(p.parent().unwrap_or(Path::new(".")));
            c
        }
        "command" => {
            if opts.command.trim().is_empty() {
                return Err("command 后端需要 --verify-cmd '<模板>'".into());
            }
            let line = opts
                .command
                .replace("{exe}", &shell_quote(exe))
                .replace("{marker}", &shell_quote(&marker.to_string_lossy()));
            if cfg!(target_os = "windows") {
                let mut c = Command::new("cmd");
                c.args(["/C", &line]);
                c
            } else {
                let mut c = Command::new("/bin/sh");
                c.args(["-c", &line]);
                c
            }
        }
        other => return Err(format!("未知验证后端: {other}（wine|native|command）")),
    };

    cmd.env(MARKER_ENV, &marker)
        .env(ONLY_ENV, "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if backend == "wine" {
        cmd.env("WINEDEBUG", "-all");
    }

    let started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Ok(VerifyResult {
                ok: false,
                backend,
                ran: false,
                marker: false,
                exit_code: None,
                elapsed_ms: started.elapsed().as_millis() as u64,
                stdout: String::new(),
                stderr: String::new(),
                error: format!("启动失败: {e}"),
                marker_path: marker.to_string_lossy().to_string(),
            })
        }
    };

    // 必须边跑边读，否则子进程输出填满 64KB 管道后会阻塞到超时。
    let out_handle = child.stdout.take().map(|s| {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut b = Vec::new();
            let mut s = s;
            let _ = s.read_to_end(&mut b);
            b
        })
    });
    let err_handle = child.stderr.take().map(|s| {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut b = Vec::new();
            let mut s = s;
            let _ = s.read_to_end(&mut b);
            b
        })
    });

    let deadline = started + Duration::from_millis(opts.timeout_ms.max(1000));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                return Ok(VerifyResult {
                    ok: false,
                    backend,
                    ran: false,
                    marker: false,
                    exit_code: None,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: format!("等待进程失败: {e}"),
                    marker_path: marker.to_string_lossy().to_string(),
                });
            }
        }
    };

    let out = out_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let err = err_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stdout = tail(&out, 8192);
    let stderr = tail(&err, 4096);

    let marker_seen = marker.is_file() || stdout.contains("VERIFY_OK");
    let exit_code = status.and_then(|s| s.code());
    // 退出码必须为 0 才算通过（安全审查 S-6）：
    // 旧实现只要求「看到标记」，于是崩在半路的产物（标记已写、随后崩溃）
    // 和被信号杀死的产物都会被判通过，直接污染 experiments 的通过率。
    // 注意：被信号杀死时 `status.code()` 为 None，`success()` 为 false，
    // 因此这里用 `success()` 而不是比较 code。
    let exit_ok = status.map(|s| s.success()).unwrap_or(false);
    let mut error = String::new();
    if timed_out {
        error = format!("超时（{} ms）", opts.timeout_ms);
    } else if !marker_seen {
        error = if stderr.trim().is_empty() {
            "未看到 VERIFY_OK 标记".into()
        } else {
            stderr.trim().to_string()
        };
    } else if !exit_ok {
        error = match exit_code {
            Some(c) => format!("标记已写入，但进程退出码 {c}"),
            None => "标记已写入，但进程被信号终止".into(),
        };
    }

    let _ = std::fs::remove_file(&marker);
    Ok(VerifyResult {
        ok: marker_seen && !timed_out && exit_ok,
        backend,
        ran: true,
        marker: marker_seen,
        exit_code,
        elapsed_ms: started.elapsed().as_millis() as u64,
        stdout,
        stderr,
        error,
        marker_path: marker.to_string_lossy().to_string(),
    })
}

fn shell_quote(s: &str) -> String {
    if cfg!(target_os = "windows") {
        format!("\"{s}\"")
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_exe() {
        let r = verify("/no/such/file.exe", &VerifyOpts::default());
        assert!(r.is_err());
    }

    #[test]
    fn unknown_backend_rejected() {
        let exe = std::env::current_exe().unwrap();
        let o = VerifyOpts {
            backend: "qemu".into(),
            ..Default::default()
        };
        assert!(verify(&exe.to_string_lossy(), &o).is_err());
    }

    #[test]
    fn command_backend_requires_template() {
        let exe = std::env::current_exe().unwrap();
        let o = VerifyOpts {
            backend: "command".into(),
            ..Default::default()
        };
        assert!(verify(&exe.to_string_lossy(), &o).is_err());
    }

    #[test]
    fn command_backend_sees_stdout_marker() {
        let exe = std::env::current_exe().unwrap();
        let o = VerifyOpts {
            backend: "command".into(),
            command: "echo VERIFY_OK test".into(),
            timeout_ms: 5_000,
        };
        let r = verify(&exe.to_string_lossy(), &o).expect("应能执行");
        assert!(r.ok, "{:?}", r);
        assert!(r.marker);
    }

    #[test]
    fn nonzero_exit_is_not_ok_even_with_marker() {
        // 安全审查 S-6 的回归：标记已写但进程非 0 退出，不能算通过。
        let exe = std::env::current_exe().unwrap();
        let o = VerifyOpts {
            backend: "command".into(),
            command: "echo VERIFY_OK test; exit 3".into(),
            timeout_ms: 5_000,
        };
        let r = verify(&exe.to_string_lossy(), &o).expect("应能执行");
        assert!(r.marker, "标记应被识别: {:?}", r);
        assert!(!r.ok, "非 0 退出不能算通过: {:?}", r);
        assert_eq!(r.exit_code, Some(3));
        assert!(r.error.contains('3'), "错误信息应含退出码: {}", r.error);
    }

    #[test]
    fn marker_file_alone_passes_when_exit_is_zero() {
        // 用 {marker} 写标记文件（模拟 loader 的 LDR_VERIFY_MARKER 协议）
        let exe = std::env::current_exe().unwrap();
        let o = VerifyOpts {
            backend: "command".into(),
            command: "printf ready > {marker}".into(),
            timeout_ms: 5_000,
        };
        let r = verify(&exe.to_string_lossy(), &o).expect("应能执行");
        assert!(r.marker, "标记文件应被识别: {:?}", r);
        assert!(r.ok, "退出码 0 + 标记存在应通过: {:?}", r);
    }

    #[test]
    fn shell_quote_handles_single_quote() {
        let q = shell_quote("a'b");
        if !cfg!(target_os = "windows") {
            assert!(q.contains("'\\''"), "{q}");
        }
    }
}
