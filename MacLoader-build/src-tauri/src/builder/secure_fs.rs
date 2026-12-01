//! 私有文件读写：把「敏感文件必须 0600、目录必须 0700、写入必须原子」
//! 三件事收敛到一处。
//!
//! 为什么需要它：旧实现里只有 `sign.rs` 的 `.pass` 做了 0600，而同一批
//! 内容更敏感的 `.key`（未加密私钥）、临时工作区（含明文编码载荷与 XOR/HMAC/
//! ChaCha 密钥）、`profiles/*.json` 与 `experiments.jsonl`（含 `pfx_pass` 明文）
//! 全部走 `fs::write`，权限只受 umask 控制（典型 0644）。
//!
//! 设计约束：
//! - 非 Unix 上权限位无意义，函数退化为普通写入，但**接口保持一致**，
//!   调用方不必到处 `#[cfg]`；
//! - 原子写：同目录 `tmp` → `rename`，避免半截文件（与 `config.rs` 同模式）；
//! - 失败不 panic，全部返回 `io::Result`，由调用方决定是否致命。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// 创建（或复用）一个仅属主可访问的目录（Unix `0700`）。
///
/// 已存在的目录也会被收紧；权限设置失败**不**视为致命错误
/// （可能是不支持 chmod 的文件系统，或目录属于其他用户）。
pub fn ensure_dir_private(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// 把单个文件的权限收紧到 `0600`（Unix）。其他平台为空操作。
pub fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// 原子写入一个私有文件：同目录临时名 → `0600` → `rename`。
///
/// 临时名带 pid，避免同进程并发写同一目标时互相踩（调用方通常已持锁）。
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_private(parent)?;
        }
    }
    let tmp = temp_sibling(path);
    let _ = fs::remove_file(&tmp);

    #[cfg(unix)]
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, bytes)?;
    }

    restrict(&tmp);
    fs::rename(&tmp, path)?;
    restrict(path);
    Ok(())
}

fn temp_sibling(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(format!(".tmp{}", std::process::id()));
    PathBuf::from(s)
}

/// 把 JSON 里不该落盘的字段替换为占位符（就地修改）。
///
/// 目前只有 `pfx_pass`（外部签名证书口令）。它的用途只在**当次签名**，
/// 历史记录（`experiments.jsonl`）没有回放需求，因此必须脱敏。
/// 方案文件（`profiles/*.json`）保留真实值——否则用户下次载入方案
/// 就必须重新输入口令，功能会退化；这些文件靠 `0700` 目录 + `0600` 保护。
pub fn redact_secrets(value: &mut serde_json::Value) {
    if let Some(obj) = value.as_object_mut() {
        if let Some(v) = obj.get_mut("pfx_pass") {
            let non_empty = v.as_str().map(|s| !s.is_empty()).unwrap_or(false);
            if non_empty {
                *v = serde_json::Value::String("***".into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ml-securefs-{}-{tag}-{}",
            std::process::id(),
            crate::builder::rng::next_call_seq()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn write_private_roundtrip() {
        let d = tmpdir("rt");
        let p = d.join("a.txt");
        write_private(&p, b"hello").expect("写入应成功");
        assert_eq!(fs::read_to_string(&p).unwrap(), "hello");
        // 不留临时文件
        let leftovers: Vec<_> = fs::read_dir(&d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "残留临时文件: {leftovers:?}");
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn write_private_sets_0600() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmpdir("perm");
        let p = d.join("secret.pass");
        write_private(&p, b"pw").unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "权限应为 0600，实际 {mode:o}");
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_dir_private_sets_0700() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("ml-securefs-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        ensure_dir_private(&d).unwrap();
        let mode = fs::metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "目录权限应为 0700，实际 {mode:o}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn redacts_only_pfx_pass() {
        let mut v = serde_json::json!({
            "pfx": "/tmp/a.pfx",
            "pfx_pass": "hunter2",
            "payload": "/tmp/p.bin"
        });
        redact_secrets(&mut v);
        assert_eq!(v["pfx_pass"], "***");
        assert_eq!(v["pfx"], "/tmp/a.pfx", "非敏感字段不能被改");
        assert_eq!(v["payload"], "/tmp/p.bin");
    }

    #[test]
    fn redact_keeps_empty_and_non_object_untouched() {
        let mut v = serde_json::json!({ "pfx_pass": "" });
        redact_secrets(&mut v);
        assert_eq!(v["pfx_pass"], "");

        let mut arr = serde_json::json!([1, 2]);
        redact_secrets(&mut arr);
        assert_eq!(arr, serde_json::json!([1, 2]));
    }
}
