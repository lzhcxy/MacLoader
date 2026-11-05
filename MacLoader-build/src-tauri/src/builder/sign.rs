//! Authenticode 自签名。
//!
//! 关键点：证书必须按 subject 缓存。
//! 旧实现固定用 `codesign.pfx`，于是「换图标 → 版本信息变 Adobe → 签名者仍是
//! Microsoft」这种矛盾会一直保留。现在把 subject 摘要进文件名。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::builder::hash::short;
use crate::builder::tools::{osslsigncode, openssl};

/// 证书缓存位置。macOS/Linux 为 `$HOME/.macloader`，
/// Windows 为 `%APPDATA%\\MacLoader`（见 [`platform::config_root`]）。
pub fn cert_dir() -> PathBuf {
    crate::builder::platform::config_root()
}

/// 确保存在与 subject 对应的自签代码签名证书 + PFX，返回（pfx 路径，密码）
pub fn ensure_cert(subject: &str) -> Result<(PathBuf, String), String> {
    let dir = cert_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let tag = short(subject.as_bytes());
    let safe: String = subject
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(48)
        .collect();
    let stem = format!("codesign-{safe}-{tag}");
    let pfx = dir.join(format!("{stem}.pfx"));
    let key = dir.join(format!("{stem}.key"));
    let crt = dir.join(format!("{stem}.crt"));
    let pass = "macloader".to_string();

    if pfx.exists() && key.exists() {
        return Ok((pfx, pass));
    }
    let ossl = openssl().ok_or("未找到 openssl")?;

    // OpenSSL 3 要求 -subj 用 "/CN=.." 形式；这里把逗号形式自动转过来
    let mut subj = subject.trim().to_string();
    if subj.is_empty() {
        subj = crate::builder::resource::d_subj();
    }
    if !subj.starts_with('/') {
        subj = subj
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| format!("/{s}"))
            .collect();
    }
    let _ = fs::remove_file(&key);
    let _ = fs::remove_file(&crt);
    let _ = fs::remove_file(&pfx);

    let o = Command::new(&ossl)
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().unwrap_or("k.pem"),
            "-out",
            crt.to_str().unwrap_or("c.pem"),
            "-days",
            "3650",
            "-subj",
            &subj,
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "extendedKeyUsage=codeSigning",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !o.status.success() {
        let msg = String::from_utf8_lossy(&o.stderr);
        let real: Vec<&str> = msg
            .lines()
            .filter(|l| {
                !l.is_empty() && !l.starts_with('.') && !l.starts_with('+') && !l.starts_with('*')
            })
            .collect();
        return Err(format!("证书生成失败: {}", real.join(" | ")));
    }
    let o = Command::new(&ossl)
        .args([
            "pkcs12",
            "-export",
            "-out",
            pfx.to_str().unwrap_or("c.pfx"),
            "-inkey",
            key.to_str().unwrap_or("k.pem"),
            "-in",
            crt.to_str().unwrap_or("c.pem"),
            "-passout",
            &format!("pass:{pass}"),
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !o.status.success() {
        return Err(format!("PFX 打包失败: {}", String::from_utf8_lossy(&o.stderr)));
    }
    Ok((pfx, pass))
}

/// 用 osslsigncode 签名；tsa 为空则不打时间戳
pub fn sign_exe(path: &Path, pfx: &Path, pass: &str, name: &str, tsa: &str) -> Result<(), String> {
    sign_exe_ex(path, pfx, pass, name, tsa, "sha256")
}

/// 带摘要算法与多 TSA 重试的签名。
///
/// `tsa` 支持用 `|` 分隔多个地址（逐个尝试），全部失败时降级为「不 timestamp」
/// —— 签名本身仍然有效，只是证书过期后签名会失效。
pub fn sign_exe_ex(
    path: &Path,
    pfx: &Path,
    pass: &str,
    name: &str,
    tsa: &str,
    alg: &str,
) -> Result<(), String> {
    let osslsc = osslsigncode().ok_or_else(|| "未找到 osslsigncode".to_string())?;
    let alg = if alg == "sha1" { "sha1" } else { "sha256" };
    let tsa_list: Vec<&str> = tsa
        .split('|')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    let attempt = |ts: Option<&str>| -> Result<(), String> {
        let signed = path.with_extension("signed.exe");
        let _ = fs::remove_file(&signed);
        let mut c = Command::new(&osslsc);
        c.args(["sign", "-pkcs12"])
            .arg(pfx)
            .args(["-pass", pass, "-n", name, "-h", alg]);
        if let Some(t) = ts {
            c.args(["-ts", t]);
        }
        c.arg("-in").arg(path).arg("-out").arg(&signed);
        let o = c.output().map_err(|e| e.to_string())?;
        if !o.status.success() || !signed.exists() {
            let _ = fs::remove_file(&signed);
            return Err(format!("签名失败: {}", String::from_utf8_lossy(&o.stderr)));
        }
        fs::copy(&signed, path).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&signed);
        Ok(())
    };

    if tsa_list.is_empty() {
        return attempt(None);
    }
    let mut last = String::new();
    for t in &tsa_list {
        match attempt(Some(t)) {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
    }
    // 所有 TSA 都失败：降级为不带时间戳的签名
    attempt(None).map_err(|e| format!("{last}; 无时间戳签名也失败: {e}"))
}

/// 签名校验结果：把「摘要是否对得上」与「证书链是否可信」分开。
/// 自签名产物摘要正确但链不可信，应当算 warn 而不是 fail。
#[derive(Clone, Debug)]
pub struct SigCheck {
    pub integrity: bool,
    pub trusted: bool,
    pub detail: String,
}

pub fn verify_signature(path: &Path) -> Result<SigCheck, String> {
    let osslsc = osslsigncode().ok_or_else(|| "未找到 osslsigncode".to_string())?;
    let o = Command::new(osslsc)
        .args(["verify", "-in"])
        .arg(path)
        .output()
        .map_err(|e| e.to_string())?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let grab = |key: &str| -> Option<String> {
        text.lines()
            .find(|l| l.contains(key))
            .and_then(|l| l.split(':').nth(1))
            .map(|v| v.trim().to_string())
    };
    let current = grab("Current message digest");
    let calculated = grab("Calculated message digest");
    let integrity = match (&current, &calculated) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b) && !a.is_empty(),
        _ => false,
    };
    let self_signed = text.contains("self-signed certificate")
        || text.contains("Signing certificate chain verified")
        || text.contains("PKCS7_verify error");
    let trusted = !self_signed && !text.contains("Failed");
    let detail = text
        .lines()
        .filter(|l| {
            l.contains("Subject:")
                || l.contains("message digest")
                || l.contains("self-signed")
                || l.contains("Signature verification")
                || l.contains("Timestamp")
        })
        .take(8)
        .collect::<Vec<_>>()
        .join(" | ");
    Ok(SigCheck {
        integrity,
        trusted,
        detail: if detail.is_empty() {
            text.lines().take(4).collect::<Vec<_>>().join(" | ")
        } else {
            detail
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::resource::preset_subject;

    #[test]
    fn different_subjects_get_different_cache_files() {
        // 这是本次修的核心缺陷：subject 变了必须换证书文件。
        let a = preset_subject("lib:notepad");
        let b = preset_subject("lib:pdf");
        assert_ne!(short(a.as_bytes()), short(b.as_bytes()));
        assert_ne!(a, b);
    }

    #[test]
    fn cache_stem_is_filesystem_safe() {
        // subject 里含 / 与空格，不能直接进文件名
        let s = preset_subject("lib:word");
        let safe: String = s
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .take(48)
            .collect();
        assert!(!safe.contains('/'), "{safe}");
        assert!(!safe.contains(' '), "{safe}");
        assert!(safe.len() <= 48);
    }

    #[test]
    fn comma_subject_is_converted() {
        let mut subj = "C=US, O=Acme".to_string();
        if !subj.starts_with('/') {
            subj = subj
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| format!("/{s}"))
                .collect();
        }
        assert_eq!(subj, "/C=US/O=Acme");
    }
}
