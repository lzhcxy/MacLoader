//! Authenticode 自签名。
//!
//! 关键点：证书必须按 subject 缓存。
//! 旧实现固定用 `codesign.pfx`，于是「换图标 → 版本信息变 Adobe → 签名者仍是
//! Microsoft」这种矛盾会一直保留。现在把 subject 摘要进文件名。

use std::fs;
use std::path::{Path, PathBuf};

use std::process::Command;

use crate::builder::hash::short;
use crate::builder::secure_fs;
use crate::builder::tools::{osslsigncode, openssl};

/// 证书缓存位置。macOS/Linux 为 `$HOME/.macloader`，
/// Windows 为 `%APPDATA%\\MacLoader`（见 [`platform::config_root`]）。
pub fn cert_dir() -> PathBuf {
    crate::builder::platform::config_root()
}

/// 确保存在与 subject 对应的自签代码签名证书 + PFX，返回（pfx 路径，密码）
pub fn ensure_cert(subject: &str) -> Result<(PathBuf, String), String> {
    let dir = cert_dir();
    // 证书目录里放着未加密私钥与口令，必须 0700（安全审查 S-1）
    secure_fs::ensure_dir_private(&dir).map_err(|e| e.to_string())?;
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
    // PFX 密码按 subject 摘要派生并落盘到同名 .pass 文件（权限 0600）。
    // 不再使用硬编码密码 —— 旧实现里攻击者拿到 .pfx 就能用已知密码解出私钥。
    // 密码本身由 rng::rand_byte 生成 32 字节后 hex 编码，避免可预测。
    let pass_file = dir.join(format!("{stem}.pass"));
    let pass: String = if pass_file.exists() {
        secure_fs::restrict(&pass_file);
        fs::read_to_string(&pass_file).unwrap_or_default().trim().to_string()
    } else {
        let bytes: Vec<u8> = (0..32).map(|_| crate::builder::rng::rand_byte()).collect();
        let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
        // 原子 + 0600；写入失败不应阻止签名（口令仍在内存里可用）
        let _ = secure_fs::write_private(&pass_file, hex.as_bytes());
        hex
    };

    if pfx.exists() && key.exists() && !pass.is_empty() {
        // 缓存命中也要修正历史遗留的宽权限文件
        secure_fs::restrict(&key);
        secure_fs::restrict(&crt);
        secure_fs::restrict(&pfx);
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
        // 口令不进 argv（安全审查 S-2）：openssl 支持 `env:VAR` 形式的口令来源，
        // 进程列表/崩溃报告里只看到变量名。
        .env("MACLOADER_PFX_PASS", &pass)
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
            "env:MACLOADER_PFX_PASS",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !o.status.success() {
        return Err(format!("PFX 打包失败: {}", String::from_utf8_lossy(&o.stderr)));
    }
    // 私钥/证书/pfx 都是敏感物：私钥是未加密 PEM，pfx 的口令保护只有
    // 0600 文件权限这一层。三个文件统一收紧（安全审查 S-1）。
    secure_fs::restrict(&key);
    secure_fs::restrict(&crt);
    secure_fs::restrict(&pfx);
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
    // 自签证书的三件套（.pfx/.crt/.key）同目录同 stem。存在 .crt + .key 时
    // 改用 `-certs/-key` 签名：这样**口令根本不进 argv**（安全审查 S-2）。
    // 外部用户自带的 .pfx 没有同名 .key，只能退回 `-pkcs12 -pass <口令>`。
    let key_file = pfx.with_extension("key");
    let crt_file = pfx.with_extension("crt");
    let cert_and_key = key_file.is_file() && crt_file.is_file();
    let tsa_list: Vec<&str> = tsa
        .split('|')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    let attempt = |ts: Option<&str>| -> Result<(), String> {
        let signed = path.with_extension("signed.exe");
        let _ = fs::remove_file(&signed);
        let mut c = Command::new(&osslsc);
        c.arg("sign");
        if cert_and_key {
            c.arg("-certs").arg(&crt_file).arg("-key").arg(&key_file);
        } else {
            c.args(["-pkcs12"])
                .arg(pfx)
                .args(["-pass", pass]);
        }
        c.args(["-n", name, "-h", alg]);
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

/// 签名校验结果：把三个维度分开，避免把「没签名」「摘要不符」「链不可信」
/// 混成一个 bool。
///
/// - `signed`   ：产物确实带签名段（osslsigncode 找到了 PKCS#7 签名）
/// - `integrity`：内容摘要一致（签名后没被改过）
/// - `trusted`  ：签名有效且证书链**不是**自签/链错误
///
/// 自签产物应当 `signed=true, integrity=true, trusted=false`。
#[derive(Clone, Debug)]
pub struct SigCheck {
    pub signed: bool,
    pub integrity: bool,
    pub trusted: bool,
    /// 命中关键字的诊断行（最多 8 行），供日志/后续 UI 使用
    pub detail: String,
}

pub fn verify_signature(path: &Path) -> Result<SigCheck, String> {
    let osslsc = osslsigncode().ok_or_else(|| "未找到 osslsigncode".to_string())?;
    let o = Command::new(osslsc)
        .args(["verify", "-in"])
        .arg(path)
        .output()
        .map_err(|e| e.to_string())?;
    let completed = o.status.success();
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
    Ok(classify(&text, completed, current, calculated))
}

/// 纯函数：从 osslsigncode 的输出文本判定三个维度。
///
/// 拆出来是为了能脱离外部工具写回归测试 —— 旧实现的判定逻辑
/// （把 `Signing certificate chain verified` 当成自签）正是因为
/// 「无法单测」而长期没人发现。
fn classify(
    text: &str,
    completed: bool,
    current: Option<String>,
    calculated: Option<String>,
) -> SigCheck {
    // 签名是否存在：看输出里有没有签名段（osslsigncode 对自签产物会同时打印
    // `Signature verification: failed` 与 `Number of verified signatures: 1`
    // —— 「链验证失败」不等于「没有签名」，所以不能用裸 "Failed" 判定）。
    let has_signature = text.contains("Signature Index")
        || text.contains("Number of verified signatures")
        || text.contains("Signature verification")
        || current.is_some();
    let no_signature = text.contains("No signature found")
        || text.contains("Failed to open")
        || text.contains("no signature");
    let signed = has_signature && !no_signature;

    let integrity = match (&current, &calculated) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b) && !a.is_empty(),
        // 老版本 osslsigncode 不打印摘要行：不把「无法比对」当成通过，
        // 但也不因为缺行就否定一个已存在的签名。
        _ => false,
    };

    // 旧实现把 `Signing certificate chain verified`（**成功**文案）归进
    // self_signed，导致真链验证反被判不可信；这里只认真正的自签/链错误。
    let self_signed = text.contains("self-signed certificate")
        || text.contains("PKCS7_verify error")
        || text.contains("unable to get local issuer certificate");
    let chain_failed = text.contains("Signature verification: failed");
    let trusted = signed && integrity && !self_signed && !chain_failed && completed;

    let mut detail = text
        .lines()
        .filter(|l| {
            l.contains("Subject:")
                || l.contains("message digest")
                || l.contains("self-signed")
                || l.contains("Signature verification")
                || l.contains("Timestamp")
                || l.contains("Number of verified signatures")
        })
        .take(8)
        .collect::<Vec<_>>()
        .join(" | ");
    if detail.is_empty() {
        detail = text.lines().take(4).collect::<Vec<_>>().join(" | ");
    }
    SigCheck {
        signed,
        integrity,
        trusted,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::resource::preset_subject;

    /* ---------- 签名校验判定（纯函数回归） ---------- */

    fn digests(a: &str, b: &str) -> (Option<String>, Option<String>) {
        (Some(a.to_string()), Some(b.to_string()))
    }

    const SIGNED_HEADER: &str =
        "Signature verification: ok\nNumber of verified signatures: 1\n";

    #[test]
    fn self_signed_artifact_is_signed_and_integrity_ok_but_untrusted() {
        // 自签产物的真实形态：签名有效、摘要一致，但链不可信。
        let text = format!(
            "{SIGNED_HEADER}Subject: /C=US/O=Document Viewer/CN=Document Viewer\n\
             Signing certificate is self-signed certificate\n\
             Current message digest: 1A2B\nCalculated message digest: 1A2B\n"
        );
        let (c, k) = digests("1A2B", "1A2B");
        let r = classify(&text, true, c, k);
        assert!(r.signed, "{}", r.detail);
        assert!(r.integrity);
        assert!(!r.trusted, "自签不能算 trusted");
    }

    #[test]
    fn verified_chain_is_trusted() {
        // 旧实现把 `Signing certificate chain verified`（成功文案）归进
        // self_signed，导致真链验证被反判为不可信。这条用例钉住该回归。
        let text = format!(
            "{SIGNED_HEADER}Signing certificate chain verified\n\
             Current message digest: AABB\nCalculated message digest: AABB\n"
        );
        let (c, k) = digests("AABB", "AABB");
        let r = classify(&text, true, c, k);
        assert!(r.signed && r.integrity, "{:?}", r);
        assert!(r.trusted, "链验证通过应算 trusted: {}", r.detail);
    }

    #[test]
    fn unsigned_artifact_is_not_signed() {
        let text = "Failed to open PKCS7 file\nNo signature found\n";
        let r = classify(text, false, None, None);
        assert!(!r.signed);
        assert!(!r.integrity);
        assert!(!r.trusted);
    }

    #[test]
    fn self_signed_with_failed_chain_still_counts_as_signed() {
        // osslsigncode 对自签产物的真实输出：既打印 `Signature verification: failed`
        // 和末尾 `Failed`，又打印 `Number of verified signatures: 1` 且摘要一致。
        // 必须判成「有签名、摘要 OK、链不可信」——旧逻辑用裸 "Failed" 会把
        // 这种情况判成 signed=false（本轮实测踩到）。
        let text = "\
PKCS7 routines:PKCS7_verify:certificate verify error:Verify error: self-signed certificate
Signature Index: 0  (Primary Signature)
Current message digest    : 04F9723F40 
Calculated message digest : 04F9723F40 
PKCS7_verify error
Failed signing certificate chain retrieved from the signature:
Signature verification: failed
Number of verified signatures: 1
Failed
";
        let (c, k) = digests("04F9723F40", "04F9723F40");
        let r = classify(text, true, c, k);
        assert!(r.signed, "自签也应算「有签名」: {}", r.detail);
        assert!(r.integrity, "摘要一致应算 integrity");
        assert!(!r.trusted, "自签链不能算 trusted");
    }

    #[test]
    fn digest_mismatch_breaks_integrity_and_trust() {
        let text = format!("{SIGNED_HEADER}Current message digest: AAAA\nCalculated message digest: BBBB\n");
        let (c, k) = digests("AAAA", "BBBB");
        let r = classify(&text, true, c, k);
        assert!(r.signed);
        assert!(!r.integrity, "摘要不一致不能判 integrity");
        assert!(!r.trusted);
    }

    #[test]
    fn missing_digest_lines_is_not_treated_as_pass() {
        // 老版本不打印摘要：签名存在，但「无法比对」不等于通过。
        let r = classify(SIGNED_HEADER, true, None, None);
        assert!(r.signed);
        assert!(!r.integrity);
        assert!(!r.trusted);
    }

    #[test]
    fn non_self_signed_but_failed_process_is_not_trusted() {
        let text = format!(
            "{SIGNED_HEADER}Current message digest: CC\nCalculated message digest: CC\n"
        );
        let (c, k) = digests("CC", "CC");
        let r = classify(&text, false, c, k);
        assert!(r.signed && r.integrity);
        assert!(!r.trusted, "验证进程失败时不能报 trusted");
    }

    /* ---------- 证书缓存命名 ---------- */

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
