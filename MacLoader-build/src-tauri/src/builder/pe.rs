//! PE 文件处理：时间戳伪造、文件时间、静态自审。
//!
//! 只做「文件层面」的操作：读字节、改字节、算熵。不加载目标、不执行。

use std::fs;
use std::path::Path;

/* ============================ 时间换算 ============================ */

/// 公历 -> 距 1970-01-01 的天数（Howard Hinnant 算法）
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// 解析 "YYYY-MM-DDTHH:MM" / "YYYY-MM-DD HH:MM" / "YYYY-MM-DD" -> unix 秒
pub fn parse_datetime(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (date, time) = s
        .split_once('T')
        .or_else(|| s.split_once(' '))
        .unwrap_or((s, "00:00"));
    let mut dp = date.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let mo: i64 = dp.next()?.parse().ok()?;
    let d: i64 = dp.next()?.parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let mut tp = time.split(':');
    let hh: i64 = tp.next().unwrap_or("0").trim().parse().ok()?;
    let mi: i64 = tp.next().unwrap_or("0").trim().parse().ok()?;
    Some(days_from_civil(y, mo, d) * 86400 + hh * 3600 + mi * 60)
}

/// unix 秒 -> "YYYY-MM-DD HH:MM:SS UTC"
pub fn fmt_ts(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/* ============================ PE 时间戳 / 文件时间 ============================ */

pub fn patch_timestamp(path: &Path, ts: u32) -> Result<usize, String> {
    let mut d = fs::read(path).map_err(|e| e.to_string())?;
    if d.len() < 0x40 {
        return Err("文件过小".into());
    }
    let e = u32::from_le_bytes([d[0x3c], d[0x3d], d[0x3e], d[0x3f]]) as usize;
    if e + 0x18 + 0x80 > d.len() {
        return Err("PE 头越界".into());
    }
    // IMAGE_FILE_HEADER.TimeDateStamp
    d[e + 8..e + 12].copy_from_slice(&ts.to_le_bytes());
    let mut patched = 1usize;

    let magic = u16::from_le_bytes([d[e + 0x18], d[e + 0x19]]);
    let dd = e + 0x18 + if magic == 0x20b { 0x70 } else { 0x60 };
    let dbg = dd + 6 * 8; // DataDirectory[6] = DEBUG
    if dbg + 8 > d.len() {
        fs::write(path, d).map_err(|x| x.to_string())?;
        return Ok(patched);
    }
    let rva = u32::from_le_bytes([d[dbg], d[dbg + 1], d[dbg + 2], d[dbg + 3]]) as usize;
    let size = u32::from_le_bytes([d[dbg + 4], d[dbg + 5], d[dbg + 6], d[dbg + 7]]) as usize;
    if rva == 0 || size < 28 {
        fs::write(path, d).map_err(|x| x.to_string())?;
        return Ok(patched);
    }
    // RVA -> 文件偏移
    let nsec = u16::from_le_bytes([d[e + 6], d[e + 7]]) as usize;
    let opt_size = u16::from_le_bytes([d[e + 0x14], d[e + 0x15]]) as usize;
    let sh = e + 0x18 + opt_size;
    for i in 0..nsec {
        let s = sh + i * 40;
        if s + 40 > d.len() {
            break;
        }
        let vsz = u32::from_le_bytes([d[s + 8], d[s + 9], d[s + 10], d[s + 11]]) as usize;
        let va = u32::from_le_bytes([d[s + 12], d[s + 13], d[s + 14], d[s + 15]]) as usize;
        let rsz = u32::from_le_bytes([d[s + 16], d[s + 17], d[s + 18], d[s + 19]]) as usize;
        let praw = u32::from_le_bytes([d[s + 20], d[s + 21], d[s + 22], d[s + 23]]) as usize;
        let span = vsz.max(rsz);
        if rva >= va && rva < va + span {
            let foff = praw + (rva - va);
            let end = (foff + size).min(d.len());
            let mut p = foff;
            while p + 28 <= end {
                // IMAGE_DEBUG_DIRECTORY.TimeDateStamp
                d[p + 4..p + 8].copy_from_slice(&ts.to_le_bytes());
                patched += 1;
                p += 28;
            }
            break;
        }
    }
    fs::write(path, d).map_err(|x| x.to_string())?;
    Ok(patched)
}

/// 把 PE 可选头的 CheckSum 归零。
///
/// 为什么要归零：mingw 的链接器按输出文件布局算 CheckSum，而布局依赖
/// 绝对输出路径等因素，不受 `MACLOADER_SEED` 控制。结果是固定种子的两次
/// 构建仍然产出不同字节（实测同种子跑 3 次得到 3 个不同 sha256，唯一差异
/// 就在 CheckSum 字段）—— README 承诺的「同配置逐字节相同」失效，
/// 同种子横向对比也就失去了可信度。
///
/// PE 规范允许 CheckSum = 0（表示未计算）；Windows 加载器对非驱动映像
/// 不校验该字段，且 Authenticode 签名本身也不覆盖 CheckSum。
/// 因此归零既安全，又能让种子复现真正成立。
///
/// 必须在 patch_timestamp 之后、签名之前调用。
pub fn clear_checksum(path: &Path) -> Result<(), String> {
    let mut d = fs::read(path).map_err(|e| e.to_string())?;
    if d.len() < 0x40 {
        return Err("文件过小".into());
    }
    let e = u32::from_le_bytes([d[0x3c], d[0x3d], d[0x3e], d[0x3f]]) as usize;
    if e + 0x18 + 0x60 > d.len() {
        return Err("PE 头越界".into());
    }
    if &d[e..e + 4] != b"PE\0\0" {
        return Err("不是 PE 文件（缺少 PE\\0\\0 签名）".into());
    }
    let magic = u16::from_le_bytes([d[e + 0x18], d[e + 0x19]]);
    // OptionalHeader.CheckSum：PE32+ 在 +0x40，PE32 在 +0x30
    let off = e + 0x18 + if magic == 0x20b { 0x40 } else { 0x30 };
    if off + 4 > d.len() {
        return Err("CheckSum 字段越界".into());
    }
    d[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
    fs::write(path, d).map_err(|e| e.to_string())
}

/* ============================ 文件时间 ============================ */

/// 设置文件 mtime/atime
pub fn set_file_time(path: &Path, ts: i64) -> Result<(), String> {
    use std::fs::{File, FileTimes};
    use std::time::{Duration, SystemTime};
    let f = File::options().write(true).open(path).map_err(|e| e.to_string())?;
    let t = SystemTime::UNIX_EPOCH + Duration::from_secs(ts.max(0) as u64);
    f.set_times(FileTimes::new().set_modified(t).set_accessed(t))
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datetime_roundtrip() {
        let cases = [
            ("2024-11-15T08:30", "2024-11-15 08:30:00 UTC"),
            ("2024-03-01T10:30", "2024-03-01 10:30:00 UTC"),
            ("2024-01-01T00:00", "2024-01-01 00:00:00 UTC"),
            ("2024-12-31 23:59", "2024-12-31 23:59:00 UTC"),
            ("2024-06-15", "2024-06-15 00:00:00 UTC"),
        ];
        for (input, want) in cases {
            let ts = parse_datetime(input).unwrap_or_else(|| panic!("解析失败: {input}"));
            assert_eq!(fmt_ts(ts), want);
        }
    }

    #[test]
    fn rejects_bad_datetime() {
        for bad in ["", "  ", "abcd", "2024-13-01T00:00", "2024-00-01T00:00", "2024-01-32T00:00"] {
            assert!(parse_datetime(bad).is_none(), "{bad} 不应被解析");
        }
    }

    #[test]
    fn epoch_boundary() {
        assert_eq!(parse_datetime("1970-01-01T00:00").unwrap(), 0);
        assert_eq!(fmt_ts(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(parse_datetime("1970-01-02T00:00").unwrap(), 86400);
    }

}
