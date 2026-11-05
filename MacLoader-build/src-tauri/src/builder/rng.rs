//! 有状态 PRNG（xorshift64*）。
//!
//! 为什么不直接用 rand crate：这里需要「可复现」。
//! `MACLOADER_SEED=<n>` 固定随机序列，让同一配置两次构建产出逐字节相同。
//! 不固定时每次都随机化块数/块长/密钥/垃圾代码 —— 于是「同一配置」的两次
//! 产物哈希不同，无法判断某个变体被杀到底是因为配置项，还是纯粹运气。
//! 做对照实验前必须先固定种子。
//!
//! v1.4 起状态改为 **thread-local**：变体矩阵可以并行编译，每个 worker
//! 线程有独立的随机流；`fork_for(label)` 用标签派生确定性种子，保证
//! 「同种子 + 同变体」在串行/并行下产出完全一致。

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// 兜底常量：种子解析失败 / 时钟不可用时用它。
const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

thread_local! {
    static STATE: Cell<u64> = const { Cell::new(0) };
}

/// 全局调用计数，只用于「同一毫秒内多次 generate」时给临时目录去重。
static CALL_SEQ: AtomicU64 = AtomicU64::new(0);

/// 当前是否处于「固定种子」模式。
pub fn seeded() -> bool {
    std::env::var("MACLOADER_SEED").is_ok()
}

/// 当前种子（未固定时返回 None）。
pub fn configured_seed() -> Option<u64> {
    std::env::var("MACLOADER_SEED")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
}

fn init_value() -> u64 {
    let n = match std::env::var("MACLOADER_SEED") {
        Ok(v) => v.parse::<u64>().unwrap_or(GOLDEN),
        Err(_) => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(GOLDEN),
    };
    if seeded() {
        // 固定种子时去掉 pid 熵，保证真正可复现
        n ^ GOLDEN
    } else {
        n ^ (std::process::id() as u64).wrapping_mul(0x2545_F491_4F6C_DD1D) ^ GOLDEN
    }
}

/// 显式重置当前线程的随机流。
pub fn reset(seed: u64) {
    STATE.with(|s| s.set(if seed == 0 { GOLDEN } else { seed }));
}

/// 用标签派生一个确定性种子。
///
/// - 固定了 `MACLOADER_SEED`：`base ^ fnv1a(label)`，跨进程/跨并行稳定；
/// - 未固定：时间 + pid + 标签哈希，保证不同变体不会拿到同一串随机数。
pub fn seed_for(label: &str) -> u64 {
    let h = fnv1a(label.as_bytes());
    match configured_seed() {
        Some(base) => derive_seed(base, label),
        None => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(GOLDEN);
            (now ^ (std::process::id() as u64).wrapping_mul(0x9E37_79B9) ^ h) | 1
        }
    }
}

/// 在当前线程的随机流上按标签重新播种。矩阵/批处理每次构建前调用。
pub fn fork_for(label: &str) -> u64 {
    let s = seed_for(label);
    reset(s);
    s
}

/// 纯函数形式的种子派生：同 base + 同 label 恒定。
pub fn derive_seed(base: u64, label: &str) -> u64 {
    (base
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ fnv1a(label.as_bytes()))
        | 1
}

/// 单调递增的构建序号（临时目录命名用）。
pub fn next_call_seq() -> u64 {
    CALL_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub fn rand_u64() -> u64 {
    STATE.with(|cell| {
        let mut s = cell.get();
        if s == 0 {
            s = init_value();
            if s == 0 {
                s = GOLDEN;
            }
        }
        let mut x = s;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        cell.set(x);
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    })
}

/// 1..=254，刻意避开 0：XOR 密钥为 0 等于没加密。
pub fn rand_byte() -> u8 {
    ((rand_u64() % 254) + 1) as u8
}

/// [0, n)
pub fn rand_below(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    (rand_u64() % n as u64) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_returns_zero_key() {
        for _ in 0..4096 {
            let b = rand_byte();
            assert!(b >= 1 && b <= 254, "{b}");
        }
    }

    #[test]
    fn consecutive_values_differ() {
        reset(0x1234_5678_9abc_def1);
        let mut same = 0;
        let mut prev = rand_u64();
        for _ in 0..10_000 {
            let v = rand_u64();
            if v == prev {
                same += 1;
            }
            prev = v;
        }
        assert_eq!(same, 0, "xorshift64* 不应出现连续重复值");
    }

    #[test]
    fn rand_below_stays_in_range() {
        for n in [1usize, 2, 3, 17, 256] {
            for _ in 0..512 {
                assert!(rand_below(n) < n);
            }
        }
        assert_eq!(rand_below(0), 0);
    }

    #[test]
    fn derived_seed_is_deterministic_and_label_sensitive() {
        // 固定 base 时必须可复现；不同标签必须分流。
        assert_eq!(derive_seed(42, "enc_uuid"), derive_seed(42, "enc_uuid"));
        assert_ne!(derive_seed(42, "enc_uuid"), derive_seed(42, "enc_b64"));
        assert_ne!(derive_seed(42, "enc_uuid"), derive_seed(43, "enc_uuid"));
        assert_eq!(derive_seed(42, "x") & 1, 1, "种子不能为 0");
    }

    #[test]
    fn reset_replays_same_stream() {
        reset(42);
        let a: Vec<u64> = (0..8).map(|_| rand_u64()).collect();
        reset(42);
        let b: Vec<u64> = (0..8).map(|_| rand_u64()).collect();
        assert_eq!(a, b);
    }
}
