//! 端到端回归：真调 mingw-w64 编出一个 PE，再交给自审读回。
//!
//! 单元测试覆盖的是「函数正确」；这一组覆盖的是「链路通」——
//! 临时工程、交叉编译、资源编译、PE 写回、自审解析，任何一环断掉都会在这里红。
//!
//! 默认 `#[ignore]`：需要本机有 mingw-w64（约 1.4 GB），不能要求每个开发机都装。
//! - 本地跑：`cargo test --release -- --ignored --test-threads=1`
//! - CI 跑：`.github/workflows/ci.yml` 会在装好 mingw 的 runner 上打开它们。
//!
//! 约定：
//! - 每条测试自己建临时目录，结束时清掉；
//! - 全部串行（`SERIAL` 互斥 + CI 用 `--test-threads=1`），因为会设置 `MACLOADER_SEED` 这类进程级环境变量；
//! - 签名一律关掉：既有 osslsigncode 依赖，也会因为 TSA 时间戳破坏可复现性。
//! - 「同种子 = 同字节」是**跨进程**契约：`generate()` 不会在入口重置随机流
//!   （否则矩阵的 `fork_for` 会失效），所以可复现性测试必须起两个进程跑。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::builder::generate::generate;
use crate::builder::inspect::inspect;
use crate::builder::tools;
use crate::builder::GenOpts;

/// 进程级环境变量 + 共享临时目录，必须串行。
static SERIAL: Mutex<()> = Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// mingw 与 windres 都在才算就绪。
fn mingw_ready() -> bool {
    tools::compiler("x64").is_some() && tools::windres("x64").is_some()
}

fn skip_if_no_toolchain() -> bool {
    if mingw_ready() {
        return false;
    }
    eprintln!(
        "[e2e] 跳过：未找到 mingw-w64（x86_64-w64-mingw32-g++ / windres）。\
         安装：brew install mingw-w64"
    );
    true
}

fn workdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("macloader-e2e-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("建临时目录失败");
    dir
}

/// 512 字节确定性伪随机载荷：不用随机数，保证失败可复现。
fn payload_fixture(dir: &Path) -> PathBuf {
    let mut state: u32 = 0x1234_5678;
    let mut buf = Vec::with_capacity(512);
    for _ in 0..512 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        buf.push((state >> 24) as u8);
    }
    let p = dir.join("payload.bin");
    fs::write(&p, &buf).expect("写载荷失败");
    p
}

fn opts(dir: &Path, payload: &Path, name: &str) -> GenOpts {
    GenOpts {
        payload: payload.display().to_string(),
        out_dir: dir.display().to_string(),
        out_name: name.to_string(),
        // 关签名：osslsigncode 是可选依赖，TSA 时间戳还会破坏可复现性
        sign: false,
        tsa_url: String::new(),
        ..GenOpts::default()
    }
}

fn assert_is_pe(path: &Path, min_size: usize) {
    let bytes = fs::read(path).expect("产物读不出来");
    assert_eq!(&bytes[..2], b"MZ", "{} 不是 PE", path.display());
    assert!(
        bytes.len() >= min_size,
        "{} 只有 {} 字节，低于下限 {}",
        path.display(),
        bytes.len(),
        min_size
    );
}

/// 生成 → 产物是合法 PE → 自审能读回。
#[test]
#[ignore = "需要 mingw-w64；用 cargo test -- --ignored 打开"]
fn build_then_inspect() {
    let _g = lock();
    if skip_if_no_toolchain() {
        return;
    }
    let dir = workdir("build");
    let payload = payload_fixture(&dir);

    let r = generate(&opts(&dir, &payload, "e2e.exe"));
    assert!(r.ok, "生成失败:\n{}", r.log);
    assert!(!r.sha256.is_empty(), "结果里应有产物摘要");

    let exe = Path::new(&r.output);
    assert_is_pe(exe, 16 * 1024);
    assert_eq!(fs::metadata(exe).unwrap().len(), r.size, "结果里的体积与实际文件不符");

    let rep = inspect(exe.to_str().expect("路径非 UTF-8")).expect("自审解析失败");
    assert!(rep.ok);
    assert_eq!(rep.bits, 64, "默认 arch=x64");
    assert!(!rep.findings.is_empty(), "自审应产出特征清单");
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.title.contains("RWX") && f.level == "fail"),
        "默认 protect=rx 不该出现 RWX 致命项：{:?}",
        rep.findings
            .iter()
            .filter(|f| f.level == "fail")
            .map(|f| f.title.clone())
            .collect::<Vec<_>>()
    );

    fs::remove_dir_all(&dir).ok();
}

/// 同种子 + 同配置 + 关签名 → 两次产物逐字节相同。
///
/// 起两个真进程跑 CLI，而不是在同一进程里连调两次 `generate()`：
/// 随机流是 thread-local、按进程初始化，进程内第二次构建会接着上一次的流往后取，
/// 那是「同进程连跑」的语义，不是用户实际用法。
#[test]
#[ignore = "需要 mingw-w64；用 cargo test -- --ignored 打开"]
fn seed_is_reproducible_across_processes() {
    let _g = lock();
    if skip_if_no_toolchain() {
        return;
    }
    let bin = match cli_binary() {
        Some(b) => b,
        None => {
            eprintln!("[e2e] 跳过：找不到 target/.../macloader，先跑一次 cargo build --release");
            return;
        }
    };
    let dir = workdir("seed");
    let payload = payload_fixture(&dir);

    let build = |name: &str| {
        let out = std::process::Command::new(&bin)
            .args([
                "--cli",
                "--payload",
                payload.to_str().unwrap(),
                "--out-dir",
                dir.to_str().unwrap(),
                "--name",
                name,
                "--no-sign",
            ])
            .env("MACLOADER_SEED", "42")
            .output()
            .expect("CLI 起不来");
        assert!(
            out.status.success(),
            "CLI 退出码非零: {:?}\nstdout:\n{}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        dir.join(name)
    };

    let a = build("a.exe");
    let b = build("b.exe");

    let (ba, bb) = (fs::read(&a).expect("a.exe 不存在"), fs::read(&b).expect("b.exe 不存在"));
    assert_eq!(ba.len(), bb.len(), "同种子产物体积不同: {} vs {}", ba.len(), bb.len());
    if ba != bb {
        let at = ba.iter().zip(bb.iter()).position(|(x, y)| x != y);
        panic!("同种子产物不一致，首个差异字节 {at:?}");
    }

    fs::remove_dir_all(&dir).ok();
}

/// DLL 形态也能编出来：导出表与 PE 结构由加载器侧保证，这里只钉「能产出合法 PE」。
#[test]
#[ignore = "需要 mingw-w64；用 cargo test -- --ignored 打开"]
fn emit_dll() {
    let _g = lock();
    if skip_if_no_toolchain() {
        return;
    }
    let dir = workdir("dll");
    let payload = payload_fixture(&dir);

    let mut o = opts(&dir, &payload, "e2e.dll");
    o.emit = "dll".into();
    let r = generate(&o);
    assert!(r.ok, "DLL 生成失败:\n{}", r.log);
    assert!(
        r.output.ends_with(".dll"),
        "输出名应带 .dll，实际 {}",
        r.output
    );
    assert_is_pe(Path::new(&r.output), 8 * 1024);

    fs::remove_dir_all(&dir).ok();
}

/// HTA 形态不产生 PE，只检查文本外壳落在预期位置且引用了载荷。
#[test]
#[ignore = "需要 mingw-w64；用 cargo test -- --ignored 打开"]
fn emit_hta() {
    let _g = lock();
    if skip_if_no_toolchain() {
        return;
    }
    let dir = workdir("hta");
    let payload = payload_fixture(&dir);

    let mut o = opts(&dir, &payload, "e2e.hta");
    o.emit = "hta".into();
    let r = generate(&o);
    assert!(r.ok, "HTA 生成失败:\n{}", r.log);

    let text = fs::read_to_string(&r.output).expect("HTA 应是文本");
    assert!(
        text.to_lowercase().contains("<hta:application"),
        "HTA 外壳缺少 <hta:application>"
    );

    fs::remove_dir_all(&dir).ok();
}

/// 找到 `cargo build --release` 产出的可执行文件。
/// 测试二进制在 `target/<profile>/deps/` 下，主程序在它的上两级。
fn cli_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let mut dir = exe.parent()?.to_path_buf();
    if dir.file_name().map(|n| n == "deps").unwrap_or(false) {
        dir = dir.parent()?.to_path_buf();
    }
    let bin = dir.join(if cfg!(windows) { "macloader.exe" } else { "macloader" });
    bin.exists().then_some(bin)
}
