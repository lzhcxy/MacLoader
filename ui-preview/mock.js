/* ==========================================================================
   mock.js —— 仅用于「纯浏览器预览」
   在真实 Tauri 构建中不加载本文件（window.__TAURI__ 由 runtime 注入）。
   ========================================================================== */
(function () {
  if (window.__TAURI__) return; // 真实环境直接用 runtime

  const fake = {
    x64: "/usr/local/bin/x86_64-w64-mingw32-g++",
    x86: "/usr/local/bin/i686-w64-mingw32-g++",
    windres: "/usr/local/bin/x86_64-w64-mingw32-windres",
    openssl: "/opt/homebrew/opt/openssl@3/bin/openssl",
    osslsigncode: "/opt/homebrew/bin/osslsigncode",
    brew: "/opt/homebrew/bin/brew",
  };

  // 简易事件总线（模拟 Rust 侧 app.emit）
  const listeners = {};
  const emit = (name, payload) => {
    (listeners[name] || []).forEach((cb) => cb({ payload }));
  };
  window.__mockEmit = emit;

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  window.__TAURI__ = {
    event: {
      listen: async (name, cb) => {
        (listeners[name] = listeners[name] || []).push(cb);
        return () => {};
      },
    },
    core: {
      invoke: async (cmd, args) => {
        const a = args || {};
        switch (cmd) {
          case "check_env":
            return fake;
          case "app_version":
            return "1.4.1";
          case "has_brew":
            return true;
          case "host_info":
            return {
              os: "macOS",
              can_install: true,
              pkg_manager: "brew",
              install_hint: "brew install mingw-w64 osslsigncode",
            };

          case "install_deps": {
            const pkgs = a.pkgs || [];
            const total = pkgs.length;
            for (let i = 0; i < pkgs.length; i++) {
              const pkg = pkgs[i];
              const step = i + 1;
              emit("dep-install", { phase: "start", pkg, line: "", step, total });
              const lines = [
                `==> Downloading https://ghcr.io/v2/homebrew/core/${pkg}/manifests/…`,
                "==> Downloading https://ghcr.io/v2/homebrew/core/…/blobs/sha256:…",
                "############################################################ 100.0%",
                `==> Pouring ${pkg}--14.0.0.arm64_sequoia.bottle.tar.gz`,
                `🍺  /opt/homebrew/Cellar/${pkg}: 8584 files, 1.4GB`,
              ];
              for (const l of lines) {
                await sleep(260);
                emit("dep-install", { phase: "log", pkg, line: l, step, total });
              }
              emit("dep-install", { phase: "pkg_done", pkg, line: "", step, total });
            }
            emit("dep-install", { phase: "done", pkg: "", line: "", step: total, total });
            return null;
          }
          case "config_load":
            return {
              config: {
                schema_version: 1,
                general: { log_level: "info", trace: true, trace_dir: "" },
                build: { default_arch: "x64", default_encoding: "chunk", default_protect: "rx", out_dir: "" },
                tools: { compiler_x64: "", compiler_x86: "", windres: "", osslsigncode: "", openssl: "", min_osslsigncode: "2.0.0" },
                envcheck: { enabled: true, strict: false, rules_path: "", lab: { expect_no_hypervisor: true, min_ram_mb: 8192, min_cpu: 4, min_disk_gb: 5, require_tools: ["compiler_x64", "windres"] }, files: [] },
                extra: {},
              },
              notes: [{ level: "info", msg: "配置已从 schema v0 迁移到 v1" }],
              path: "/Users/sys0ne/.macloader/config.toml",
            };
          case "config_save":
            return a.cfg ? "/Users/sys0ne/.macloader/config.toml" : "";
          case "config_reset":
            return "/Users/sys0ne/.macloader/backups/config-1760400000.toml";
          case "modules_list":
            return [
              { id: "build.exe", name: "PE 构建", kind: "build", cli: "--payload", capabilities: ["encode", "resource", "sign"], added_in: "1.4.1" },
              { id: "envcheck.host", name: "宿主环境检测", kind: "diagnose", cli: "--env-check", capabilities: ["vm", "sandbox", "files", "lab"], added_in: "1.5.0" },
            ];
          case "list_icons":
            return ["word", "excel", "ppt", "pdf", "pdf-2", "pdf-3", "notepad"];
          case "list_dir":
            return [
              { name: "loader.exe", size: 412672, mtime: 1760400000, path: "/tmp/loader.exe" },
              { name: "invoice.pdf.exe", size: 421888, mtime: 1760410000, path: "/tmp/invoice.pdf.exe" },
            ];
          case "pick_file":
            if (a.kind === "dir") return "/tmp";
            if (a.kind === "wsfile") return "/tmp/orig.php";
            return "/tmp/payload.bin";
          case "generate":
            return {
              ok: true,
              log:
                "[1] payload: /tmp/payload.bin -> 1024 bytes\n" +
                "    sha256 = a1b2c3d4e5f60718\n" +
                "[2] 加载方式 = 本地 (内嵌) · 编码形态 = chunk\n" +
                "    key = 0x00 (无全局密钥) · 代码随机化 = 开 · 执行方式 = direct\n" +
                "[3] compiler: /opt/homebrew/bin/x86_64-w64-mingw32-g++\n" +
                "[4c] 资源: 图标 + 版本信息 + 清单\n" +
                "[4] 内嵌源码已生成 (形态: 分块变密钥 · 代码已随机化)\n" +
                "[5c] strip 完成 (214016 bytes)\n" +
                "[7] PE 时间戳 -> 2025-02-03 01:19:37 UTC (改写 1 处)\n" +
                "[8] 证书主题: /C=US/O=Microsoft Corporation/CN=Notepad\n" +
                "[8] 已签名 · 时间戳: http://tsa.wotrus.com\n" +
                "[9] 文件 mtime/atime 已同步\n" +
                "[10] OK -> /tmp/loader.exe (220688 bytes)\n" +
                "     sha256 = c1cbcb977c21bed3",
              output: "/tmp/loader.exe",
              size: 220688,
              key: 0,
              uuid_count: 0,
              time_ts: 1738545577,
              payload_file: "",
              sha256: "c1cbcb977c21bed3a1f0e4d9b8c7a6f5e4d3c2b1a0f9e8d7c6b5a4938271605",
              payload_sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00",
            };
          case "experiments_list":
            return [
              { ts: 1760400000, kind: "build", label: "loader.exe", sha256: "ab".repeat(32), size: 245248, score: 70, verify_ok: null, note: "" },
              { ts: 1760400100, kind: "verify", label: "loader.exe", sha256: "ab".repeat(32), size: 245248, score: null, verify_ok: true, note: "" },
            ];
          case "experiments_stats":
            return [
              { group: a.facet || "encoding", value: "chunk", total: 12, verified: 4, passed: 3, avg_score: 70, pass_rate: 0.75 },
            ];
          case "experiments_clear":
            return null;
          case "profile_save":
            return "/Users/demo/.macloader/profiles/" + a.name + ".json";
          case "profile_list":
            return [
              {
                name: "过 360 的那组",
                saved_at: 1760400000,
                opts: { encoding: "chunk", mode: "direct", icon: "lib:notepad" },
              },
              {
                name: "b32 变体",
                saved_at: 1760300000,
                opts: { encoding: "b32", mode: "direct", icon: "lib:pdf" },
              },
            ];
          case "profile_load":
            return {
              payload: "/tmp/payload.bin",
              out_dir: "/tmp",
              out_name: "loader.exe",
              arch: "x64",
              encoding: "chunk",
              mode: "direct",
              protect: "rx",
              obfuscate: true,
              res_full: true,
              sign: true,
              icon: "lib:notepad",
              load_mode: "embed",
              time_mode: "random",
              console: false,
              anti_strict: false,
            };
          case "profile_delete":
            return null;
          case "last_opts":
            return null;
          case "option_values":
            return {
              encoding: ["auto", "uuid", "b64", "b32", "chunk", "chunk_r", "raw"],
              mode: ["direct", "fiber", "callback"],
              protect: ["rx", "rwx", "auto"],
              time: ["none", "custom", "random"],
              load: ["embed", "remote"],
              harden: ["unhook", "etw", "indirect", "stomp", "diskssn"],
            };
          case "reveal":
            return null;
          default:
            return null;
        }
      },
    },
  };
})();
