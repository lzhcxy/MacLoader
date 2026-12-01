/* ==========================================================================
   app.js —— 业务逻辑：C2 构建 / 配置方案 / 配置中心
   纯外壳交互（视图路由、主题、边栏）在 shell.js
   ========================================================================== */
const { invoke } = window.__TAURI__.core;

const $ = (id) => document.getElementById(id);
/* 视图被裁剪后，部分控件已不存在。统一用 on() 判空绑定：
 * 一处元素缺失只跳过那一个绑定，不会让整个脚本中断（否则 C2 也无法构建）。 */
const on = (id, ev, fn) => {
  const el = $(id);
  if (el) el.addEventListener(ev, fn);
};
const logEl = $("log");

/* 路径分隔符：产物可能是 macOS 生成的，也可能来自 Windows 版 WinLoader。
 * 旧实现全用 "/"，在 Windows 上 lastIndexOf("/") 返回 -1 →
 * 目录被写成空串、结果显示整条路径。 */
const dirOf = (p) => {
  const i = Math.max(String(p).lastIndexOf("/"), String(p).lastIndexOf("\\"));
  return i > 0 ? String(p).slice(0, i) : "";
};
const baseOf = (p) => {
  const s = String(p);
  const i = Math.max(s.lastIndexOf("/"), s.lastIndexOf("\\"));
  return i >= 0 ? s.slice(i + 1) : s;
};

/* ---------- 日志着色 ---------- */
// 注意：这里的输出会同时进文本与属性两个上下文，所以必须转义引号。
// 旧实现只处理 & < >，方案名里出现 " 就能从 data-* 属性里逃逸出来。
const esc = (s) =>
  String(s).replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );

function lineClass(line) {
  if (/\[(ERROR|FATAL)\]/.test(line)) return "lv-err";
  if (/失败|无法|警告|已跳过|不像载荷|不一致/.test(line)) return "lv-warn";
  if (/^\[(\d+|R|E\d|T6|5c|10)\]|^\[2b\]|^\[4b\]|^\[4c\]|^\[keep\]/.test(line)) return "lv-step";
  if (/已生成|已同步|已还原|已屏蔽|下载完成|OK ->|时间戳 ->|已签名|strip 完成/.test(line)) return "lv-ok";
  if (/^===/.test(line)) return "lv-dim";
  return "";
}

function setLog(text) {
  const fragment = document.createDocumentFragment();
  String(text)
    .split("\n")
    .forEach((line, index) => {
      if (index) fragment.append("\n");
      const cls = lineClass(line);
      if (cls) {
        const span = document.createElement("span");
        span.className = cls;
        span.textContent = line;
        fragment.append(span);
      } else {
        fragment.append(line);
      }
    });
  logEl.replaceChildren(fragment);
  logEl.scrollTop = logEl.scrollHeight;
}

on("clearLogBtn", "click", () => setLog("日志已清空。"));

/* 右侧日志抽屉 展开/收起 */
function setLogOpen(open) {
  const wasOpen = document.body.classList.contains("log-open");
  document.body.classList.toggle("log-open", open);
  $("drawerBtn").classList.toggle("is-open", open);
  $("drawerBtn").title = open ? "收起日志" : "编译日志";
  if (open && !wasOpen) logEl.scrollTop = logEl.scrollHeight;
}
on("drawerBtn", "click", () =>
  setLogOpen(!document.body.classList.contains("log-open")));
on("toggleLogBtn", "click", () => setLogOpen(false));

/* ---------- 环境自检 ---------- */
const ENV_DEPS = [
  ["x64", (e) => e.x64],
  ["x86", (e) => e.x86],
  ["windres", (e) => e.windres],
  ["openssl", (e) => e.openssl],
  ["osslsigncode", (e) => e.osslsigncode],
];

async function checkEnv() {
  try {
    const e = await invoke("check_env");
    $("envText").innerHTML = ENV_DEPS.map(([name, get]) => {
      const p = get(e) || "";
      const ok = p && !p.includes("未找到");
      return `<span class="dep ${ok ? "ok" : "miss"}" title="${esc(p)}">${name}</span>`;
    }).join("");
    const dot = document.querySelector(".dot");
    const ccOk = !e.x64.includes("未找到") || !e.x86.includes("未找到");
    if (!ccOk) dot.className = "dot bad";
    else if (ENV_DEPS.some(([, get]) => get(e).includes("未找到"))) dot.className = "dot warn";
    else dot.className = "dot ok";

    // 设置页里的明细
    const d = $("envDetail");
    if (d) {
      d.innerHTML = [...ENV_DEPS, ["brew", (x) => x.brew]]
        .map(([name, get]) => {
          const p = get(e) || "";
          const ok = p && !p.includes("未找到");
          return `<div class="envrow"><span class="envname">${name}</span>
            <span class="envpath mono ${ok ? "" : "miss"}">${esc(p)}</span></div>`;
        })
        .join("");
    }
  } catch (err) {
    $("envText").textContent = "环境检测失败";
  }
}

/* ---------- 文件/目录选择 ---------- */
document.querySelectorAll("[data-pick]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const kind = btn.dataset.pick;
    const target = btn.dataset.target;
    const p = await invoke("pick_file", { kind });
    if (!p) return;
    if (kind === "dir") {
      $(target).value = p;
      if (target === "listDir") refreshList();
    } else {
      $(target).value = p;
      if (target === "iconPath") setIcon(p, false);
      if (target === "decoyPath") setIcon("lib:pdf", true);
      if (target === "payload" && ($("outDir").value === "" || $("outName").value === "loader.exe")) {
        const dir = dirOf(p);
        if ($("outDir").value === "" && dir) $("outDir").value = dir;
      }
    }
  });
});

function parseKey(v) {
  v = (v || "").trim();
  if (!v) return null;
  const n = v.toLowerCase().startsWith("0x") ? parseInt(v, 16) : parseInt(v, 10);
  return Number.isFinite(n) ? n & 0xff : null;
}

/* ---------- 条件显示 ---------- */
on("loadMode", "change", () => {
  const v = $("loadMode").value;
  $("urlRow").classList.toggle("hidden", v !== "remote");
  $("localRow").classList.toggle("hidden", v !== "local");
  $("netRow").classList.toggle("hidden", v !== "remote" && v !== "local");
});
on("timeMode", "change", () => {
  $("timeRow").classList.toggle("hidden", $("timeMode").value !== "custom");
});
/// 免杀增强项：**从 DOM 现场取**，不再维护第二份清单。
/// 旧实现是写死的 7 项表，而后端 HARDEN_VALUES 有 10 项 ——
/// amsi_hwbp / etw_hwbp / antiext 三项 CLI 能用、GUI 永远勾不到，
/// 且后端新增一项时这里不会报任何错。
function hardenItems() {
  return [...document.querySelectorAll(".hardengroup input[type=checkbox]")]
    .filter((el) => el.id.startsWith("h_"))
    .map((el) => [el.id, el.id.replace(/^h_/, "")]);
}

function hardenList() {
  return hardenItems()
    .filter(([id]) => $(id) && $(id).checked)
    .map(([, v]) => v);
}

/// 按后端返回的取值域补齐缺失的复选框：后端有、界面没有的项自动出现。
/// 这样「新增一项加固」只需改 Rust 侧常量，界面自动跟上。
function ensureHardenBoxes(values) {
  const group = document.querySelector(".hardengroup");
  if (!group || !Array.isArray(values)) return;
  for (const v of values) {
    if ($("h_" + v)) continue;
    const label = document.createElement("label");
    label.className = "cb";
    const box = document.createElement("input");
    box.type = "checkbox";
    box.id = "h_" + v;
    const b = document.createElement("b");
    b.textContent = v;
    label.append(box, b);
    group.insertBefore(label, group.querySelector("#stompRow") || null);
    box.addEventListener("change", () => {
      syncStompWarn();
      syncSummary();
    });
  }
}

/// stomp 与 protect=auto / rwx 互斥（后端 generate.rs 会拒绝），
/// 这里提前禁用并警告，别让用户跑完一堆编译才看到报错。
function syncStompWarn() {
  const on = $("h_stomp") && $("h_stomp").checked;
  if ($("stompRow")) $("stompRow").classList.toggle("hidden", !on);
  const clash = on && $("protect").value !== "rx";
  if ($("stompWarn")) $("stompWarn").classList.toggle("hidden", !clash);
  return clash;
}
on("h_stomp", "change", syncStompWarn);
on("protect", "change", syncStompWarn);

/// TSA 输入框已从界面移除（占位），签名时固定用这个值
const DEFAULT_TSA = "http://tsa.wotrus.com";

/* ---------- 实测预设 ---------- */
// 四组预设全部来自 CS beacon 虚机实测上线的组合（2026-11-18）：
//   std=chunk/direct/rx, b32, chunk_r, stomp（额外模块踩踏）。
// 已移除实测失败的 prot_auto / prot_rwx / callback / raw。
const PRESETS = {
  std:       { encoding: "chunk",    mode: "direct", protect: "rx", obf: true, icon: "lib:notepad", res: true, anti: false },
  b32:       { encoding: "b32",      mode: "direct", protect: "rx", obf: true, icon: "lib:notepad", res: true, anti: false },
  chunk_r:   { encoding: "chunk_r",  mode: "direct", protect: "rx", obf: true, icon: "lib:notepad", res: true, anti: false },
  stomp:     { encoding: "chunk",    mode: "direct", protect: "rx", obf: true, icon: "lib:notepad", res: true, anti: false, harden: ["stomp"] },
};

function applyPreset(k) {
  const p = PRESETS[k];
  if (!p) return;
  $("encoding").value = p.encoding;
  $("mode").value = p.mode;
  $("protect").value = p.protect;
  $("h_obf").checked = p.obf;
  $("h_res").checked = p.res;
  $("h_anti").checked = p.anti;
  // 预设自带的增强项优先；未指定则全部复位，避免沿用上一轮勾选把对照实验搞脏
  const wantHarden = Array.isArray(p.harden) ? p.harden : [];
  for (const [id, v] of hardenItems()) $(id).checked = wantHarden.includes(v);
  $("stompDll").value = "";
  pickedIcon = p.icon;
  $("iconPath").value = "";
  syncIconUI();
  syncEncWarn();
  syncModeWarn();
  syncProtWarn();
  // 程序化改 .checked 不触发 change 事件：stomp 的行显隐与互斥告警必须手动同步，
  // 否则选了 stomp 预设后 UI 仍显示「未开」，直到用户手动动一下 protect。
  syncStompWarn();
  if (typeof syncSummary === "function") syncSummary();
}

// CS beacon x64 虚机实测（2026-11-18）：raw / callback / protect=auto 上线失败。
// b64 / uuid / chunk_r / fiber 实测成功，不再标红。
const KILLED_ENC = ["raw"];
const KILLED_MODE = ["callback"];
const KILLED_PROT = ["auto", "rwx"];

function syncEncWarn() {
  const w = $("encWarn");
  if (w) w.classList.toggle("hidden", !KILLED_ENC.includes($("encoding").value));
}
function syncModeWarn() {
  const w = $("modeWarn");
  if (w) w.classList.toggle("hidden", !KILLED_MODE.includes($("mode").value));
}
function syncProtWarn() {
  const w = $("protWarn");
  if (w) w.classList.toggle("hidden", !KILLED_PROT.includes($("protect").value));
}

/* 注意：#preset 是**资源元数据预设**（adobe/office/...），它只是一个
 * GenOpts 字段，与「实测预设」（std/b32/chunk_r/stomp 分段控件）无关。
 * 旧实现把它的 change 绑到 applyPreset，于是换元数据时会静默调用一次
 * 永远 return 的空转函数。实测预设由 shell.js 直接调 applyPreset。 */
on("encoding", "change", syncEncWarn);
on("mode", "change", syncModeWarn);
on("protect", "change", syncProtWarn);

/* ---------- 底部配置摘要 ---------- */
const SUMMARY_FIELDS = [
  ["编码",   () => $("encoding").value,  (v) => KILLED_ENC.includes(v)],
  ["执行",   () => $("mode").value,      (v) => KILLED_MODE.includes(v)],
  ["保护",   () => $("protect").value.toUpperCase(), () => false],
  ["资源",   () => ($("h_res").checked ? "开" : "关"), (v) => v === "关"],
  ["签名",   () => ($("h_sign").checked ? "开" : "关"), () => false],
  ["增强",   () => {
    const h = hardenList();
    return h.length ? h.join("+") : "关";
  }, (v) => v !== "关"],
];

function syncSummary() {
  const el = $("summary");
  if (!el) return;
  el.innerHTML = SUMMARY_FIELDS.map(([label, get, bad]) => {
    const v = get();
    return `<span class="pill${bad(v) ? " warnp" : ""}">${label} <b>${esc(String(v))}</b></span>`;
  }).join("");
}

["encoding", "mode", "protect", "h_res", "h_sign"]
  .concat(hardenItems().map(([id]) => id))
  .forEach((id) => {
    const n = $(id);
    if (n) n.addEventListener("change", syncSummary);
  });
syncSummary();

/* ---------- 图标选择 ---------- */
let pickedIcon = "lib:notepad";

function syncIconUI() {
  document.querySelectorAll(".iconitem").forEach((el) => {
    el.classList.toggle("active", el.dataset.icon === pickedIcon);
  });
}

function setIcon(v, clearPath) {
  pickedIcon = v;
  if (clearPath) $("iconPath").value = "";
  syncIconUI();
}

async function buildIconGrid() {
  const grid = $("iconGrid");
  let names = [];
  try {
    names = await invoke("list_icons");
  } catch (_) {}
  for (const n of names) {
    const b = document.createElement("button");
    b.className = "iconitem";
    b.dataset.icon = "lib:" + n;
    b.title = n;
    // 文件名来自目录扫描（`list_icons`），属于外部数据：用 DOM API 而不是字符串拼接
    const img = document.createElement("img");
    img.src = "icons/" + encodeURIComponent(n) + ".png";
    img.alt = n;
    b.appendChild(img);
    b.addEventListener("click", () => setIcon("lib:" + n, true));
    grid.appendChild(b);
  }
  const noneBtn = grid.querySelector('[data-icon=""]');
  if (noneBtn) noneBtn.addEventListener("click", () => setIcon("", true));
  on("iconPath", "input", () => {
    const v = $("iconPath").value.trim();
    if (v) setIcon(v, false);
    else setIcon("", false);
  });
  syncIconUI();
}
buildIconGrid();
syncEncWarn();
syncModeWarn();
syncProtWarn();

/* ---------- 收集当前配置 ---------- */
/// 取控件值；控件被裁剪时返回空串而不是抛 TypeError。
/// 旧实现的 collectOpts 直接取 8 个控件的 `.value`，任意一张卡片被裁掉，
/// 「生成」按钮就变成一个只会抛异常的按钮。
const val = (id) => {
  const el = $(id);
  return el ? String(el.value).trim() : "";
};

function collectOpts() {
  return {
    payload: val("payload"),
    out_dir: val("outDir"),
    out_name: val("outName"),
    arch: $("arch").value,
    encoding: $("encoding").value,
    mode: $("mode").value,
    console: $("console").value === "console",
    // GUI 不再提供 XOR 密钥输入（控件已删）；要固定密钥请用 CLI --key。
    xor_key: null,
    load_mode: $("loadMode").value,
    remote_url: val("remoteUrl"),
    time_mode: $("timeMode").value,
    time_value: $("timeValue") ? $("timeValue").value : "2024-11-15T08:30",
    harden: hardenList(),
    stomp_dll: val("stompDll"),
    anti_strict: !!$("h_anti") && $("h_anti").checked,
    guard_file: val("guardFile"),
    guard_mode: $("guardMode") ? $("guardMode").value : "require",
    anti_action: $("antiAction") ? $("antiAction").value : "off",
    anti_threshold: $("antiThreshold") ? Number($("antiThreshold").value) || 60 : 60,
    local_path: val("localPath"),
    payload_hmac: !$("h_hmac") || $("h_hmac").checked,
    beacon_delay_ms: $("beaconDelay") ? Number($("beaconDelay").value) || 0 : 0,
    res_full: !!$("h_res") && $("h_res").checked,
    decoy: $("decoyPath") ? $("decoyPath").value.trim() : "",
    sign: !!$("h_sign") && $("h_sign").checked,
    tsa_url: DEFAULT_TSA,
    protect: $("protect").value,
    obfuscate: !!$("h_obf") && $("h_obf").checked,
    // 界面上没有「错误弹窗」开关（GUI 默认静默），保持与后端默认一致
    show_errors: true,
    icon: pickedIcon || "",
    cert_subject: $("certSubj") ? $("certSubj").value.trim() : "",
    emit: $("emit") ? $("emit").value : "exe",
    cipher: $("cipher") ? $("cipher").value : "xor",
    inject: $("inject") ? $("inject").value : "none",
    inject_target: val("injectTarget"),
    preset: $("preset") ? $("preset").value : "",
    manifest: $("manifest") ? $("manifest").value : "",
    sign_alg: "sha256",
    pfx: "",
    pfx_pass: "",
  };
}

/* ---------- 生成 exe ---------- */
on("genBtn", "click", async () => {
  const opts = collectOpts();
  if (!opts.payload) {
    setLog("[ERROR] 请先选择 payload 文件");
    return;
  }
  if (opts.load_mode === "remote" && !opts.remote_url) {
    setLog("[ERROR] 远程模式必须填写载荷 URL");
    return;
  }
  if (opts.load_mode === "local" && !opts.local_path) {
    setLog("[ERROR] 分离加载模式必须填写外置载荷路径");
    return;
  }
  if (opts.time_mode === "custom" && !opts.time_value) {
    setLog("[ERROR] 请填写要伪造的时间");
    return;
  }
  if (syncStompWarn()) {
    setLog(
      "[ERROR] stomp 与 protect=" +
        opts.protect +
        " 互斥：模块踩踏会改写已签名 DLL 的页面属性，请把内存保护改回「仅 RX」或关闭 stomp"
    );
    setLogOpen(true);
    return;
  }
  const btn = $("genBtn");
  btn.disabled = true;
  btn.textContent = "编译中…";
  $("result").className = "result hidden";
  setLog("正在生成…");

  try {
    const r = await invoke("generate", { opts });
    setLog(r.log);
    const res = $("result");
    if (r.ok) {
      res.className = "result ok";
      let extra = "";
      if (r.payload_file) extra += ` ｜ 待上传载荷: ${baseOf(r.payload_file)}`;
      if (r.time_ts) extra += " ｜ 时间戳已改写";
      res.textContent = `✔ 生成成功: ${baseOf(r.output)}  (${r.size} bytes, key=0x${r.key
        .toString(16)
        .padStart(2, "0")}${r.uuid_count ? ", UUID×" + r.uuid_count : ""})${extra}`;
      const outDir = dirOf(r.output);
      if (outDir) {
        $("listDir").value = outDir;
        refreshList();
      }
    } else {
      res.className = "result bad";
      res.textContent = "✘ 生成失败，详见日志";
    }
    res.classList.remove("hidden");
    setLogOpen(true);
  } catch (err) {
    setLog("[ERROR] " + err);
  } finally {
    btn.disabled = false;
    btn.textContent = "生成 exe";
  }
});

/* ==========================================================================
   配置方案
   ========================================================================== */
async function refreshProfiles() {
  let list = [];
  try {
    list = await invoke("profile_list");
  } catch (_) {}
  const box = $("profList");
  if (!list.length) {
    box.innerHTML = `<span class="profnone">还没有保存的方案</span>`;
    return;
  }
  box.innerHTML = list
    .map(
      (p) => `<div class="profrow">
        <span class="profname">${esc(p.name)}</span>
        <span class="profmeta mono">${esc(p.opts.encoding || "")} / ${esc(p.opts.mode || "")}</span>
        <button class="ghost sm" data-load="${esc(p.name)}">载入</button>
        <button class="ghost sm danger" data-del="${esc(p.name)}">删除</button>
      </div>`
    )
    .join("");
  box.querySelectorAll("[data-load]").forEach((b) =>
    b.addEventListener("click", async () => {
      try {
        const o = await invoke("profile_load", { name: b.dataset.load });
        applyOpts(o);
        setLog(`[方案] 已载入「${b.dataset.load}」`);
      } catch (e) {
        setLog("[ERROR] 载入失败: " + e);
      }
    })
  );
  box.querySelectorAll("[data-del]").forEach((b) =>
    b.addEventListener("click", async () => {
      try {
        await invoke("profile_delete", { name: b.dataset.del });
        refreshProfiles();
      } catch (e) {
        setLog("[ERROR] 删除失败: " + e);
      }
    })
  );
}

/// 把一份 GenOpts 灌回界面
function applyOpts(o) {
  if (!o) return;
  const setv = (id, v) => {
    const el = $(id);
    if (el && v !== undefined && v !== null) el.value = v;
  };
  setv("payload", o.payload);
  setv("outDir", o.out_dir);
  setv("outName", o.out_name);
  setv("arch", o.arch);
  setv("encoding", o.encoding);
  setv("mode", o.mode);
  setv("protect", o.protect);
  setv("loadMode", o.load_mode);
  setv("remoteUrl", o.remote_url);
  setv("timeMode", o.time_mode);
  setv("timeValue", o.time_value);
  // TSA / 外部证书 / 签名算法在界面上没有控件（只有 CLI 提供），
  // 这里不再对不存在的元素做 setv —— 旧代码声称"修好了回填"，
  // 实际 #signAlg/#pfxPath/#pfxPass 三个 id 在 index.html 里根本不存在。
  setv("certSubj", o.cert_subject);
  setv("emit", o.emit || "exe");
  setv("cipher", o.cipher || "xor");
  setv("inject", o.inject || "none");
  setv("injectTarget", o.inject_target);
  setv("preset", o.preset);
  setv("manifest", o.manifest);
  setv("guardFile", o.guard_file);
  setv("guardMode", o.guard_mode || "require");
  setv("antiAction", o.anti_action || "off");
  setv("antiThreshold", o.anti_threshold == null ? 60 : o.anti_threshold);
  setv("localPath", o.local_path || "");
  setv("beaconDelay", o.beacon_delay_ms || 0);
  if ($("h_hmac")) $("h_hmac").checked = o.payload_hmac !== false;
  setv("console", o.console ? "console" : "gui");
  $("h_obf").checked = !!o.obfuscate;
  $("h_res").checked = !!o.res_full;
  $("h_sign").checked = !!o.sign;
  $("h_anti").checked = !!o.anti_strict;
  // 免杀增强：回填方案里存的勾选项（老方案没有该字段时全不勾）
  const hs = Array.isArray(o.harden) ? o.harden : [];
  for (const [id, v] of hardenItems()) $(id).checked = hs.includes(v);
  if (o.stomp_dll !== undefined && o.stomp_dll !== null) $("stompDll").value = o.stomp_dll;
  syncStompWarn();
  if (o.icon !== undefined) {
    pickedIcon = o.icon;
    $("iconPath").value = o.icon.startsWith("lib:") ? "" : o.icon;
    syncIconUI();
  }
  {
    const v = $("loadMode").value;
    $("urlRow").classList.toggle("hidden", v !== "remote");
    $("localRow").classList.toggle("hidden", v !== "local");
    $("netRow").classList.toggle("hidden", v !== "remote" && v !== "local");
  }
  $("timeRow").classList.toggle("hidden", $("timeMode").value !== "custom");
  syncEncWarn();
  syncModeWarn();
  syncProtWarn();
  syncSummary();
}

on("profSave", "click", async () => {
  const name = $("profName").value.trim();
  if (!name) {
    setLog("[ERROR] 请先填方案名");
    setLogOpen(true);
    return;
  }
  try {
    const p = await invoke("profile_save", { name, opts: collectOpts() });
    setLog(`[方案] 已保存 → ${p}`);
    refreshProfiles();
  } catch (e) {
    setLog("[ERROR] 保存失败: " + e);
  }
});

/* ---------- 产物列表 ---------- */
async function refreshList() {
  const dir = $("listDir").value.trim();
  if (!dir) return;
  const rows = await invoke("list_dir", { dir });
  const tb = document.querySelector("#histTable tbody");
  tb.innerHTML = "";
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="4" class="empty">该目录下没有 exe</td></tr>';
    return;
  }
  for (const f of rows) {
    const tr = document.createElement("tr");
    const t = f.mtime ? new Date(f.mtime * 1000).toLocaleString("zh-CN") : "-";
    tr.innerHTML = `<td class="name">${esc(f.name)}</td><td>${fmtSize(f.size)}</td><td>${t}</td>
      <td class="act"><button class="ghost">在 Finder 中显示</button></td>`;
    tr.querySelector("button").addEventListener("click", () => invoke("reveal", { path: f.path }));
    tb.appendChild(tr);
  }
}
const fmtSize = (n) => (n < 1024 ? n + " B" : (n / 1024).toFixed(1) + " KB");

on("refreshBtn", "click", refreshList);
on("listDir", "keydown", (e) => {
  if (e.key === "Enter") refreshList();
});

/* ---------- 启动 ---------- */
(async function boot() {
  checkEnv();
  refreshProfiles();
  syncOptionValues();
  try {
    $("abVer").textContent = await invoke("app_version");
    const bi = $("abBuild");
    if (bi) {
      const ua = navigator.userAgent || "";
      const arch = /arm64|aarch64/i.test(ua) ? "arm64" : "x64";
      bi.textContent = "Tauri 2 · Rust (" + arch + ")";
    }
  } catch (_) {}
  // 恢复上次配置（只填界面，不自动改路径以外的东西）
  try {
    const last = await invoke("last_opts");
    if (last && last.payload) applyOpts(last);
  } catch (_) {}
  /* 已删除的「变体矩阵」视图残留引用，不再点击不存在的元素 */
})();


/* ---------- 取值域对齐（后端 option_values） ---------- */
/// 拉一次后端枚举，把界面上多出来的选项删掉、缺的补上。
/// 这个命令当初就是为"前端不再硬编码枚举"而写的，但前端从未调用过 ——
/// 结果 harden 少 3 项、inject 少 1 项，全靠人肉维护两张表。
async function syncOptionValues() {
  let e;
  try {
    e = await invoke("option_values");
  } catch (_) {
    return;
  }
  const map = {
    encoding: e.encoding,
    mode: e.mode,
    protect: e.protect,
    timeMode: e.time,
    loadMode: e.load,
    emit: e.emit,
    cipher: e.cipher,
    inject: e.inject,
  };
  for (const [id, list] of Object.entries(map)) {
    const sel = $(id);
    if (!sel || !Array.isArray(list) || !list.length) continue;
    const allowed = new Set(list);
    const current = sel.value;
    [...sel.options].forEach((opt) => {
      if (!allowed.has(opt.value)) opt.remove();
    });
    const have = new Set([...sel.options].map((o) => o.value));
    for (const v of list) {
      if (have.has(v)) continue;
      if (v === "") continue;
      const opt = document.createElement("option");
      opt.value = v;
      opt.textContent = v;
      sel.appendChild(opt);
    }
    sel.value = allowed.has(current) ? current : sel.options[0] ? sel.options[0].value : "";
  }
  ensureHardenBoxes(e.harden);
  // 补齐后重新绑定摘要与互斥告警
  for (const [id] of hardenItems()) {
    const el = $(id);
    if (el && !el.dataset.bound) {
      el.dataset.bound = "1";
      el.addEventListener("change", syncSummary);
    }
  }
  syncSummary();
  syncStompWarn();
}

/* ---------- 配置中心 ---------- */
let appConfigCache = null;

async function loadAppConfig() {
  try {
    const env = await invoke("config_load");
    appConfigCache = env.config;
    $("cfgPath").textContent = env.path;
    $("cfgTrace").checked = !!env.config.general.trace;
    $("cfgLogLevel").value = env.config.general.log_level;
    $("cfgNotes").textContent = (env.notes || [])
      .map((n) => `[${n.level}] ${n.msg}`)
      .join("\n");
  } catch (e) {
    $("cfgNotes").textContent = "加载失败: " + e;
  }
}

async function saveAppConfig() {
  if (!appConfigCache) {
    await loadAppConfig();
    if (!appConfigCache) return;
  }
  appConfigCache.general.trace = $("cfgTrace").checked;
  appConfigCache.general.log_level = $("cfgLogLevel").value;
  try {
    const p = await invoke("config_save", { cfg: appConfigCache });
    $("cfgNotes").textContent = "已保存 → " + p;
  } catch (e) {
    $("cfgNotes").textContent = "保存失败: " + e;
  }
}

/* 这些绑定用 on() 判空：对应页面被裁剪后自动跳过，不会拖垮 C2 构建。
 * 注意 loadAppConfig 必须无条件执行 —— 配置中心在「设置」页，与已删视图无关。 */
on("cfgReload", "click", loadAppConfig);
on("cfgSave", "click", saveAppConfig);
on("cfgReset", "click", async () => {
  try {
    const b = await invoke("config_reset", { keepBackup: true });
    $("cfgNotes").textContent = "已恢复默认（备份: " + b + "）";
    await loadAppConfig();
  } catch (e) {
    $("cfgNotes").textContent = "恢复失败: " + e;
  }
});
if ($("cfgPath")) loadAppConfig();
