#!/usr/bin/env bash
# =============================================================================
#  make_app.sh — 从源码构建 MacLoader.app
#
#  用法:
#     ./make_app.sh              # 产物在 ./build/MacLoader.app
#     ./make_app.sh /输出/目录
#
#  目录结构要求:
#     <源码根>/
#       ├── src-tauri/           Rust 工程 (Cargo.toml / tauri.conf.json / src / assets ...)
#       └── dist/                前端静态页 (index.html / style.css / app.js / logo.png)
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
ROOT_CANON="$(cd "$ROOT" && pwd -P)"
# 输出目录必须在源码根之下：本脚本会对 "$OUT/MacLoader.app" 执行删除操作，
# 若允许任意路径（例如 `./make_app.sh /Applications`）就会删掉已安装的 app。
# 安全审查 S-4：先规范化再校验，"../" 也无法绕出源码根。
OUT_INPUT="${1:-$ROOT/build}"
mkdir -p "$OUT_INPUT"
OUT="$(cd "$OUT_INPUT" && pwd -P)"
case "$OUT/" in
  "$ROOT_CANON"/*) ;;
  *)
    echo "  ✗ 输出目录必须在源码根之下：${OUT}（源码根: ${ROOT_CANON}）" >&2
    exit 2
    ;;
esac

NAME="MacLoader"
EXEC="MacLoader"
# 版本号只有一个来源：Cargo.toml（与 tauri.conf.json 的一致性由 tools/verify.sh 校验）。
# 旧实现把 1.1.0 硬编码进 Info.plist，发布出的 app 版本号永远停在那。
VERSION="$(awk -F'"' '/^version[[:space:]]*=/{print $2; exit}' "$ROOT/src-tauri/Cargo.toml")"
[ -n "${VERSION:-}" ] || { echo "  ✗ 无法从 Cargo.toml 读取版本号" >&2; exit 1; }

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

# ------------------------------- 环境检查 -------------------------------
echo "==> 检查环境"
if ! command -v cargo >/dev/null 2>&1; then
  echo "  ✗ 未找到 cargo。先安装 Rust:"
  echo "      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
  echo "      source \"\$HOME/.cargo/env\""
  exit 1
fi
echo "  ✓ cargo $(cargo --version | awk '{print $2}')"

if command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1; then
  echo "  ✓ mingw-w64 (交叉编译 Windows exe 用)"
else
  echo "  ⚠ 未找到 mingw-w64 —— app 能构建，但生成不了 exe"
  echo "      brew install mingw-w64"
fi

if command -v osslsigncode >/dev/null 2>&1; then
  echo "  ✓ osslsigncode (签名用)"
else
  echo "  ⚠ 未找到 osslsigncode —— 签名功能会跳过  (brew install osslsigncode)"
fi

[ -d "$ROOT/src-tauri" ] || { echo "  ✗ 缺少 src-tauri/ 目录"; exit 1; }
[ -d "$ROOT/dist" ]      || { echo "  ✗ 缺少 dist/ 目录"; exit 1; }

# ------------------------------- 编译 Rust -------------------------------
# 前端资源由 `tauri-build` 在 build.rs 阶段生成到 OUT_DIR（tauri-codegen-assets），
# 再由 `generate_context!` 编进二进制 —— 因此 `cargo build --release` 与
# `cargo tauri build --no-bundle` 在「前端有没有进去」这件事上**等价**。
# （旧注释说裸 cargo build 不会嵌入前端，是错的；真正容易踩的是下面那条
#  「dist 改完没重新编译」，产物里还是旧界面。）
echo "==> 编译 Rust (release)"
if command -v cargo-tauri >/dev/null 2>&1; then
  (
    cd "$ROOT/src-tauri"
    cargo tauri build --no-bundle
  )
else
  echo "  · 未安装 cargo-tauri，直接用 cargo build --release（前端同样会被嵌入）"
  echo "    想要完整 bundle: cargo install tauri-cli --version '^2' --locked"
  (
    cd "$ROOT/src-tauri"
    cargo build --release
  )
fi
BIN="$ROOT/src-tauri/target/release/macloader"
[ -f "$BIN" ] || { echo "  ✗ 编译产物不存在: $BIN"; exit 1; }
echo "  ✓ $BIN"

# dist 比二进制新 = 界面改动没进产物。这是 verify.sh 唯一的真实失败模式，
# 在这里提前说清楚，别等打包完再被门禁拦下。
NEWER="$(find "$ROOT/dist" -newer "$BIN" -type f ! -name '.DS_Store' 2>/dev/null | head -5)"
if [ -n "$NEWER" ]; then
  echo "  ⚠ dist/ 里有比产物更新的文件，产物内的界面可能是旧的:"
  echo "$NEWER" | sed 's/^/      /'
  echo "    重新运行本脚本（或 touch src-tauri/build.rs 强制重建）后再分发。"
fi

# ------------------------------- 组装 .app -------------------------------
echo "==> 组装 $NAME.app ($VERSION)"
APP="$OUT/$NAME.app"
if [ -L "$APP" ]; then
  echo "  ✗ 拒绝操作符号链接: $APP" >&2
  exit 2
fi
[ -d "$APP" ] && rm -rf -- "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

cp "$BIN" "$APP/Contents/MacOS/$EXEC"
chmod +x "$APP/Contents/MacOS/$EXEC"

ICNS="$ROOT/src-tauri/icons/AppIcon.icns"
if [ -f "$ICNS" ]; then
  cp "$ICNS" "$APP/Contents/Resources/AppIcon.icns"
else
  echo "  ⚠ 未找到 AppIcon.icns，使用系统默认图标"
fi

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>                <string>MacLoader</string>
	<key>CFBundleDisplayName</key>         <string>MacLoader</string>
	<key>CFBundleExecutable</key>          <string>MacLoader</string>
	<key>CFBundleIdentifier</key>          <string>com.macloader.gui</string>
	<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
	<key>CFBundlePackageType</key>         <string>APPL</string>
	<key>CFBundleShortVersionString</key>  <string>${VERSION}</string>
	<key>CFBundleVersion</key>             <string>${VERSION}</string>
	<key>CFBundleIconFile</key>            <string>AppIcon</string>
	<key>LSMinimumSystemVersion</key>      <string>11.0</string>
	<key>NSHighResolutionCapable</key>     <true/>
	<key>LSApplicationCategoryType</key>   <string>public.app-category.developer-tools</string>
</dict>
</plist>
PLIST
echo "  ✓ Info.plist"

# ------------------------------- 签名 .app -------------------------------
echo "==> 临时签名 (ad-hoc)"
codesign --force --deep --sign - "$APP" 2>&1 | sed 's/^/  /'
xattr -cr "$APP" 2>/dev/null || true

# ------------------------------- 收尾 -------------------------------
SIZE=$(du -sh "$APP" | awk '{print $1}')
echo
echo "=============================================="
echo "  构建完成: $APP"
echo "  体积:     $SIZE"
echo "  双击即可运行；若提示「无法验证开发者」：右键 → 打开"
echo "=============================================="
