#!/usr/bin/env bash
# =============================================================================
#  ci_local.sh —— 本地跑一遍 CI 会跑的检查，提交前用
#
#  与 .github/workflows/ci.yml 对齐的三道闸：
#    1. 单元测试          cargo test --release
#    2. 端到端（真 mingw） cargo test --release -- --ignored --test-threads=1
#    3. 构建 + 一致性       cargo tauri build && tools/verify.sh
#
#  用法:
#    ./tools/ci_local.sh            # 全跑
#    ./tools/ci_local.sh --fast     # 跳过 3（不想等 bundle）
#    ./tools/ci_local.sh --e2e-only # 只跑 2
# =============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE="$ROOT/src-tauri"
MODE="${1:-all}"

bold() { printf '\n\033[1m== %s\033[0m\n' "$1"; }
ok()   { printf '\033[32m✔ %s\033[0m\n' "$1"; }
bad()  { printf '\033[31m✘ %s\033[0m\n' "$1"; exit 1; }

# ---------------------------------------------------------------- 1. 单元测试
if [[ "$MODE" != "--e2e-only" ]]; then
  bold "1/3 单元测试"
  ( cd "$CRATE" && cargo test --release ) || bad "单元测试失败"
  ok "单元测试通过"
fi

# ------------------------------------------------------------ 2. 端到端
bold "2/3 端到端（需要 mingw-w64）"
if ! command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1; then
  printf '\033[33m! 未找到 mingw-w64，跳过 e2e。安装：brew install mingw-w64\033[0m\n'
else
  ( cd "$CRATE" && cargo build --release ) || bad "主程序构建失败"
  ( cd "$CRATE" && cargo test --release -- --ignored --test-threads=1 ) || bad "e2e 失败"
  ok "e2e 通过"
fi

# ---------------------------------------------------- 3. 构建 + 一致性校验
if [[ "$MODE" == "--fast" || "$MODE" == "--e2e-only" ]]; then
  bold "3/3 跳过（${MODE}）"
  exit 0
fi
bold "3/3 构建 .app 并校验内嵌资源"
( cd "$CRATE" && cargo tauri build ) || bad "tauri build 失败"
( cd "$ROOT" && ./tools/verify.sh ) || bad "产物一致性校验失败"
ok "构建与校验通过"
