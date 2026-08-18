#!/bin/sh
# 便捷入口：在正确环境下运行任意 Python 脚本（含 pyghidra）。
# 自动注入：JDK21 路径、字体栈修复（LD_PRELOAD）、os.name/home/tmp 重定向。
# 用法: scripts/pyghidra.sh <script.py> [args...]
. "$(dirname "$0")/ghidra-env.sh"

export JAVA_TOOL_OPTIONS="$GHIDRA_VMARGS"
export LD_PRELOAD="$JAVA_HOME/lib/libawt_headless.so"

exec "$ROOT/.venv/bin/python" "$@"
