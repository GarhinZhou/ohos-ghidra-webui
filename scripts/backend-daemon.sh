#!/bin/sh
# Ghidra 后端守护脚本：健康检查 + 退出/崩溃后自动重启。
# 启动日志 -> runtime/logs/server.log；守护日志 -> runtime/logs/daemon.log
# 用法: sh scripts/backend-daemon.sh
# 开机自启: 把下面这行加到 ~/.zprofile（用 scripts/enable-autostart.sh 或手动）：
#   nohup sh /storage/Users/currentUser/AICoding/Ghidra/scripts/backend-daemon.sh >/dev/null 2>&1 &
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$ROOT/runtime/logs"
PORT="${GHIDRA_RPC_PORT:-8765}"

# 单实例保护：mkdir 原子锁，已有一个守护实例在跑则直接退出
if ! mkdir "$ROOT/runtime/.daemon.lock" 2>/dev/null; then
    exit 0
fi
trap 'rmdir "$ROOT/runtime/.daemon.lock" 2>/dev/null' EXIT

echo "$(date '+%F %T') daemon started (port $PORT)" >> "$ROOT/runtime/logs/daemon.log"

while true; do
    if curl -s --max-time 2 "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
        sleep 30
        continue
    fi
    echo "$(date '+%F %T') backend not alive, starting..." >> "$ROOT/runtime/logs/daemon.log"
    sh "$ROOT/scripts/pyghidra.sh" "$ROOT/backend/server.py" >> "$ROOT/runtime/logs/server.log" 2>&1
    echo "$(date '+%F %T') backend exited (code $?), restart in 5s" >> "$ROOT/runtime/logs/daemon.log"
    sleep 5
done
