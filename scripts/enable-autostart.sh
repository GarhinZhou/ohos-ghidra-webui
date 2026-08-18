#!/bin/sh
# 把 Ghidra 后端守护进程加入 zsh 登录自启（幂等：重复执行不会重复添加）。
# 用法: sh scripts/enable-autostart.sh
# 移除: sh scripts/disable-autostart.sh
set -e
PROFILE="$HOME/.zprofile"
LINE='nohup sh /storage/Users/currentUser/AICoding/Ghidra/scripts/backend-daemon.sh >/dev/null 2>&1 &'
MARKER='# ghidra-backend-autostart'

if grep -qF "$MARKER" "$PROFILE" 2>/dev/null; then
    echo "已配置过自启，跳过。"
    exit 0
fi

{
    echo ""
    echo "$MARKER"
    echo "$LINE"
} >> "$PROFILE"
echo "已写入 $PROFILE（下次登录自动生效；现在立即启动请执行：）"
echo "  nohup sh /storage/Users/currentUser/AICoding/Ghidra/scripts/backend-daemon.sh >/dev/null 2>&1 &"
