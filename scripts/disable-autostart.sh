#!/bin/sh
# 移除 zsh 登录自启配置（与 enable-autostart.sh 对应）。
set -e
PROFILE="$HOME/.zprofile"
MARKER='# ghidra-backend-autostart'

if [ -f "$PROFILE" ]; then
    awk -v m="$MARKER" '
        $0 == m { skip = 2; next }
        skip > 0 { skip--; next }
        { print }
    ' "$PROFILE" > "$PROFILE.tmp" && mv "$PROFILE.tmp" "$PROFILE"
fi
echo "已从 $PROFILE 移除自启配置。"
