#!/bin/sh
# Ghidra 在 OpenHarmony 上的运行环境。
# 原则：所有运行期状态（JVM home/settings/tmp、Ghidra 用户配置）全部落在当前目录，
# 不写系统任何位置。供其他脚本 source 使用。
# 用法: . scripts/ghidra-env.sh

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GHIDRA_INSTALL="$ROOT/install/ghidra_12.0.4_PUBLIC"
RUNTIME="$ROOT/runtime"

# 优先使用当前目录内解压的 JDK21（Ghidra 11.2.1 需要 JDK 21）；
# 不存在时回退到 PATH 上的 java（本机 harmonybrew OpenJDK 17）
JDK21_HOME="$ROOT/jdk/openjdk@21/21.0.12/libexec"
if [ -x "$JDK21_HOME/bin/java" ]; then
    JAVA_HOME_DIR="$JDK21_HOME"
else
    JAVA_HOME_DIR="$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")"
fi

mkdir -p "$RUNTIME/home" "$RUNTIME/tmp" "$RUNTIME/settings" "$RUNTIME/cache" "$RUNTIME/logs" "$ROOT/projects"

export GHIDRA_INSTALL_DIR="$GHIDRA_INSTALL"
export JAVA_HOME="$JAVA_HOME_DIR"
export JAVA_HOME_OVERRIDE="$JAVA_HOME_DIR"
export TMPDIR="$RUNTIME/tmp"
export LD_LIBRARY_PATH="$RUNTIME/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# 本平台 openjdk@21 瓶子的 libfontmanager.so 依赖 AWTFreeFont 符号，
# 但该符号只在 libawt_headless.so 中导出（构建不一致）。
# 预加载使符号进入全局作用域，Ghidra 的字体度量即可正常解析。
if [ -f "$JDK21_HOME/lib/libawt_headless.so" ]; then
    export LD_PRELOAD="$JDK21_HOME/lib/libawt_headless.so"
fi

# 关键项：
#  -Dos.name=Linux   : 本机 JDK 报告 os.name=HarmonyOS，Ghidra 的 Platform 枚举识别不了，
#                      覆盖成 Linux 后即命中 LINUX_ARM_64 平台
#  -Duser.home       : Ghidra 会把用户配置写到 ~/.ghidra，重定向到当前目录 runtime/home
#  -Djava.io.tmpdir  : /tmp 已满，重定向到当前目录 runtime/tmp
GHIDRA_VMARGS="-Dos.name=Linux -Duser.home=$RUNTIME/home -Djava.io.tmpdir=$RUNTIME/tmp -Duser.name=currentUser -Djava.awt.headless=true -Dapplication.settingsdir=$RUNTIME/settings -Dapplication.cachedir=$RUNTIME/cache -Dapplication.tempdir=$RUNTIME/tmp"
