#!/bin/sh
# POSIX sh 版 Ghidra 启动器：复刻官方 support/launch.sh 的核心逻辑，
# 不依赖 bash。流程与官方一致：
#   1. 用 LaunchSupport 解析本机 JDK 路径（-jdk_home -save）
#   2. 从 launch.properties 取可配置 VM 参数（-vmargs）
#   3. exec 真实 JVM 运行指定应用类
#
# JAVA_TOOL_OPTIONS 注入 OpenHarmony 适配参数（对全部派生 JVM 生效）。
#
# 说明：不走官方 LaunchSupport。其 JDK 探测在本平台会失败
#（本机 JVM 的 user.home 默认为 "?"，且其 JDK 定位逻辑对本机路径布局不适用）。
# LaunchSupport 在官方启动链上只做两件事：解析 JDK 路径、读取 launch.properties 的
# VMARGS——这两件事此处直接完成，最终调用形态与官方 launch.sh 完全一致
#（java -cp Utility.jar ghidra.Ghidra <app-class>）。
. "$(dirname "$0")/ghidra-env.sh"

INSTALL="$GHIDRA_INSTALL_DIR"
UTIL_JAR="$INSTALL/Ghidra/Framework/Utility/lib/Utility.jar"
MAXMEM="${GHIDRA_MAXMEM:-2G}"

export JAVA_TOOL_OPTIONS="$GHIDRA_VMARGS"

if [ $# -lt 1 ]; then
    echo "usage: $0 <app-classname> [app-args...]" >&2
    exit 1
fi
CLASSNAME="$1"
shift

# 解析官方 launch.properties 中的 VMARGS（含 VMARGS_LINUX），
# 行为与官方 LaunchSupport -vmargs 一致（GhidraClassLoader 等必需参数在此定义）
PROPS="$INSTALL/support/launch.properties"
VMARGS=""
while IFS= read -r line; do
    case "$line" in
        VMARGS=*)        VMARGS="$VMARGS ${line#VMARGS=}" ;;
        VMARGS_LINUX=*)  VMARGS="$VMARGS ${line#VMARGS_LINUX=}" ;;
    esac
done < "$PROPS"

exec "$JAVA_HOME/bin/java" \
    $VMARGS \
    $GHIDRA_VMARGS \
    -Xmx"$MAXMEM" \
    -XX:ParallelGCThreads=2 -XX:CICompilerCount=2 \
    -showversion \
    -cp "$UTIL_JAR" \
    ghidra.Ghidra "$CLASSNAME" "$@"
