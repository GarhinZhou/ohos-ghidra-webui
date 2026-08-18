#!/bin/sh
# 在 OpenHarmony 上运行 Ghidra 的 headless 批量分析（包装官方 support/analyzeHeadless）。
#
# 适配点：通过 JAVA_TOOL_OPTIONS 注入关键 JVM 参数，对所有派生 JVM 生效
# （包括 LaunchSupport 的 JDK 探测 JVM）：
#   -Dos.name=Linux   覆盖 HarmonyOS，命中 Ghidra 的 LINUX_ARM_64 平台
#   -Duser.home=...   Ghidra 用户配置（~/.ghidra）重定向到当前目录 runtime/home
#   -Djava.io.tmpdir=...   /tmp 已满，重定向到当前目录 runtime/tmp
#
# 用法与官方 analyzeHeadless 完全一致，例如：
#   sh scripts/analyzeHeadless.sh <project_dir> <project_name> -import <binary> -overwrite
. "$(dirname "$0")/ghidra-env.sh"

export JAVA_TOOL_OPTIONS="$GHIDRA_VMARGS"

exec sh "$(dirname "$0")/launch-headless.sh" ghidra.app.util.headless.AnalyzeHeadless "$@"
