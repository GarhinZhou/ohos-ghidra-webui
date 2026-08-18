#!/bin/sh
# 编译 Ghidra 12.0.4 的 aarch64 原生反编译器（musl 原生，无 glibc 依赖）
# 源码清单与编译参数严格取自官方 Ghidra/Features/Decompiler/buildNatives.gradle（Gcc 分支）
# 用法: scripts/build-decompile.sh
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/src/ghidra-src-12.0.4/Ghidra/Features/Decompiler/src/decompile/cpp"
OUT="$ROOT/build/decompile"
mkdir -p "$OUT/obj"

SOURCES="marshal.cc space.cc float.cc address.cc pcoderaw.cc translate.cc opcodes.cc globalcontext.cc capability.cc architecture.cc options.cc graph.cc cover.cc block.cc cast.cc typeop.cc database.cc cpool.cc comment.cc stringmanage.cc modelrules.cc fspec.cc action.cc loadimage.cc varnode.cc op.cc type.cc variable.cc varmap.cc jumptable.cc emulate.cc emulateutil.cc flow.cc userop.cc multiprecision.cc funcdata.cc funcdata_block.cc funcdata_varnode.cc unionresolve.cc funcdata_op.cc pcodeinject.cc heritage.cc prefersplit.cc rangeutil.cc ruleaction.cc subflow.cc transform.cc blockaction.cc merge.cc double.cc constseq.cc coreaction.cc condexe.cc override.cc dynamic.cc crc32.cc prettyprint.cc printlanguage.cc printc.cc printjava.cc memstate.cc opbehavior.cc paramid.cc ghidra_arch.cc inject_ghidra.cc ghidra_translate.cc loadimage_ghidra.cc typegrp_ghidra.cc database_ghidra.cc ghidra_context.cc cpool_ghidra.cc ghidra_process.cc comment_ghidra.cc string_ghidra.cc signature.cc signature_ghidra.cc expression.cc xml.cc"

FLAGS="-std=c++11 -O2 -Wall -Wno-sign-compare -DLINUX -D_LINUX"

cd "$SRC"

# BSD 风格 xargs 不支持 -I{}，改用 GNU make -j 并行编译
MK="$OUT/build.mk"
cat > "$MK" <<EOF
CXX = g++
CXXFLAGS = $FLAGS
SRC = $SRC
OBJ = $OUT/obj
SOURCES = $SOURCES
OBJS = \$(addprefix \$(OBJ)/,\$(SOURCES:.cc=.o))
all: $OUT/decompile
\$(OBJ)/%.o: \$(SRC)/%.cc
	\$(CXX) \$(CXXFLAGS) -c \$< -o \$@
$OUT/decompile: \$(OBJS)
	\$(CXX) \$(CXXFLAGS) -static-libstdc++ -static-libgcc -o \$@ \$(OBJS)
EOF

echo "parallel compiling $(echo "$SOURCES" | wc -w) translation units (jobs=$(nproc))..."
make -f "$MK" -j"$(nproc)" --jobserver-style=pipe
echo "BUILD OK: $OUT/decompile"
ls -l "$OUT/decompile"
