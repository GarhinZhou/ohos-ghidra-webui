# ohos-ghidra-webui

在 **OpenHarmony（aarch64 / musl）** 上本地运行的全功能 **Ghidra Web UI**：本机 Ghidra 12.0.4 headless（pyghidra 桥接 + 自编译 musl 原生反编译器）+ 零依赖 Python RPC 后端 + 单文件 Web 前端（对齐 Ghidra CodeBrowser 布局）。全部本机回环，无需联网、无需图形桌面。

> 本仓库只包含**工程源码**（后端 / 启动脚本 / Web 前端）。Ghidra 本体积较大且有发行许可，请按下方教程自行获取部署（约 5 分钟）。

---

## 特性

- **完整反汇编 / 反编译**：Ghidra 引擎 100% 能力（x86/ARM/… 全语言、自动分析、参数/签名推断）
- **对齐 CodeBrowser 界面**：菜单栏、工具栏、导航带、左/右/底部三组停靠窗口、状态栏
- **分析**：打开后**首次自动后台完整分析**，完成后自动刷新；加工了一键**重新分析**
- **编辑并持久化**：重命名 / 注释 / 签名 / 标签 / 书签 / **结构体·枚举·联合编辑器** / **字节修改（Patch）** / 码位快捷键（`D` `B` `'` `M`），全部落库（重启后端不丢），并支持 **Undo/Redo**
- **导出**：把修改后的程序导出为**原始二进制（.bin）**或 **Ghidra XML（.xml）**
- **多程序**：同时打开多个二进制，导航带下拉切换（每个独立项目，互不干扰）
- **拖放打开**：直接把二进制文件拖进页面即分析
- **搜索**：内存字节 / 立即数（Scalars） / 程序文本 / 符号
- **快捷键**：对齐 Ghidra 官方 CheatSheet（见下文）
- 安全：仅监听 `127.0.0.1` + 令牌鉴权 + Origin 白名单

---

## 架构

```
浏览器 (frontend/web/index.html)  ──HTTP/JSON (Bearer token)──▶  backend/server.py
                                                                    │
                        (零依赖：仅 Python 标准库 http.server/json)
                                                                    │ pyghidra（Jpype，同进程 JVM）
                                                                    ▼
                                              Ghidra 12.0.4 headless（分析引擎/语言/反汇编）
                                              + 自编译 musl 反编译器（decompile）
```

`backend/server.py` 一个文件身兼三职：HTTP 服务（托管页面 + API）、RPC 路由/鉴权、Ghidra Java API 的薄封装（反汇编/反编译/符号/DataTypes/Patch…）。全部 Ghidra 访问由一把全局锁串行，多程序用独立 Ghidra 项目并存。

---

## 从零部署（跑 server.py 之前）

### 0. 环境要求

| 项 | 要求 |
|---|---|
| 系统 | OpenHarmony / Linux 兼容层，aarch64，musl libc |
| Ghidra | **12.0.4**（官方 release zip，约 500MB） |
| JDK | **21**（本机以 `jdk/openjdk@21` 瓶装解压，不装系统） |
| Python | 3.x（本机 harmonybrew 3.14）+ `jpype1` + `pyghidra` |
| 工具链 | `g++`/`make`（自编译反编译器用） |

### 1. 获取 Ghidra 本体

从 Ghidra 官方 release 下载 `<版本>_PUBLIC_<日期>.zip`（本项目用的是 `ghidra_12.0.4_PUBLIC_20260303.zip`），解压到项目 `install/`：

```sh
mkdir -p install
unzip downloads/ghidra_12.0.4_PUBLIC_20260303.zip -d install/
# → install/ghidra_12.0.4_PUBLIC/（scripts/ghidra-env.sh 指向这里）
```

### 2. JDK 21

把 JDK 21 放到 `jdk/openjdk@21/…`（本项目为 harmonybrew 瓶子解压）；`ghidra-env.sh` 会优先使用该路径（存在 `jdk/openjdk@21/21.0.12/libexec` 时），否则回退到 PATH 上的 Java。如无瓶装，可用任意 JDK21 解压到该路径或放在 PATH。

### 3. Python 环境

```sh
python3 -m venv .venv
.venv/bin/pip install pyghidra jpype1
```

> ⚠️ **musl 注意**：PyPI 对 aarch64-musl **没有预编译 wheel**，`jpype1` 从源码编译时可能被系统只读 `/lib` 拦截。本项目在部署机上采用"预先编译好的 musl 包"（`_jpype.cpython-…-musl.so` + `pyghidra`）直接放入 `.venv`，与源码工厂一致——如果你在干净机器遇到该问题，找一台有 musl 编译权限的机器编好这两包后随 `.venv` 移植即可。

### 4. 自编译原生反编译器（Ghidra 12 官方不含 linux_arm_64 产物）

```sh
# 先克隆/准备 Ghidra 12.0.4 源码到 src/ghidra-src-12.0.4（官方 GitHub）
sh scripts/build-decompile.sh     # 严格按官方 Features/Decompiler/buildNatives.gradle 的 Gcc 分支参数
# 产物 build/decompile（8.5MB 静态 musl ELF），把它复制到：
#   install/ghidra_12.0.4_PUBLIC/Ghidra/Features/Decompiler/os/linux_arm_64/decompile
```

（若跳过，反编译接口会因加载不到本地反编译器而失败——这是 headless 反编译的唯一依赖。）

### 5. 启动环境注入

所有运行由 `scripts/ghidra-env.sh` 统一承接：注入 JDK21 路径、`-Dos.name=Linux`（本机 JDK 实测报告 HarmonyOS，Ghidra 平台枚举无法识别，须覆盖）、`LD_PRELOAD=libawt_headless.so`（修复字体符号）、`runtime/` 下重定向 home/tmp/settings。**官方 `support/launch.sh` 依赖 bash 数组 + LaunchSupport，而官方 LaunchSupport 在本平台 JDK 探测会失败**，因此本仓库自带 POSIX sh 启动器（`scripts/launch-headless.sh`、`scripts/pyghidra.sh`）绕过，最终调用形态与官方一致。

---

## 快速开始

```sh
# 1. 启动后端（长期运行建议用 backend-daemon.sh 自动重启）
sh scripts/pyghidra.sh backend/server.py
#   或： sh scripts/backend-daemon.sh

# 2. 查看访问令牌
cat runtime/token          # 未设置 GHIDRA_RPC_TOKEN 时自动生成，幂等复用

# 3. 浏览器打开
#    http://127.0.0.1:8765/   首次加载输入令牌即可
```

刷新即用：菜单 **文件 → 导入文件…** 或直接**把二进制拖进窗口**。

---

## 使用教程

### 打开程序

- `文件 → 导入文件…` / `Ctrl+O` / 工具栏导入按钮：上传本地二进制并**自动后台分析**（大文件首开 1~3 分钟，期间 toast 提示，可继续浏览其它程序，完成自动刷新）；
- **拖放**：把文件拖入页面任意处，松手即打开；
- 同一文件再次打开**复用项目库分析成果（秒开）**，不再重复分析。

### 多程序

- 导航带下拉列出所有已打开程序，切换即整体重载界面；
- 每个程序独立 Ghidra 项目（`projects/prog_<hash>/`），Undo/Redo 按程序隔离；
- 关闭当前程序自动切到剩余程序。

### 界面布局

```
菜单栏  文件 | 编辑 | 导航 | 搜索 | 选择 | 工具 | 帮助
工具栏  [导入][保存][重新分析][全屏][撤销][重做] | [后退][前进] | 转到地址
导航带  [◀][▶] [地址输入][Go] [Next/Prev]     程序: xxx (N 函数)
┌─左停靠──────┬─────── Listing（反汇编，虚拟滚动）──┬─右停靠──────────────┐
│ 程序树      │    指令/Bytes/PCode                 │ 反编译器             │
│ 函数        │                                      │ 引用 (Xrefs)        │
│ 符号表      │                                      │ 函数图 (CFG)        │
│ 数据类型管理器 │                                   │ 调用图(Call Graph)  │
├────────────┴──────────────────────────────────────┴────────────────────┤
│ 底部: 控制台 | 书签 | 已定义字符串 | 导入表 | 内存映射                    │
└──────────────────────────────────────────────────────────────────────────┘
```

- 停靠窗格可拖标签重排、分栏可拖拽、窗口显隐持久化；主题支持**浅色 / 深色 / 跟随系统**。

### 浏览与交互

- **Listing**：单击行定位并联动右侧反编译/引用/Hex；双击行跳转引用；右键菜单丰富操作；
- **反编译**：双击函数名跳转该函数；点击/右键变量可**重命名**（`Ctrl+L` / 右键），“WARNING: Subroutine does not return” 表示被调函数不返回（死代码标记）；
- **函数图 / 调用图**：SVG 渲染，滚轮缩放 / 拖动平移 / 点击块跳转；调用图按入口 BFS 展示可达子图（大程序自动截断并提示）；
- **Hex**：整行 16 字节，双击任意字节进入编辑（见下）。

### 搜索（导航→搜索）

- 内存字节（HEX）：`S` / 搜索→内存
- 立即数（Scalars）：`Ctrl+Shift+T`
- 程序文本 / 符号：`Ctrl+Shift+E`
- 已定义字符串：`Ctrl+Shift+S`；查找引用：`Ctrl+Shift+F`
- 结果点击即跳转。

### 编辑（全部持久化到项目库，不写回原二进制）

| 操作 | 入口 |
|---|---|
| 重命名函数 | Listing/函数窗口双击，或右键 → 重命名函数 |
| 添加标签 / 重命名 | 右键 → 添加标签；(L) |
| 注释 | 右键 → 添加注释…（`Ctrl+;` 默认入口） |
| 函数签名 | 右键 → 编辑函数签名…（`Ctrl+E`） |
| 书签 | 右键 → 添加书签…（`Ctrl+B`）；底部书签窗口管理 |
| 设置数据类型 | 右键 → 设置数据类型… |
| 数据类型管理器 | 左停靠：新建/编辑/删除**结构体·联合·枚举**（双击类型进编辑器：成员增删/改名/类型/枚举值，即时落库）；单击仅预览路径（防误触） |
| 字节修改（Patch） | 右键 → 修改字节…，或 **Hex 窗口双击单元格**直接改（自动清除被覆盖的指令） |
| 码位定义 | `D` 在此反汇编 · `B` 循环整数类型 · `'` 循环字符串 · `M` 创建数组 |
| 清除代码单元 | 右键 → 清除代码单元，或 `C` |
| 撤销 / 重做 | `Ctrl+Z` / `Ctrl+Shift+Z`（覆盖：改字、改名、注释、签名、书签、类型定义、字节修改） |

### 导出程序

`文件 → 导出程序…`(`O`)：选择格式
- **原始二进制（.bin）**：按地址拼接的内存字节（含你的全部修改），可下载/再导入分析；
- **Ghidra XML（.xml）**：完整 Ghidra 表示（符号/注释/类型），可被官方 Ghidra 导入。

### 重新分析

工具栏 **↻ 重新分析**：清除后重跑完整分析并对已分析程序强制生效（已保存的重命名/注释一般保留），完成后自动刷新。

### 快捷键速查

| 按键 | 功能 | 按键 | 功能 |
|---|---|---|---|
| `Ctrl+O` | 打开程序 | `O` | 导出程序 |
| `Ctrl+S` | 保存（落库） | `Ctrl+Z`/`Ctrl+Shift+Z` | 撤销 / 重做 |
| `G` / `F`/`Enter` | 转到地址 / 跟随跳转 | `Alt+←`/`Alt+→` 或**鼠标侧键** | 后退 / 前进 |
| `Ctrl+↑`/`Ctrl+↓` | 上一个/下一个函数 | `↑`/`↓` | Listing 内移动光标 |
| `S` / `Ctrl+Shift+T` | 搜内存 / 标量 | `Ctrl+Shift+E`/`S`/`F` | 搜文本 / 字符串 / 引用 |
| `Ctrl+B` / `Ctrl+E` | 加书签 / 编辑签名 | `Ctrl+;` / `Ctrl+L` | 加注释 / 重命名变量 |
| `Ctrl+Shift+1` | 开关 PCode 列 | `D` `B` `'` `M` | 反汇编 / 循环整数 / 循环字符串 / 建数组 |
| `C` / `L` | 清除 / 加标签 | `⛶` / `F11` | 全屏切换 |
| `Esc` | 关闭弹层/菜单 | — | — |

---

## AI 接入（只读 MCP）

后端在 `POST /mcp` 提供 **Streamable HTTP 版 MCP（JSON-RPC 2.0）**，与 WebUI 同一进程/同一锁/同一会话/同一 token。**只读**：仅暴露 21 个"浏览/分析程序"的工具，供 AI 客户端（如 Claude Code）深度分析整个二进制；写入类（重命名/注释/Patch/编辑…）一律不暴露。

### 配置（放进工程根 `.mcp.json`，或粘贴 `mcp-config.example.json`）

```json
{
  "$schema": "https://json.schemastore.org/mcp.json",
  "mcpServers": {
    "ghidra-webui": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_TOKEN>"
      }
    }
  }
}
```

- `<YOUR_TOKEN>` 为 `runtime/token` 内容；也可用 `claude mcp add ghidra-webui --transport http http://127.0.0.1:8765/mcp --header "Authorization: Bearer <token>"`；
- 要求后端正在运行（`http://127.0.0.1:8765/mcp` 可达）。

### 只读工具清单（21）

| 类别 | 工具 |
|---|---|
| 程序 | `list_programs` · `program_info` · `analyze_status` · `open_program` · `activate_program` |
| 分析核心 | `list_functions` · `get_function` · `decompile_function` · `disassemble` · `get_xrefs` · `function_cfg` · `call_graph` · `read_hex` · `search_bytes` · `search_scalars` · `search_symbols` |
| 辅助浏览 | `list_strings` · `list_imports` · `list_segments` · `list_datatypes` · `datatype_detail` |

> `open_program(path)` 打开二进制即返回程序信息（同文件复用分析秒开）；`decompile_function` / `disassemble` / `call_graph` / `search_*` 等即可支撑"从导入到完整分析"的整个流程。`program_info` / `analyze_status` 返回 `analyzed` 字段供 AI 判断是否弱分析版本。

---

## 安全说明

- 仅监听 **127.0.0.1**；
- **令牌鉴权默认开启**：`GHIDRA_RPC_TOKEN` 或自动生成的 `runtime/token`（128-bit），API 须 `Authorization: Bearer <token>`（或 `?token=`）；
- **Origin 白名单**：浏览器请求必须同源，跨站 403；写操作强制 `Content-Type: application/json`（防 CORS 注入）；
- 文件上传到 `runtime/tmp/uploads/`，导出下载限定白名单目录。

---

## 目录（仓库内容）

```
backend/server.py         # HTTP JSON RPC 后端（零第三方依赖）
backend/mcp.py            # 只读 MCP（Model Context Protocol）适配层（POST /mcp）
scripts/                  # 启动/构建脚本（ghidra-env / pyghidra / analyzeHeadless / build-decompile）
frontend/web/index.html   # Web 前端（单文件零构建，对齐 Ghidra CodeBrowser）
mcp-config.example.json   # MCP 客户端接入配置示例
README.md                 # 本文件
.gitignore
```

> 不含：Ghidra 安装目录、JDK、`.venv`、`projects/`（分析成果）、`runtime/`（token/上传/日志）、`downloads/`、`src/` 源码。
