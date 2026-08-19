# -*- coding: utf-8 -*-
"""只读 MCP（Model Context Protocol）适配层。

把现有 Ghidra WebUI 后端的只读分析能力暴露为 MCP 工具，供 AI 客户端
（如 Claude Code）接入，实现对程序的完整浏览/分析。

形态：
- 同一 server.py 进程内、同一全局锁、同一多程序 _state、同一 token 鉴权；
- Streamable HTTP transport：POST /mcp，JSON-RPC 2.0（现仅请求-响应，无 SSE）；
- 零第三方依赖（musl 环境无法安装 mcp/fastmcp SDK，故手写最小协议）。

只读边界：本层只暴露"不修改程序/分析数据"的工具；写入类一律不暴露。
"""

import json

# 由 server.py 在运行时把“真身模块”绑定进来（避免 import 造成重复加载、
# 状态不同步）。绑定前不可调用工具。
S = None


def bind(server_mod):
    global S
    S = server_mod


# ---------------------------------------------------------------------------
# 工具注册表
# ---------------------------------------------------------------------------

def _jq(args, name, default=None):
    """把 MCP 参数对象转成后端 query 风格 {name: [value]}；缺省返回 {}。"""
    v = args.get(name, default)
    if v is None or v == "":
        return {}
    return {name: [str(v)]}


def _jq_i(args, name):
    v = args.get(name)
    if v is None or v == "":
        return {}
    return {name: [str(int(v))]}


def _text(obj):
    return {"type": "text", "text": json.dumps(obj, ensure_ascii=False)}


TOOLS = []


def _tool(name, description, schema, fn):
    TOOLS.append({"name": name, "description": description,
                  "inputSchema": schema, "_fn": fn})


def _program_info_with_analyzed():
    info = S.handle_program()
    try:
        info["analyzed"] = S._program_analyzed(S._program())
    except Exception:
        info["analyzed"] = None
    return info


# ---- 程序级 ----

_tool(
    "list_programs",
    "列出所有已打开的程序及其当前激活状态。",
    {"type": "object", "properties": {}, "required": []},
    lambda a: S.handle_programs(),
)

_tool(
    "program_info",
    "当前激活程序的信息：名称/加载格式/语言/编译器/基址/最小最大地址/函数数/是否已完整分析。",
    {"type": "object", "properties": {}, "required": []},
    lambda a: _program_info_with_analyzed(),
)

_tool(
    "open_program",
    "打开（或切换到）一个二进制文件并开始分析；返回程序信息。同一文件再次打开会复用已有分析，秒开。path 为宿主机上的绝对路径。",
    {"type": "object",
     "properties": {"path": {"type": "string", "description": "二进制文件绝对路径"},
                    "analyze": {"type": "boolean", "description": "是否完整后台分析（默认 true；已分析过会秒开并跳过）"}},
     "required": ["path"]},
    lambda a: S.handle_open({"path": a.get("path"),
                                  "analyze": bool(a.get("analyze", True))}),
)

_tool(
    "activate_program",
    "把另一个已打开的程序设为当前激活程序。",
    {"type": "object",
     "properties": {"path": {"type": "string", "description": "已在 list_programs 中出现的程序路径"}},
     "required": ["path"]},
    lambda a: S.handle_activate({"path": a.get("path")}),
)

_tool(
    "analyze_status",
    "查看当前激活程序的分析状态：是否已完整分析（false 表示弱分析版本，函数/引用可能不全）。",
    {"type": "object", "properties": {}, "required": []},
    lambda a: _program_info_with_analyzed(),
)


# ---- 分析核心（只读） ----

_tool(
    "list_functions",
    "按名称过滤列出当前程序的函数（地址/名称/签名/调用约定/大小）。",
    {"type": "object",
     "properties": {"query": {"type": "string", "description": "名称子串过滤，可空返回全部"},
                    "limit": {"type": "integer", "description": "最多条数，默认 200，上限 2000"}},
     "required": []},
    lambda a: S.handle_functions({**(_jq(a, "query")), **(_jq_i(a, "limit"))}),
)

_tool(
    "get_function",
    "查看当前程序的某个地址处函数信息（名称/签名/大小/注释）。decompile 置 1 时同时返回伪代码。",
    {"type": "object",
     "properties": {"addr": {"type": "string", "description": "十六进制地址，如 00100390"},
                    "decompile": {"type": "integer", "description": "1 同时返回反编译伪代码"}},
     "required": ["addr"]},
    lambda a: S.handle_function({**(_jq(a, "addr")),
                                      **({"decompile": ["1"]} if int(a.get("decompile", 0)) == 1 else {})}),
)

_tool(
    "decompile_function",
    "反编译指定地址所在的函数，返回完整伪代码（C）。",
    {"type": "object",
     "properties": {"addr": {"type": "string", "description": "函数地址或函数内任意地址"}},
     "required": ["addr"]},
    lambda a: S.handle_function({**_jq(a, "addr"), "decompile": ["1"]}),
)

_tool(
    "disassemble",
    "反汇编一段指令：从 addr 起连续 length 条（默认 128，上限 50000）。字段：地址/字节/mnemonic/操作数/标签/所属函数/各类注释/引用目标。",
    {"type": "object",
     "properties": {"addr": {"type": "string"},
                    "length": {"type": "integer", "description": "条数，默认 128，上限 50000"},
                    "offset": {"type": "integer", "description": "跳过条数，默认 0"},
                    "pcode": {"type": "integer", "description": "1 同时返回每条指令的 PCode"}},
     "required": ["addr"]},
    lambda a: S.handle_disasm({**(_jq(a, "addr")), **(_jq_i(a, "length")),
                                    **(_jq_i(a, "offset")),
                                    **({"pcode": ["1"]} if int(a.get("pcode", 0)) == 1 else {})}),
)

_tool(
    "get_xrefs",
    "获取某地址的交叉引用（references to / from），含引用类型与目标函数名。",
    {"type": "object",
     "properties": {"addr": {"type": "string"}},
     "required": ["addr"]},
    lambda a: S.handle_xrefs(_jq(a, "addr")),
)

_tool(
    "function_cfg",
    "生成某函数的控制流图（基本块节点+边，块内附前 12 条指令）。",
    {"type": "object",
     "properties": {"addr": {"type": "string", "description": "函数地址"}},
     "required": ["addr"]},
    lambda a: S.handle_cfg(_jq(a, "addr")),
)

_tool(
    "call_graph",
    "当前程序的函数调用图：从入口可达子图（节点/边），大程序会截断并给出提示。",
    {"type": "object",
     "properties": {"limit": {"type": "integer", "description": "最大节点数，默认 200"},
                    "edgeLimit": {"type": "integer", "description": "最大边数，默认 1000"}},
     "required": []},
    lambda a: S.handle_callgraph({**(_jq_i(a, "limit")), **(_jq_i(a, "edgeLimit"))}),
)

_tool(
    "read_hex",
    "读取内存字节：从 addr 起连续 length 字节（默认 512，上限 4096），按 16 字节/行给 hex+ascii。",
    {"type": "object",
     "properties": {"addr": {"type": "string"},
                    "length": {"type": "integer", "description": "字节数，默认 512，上限 4096"}},
     "required": ["addr"]},
    lambda a: S.handle_hex({**(_jq(a, "addr")), **(_jq_i(a, "length"))}),
)

_tool(
    "search_bytes",
    "在内存中搜索十六进制字节序列（可含空格）。返回命中地址列表。",
    {"type": "object",
     "properties": {"hex": {"type": "string", "description": "十六进制，如 '48 8b 05' 或 '0f1f440000'"}},
     "required": ["hex"]},
    lambda a: S.handle_search_bytes(_jq(a, "hex")),
)

_tool(
    "search_scalars",
    "搜索立即数（scalar），value 可为十六进制或十进制。",
    {"type": "object",
     "properties": {"value": {"type": "string", "description": "如 0x1f 或 31"}},
     "required": ["value"]},
    lambda a: S.handle_search_scalars(_jq(a, "value")),
)

_tool(
    "search_symbols",
    "按名字模糊搜索全局符号，返回名称/地址/类型。",
    {"type": "object",
     "properties": {"query": {"type": "string"}},
     "required": ["query"]},
    lambda a: S.handle_search_symbols(_jq(a, "query")),
)


# ---- 辅助（只读浏览） ----

_tool(
    "list_strings",
    "列出当前程序已定义的字符串（地址+内容）。",
    {"type": "object",
     "properties": {"query": {"type": "string", "description": "内容子串过滤，可空"}},
     "required": []},
    lambda a: S.handle_strings(_jq(a, "query")),
)

_tool(
    "list_imports",
    "列出当前程序的外部导入符号（名称+命名空间）。",
    {"type": "object", "properties": {}, "required": []},
    lambda a: S.handle_imports(),
)

_tool(
    "list_segments",
    "列出当前程序的内存映射/段（名称/起始/结束/大小/RWX）。",
    {"type": "object", "properties": {}, "required": []},
    lambda a: S.handle_segments(),
)

_tool(
    "list_datatypes",
    "按名称过滤列出数据类型（名称+路径）。",
    {"type": "object",
     "properties": {"query": {"type": "string", "description": "名称子串，可空"},
                    "limit": {"type": "integer"}},
     "required": []},
    lambda a: S.handle_datatypes({**(_jq(a, "query")), **(_jq_i(a, "limit"))}),
)

_tool(
    "datatype_detail",
    "查看某个数据类型（结构体/枚举/联合）的成员明细：名称/kind/大小/成员列表（只读）。",
    {"type": "object",
     "properties": {"path": {"type": "string", "description": "类型路径，如 /termios 或列表中的 path"}},
     "required": ["path"]},
    lambda a: S.handle_datatype_detail(_jq(a, "path")),
)


# ---------------------------------------------------------------------------
# JSON-RPC 2.0 / MCP 处理
# ---------------------------------------------------------------------------

_CODE_MESSAGES = {
    -32700: "Parse error",
    -32600: "Invalid Request",
    -32601: "Method not found",
    -32602: "Invalid params",
    -32603: "Internal error",
}


class _JsonRpcError(Exception):
    def __init__(self, code, message):
        super().__init__()
        self.code = code
        self.message = message


def _resp(id_, error, result=None):
    out = {"jsonrpc": "2.0", "id": id_}
    if error is not None:
        out["error"] = {"code": error,
                        "message": _CODE_MESSAGES.get(error, "error")}
    else:
        out["result"] = result
    return out


def _respond_json(obj):
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


def _exec_tool(name, args):
    for t in TOOLS:
        if t["name"] == name:
            try:
                result = t["_fn"](args or {})
                return {"content": [_text(result)]}
            except S.ApiError as e:
                return {"content": [_text({"error": e.message})], "isError": True}
            except Exception as e:
                return {"content": [_text({"error": "internal: %s" % e})], "isError": True}
    raise _JsonRpcError(-32602, "Unknown tool: %s" % name)


def handle_mcp(raw):
    """处理一个 JSON-RPC 2.0 请求体，返回 bytes（JSON）或 None（用于 202 空响应）。"""
    try:
        req = json.loads((raw or b"{}").decode("utf-8"))
    except Exception:
        return _respond_json(_resp(None, -32700))
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
        return _respond_json(_resp(req.get("id"), -32600))
    method = req.get("method")
    rid = req.get("id")
    try:
        if method == "initialize":
            return _respond_json(_resp(rid, None, {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ohos-ghidra-webui-mcp", "version": "0.1.0"},
            }))
        if method == "notifications/initialized":
            return None  # 无响应体（HTTP 202）
        if method == "tools/list":
            tools = [{k: v for k, v in t.items() if k != "_fn"} for t in TOOLS]
            return _respond_json(_resp(rid, None, {"tools": tools}))
        if method == "tools/call":
            params = req.get("params", {}) or {}
            result = _exec_tool(params.get("name"), params.get("arguments", {}) or {})
            return _respond_json(_resp(rid, None, result))
        raise _JsonRpcError(-32601, "Method not found: %s" % method)
    except _JsonRpcError as e:
        return _respond_json(_resp(rid, e.code))
    except Exception:
        return _respond_json(_resp(rid, -32603))
