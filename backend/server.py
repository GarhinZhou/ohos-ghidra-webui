# -*- coding: utf-8 -*-
"""
Ghidra RPC 后端（OpenHarmony 版）：在 headless Ghidra（pyghidra）内嵌一个 HTTP 服务，
供前端（Web/Flutter）浏览反汇编、伪代码、交叉引用等。

零第三方依赖：仅用 Python 标准库 http.server + json（本平台 musllinux 轮子生态不全，
FastAPI 的 pydantic-core 无法安装）。

启动方式（务必用包装脚本，它会注入 JDK21 / 字体栈修复 / 路径重定向）：
    sh scripts/pyghidra.sh backend/server.py
环境变量：
    GHIDRA_RPC_HOST  监听地址，默认 127.0.0.1
    GHIDRA_RPC_PORT  端口，默认 8765

线程模型：ThreadingHTTPServer 每请求一线程；Ghidra 数据库访问非线程安全，
所有涉及 program 的操作用全局锁串行化。
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pyghidra

HOST = os.environ.get("GHIDRA_RPC_HOST", "127.0.0.1")
PORT = int(os.environ.get("GHIDRA_RPC_PORT", "8765"))

# Web 前端静态文件目录
WEB_ROOT = Path(__file__).resolve().parent.parent / "frontend" / "web"

# Export 导出目录（/download 仅允许此目录内的文件，防任意文件读取）
EXPORT_DIR = Path(__file__).resolve().parent.parent / "runtime" / "tmp" / "exports"

# 访问令牌（安全默认）：优先用环境变量 GHIDRA_RPC_TOKEN；未设置时自动生成
# 并持久化到 runtime/token（幂等：重复启动复用同一令牌）。
# API 调用必须携带 Authorization: Bearer <token>（或 ?token=<token>）。
def _load_or_create_token():
    tok = os.environ.get('GHIDRA_RPC_TOKEN', '').strip()
    if not tok:
        tok_file = Path(__file__).resolve().parent.parent / "runtime" / "token"
        try:
            tok = tok_file.read_text().strip()
        except OSError:
            tok = ""
        if not tok:
            import secrets
            tok = secrets.token_hex(16)
            try:
                tok_file.parent.mkdir(parents=True, exist_ok=True)
                tok_file.write_text(tok)
            except OSError:
                pass
    return tok

AUTH_TOKEN = _load_or_create_token()
print('Access token: %s' % AUTH_TOKEN, flush=True)

# 同源白名单：浏览器请求若带 Origin 头，必须是本服务自身（或本地开发用 null）。
# 缺少 Origin 的请求（curl / 非浏览器客户端 / 同源 GET）直接放行；跨站请求一律拒绝。
# 注意：仅监听 127.0.0.1 并不足以防御浏览器跨站攻击（CORS 漏洞），
# 令牌 + Origin 校验才是安全底线。
ALLOWED_ORIGINS = frozenset((
    "http://127.0.0.1:%d" % PORT,
    "http://localhost:%d" % PORT,
    "null",
))

# 全局状态：多程序支持。programs: {abs路径: {"ctx": pyghidra上下文, "program": Program}}
# active: 当前激活程序的 abs 路径（所有 handler 经 _program() 读取）。
_state = {"programs": {}, "active": None}
_lock = threading.RLock()

# Undo/Redo（内存级，重启丢失）：写操作前记录逆操作，
# 支持 rename/comment/signature/symbol/decompile-rename/bookmark。
# type/undefine 无法恢复被覆盖的指令/数据，不入栈。
_undo_stack = []
_redo_stack = []
_MAX_UNDO = 100


def _undo_push(kind, data):
    _undo_stack.append({"kind": kind, "data": data, "prog": _state["active"]})
    if len(_undo_stack) > _MAX_UNDO:
        _undo_stack.pop(0)
    del _redo_stack[:]


def _undo_apply(entry):
    """执行一条 undo 记录（逆操作），返回人类可读描述。须在 _lock 内调用。"""
    kind = entry["kind"]
    d = entry["data"]
    program = _program()
    from ghidra.program.model.symbol import SourceType
    if kind == "rename_function":
        f = program.getFunctionManager().getFunctionAt(_addr(program, d["addr"]))
        if f is None:
            raise ApiError(404, "函数已不存在")
        f.setName(d["old"], SourceType.USER_DEFINED)
        return "Undo rename: %s" % d["old"]
    if kind == "comment":
        from ghidra.program.model.listing import CodeUnit
        const = {"EOL": CodeUnit.EOL_COMMENT, "PRE": CodeUnit.PRE_COMMENT,
                 "PLATE": CodeUnit.PLATE_COMMENT, "POST": CodeUnit.POST_COMMENT,
                 "REPEATABLE": CodeUnit.REPEATABLE_COMMENT}[d["type"]]
        program.getListing().setComment(_addr(program, d["addr"]), const, d["old"])
        return "Undo comment @ %s" % d["addr"]
    if kind == "signature":
        handle_function_signature({"addr": d["addr"], "signature": d["old"]})
        return "Undo signature @ %s" % d["addr"]
    if kind == "symbol":
        program.getSymbolTable().createLabel(_addr(program, d["addr"]), d["old"],
                                             SourceType.USER_DEFINED)
        return "Undo label: %s" % d["old"]
    if kind == "decompile_rename":
        handle_decompile_rename({"addr": d["addr"], "oldName": d["new"], "newName": d["old"]})
        return "Undo var rename: %s" % d["old"]
    if kind == "bookmark_set":
        a = _addr(program, d["addr"])
        bm = program.getBookmarkManager()
        it = bm.getBookmarksIterator()
        targets = [b for b in _iter_all(it) if b.getAddress().equals(a)]
        for b in targets:
            bm.removeBookmark(b)
        if d.get("old_comment") is not None:
            from ghidra.program.model.listing import BookmarkType
            bm.setBookmark(a, BookmarkType.NOTE, "user", d["old_comment"])
        return "Undo bookmark @ %s" % d["addr"]
    if kind == "bookmark_del":
        from ghidra.program.model.listing import BookmarkType
        program.getBookmarkManager().setBookmark(_addr(program, d["addr"]),
                                                 BookmarkType.NOTE, "user", d["comment"])
        return "Undo bookmark delete @ %s" % d["addr"]
    if kind == "patch":
        _patch_bytes(_addr(program, d["addr"]), bytes.fromhex(d["old"]))
        return "Undo patch @ %s" % d["addr"]
    if kind == "code_define":
        # 反向：清掉新定义，恢复旧 type（或反汇编状态）
        a = _addr(program, d["addr"])
        _clear_code_at(program, a, max(1, d.get("oldLen") or 1))
        if d.get("wasInstruction"):
            from ghidra.app.cmd.disassemble import DisassembleCommand
            DisassembleCommand(a, None, True).applyTo(program)
        elif d.get("oldType"):
            _define_data(program, a, d["oldType"], push_undo=False)
        return "Undo code define @ %s" % d["addr"]
    raise ApiError(422, "unsupported undo kind: %s" % kind)


def _iter_all(java_iter):
    while java_iter.hasNext():
        yield java_iter.next()


def _comment_at(listing, comment_type, addr):
    """按 CodeUnit 注释类型读取 Listing 注释；任何异常返回 None。"""
    try:
        comment = listing.getComment(comment_type, addr)
        return comment if comment else None
    except Exception:
        return None


def _symbol_at(st, addr):
    """返回地址处主符号名；兼容 getSymbols 的 Iterator 与 Symbol[] 两种返回形态。
    优先返回非默认名（FUN_/LAB_ 等），没有时返回第一个符号名。"""
    syms = st.getSymbols(addr)
    candidates = []
    try:
        if hasattr(syms, "hasNext"):
            while syms.hasNext():
                candidates.append(syms.next())
        elif syms is not None:
            candidates = list(syms)
    except Exception:
        return None
    if not candidates:
        return None
    for sym in candidates:
        name = sym.getName()
        if name and not name.startswith(("FUN_", "LAB_", "SUB_")):
            return name
    return candidates[0].getName()


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def _program():
    p = _state["programs"].get(_state["active"], {}).get("program")
    if p is None:
        raise ApiError(409, "no program opened; POST /open first")
    return p


def _addr(program, value):
    if isinstance(value, int):
        value = hex(value)
    if not isinstance(value, str):
        raise ApiError(400, "bad address")
    value = value.strip()
    if value.lower().startswith("0x"):
        value = value[2:]
    try:
        space = program.getAddressFactory().getDefaultAddressSpace()
        return space.getAddress(int(value, 16))
    except Exception as e:
        raise ApiError(400, "bad address: %s" % e)


def _find_type(dtm, name):
    """按名字解析数据类型：根类别 -> 特殊基本类型（Ghidra 12 的 C 原语）-> 归档搜索。"""
    d = dtm.getDataType(name)
    if d is None:
        d = dtm.getDataType("/" + name.lstrip("/"))
    if d is not None:
        return d
    from ghidra.program.model.data import (
        AbstractIntegerDataType, CharDataType, FloatDataType,
        DoubleDataType, BooleanDataType, LongDoubleDataType)
    cands = []
    try:
        for t in AbstractIntegerDataType.getSignedDataTypes(dtm):
            cands.append(t)
        for t in AbstractIntegerDataType.getUnsignedDataTypes(dtm):
            cands.append(t)
    except Exception:
        pass
    for maker in (CharDataType, FloatDataType, DoubleDataType, BooleanDataType,
                  LongDoubleDataType):
        try:
            cands.append(maker(dtm))
        except Exception:
            pass
    for t in cands:
        if t.getName() == name:
            return t
    from java.util import ArrayList
    results = ArrayList()
    try:
        dtm.findDataTypes(name, results)
    except Exception:
        return None
    if results.size() == 0:
        return None
    for x in results:
        if x.getName() == name:
            return x
    return results.get(0)


def _func_json(program, f):
    return {
        "name": f.getName(),
        "address": str(f.getEntryPoint()),
        "signature": str(f.getSignature()),
        "callingConvention": str(f.getCallingConventionName()),
        "size": f.getBody().getNumAddresses(),
    }


def _decompile(program, f, timeout=30):
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import ConsoleTaskMonitor

    decomp = DecompInterface()
    try:
        decomp.openProgram(program)
        res = decomp.decompileFunction(f, timeout, ConsoleTaskMonitor())
        if not res.decompileCompleted():
            raise ApiError(422, "decompile failed: %s" % res.getErrorMessage())
        return res.getDecompiledFunction().getC()
    finally:
        decomp.dispose()


def _token_json(tok):
    """把 ClangToken 转成前端可渲染的 JSON。单个 token 失败只影响该 token。"""
    item = {}
    try:
        item["text"] = str(tok.getText())
    except Exception:
        item["text"] = ""
    try:
        item["syntax"] = int(tok.getSyntaxType())
    except Exception:
        pass
    try:
        item["cls"] = str(tok.getClass().getSimpleName())
    except Exception:
        pass
    try:
        line = tok.getLineParent()
        if line is not None:
            item["line"] = int(line.getLineNumber())
            item["indent"] = int(line.getIndent())
            try:
                indent_text = str(line.getIndentString())
                if indent_text:
                    item["indentText"] = indent_text
            except Exception:
                pass
    except Exception:
        pass
    try:
        min_addr = tok.getMinAddress()
        max_addr = tok.getMaxAddress()
        if min_addr is not None:
            item["min"] = str(min_addr)
        if max_addr is not None:
            item["max"] = str(max_addr)
    except Exception:
        pass
    return item


def _decompile_markup(program, f, timeout=30):
    """反编译并提取结构化 token 树。

    返回 (c_code, tokens)。token 提取失败时 tokens 为 None，伪代码仍正常返回，
    前端会自动退化为纯文本高亮。
    """
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import ConsoleTaskMonitor

    decomp = DecompInterface()
    try:
        decomp.openProgram(program)
        res = decomp.decompileFunction(f, timeout, ConsoleTaskMonitor())
        if not res.decompileCompleted():
            raise ApiError(422, "decompile failed: %s" % res.getErrorMessage())
        code = res.getDecompiledFunction().getC()
        tokens = None
        try:
            root = res.getCCodeMarkup()
            if root is not None:
                collected = []
                try:
                    from ghidra.app.decompiler import TokenIterator
                    it = TokenIterator(root, True)
                    while it.hasNext():
                        collected.append(_token_json(it.next()))
                except Exception:
                    # jpype 对不同 Java Iterator 包装形态兼容性不一致时，
                    # 退化为递归遍历 ClangNode 树。
                    collected = []

                    def walk(node):
                        if node is None:
                            return
                        try:
                            n = int(node.numChildren())
                        except Exception:
                            n = 0
                        if n == 0:
                            collected.append(_token_json(node))
                            return
                        for i in range(n):
                            try:
                                walk(node.Child(i))
                            except Exception:
                                pass

                    walk(root)
                if collected:
                    collected = [t for t in collected if t.get("text")]
                if collected:
                    tokens = collected
        except Exception:
            tokens = None
        return code, tokens
    finally:
        decomp.dispose()


def _program_info(program):
    memory = program.getMemory()
    return {
        "name": program.getName(),
        "executableFormat": program.getExecutableFormat(),
        "language": str(program.getLanguageID()),
        "compilerSpec": str(program.getCompilerSpec().getCompilerSpecID()),
        "imageBase": str(program.getImageBase()),
        "minAddress": str(memory.getMinAddress()),
        "maxAddress": str(memory.getMaxAddress()),
        "functionCount": program.getFunctionManager().getFunctionCount(),
    }


def _close_one(key):
    """关闭一个程序会话（保存并释放项目锁）。须在 _lock 内调用。"""
    entry = _state["programs"].pop(key, None)
    if entry is None:
        return
    if _state["active"] == key:
        # 自动切换到剩余程序（保持始终有一个激活的）
        _state["active"] = next(iter(_state["programs"])) if _state["programs"] else None
    try:
        entry["ctx"].__exit__(None, None, None)
    except Exception:
        pass


def _close_locked():
    """关闭全部程序（兼容旧语义）。"""
    for key in list(_state["programs"]):
        _close_one(key)


def _save_locked():
    """把当前激活程序的修改立即保存到项目库（避免进程退出时丢失）。

    正常情况下修改在 /close 或重新 /open 时经 ctx.__exit__ 落库；
    数据结构/字节等编辑类操作需要即时落库，显式调用本函数。
    """
    p = _state["programs"].get(_state["active"], {}).get("program")
    if p is None:
        return
    try:
        from ghidra.util.task import ConsoleTaskMonitor
        p.getDomainFile().save(ConsoleTaskMonitor())
    except Exception as e:
        print("save failed: %s" % e, flush=True)


# ---------------------------------------------------------------- 处理器

def handle_health():
    return {"ok": True, "open": bool(_state["programs"])}


def _project_name_for(path):
    """由二进制路径派生稳定的 Ghidra 项目名（每个文件独立项目，可同时打开多个）。"""
    import hashlib
    digest = hashlib.sha1(os.path.abspath(path).encode("utf-8")).hexdigest()[:12]
    return "prog_" + digest


def handle_open(body):
    """打开（或切换到）一个程序。多程序模式：已打开的同路径程序直接切换激活。

    性能优化：同一文件再次打开时，通过 program_name 复用项目库中已有的
    分析成果（pyghidra 检测到同名程序则直接 openProgram，跳过重新导入与
    全量分析，从分钟级降到秒级）。
    """
    path = body.get("path")
    analyze = bool(body.get("analyze", False))
    if not path or not os.path.isfile(path):
        raise ApiError(400, "file not found: %s" % path)
    key = os.path.abspath(path)
    with _lock:
        if key in _state["programs"]:
            _state["active"] = key
            info = _program_info(_program())
            info["path"] = key
            return info
        try:
            from pathlib import Path
            root = Path(__file__).resolve().parent.parent
            ctx = pyghidra.open_program(
                path,
                project_location=str(root / "projects"),
                project_name=_project_name_for(path),
                analyze=analyze,  # 前端通常传 False：先秒开，再 POST /analyze 后台分析
                program_name=os.path.basename(path),  # 同名复用分析成果
            )
            flat = ctx.__enter__()
            program = flat.getCurrentProgram()
        except Exception as e:
            raise ApiError(500, "open failed: %s" % e)
        _state["programs"][key] = {"ctx": ctx, "program": program, "flat": flat,
                                   "analyzed": _program_analyzed(program)}
        _state["active"] = key
        info = _program_info(program)
        info["path"] = key
        info["analyzed"] = _program_analyzed(program)
        return info


def _program_analyzed(program):
    """程序是否已完成完整分析（Ghidra 官方标志；复用完整分析成果时为 True）。"""
    try:
        from ghidra.program.util import GhidraProgramUtilities
        return not GhidraProgramUtilities.shouldAskToAnalyze(program)
    except Exception:
        return True


def handle_analyze(body):
    """对指定（或当前激活）程序执行完整自动分析（后台调用方自行等待）。

    分析在全局锁内执行（与其它操作串行）；已分析过则直接跳过。
    force=true：强制重新分析（直接调 Java 端 analyzeAll 绕过"已分析"门槛，
    供"重新分析"按钮使用；已保存的重命名/注释保留）。
    """
    path = (body.get("path") or "").strip()
    force = bool(body.get("force", False))
    with _lock:
        entry = None
        if path:
            entry = _state["programs"].get(os.path.abspath(path))
        else:
            entry = _state["programs"].get(_state["active"])
        if entry is None:
            raise ApiError(404, "program not open")
        program = entry["program"]
        from ghidra.program.util import GhidraProgramUtilities
        if not force:
            if entry.get("analyzed"):
                return {"ok": True, "analyzed": True, "skipped": True}
            if not GhidraProgramUtilities.shouldAskToAnalyze(program):
                entry["analyzed"] = True
                return {"ok": True, "analyzed": True, "skipped": True}
        flat = entry.get("flat")
        if flat is None:
            raise ApiError(500, "flat api unavailable")
        print("analyze start%s: %s" % (" (force)" if force else "", program.getName()), flush=True)
        if force:
            try:
                # 直接调用 Java 端 analyzeAll，强制重跑完整分析
                flat.analyzeAll(program)
            except Exception as e:
                raise ApiError(500, "re-analyze failed: %s" % e)
        else:
            from pyghidra.core import _analyze_program
            _analyze_program(flat, program)
        entry["analyzed"] = True
        _save_locked()
        print("analyze done%s: %s" % (" (force)" if force else "", program.getName()), flush=True)
        return {"ok": True, "analyzed": True, "skipped": False, "forced": force}


def handle_activate(body):
    """切换当前激活程序。"""
    path = (body.get("path") or "").strip()
    if not path:
        raise ApiError(400, "path required")
    key = os.path.abspath(path)
    with _lock:
        if key not in _state["programs"]:
            raise ApiError(404, "program not open: %s" % path)
        _state["active"] = key
        info = _program_info(_program())
        info["path"] = key
        return info


def handle_programs():
    """列出当前打开的全部程序。"""
    items = []
    for key, entry in _state["programs"].items():
        try:
            name = entry["program"].getName()
        except Exception:
            name = os.path.basename(key)
        items.append({"path": key, "name": name, "active": key == _state["active"],
                      "analyzed": bool(entry.get("analyzed"))})
    return {"items": items, "active": _state["active"]}


def handle_upload(headers, raw):
    """接收浏览器上传的二进制文件内容，存到 runtime/tmp/uploads/，返回可 /open 的路径。"""
    import time
    from urllib.parse import unquote
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    up_dir = root / "runtime" / "tmp" / "uploads"
    up_dir.mkdir(parents=True, exist_ok=True)
    name = unquote(headers.get("X-File-Name") or "")
    name = os.path.basename(name)  # 防路径穿越
    if not name:
        name = "upload_%d.bin" % int(time.time())
    dest = up_dir / name
    dest.write_bytes(raw)
    return {"path": str(dest), "size": len(raw)}


def handle_export(query):
    """导出当前程序：格式 raw（内存字节拼接）/ xml（Ghidra 表示，可再导入）/ intelhex。

    产物写入 runtime/tmp/exports/，前端通过 /download?name=<file> 下载。
    修改（重命名/注释/补丁等）已保存在项目库中，导出会包含这些修改。
    注：Ghidra 12 已移除 ELF 重写导出器，二进制一律以 raw 输出。
    """
    fmt = (query.get("format", ["raw"])[0] or "raw").lower().strip()
    if fmt not in ("raw", "xml"):
        raise ApiError(400, "format must be raw|xml")
    name = query.get("name", [""])[0].strip() or ""
    with _lock:
        program = _program()
        if not name:
            name = program.getName()
        safe = os.path.basename(name)
        if not safe or safe in (".", ".."):
            raise ApiError(400, "bad export filename")
        ext = {"raw": ".bin", "xml": ".xml"}[fmt]
        if not safe.lower().endswith(ext):
            safe += ext
        export_dir = EXPORT_DIR
        try:
            export_dir.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            raise ApiError(500, "cannot create export dir: %s" % e)
        out = export_dir / safe
        out.write_bytes(b"\x00")  # 占用文件名；导出失败时删除
        try:
            if fmt == "raw":
                # 内存块按地址排序拼接（含 ELF 头/各 section 块，与原始文件字节一致）。
                # 个别块不可读（如 .BTF 偶发映射缺失）时填零保持相对偏移，并计数。
                mem = program.getMemory()
                chunks = []
                skipped = 0
                for b in sorted(mem.getBlocks(), key=lambda x: x.getStart().getOffset()):
                    size = b.getSize()
                    if size <= 0:
                        continue
                    try:
                        chunks.append(bytes(b.getBytes(b.getStart(), int(size))))
                    except Exception:
                        chunks.append(b"\x00" * int(size))
                        skipped += 1
                out.write_bytes(b"".join(chunks))
                if skipped:
                    print("export: %d unreadable block(s) zero-filled" % skipped, flush=True)
            else:
                from ghidra.util.task import ConsoleTaskMonitor
                from java.io import File
                if fmt == "xml":
                    from ghidra.app.util.exporter import XmlExporter
                    exporter = XmlExporter()
                # 类专属重载：export(File, DomainObject, AddressSetView, TaskMonitor)
                #（Ghidra 12 的 Exporter 接口 3 参实现对这些类抛 UnsupportedOperationException）
                addr_set = program.getMemory().getAllInitializedAddressSet()
                ok = exporter.export(File(str(out)), program, addr_set,
                                    ConsoleTaskMonitor())
                if not ok:
                    raise ApiError(500, "%s export failed" % fmt)
        except ApiError:
            try:
                out.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        except Exception as e:
            try:
                out.unlink(missing_ok=True)
            except OSError:
                pass
            raise ApiError(500, "export error: %s" % e)
        from urllib.parse import quote
        return {"ok": True, "name": safe, "size": out.stat().st_size,
                "format": fmt, "download": "/download?name=" + quote(safe)}


def handle_close(body=None):
    """关闭指定程序（body.path，可省略=关闭当前激活的程序）。"""
    body = body or {}
    path = (body.get("path") or "").strip()
    with _lock:
        if path:
            _close_one(os.path.abspath(path))
        else:
            key = _state["active"]
            if key:
                _close_one(key)
    return {"ok": True}


def handle_program():
    with _lock:
        info = _program_info(_program())
        info["path"] = _state["active"]
        info["analyzed"] = bool(_state["programs"].get(_state["active"], {}).get("analyzed"))
        return info


def handle_functions(query):
    q = query.get("query", [""])[0].lower()
    offset = int(query.get("offset", ["0"])[0])
    limit = min(int(query.get("limit", ["200"])[0]), 2000)
    with _lock:
        program = _program()
        out = []
        for f in program.getFunctionManager().getFunctions(True):
            if q and q not in f.getName().lower():
                continue
            out.append(_func_json(program, f))
        total = len(out)
        return {"total": total, "items": out[offset:offset + limit]}


def handle_function(query):
    addr = query.get("addr", [""])[0]
    decompile = query.get("decompile", ["0"])[0] in ("1", "true")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        f = program.getFunctionManager().getFunctionAt(a)
        if f is None:
            raise ApiError(404, "no function at %s" % addr)
        info = _func_json(program, f)
        info["size"] = f.getBody().getNumAddresses()
        info["comment"] = f.getComment()
        if decompile:
            info["decompiled"], info["decompTokens"] = _decompile_markup(program, f)
        return info


def handle_disasm(query):
    addr = query.get("addr", [""])[0]
    length = min(int(query.get("length", ["128"])[0]), 50000)
    offset = max(int(query.get("offset", ["0"])[0]), 0)
    with_pcode = query.get("pcode", ["0"])[0] in ("1", "true")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        listing = program.getListing()
        fm = program.getFunctionManager()
        from ghidra.program.model.listing import CodeUnit
        it = listing.getInstructions(a, True)
        rows = []
        n = 0
        skipped = 0
        while it.hasNext() and n < length:
            ins = it.next()
            if skipped < offset:
                skipped += 1
                continue
            refs = []
            for r in program.getReferenceManager().getReferencesFrom(ins.getAddress()):
                ref = {"to": str(r.getToAddress()), "type": str(r.getReferenceType())}
                f = fm.getFunctionAt(r.getToAddress())
                if f is not None:
                    ref["name"] = f.getName()
                refs.append(ref)
            addr = ins.getAddress()
            # Ghidra 式行信息：标签 / 所属函数 / 各类注释 / 函数签名
            label = _symbol_at(program.getSymbolTable(), addr)
            owner = fm.getFunctionContaining(addr)
            # operands: 纯操作数文本（Ghidra str(ins) 含助记符，前端已单独渲染 mnemonic）
            opnds = []
            for oi in range(ins.getNumOperands()):
                try:
                    opnds.append(ins.getDefaultOperandRepresentation(oi))
                except Exception:
                    opnds.append(str(ins.getOperandRef(oi)) if ins.getOperandRef(oi) is not None else "")
            row = {
                "address": str(addr),
                "bytes": bytes(ins.getBytes()).hex() if ins.getBytes() else "",
                "mnemonic": ins.getMnemonicString(),
                "operands": ", ".join(x for x in opnds if x),
                "refs": refs,
                "label": label,
                "funcName": owner.getName() if owner is not None else None,
                "comment": _comment_at(listing, CodeUnit.EOL_COMMENT, addr),
            }
            if owner is not None and str(owner.getEntryPoint()) == str(addr):
                row["funcSignature"] = str(owner.getSignature())
                try:
                    row["funcComment"] = owner.getComment() or None
                except Exception:
                    row["funcComment"] = None
            row["plateComment"] = _comment_at(listing, CodeUnit.PLATE_COMMENT, addr)
            row["preComment"] = _comment_at(listing, CodeUnit.PRE_COMMENT, addr)
            row["postComment"] = _comment_at(listing, CodeUnit.POST_COMMENT, addr)
            if with_pcode:
                pcode = []
                try:
                    pcode_ops = ins.getPcode()
                    if pcode_ops is not None:
                        for idx, pop in enumerate(pcode_ops):
                            if idx >= 6:
                                break
                            try:
                                pcode.append(str(pop))
                            except Exception:
                                pass
                except Exception:
                    pass
                row["pcode"] = pcode
            rows.append(row)
            n += 1
        return {"items": rows, "offset": offset}


def handle_xrefs(query):
    addr = query.get("addr", [""])[0]
    with _lock:
        program = _program()
        a = _addr(program, addr)
        mgr = program.getReferenceManager()
        to_list = []
        for r in mgr.getReferencesTo(a):
            to_list.append({"from": str(r.getFromAddress()), "type": str(r.getReferenceType())})
        from_list = []
        for r in mgr.getReferencesFrom(a):
            from_list.append({"to": str(r.getToAddress()), "type": str(r.getReferenceType())})
        return {"to": to_list, "from": from_list}


def handle_strings(query):
    offset = int(query.get("offset", ["0"])[0])
    limit = min(int(query.get("limit", ["200"])[0]), 2000)
    q = query.get("query", [""])[0].lower()
    with _lock:
        program = _program()
        from ghidra.program.model.data import StringDataType
        listing = program.getListing()
        out = []
        for data in listing.getDefinedData(True):
            dt = data.getDataType()
            if isinstance(dt, StringDataType) or dt.getName().lower() in ("string", "unicode"):
                val = str(data.getDefaultValueRepresentation())
                if q and q not in val.lower():
                    continue
                out.append({
                    "address": str(data.getAddress()),
                    "value": val,
                })
            if len(out) >= offset + limit:
                break
        total = len(out)
        return {"total": total, "items": out[offset:offset + limit]}


def handle_search_scalars(query):
    """立即数搜索：匹配指令操作数中的标量（如 0x1f、12345）。"""
    q = query.get("value", [""])[0].strip().lower()
    limit = min(int(query.get("limit", ["200"])[0]), 2000)
    if not q:
        raise ApiError(400, "bad scalar value")
    try:
        target = int(q, 0)  # 支持 0x 前缀
    except ValueError:
        raise ApiError(400, "bad scalar value: %s" % q)
    with _lock:
        program = _program()
        listing = program.getListing()
        items = []
        it = listing.getInstructions(True)
        while it.hasNext() and len(items) < limit:
            ins = it.next()
            for i in range(ins.getNumOperands()):
                try:
                    scalar = ins.getScalar(i)
                except Exception:
                    continue
                if scalar is not None and scalar.getValue() == target:
                    items.append({
                        "address": str(ins.getAddress()),
                        "value": str(ins),
                    })
                    break
        return {"total": len(items), "items": items}


def handle_imports():
    with _lock:
        program = _program()
        out = []
        for sym in program.getSymbolTable().getExternalSymbols():
            out.append({"name": sym.getName(), "path": str(sym.getParentNamespace().getName(False))})
            if len(out) >= 1000:
                break
        return {"items": out}


def handle_segments():
    with _lock:
        program = _program()
        out = []
        for block in program.getMemory().getBlocks():
            out.append({
                "name": block.getName(),
                "start": str(block.getStart()),
                "end": str(block.getEnd()),
                "size": block.getSize(),
                "read": block.isRead(),
                "write": block.isWrite(),
                "execute": block.isExecute(),
            })
        return {"items": out}


def handle_rename_function(body):
    addr = body.get("addr")
    name = body.get("name")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        f = program.getFunctionManager().getFunctionAt(a)
        if f is None:
            raise ApiError(404, "no function at %s" % addr)
        from ghidra.program.model.symbol import SourceType
        try:
            old_name = f.getName()
            f.setName(name, SourceType.USER_DEFINED)
        except Exception as e:
            raise ApiError(422, "rename failed: %s" % e)
        _undo_push("rename_function", {"addr": addr, "old": old_name, "new": name})
        return {"ok": True, "name": f.getName()}


def handle_comment(body):
    addr = body.get("addr")
    text = body.get("text", "")
    ctype = str(body.get("type", "EOL")).upper()
    with _lock:
        program = _program()
        a = _addr(program, addr)
        from ghidra.program.model.listing import CodeUnit
        ctypes = {
            "EOL": CodeUnit.EOL_COMMENT,
            "PRE": CodeUnit.PRE_COMMENT,
            "PLATE": CodeUnit.PLATE_COMMENT,
            "POST": CodeUnit.POST_COMMENT,
            "REPEATABLE": CodeUnit.REPEATABLE_COMMENT,
        }
        const = ctypes.get(ctype)
        if const is None:
            raise ApiError(400, "bad comment type: %s" % ctype)
        try:
            old = program.getListing().getComment(const, a)
            program.getListing().setComment(a, const, text)
        except Exception as e:
            raise ApiError(422, "comment failed: %s" % e)
        _undo_push("comment", {"addr": addr, "type": ctype, "old": old if old else "", "new": text})
        return {"ok": True, "type": ctype}


def handle_function_signature(body):
    """修改函数签名（返回类型 + 参数列表），签名格式如: int foo(char *s, uint n)"""
    addr = body.get("addr")
    signature = body.get("signature", "")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        f = program.getFunctionManager().getFunctionAt(a)
        if f is None:
            raise ApiError(404, "no function at %s" % addr)
        import re
        from ghidra.program.model.symbol import SourceType
        try:
            m = re.match(r'\s*([A-Za-z_][\w\s\*]*?)\s+(\w+)\s*\((.*)\)\s*$', signature, re.S)
            if m is None:
                raise ApiError(422, "无法解析签名（支持格式如: int foo(int a, uint n)）")
            ret_name = m.group(1).strip()
            params_text = m.group(3).strip()
            dtm = program.getDataTypeManager()
            alias = {"unsigned int": "uint", "unsigned long": "ulong",
                     "unsigned short": "ushort", "unsigned char": "uchar",
                     "long long": "longlong", "signed char": "char"}
            ret_name = alias.get(ret_name, ret_name)
            ret_dt = _find_type(dtm, ret_name)
            if ret_dt is None:
                raise ApiError(404, "返回类型不存在: %s" % ret_name)
            param_defs = []
            if params_text and params_text != "void":
                for part in params_text.split(","):
                    part = part.strip()
                    if not part:
                        continue
                    pm = re.match(r'([A-Za-z_][\w\s\*]*?)\s+(\w+)$', part)
                    ptype_str = pm.group(1).strip() if pm else part
                    pname = pm.group(2) if pm else ""
                    ptype_str = alias.get(ptype_str, ptype_str)
                    pdt = _find_type(dtm, ptype_str)
                    if pdt is None:
                        raise ApiError(404, "参数类型不存在: %s" % ptype_str)
                    param_defs.append((pname, pdt))
            from java.util import ArrayList
            from ghidra.program.model.listing import ParameterImpl, Function
            old_sig = str(f.getSignature())
            plist = ArrayList()
            for pname, pdt in param_defs:
                plist.add(ParameterImpl(pname, pdt, program))
            f.setReturnType(ret_dt, SourceType.USER_DEFINED)
            f.replaceParameters(plist, Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                                True, SourceType.USER_DEFINED)
        except ApiError:
            raise
        except Exception as e:
            raise ApiError(422, "signature failed: %s" % e)
        _undo_push("signature", {"addr": addr, "old": old_sig, "new": str(f.getSignature())})
        return {"ok": True, "signature": str(f.getSignature())}


def handle_type(body):
    """在地址处创建指定类型的数据（先取消已有定义/指令）"""
    addr = body.get("addr")
    type_name = body.get("type", "")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        dtm = program.getDataTypeManager()
        dt = _find_type(dtm, type_name)
        if dt is None:
            raise ApiError(404, "data type not found: %s" % type_name)
        listing = program.getListing()
        try:
            # 清除目标地址起 64 字节范围内的所有既有代码单元（数据/指令）
            listing.clearCodeUnits(a, a.add(63), False)
            listing.createData(a, dt)
        except Exception as e:
            raise ApiError(422, "createData failed: %s" % e)
        return {"ok": True}


def handle_undefine(body):
    addr = body.get("addr")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        try:
            program.getListing().clearCodeUnits(a, a, False)
        except Exception as e:
            raise ApiError(422, "undefine failed: %s" % e)
        return {"ok": True}


def handle_symbol_rename(body):
    addr = body.get("addr")
    name = body.get("name", "")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        from ghidra.program.model.symbol import SourceType
        try:
            old = _symbol_at(program.getSymbolTable(), a)
            program.getSymbolTable().createLabel(a, name, SourceType.USER_DEFINED)
        except Exception as e:
            raise ApiError(422, "rename symbol failed: %s" % e)
        if old is not None:
            _undo_push("symbol", {"addr": addr, "old": old, "new": name})
        return {"ok": True}


def handle_datatypes(query):
    q = query.get("query", [""])[0].lower()
    limit = min(int(query.get("limit", ["200"])[0]), 1000)
    with _lock:
        program = _program()
        dtm = program.getDataTypeManager()
        from ghidra.program.model.data import CategoryPath
        out = []
        seen = set()

        def _as_list(obj):
            if obj is None:
                return []
            if hasattr(obj, "hasNext"):
                result = []
                while obj.hasNext():
                    result.append(obj.next())
                return result
            try:
                return list(obj)
            except Exception:
                return []

        def walk(category):
            if category is None or len(out) >= limit:
                return
            try:
                for sub in _as_list(category.getCategories()):
                    walk(sub)
            except Exception:
                pass
            try:
                for dt in _as_list(category.getDataTypes()):
                    name = str(dt.getName())
                    if q and q not in name.lower():
                        continue
                    try:
                        # 使用规范化路径（与 detail 返回一致），避免 root 投影
                        # 导致列表 path 与真实类别不符、双击打不开
                        path = _dtype_path(dt)
                    except Exception:
                        path = "/" + name
                    key = (name, path)
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append({"name": name, "path": path})
                    if len(out) >= limit:
                        return
            except Exception:
                pass

        walk(dtm.getCategory(CategoryPath.ROOT))
        return {"items": out}


def _dtype_path(d):
    """不同类型实现取路径方法不一（getPathName/getDataTypePath/getPath），统一包装。"""
    try:
        return str(d.getPathName())
    except Exception:
        pass
    for m in ("getDataTypePath", "getPath"):
        try:
            return str(getattr(d, m)().getPath())
        except Exception:
            pass
    return str(d.getName() or "")


def _walk_find_type(dtm, category, name, full_path=None):
    """递归在 category 下按名字（或全路径）查找数据类型，返回 category 中列出的对象。

    用于 cparse 内置/归档类型：getDataType(path) 常常取不到（它们在程序 dtm
    中以未解析/归档引用形式存在），但 category 遍历能列出并拿到可用实例。
    """
    try:
        for sub in _as_dt_list(category.getCategories()):
            hit = _walk_find_type(dtm, sub, name, full_path)
            if hit is not None:
                return hit
    except Exception:
        pass
    try:
        for dt in _as_dt_list(category.getDataTypes()):
            try:
                if str(dt.getName()) == name:
                    return dt
            except Exception:
                pass
            if full_path:
                try:
                    if str(dt.getPath().getPath()) == full_path:
                        return dt
                except Exception:
                    pass
    except Exception:
        pass
    return None


def _dtype_by_path(program, path):
    """按路径（'/A/B/Name' 或 'Name'）解析数据类型，找不到抛 404。"""
    dtm = program.getDataTypeManager()
    d = dtm.getDataType(path) or dtm.getDataType("/" + path.lstrip("/"))
    if d is not None:
        return d
    # 兜底：cparse 内置/归档类型（如 glibc 头的 __rlimit_resource、termios）
    # 递归遍历 root 类别拿真实对象（与 /datatypes 列表同源）
    name = (path.split("/")[-1] or path).rstrip("* ").strip()
    if name:
        try:
            from ghidra.program.model.data import CategoryPath
            hit = _walk_find_type(dtm, dtm.getCategory(CategoryPath.ROOT), name, path)
            if hit is not None:
                return hit
        except Exception:
            pass
    raise ApiError(404, "data type not found: %s" % path)


def _dtype_kind(d):
    """返回结构体/联合/枚举类别；无法判定时返回 None。"""
    if hasattr(d, "getNames") and hasattr(d, "getValue"):
        return "enum"
    if hasattr(d, "getComponents"):
        try:
            from ghidra.program.model.data import Union
            if isinstance(d, Union):
                return "union"
        except Exception:
            pass
        # 联合的成员全部从 offset 0 开始
        comps = [c for c in _as_dt_list(d.getComponents())]
        if comps and all(c.getOffset() == 0 for c in comps):
            return "union"
        return "structure"
    return None


def _as_dt_list(obj):
    """把 Ghidra 数组/迭代器统一转成 Python list；失败返回 []。"""
    if obj is None:
        return []
    if hasattr(obj, "hasNext"):
        out = []
        while obj.hasNext():
            out.append(obj.next())
        return out
    try:
        return list(obj)
    except Exception:
        return []


def handle_datatype_detail(query):
    """查看结构体/联合/枚举的成员明细。"""
    path = query.get("path", [""])[0]
    if not path:
        raise ApiError(400, "path required")
    with _lock:
        program = _program()
        d = _dtype_by_path(program, path)
        kind = _dtype_kind(d)
        out = {"path": _dtype_path(d), "name": d.getName(),
               "size": int(d.getLength()), "kind": kind}
        try:
            out["comment"] = d.getComment() or None
        except Exception:
            out["comment"] = None
        if kind == "enum":
            names = _as_dt_list(d.getNames())
            out["items"] = [{"name": str(n), "value": _enum_value(d, n)} for n in names]
        elif kind in ("structure", "union"):
            comps = []
            for c in _as_dt_list(d.getComponents()):
                try:
                    try:
                        fname = c.getFieldName()
                    except Exception:
                        fname = None
                    comps.append({
                        "name": str(fname) if fname else None,
                        "type": str(c.getDataType().getName()),
                        "offset": int(c.getOffset()),
                        "size": int(c.getLength()),
                    })
                except Exception:
                    pass
            out["items"] = comps
        else:
            out["items"] = []
        return out


def _enum_value(en, name):
    try:
        return int(en.getValue(name))
    except Exception:
        return None


def handle_datatype_new(body):
    """新建结构体/联合/枚举（程序的数据类型管理器）。"""
    kind = (body.get("kind") or "").lower()
    name = (body.get("name") or "").strip()
    category = (body.get("category") or "").strip() or "/"
    if kind not in ("structure", "union", "enum"):
        raise ApiError(400, "kind must be structure|union|enum")
    if not name or "/" in name or " " in name.strip():
        raise ApiError(400, "bad data type name")
    try:
        with _lock:
            program = _program()
            dtm = program.getDataTypeManager()
            from ghidra.program.model.data import CategoryPath, DataTypeConflictHandler
            cat_path = CategoryPath(category) if category != "/" else CategoryPath.ROOT
            cat = dtm.getCategory(cat_path)
            if cat is None:
                raise ApiError(404, "category not found: %s" % category)
            full = ("/" + name) if category == "/" \
                else ("/" + category.strip("/") + "/" + name)
            existing = dtm.getDataType(full)
            if existing is not None:
                raise ApiError(409, "data type already exists: %s" % name)
            from ghidra.program.model.data import StructureDataType, UnionDataType, EnumDataType
            if kind == "structure":
                dt = StructureDataType(cat_path, name, 0)
            elif kind == "union":
                dt = UnionDataType(cat_path, name)
            else:
                dt = EnumDataType(cat_path, name, 4)
            resolved = dtm.resolve(dt, DataTypeConflictHandler.REPLACE_HANDLER)
            _save_locked()
            return {"ok": True, "path": _dtype_path(resolved),
                    "kind": kind, "name": name}
    except ApiError:
        raise
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise ApiError(500, "datatype create failed: %s" % e)


def handle_datatype_delete(body):
    path = (body.get("path") or "").strip()
    if not path:
        raise ApiError(400, "path required")
    with _lock:
        program = _program()
        d = _dtype_by_path(program, path)
        dtm = program.getDataTypeManager()
        if dtm.remove(d):
            _save_locked()
            return {"ok": True, "path": path}
        raise ApiError(422, "delete failed (type in use?)")


def handle_datatype_member(body):
    """结构体/联合/枚举成员的增删改。

    op: add / remove / rename / value
    结构体/联合 add: {name, type}；remove/rename: {member, newName?}
    枚举    add: {name, value}；value: {member, value}；remove/rename: {member, newName?}
    """
    path = (body.get("path") or "").strip()
    op = (body.get("op") or "").lower()
    if not path or op not in ("add", "remove", "rename", "value"):
        raise ApiError(400, "path and op(add|remove|rename|value) required")
    with _lock:
        program = _program()
        d = _dtype_by_path(program, path)
        kind = _dtype_kind(d)
        if kind == "enum":
            if op == "add":
                name = (body.get("name") or "").strip()
                if not name:
                    raise ApiError(400, "member name required")
                value = int(body.get("value", 0))
                d.add(name, value)
                _save_locked()
                return {"ok": True, "kind": "enum", "member": name, "value": value}
            member = (body.get("member") or "").strip()
            if not member:
                raise ApiError(400, "member name required")
            if op == "remove":
                d.remove(member)
            elif op == "value":
                val = int(body.get("value", 0))
                try:
                    d.setValue(member, val)
                except Exception:
                    d.remove(member)
                    d.add(member, val)
            elif op == "rename":
                new_name = (body.get("newName") or "").strip()
                if not new_name:
                    raise ApiError(400, "newName required")
                val = _enum_value(d, member)
                d.remove(member)
                d.add(new_name, val)
            _save_locked()
            return {"ok": True, "kind": "enum"}
        if kind not in ("structure", "union"):
            raise ApiError(422, "not an editable composite type")
        if op == "add":
            name = (body.get("name") or "").strip() or None
            type_name = (body.get("type") or "").strip()
            if not type_name:
                raise ApiError(400, "member type required")
            dt = _find_type(program.getDataTypeManager(), type_name)
            if dt is None:
                raise ApiError(404, "member type not found: %s" % type_name)
            d.add(dt, name, None)
            _save_locked()
            return {"ok": True, "kind": kind, "member": name or dt.getName()}
        member = (body.get("member") or "").strip()
        comp = None
        for c in _as_dt_list(d.getComponents()):
            try:
                fname = c.getFieldName() or c.getDefaultFieldName()
            except Exception:
                fname = None
            if fname == member:
                comp = c
                break
        if comp is None:
            raise ApiError(404, "member not found: %s" % member)
        if op == "remove":
            try:
                d.delete(comp)
            except Exception:
                d.deleteAtOffset(comp.getOffset())
        elif op == "rename":
            new_name = (body.get("newName") or "").strip()
            if not new_name:
                raise ApiError(400, "newName required")
            d.rename(comp, new_name)
        elif op == "value":
            raise ApiError(422, "value op is only for enums")
        _save_locked()
        return {"ok": True, "kind": kind}


def handle_decompile_rename(body):
    """重命名伪代码中的局部符号（变量/参数），返回新伪代码。"""
    addr = body.get("addr")
    old_name = body.get("oldName", "")
    new_name = body.get("newName", "")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        f = program.getFunctionManager().getFunctionAt(a)
        if f is None:
            raise ApiError(404, "no function at %s" % addr)
        from ghidra.app.decompiler import DecompInterface
        from ghidra.util.task import ConsoleTaskMonitor
        from ghidra.program.model.symbol import SourceType
        decomp = DecompInterface()
        try:
            decomp.openProgram(program)
            res = decomp.decompileFunction(f, 30, ConsoleTaskMonitor())
            if not res.decompileCompleted():
                raise ApiError(422, "decompile failed")
            from ghidra.program.model.symbol import SourceType, SymbolTable
            st = program.getSymbolTable()
            sym = st.getVariableSymbol(old_name, f)
            if sym is None:
                raise ApiError(404, "局部符号不存在: %s" % old_name)
            sym.setName(new_name, SourceType.USER_DEFINED)
            _undo_push("decompile_rename", {"addr": addr, "old": old_name, "new": new_name})
            res2 = decomp.decompileFunction(f, 30, ConsoleTaskMonitor())
            code = ""
            if res2.decompileCompleted():
                code = res2.getDecompiledFunction().getC()
            return {"ok": True, "decompiled": code}
        finally:
            decomp.dispose()


def handle_cfg(query):
    """函数控制流图：节点=基本块，边=跳转关系（BFS 层级布局由前端完成）。"""
    addr = query.get("addr", [""])[0]
    with _lock:
        program = _program()
        a = _addr(program, addr)
        f = program.getFunctionManager().getFunctionAt(a)
        if f is None:
            raise ApiError(404, "no function at %s" % addr)
        from ghidra.program.model.block import BasicBlockModel
        from ghidra.util.task import ConsoleTaskMonitor
        model = BasicBlockModel(program)
        # getCodeBlocksContaining / getDestinations 返回 Java Iterator（非 Iterable），
        # jpype 无法直接 list()/for 迭代，必须手动 hasNext()/next()。
        blocks = []
        block_it = model.getCodeBlocksContaining(f.getBody(), ConsoleTaskMonitor())
        while block_it.hasNext():
            blocks.append(block_it.next())
        nodes = []
        index = {}  # 起始地址字符串 -> 节点 id（Java 对象作 key 不可靠）
        entry = 0
        listing = program.getListing()
        for i, b in enumerate(blocks):
            start = str(b.getMinAddress())
            end = str(b.getMaxAddress())
            index[start] = i
            if start == str(f.getEntryPoint()):
                entry = i
            # 基本块内前若干条指令：原版 Function Graph 每个顶点内展示汇编
            instructions = []
            try:
                ins_it = listing.getInstructions(b.getMinAddress(), True)
                while ins_it.hasNext() and len(instructions) < 12:
                    ins = ins_it.next()
                    try:
                        if ins.getAddress().compareTo(b.getMaxAddress()) > 0:
                            break
                    except Exception:
                        pass
                    try:
                        opnds = []
                        for oi in range(ins.getNumOperands()):
                            try:
                                opnds.append(ins.getDefaultOperandRepresentation(oi))
                            except Exception:
                                opnds.append("")
                        instructions.append({
                            "address": str(ins.getAddress()),
                            "mnemonic": ins.getMnemonicString(),
                            "operands": ", ".join(x for x in opnds if x),
                        })
                    except Exception:
                        continue
            except Exception:
                pass
            nodes.append({
                "id": i,
                "start": start,
                "end": end,
                "instructions": instructions,
            })
        edges = []
        seen = set()
        for b in blocks:
            dest_it = b.getDestinations(ConsoleTaskMonitor())
            while dest_it.hasNext():
                dest = dest_it.next()
                d = dest.getDestinationBlock()
                dst_start = str(d.getMinAddress())
                if dst_start in index:
                    key = (index[str(b.getMinAddress())], index[dst_start])
                    if key not in seen:
                        seen.add(key)
                        edges.append({
                            "from": key[0],
                            "to": key[1],
                            "type": str(dest.getFlowType()),
                        })
        return {"entry": entry, "nodes": nodes, "edges": edges}


def handle_search_symbols(query):
    """全局符号搜索：按名字模糊匹配（Java Iterator 手动遍历）。"""
    q = query.get("query", [""])[0].lower()
    limit = min(int(query.get("limit", ["200"])[0]), 2000)
    with _lock:
        program = _program()
        items = []
        it = program.getSymbolTable().getAllSymbols(True)
        while it.hasNext() and len(items) < limit:
            s = it.next()
            if q and q not in s.getName().lower():
                continue
            items.append({
                "name": s.getName(),
                "address": str(s.getAddress()),
                "type": str(s.getSymbolType()),
            })
        return {"total": len(items), "items": items}


def handle_search_bytes(query):
    """精确字节序列搜索（findBytes，正向，返回命中地址）。"""
    import re
    hexs = query.get("hex", [""])[0]
    limit = min(int(query.get("limit", ["200"])[0]), 2000)
    clean = re.sub(r"[\s:,_-]", "", hexs)
    if not clean or len(clean) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", clean):
        raise ApiError(400, "bad hex pattern")
    with _lock:
        program = _program()
        from ghidra.util.task import ConsoleTaskMonitor
        memory = program.getMemory()
        pattern = bytes.fromhex(clean)
        # Ghidra 12 findBytes 返回单个 Address（首个命中），需循环推进取全部
        items = []
        cur = memory.getMinAddress()
        end = memory.getMaxAddress()
        while len(items) < limit:
            hit = memory.findBytes(cur, end, pattern, None, True, ConsoleTaskMonitor())
            if hit is None:
                break
            items.append({"address": str(hit)})
            cur = hit.add(1)
        return {"total": len(items), "items": items}


def handle_hex(query):
    """十六进制视图：从 addr 起连续 length 字节，按 16 字节一行返回 hex+ascii。"""
    addr = query.get("addr", [""])[0]
    length = min(int(query.get("length", ["256"])[0]), 4096)
    with _lock:
        program = _program()
        a = _addr(program, addr)
        memory = program.getMemory()
        from jpype import JArray, JByte
        data = b""
        cur = a
        remaining = length
        while remaining > 0:
            try:
                # Ghidra 12 无 getBytes(Address,int) 重载，须先建 byte[] 缓冲
                buf = JArray(JByte)(min(remaining, 256))
                n = memory.getBytes(cur, buf)
                if n <= 0:
                    break
                chunk = bytes(buf[:n])
            except Exception:
                break
            data += chunk
            cur = cur.add(n)
            remaining -= n
        rows = []
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            rows.append({
                "address": str(a.add(i)),
                "hex": " ".join("%02x" % b for b in chunk),
                "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk),
            })
        return {"start": str(a), "length": len(data), "rows": rows}


def _jbyte_array(data):
    """bytes -> Java byte[]（Java byte 有符号，>127 的需转负值）。"""
    from jpype import JArray, JByte
    buf = JArray(JByte)(len(data))
    for i, b in enumerate(data):
        buf[i] = b if b < 128 else b - 256
    return buf


def _patch_bytes(address, data):
    """向内存写字节（不记录 undo，仅底层写入；供 patch 的 undo/redo 复用）。

    先清除目标范围内的已定义指令/数据（Ghidra 禁止直接覆盖指令字节），
    校验与 setBytes 由调用方完成。
    """
    program = _state["programs"].get(_state["active"], {}).get("program")
    if program is None:
        raise ApiError(409, "no program opened")
    memory = program.getMemory()
    _clear_code_at(program, address, len(data))
    written = memory.setBytes(address, _jbyte_array(data))
    return written


def _clear_code_at(program, address, length):
    """清除 [address, address+length) 及其交叠的完整指令/数据定义，避免 setBytes 冲突。"""
    try:
        listing = program.getListing()
        # 目标地址处已存在的 code unit 可能比要写入的长度更长，扩大到完整单元
        cu = listing.getCodeUnitAt(address)
        if cu is not None:
            try:
                a0 = cu.getMinAddress()
                a1 = cu.getMaxAddress()
                if a0 is not None and a1 is not None:
                    address = a0
                    length = max(length, int(a1.subtract(a0)) + 1)
            except Exception:
                pass
        listing.clearCodeUnits(address, address.add(length - 1), False)
    except Exception as e:
        print("clear_code_at failed: %s" % e, flush=True)


def handle_memory_patch(body):
    """覆盖指定地址的字节（Patch Data）。bytes 为十六进制字符串（可含空格/0x）。

    修改即时保存到项目库，并进入撤销栈（Ctrl+Z 可撤销）。
    """
    addr = (body.get("addr") or "").strip()
    raw = (body.get("bytes") or "").strip()
    if not addr or not raw:
        raise ApiError(400, "addr and bytes required")
    hex_str = raw.replace("0x", "").replace(",", " ")
    data = bytes.fromhex(hex_str) if all(c in "0123456789abcdefABCDEF \t" for c in hex_str) else None
    if data is None or not data:
        raise ApiError(400, "bad byte hex: %s" % raw)
    with _lock:
        program = _program()
        a = _addr(program, addr)
        memory = program.getMemory()
        old_buf = _jbyte_array(b"\x00" * len(data))
        try:
            n = memory.getBytes(a, old_buf)
        except Exception:
            n = -1
        old = bytes((x & 0xFF for x in old_buf[:n])) if n > 0 else b""
        try:
            _patch_bytes(a, data)
            written = len(data)
        except Exception as e:
            raise ApiError(500, "patch failed: %s" % e)
        _undo_push("patch", {"addr": addr, "old": old.hex(), "new": data.hex()})
        _save_locked()
        return {"ok": True, "addr": addr, "written": written,
                "old": old.hex(), "new": data.hex()}


def _code_unit_type_name(program, addr):
    """返回 addr 处已定义 code unit 的数据类型名（数据），无则 None。"""
    try:
        d = program.getListing().getDataAt(addr)
        if d is not None and d.getDataType() is not None:
            return str(d.getDataType().getName())
    except Exception:
        pass
    return None


def _define_data(program, addr, type_name, push_undo=True):
    """在 addr 处定义指定类型的数据（先清除冲突区域）。返回 (ok, length, old_type)。"""
    from ghidra.program.model.data import CategoryPath, DataTypeConflictHandler
    dtm = program.getDataTypeManager()
    dt = dtm.getDataType(type_name) or dtm.getDataType("/" + type_name.lstrip("/"))
    if dt is None and "/" not in type_name:
        dt = _find_type(dtm, type_name)
    if dt is None:
        raise ApiError(404, "data type not found: %s" % type_name)
    pt = dt.getPreferredLength() if hasattr(dt, "getPreferredLength") else dt.getLength()
    length = max(1, int(pt or dt.getLength() or 1))
    listing = program.getListing()
    # 记录旧状态（undo 用）
    old_type = _code_unit_type_name(program, addr)
    old_len = 0
    old_ins = listing.getInstructionAt(addr)
    if old_ins is not None:
        old_len = int(old_ins.getLength())
    elif old_type:
        old_len = length
    _clear_code_at(program, addr, length)
    listing.createData(addr, dt)
    if push_undo:
        _undo_push("code_define", {"addr": str(addr), "oldType": old_type,
                                   "oldLen": old_len, "newType": type_name,
                                   "wasInstruction": old_ins is not None})
    _save_locked()
    return True, length, old_type


def handle_code_disassemble(body):
    """在地址处反汇编（对齐 Ghidra D 键）。"""
    addr = (body.get("addr") or "").strip()
    if not addr:
        raise ApiError(400, "addr required")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        listing = program.getListing()
        was_data = listing.getDataAt(a) is not None
        old_len = 0
        old_type = _code_unit_type_name(program, a)
        old_ins = listing.getInstructionAt(a)
        if old_ins is not None:
            return {"ok": True, "already": True}
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.util.task import ConsoleTaskMonitor
        if was_data:
            old_len = old_len or 1
        _clear_code_at(program, a, 1)
        cmd = DisassembleCommand(a, None, True)
        if not cmd.applyTo(program):
            raise ApiError(422, "disassemble failed at %s" % addr)
        _undo_push("code_define", {"addr": addr, "oldType": old_type,
                                   "oldLen": old_len, "newType": "disasm",
                                   "wasInstruction": old_ins is not None})
        _save_locked()
        return {"ok": True, "addr": addr}


INT_CYCLE = ["byte", "word", "dword", "qword"]


def handle_code_cycle_integer(body):
    """循环切换整数类型（对齐 Ghidra B 键）：byte→word→dword→qword→byte…"""
    addr = (body.get("addr") or "").strip()
    if not addr:
        raise ApiError(400, "addr required")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        cur = _code_unit_type_name(program, a)
        idx = INT_CYCLE.index(cur) if cur in INT_CYCLE else -1
        nxt = INT_CYCLE[(idx + 1) % len(INT_CYCLE)]
        _define_data(program, a, nxt)
        return {"ok": True, "addr": addr, "type": nxt}


def handle_code_cycle_string(body):
    """循环切换字符串类型（对齐 Ghidra ' 键）：char ↔ string。"""
    addr = (body.get("addr") or "").strip()
    if not addr:
        raise ApiError(400, "addr required")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        cur = _code_unit_type_name(program, a)
        nxt = "char" if cur in ("string",) else "string"
        _define_data(program, a, nxt)
        return {"ok": True, "addr": addr, "type": nxt}


def handle_code_make_array(body):
    """把地址处的数据定义为数组（对齐 Ghidra M 键），count 为元素个数。"""
    addr = (body.get("addr") or "").strip()
    count = int(body.get("count", 0) or 0)
    if not addr:
        raise ApiError(400, "addr required")
    if count < 1 or count > 65536:
        raise ApiError(400, "count must be 1..65536")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        cur = _code_unit_type_name(program, a) or "byte"
        from ghidra.program.model.data import ArrayDataType
        dtm = program.getDataTypeManager()
        elem = dtm.getDataType("/" + cur) or dtm.getDataType(cur)
        if elem is None:
            elem = _find_type(dtm, cur)
        if elem is None:
            raise ApiError(404, "element type not found: %s" % cur)
        arr = ArrayDataType(elem, count, elem.getLength() * count)
        _clear_code_at(program, a, count * max(1, elem.getLength()))
        listing = program.getListing()
        listing.createData(a, arr)
        _undo_push("code_define", {"addr": addr, "oldType": cur,
                                   "oldLen": 0, "newType": "%s[%d]" % (cur, count),
                                   "wasInstruction": False})
        _save_locked()
        return {"ok": True, "addr": addr, "type": "%s[%d]" % (cur, count)}


def handle_callgraph(query=None):
    """函数调用图：从入口函数做 BFS，返回入口可达的调用关系子图。

    大程序会截断：limit 控制最多返回的函数节点数，edgeLimit 控制最多返回的边数。
    getCalledFunctions 只对最终包含在子图内的函数调用一次，避免全量遍历卡死。
    """
    query = query or {}
    limit = min(int(query.get("limit", ["200"])[0]), 2000)
    edge_limit = min(int(query.get("edgeLimit", ["1000"])[0]), 5000)
    with _lock:
        program = _program()
        from ghidra.util.task import ConsoleTaskMonitor
        fm = program.getFunctionManager()

        funcs = []
        entry = None
        it = fm.getFunctions(True)
        while it.hasNext():
            f = it.next()
            funcs.append(f)
            if entry is None and f.getName() in ("_start", "entry", "main"):
                entry = f
        if not funcs:
            return {"nodes": [], "edges": [], "totalFunctions": 0,
                    "includedFunctions": 0, "truncated": False}
        if entry is None:
            entry = funcs[0]
        func_index = {str(f.getEntryPoint()): f for f in funcs}
        print("callgraph: total_functions=%d limit=%d edge_limit=%d entry=%s" %
              (len(funcs), limit, edge_limit, entry.getName()), flush=True)

        included = []
        seen = set()
        queue = [entry]
        head = 0
        calls = {}   # 入口可达子图内每个函数的被调用地址列表（只计算一次）
        while head < len(queue) and len(included) < limit:
            f = queue[head]
            head += 1
            addr = str(f.getEntryPoint())
            if addr in seen:
                continue
            seen.add(addr)
            included.append(f)
            called = f.getCalledFunctions(ConsoleTaskMonitor())
            callee_addrs = []
            for callee in called:
                ca = str(callee.getEntryPoint())
                if ca not in func_index:
                    continue  # 外部/导入函数不进入节点集
                callee_addrs.append(ca)
                if ca not in seen:
                    queue.append(func_index[ca])
            calls[addr] = callee_addrs

        nodes = []
        node_id = {}
        for i, f in enumerate(included):
            addr = str(f.getEntryPoint())
            node_id[addr] = i
            nodes.append({
                "id": i,
                "name": f.getName(),
                "address": addr,
                "size": f.getBody().getNumAddresses(),
            })

        edges = []
        edge_seen = set()
        truncated = len(included) < len(funcs)
        for f in included:
            from_id = node_id[str(f.getEntryPoint())]
            for ca in calls.get(str(f.getEntryPoint()), []):
                to_id = node_id.get(ca)
                if to_id is None:
                    continue
                key = (from_id, to_id)
                if key in edge_seen:
                    continue
                if len(edges) >= edge_limit:
                    truncated = True
                    break
                edge_seen.add(key)
                edges.append({"from": from_id, "to": to_id})
            if len(edges) >= edge_limit:
                truncated = True
                break

        print("callgraph: included_functions=%d edges=%d truncated=%s" %
              (len(nodes), len(edges), truncated), flush=True)
        return {
            "nodes": nodes,
            "edges": edges,
            "totalFunctions": len(funcs),
            "includedFunctions": len(nodes),
            "truncated": truncated,
        }


def handle_bookmarks(query=None):
    """GET /bookmarks：列出当前程序全部书签。"""
    with _lock:
        program = _program()
        bm = program.getBookmarkManager()
        items = []
        it = bm.getBookmarksIterator()
        while it.hasNext():
            b = it.next()
            try:
                btype = str(b.getTypeString())
            except Exception:
                btype = str(b.getType())
            items.append({
                "address": str(b.getAddress()),
                "type": btype,
                "category": str(b.getCategory()),
                "comment": str(b.getComment()),
            })
        return {"items": items}


def handle_bookmark_set(body):
    addr = body.get("addr")
    comment = body.get("comment", "")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        from ghidra.program.model.listing import BookmarkType
        bm = program.getBookmarkManager()
        old_comment = None
        it = bm.getBookmarksIterator()
        for b in _iter_all(it):
            if b.getAddress().equals(a):
                old_comment = b.getComment()
                break
        bm.setBookmark(a, BookmarkType.NOTE, "user", comment)
        _undo_push("bookmark_set", {"addr": addr, "old_comment": old_comment, "new": comment})
        return {"ok": True}


def handle_bookmark_delete(body):
    addr = body.get("addr")
    with _lock:
        program = _program()
        a = _addr(program, addr)
        bm = program.getBookmarkManager()
        it = bm.getBookmarksIterator()
        targets = []
        for b in _iter_all(it):
            if b.getAddress().equals(a):
                targets.append(b)
        for b in targets:
            bm.removeBookmark(b)
        if targets:
            _undo_push("bookmark_del", {"addr": addr, "comment": targets[0].getComment()})
        return {"ok": True, "removed": len(targets)}


def handle_undo():
    with _lock:
        # 多程序：从栈顶向下找第一个属于当前程序的记录（其它程序的记录保留原位）
        idx = len(_undo_stack) - 1
        while idx >= 0 and _undo_stack[idx].get("prog") != _state["active"]:
            idx -= 1
        if idx < 0:
            return {"ok": False, "action": None}
        entry = _undo_stack.pop(idx)
        try:
            desc = _undo_apply(entry)
        except ApiError:
            _undo_stack.append(entry)
            raise
        except Exception as e:
            _undo_stack.append(entry)
            raise ApiError(500, "undo failed: %s" % e)
        _redo_stack.append(entry)
        return {"ok": True, "action": desc}


def handle_redo():
    with _lock:
        idx = len(_redo_stack) - 1
        while idx >= 0 and _redo_stack[idx].get("prog") != _state["active"]:
            idx -= 1
        if idx < 0:
            return {"ok": False, "action": None}
        entry = _redo_stack.pop(idx)
        # redo = 重放原操作；对 rename/comment/signature 等用正向 handler 重放
        kind = entry["kind"]
        d = entry["data"]
        try:
            if kind == "rename_function":
                handle_rename_function({"addr": d["addr"], "name": d["new"]})
            elif kind == "comment":
                handle_comment({"addr": d["addr"], "text": d["new"], "type": d["type"]})
            elif kind == "signature":
                handle_function_signature({"addr": d["addr"], "signature": d["new"]})
            elif kind == "symbol":
                handle_symbol_rename({"addr": d["addr"], "name": d["new"]})
            elif kind == "decompile_rename":
                handle_decompile_rename({"addr": d["addr"], "oldName": d["old"], "newName": d["new"]})
            elif kind == "bookmark_set":
                handle_bookmark_set({"addr": d["addr"], "comment": d["new"]})
            elif kind == "bookmark_del":
                handle_bookmark_delete({"addr": d["addr"]})
            elif kind == "patch":
                _patch_bytes(_addr(_program(), d["addr"]), bytes.fromhex(d["new"]))
            elif kind == "code_define":
                # 重放正向逻辑：反汇编或创建数据
                prog = _program()
                a = _addr(prog, d["addr"])
                if d["newType"] == "disasm":
                    _clear_code_at(prog, a, 1)
                    DisassembleCommand(a, None, True).applyTo(prog)
                elif "[" in str(d["newType"]):
                    import re as _re
                    m = _re.match(r"^(.+?)\[(\d+)\]$", d["newType"])
                    if m:
                        handle_code_make_array({"addr": d["addr"], "count": int(m.group(2))})
                    else:
                        _define_data(prog, a, d["newType"], push_undo=False)
                else:
                    _define_data(prog, a, d["newType"], push_undo=False)
            else:
                raise ApiError(422, "unsupported redo kind: %s" % kind)
        except ApiError:
            raise
        # 正向 handler 内部已重新入 undo 栈（记录的 old 为 redo 前的状态）
        return {"ok": True, "action": "redo " + kind}


def handle_undostate():
    return {"canUndo": bool(_undo_stack), "canRedo": bool(_redo_stack)}


ROUTES = {
    ("GET", "/health"): (handle_health, "none"),
    ("GET", "/program"): (handle_program, "none"),
    ("GET", "/functions"): (handle_functions, "query"),
    ("GET", "/function"): (handle_function, "query"),
    ("GET", "/disasm"): (handle_disasm, "query"),
    ("GET", "/xrefs"): (handle_xrefs, "query"),
    ("GET", "/strings"): (handle_strings, "query"),
    ("GET", "/imports"): (handle_imports, "none"),
    ("GET", "/segments"): (handle_segments, "none"),
    ("POST", "/open"): (handle_open, "body"),
    ("POST", "/activate"): (handle_activate, "body"),
    ("POST", "/analyze"): (handle_analyze, "body"),
    ("GET", "/programs"): (handle_programs, "none"),
    ("POST", "/close"): (handle_close, "body"),
    ("POST", "/rename/function"): (handle_rename_function, "body"),
    ("POST", "/comment"): (handle_comment, "body"),
    ("POST", "/function/signature"): (handle_function_signature, "body"),
    ("POST", "/type"): (handle_type, "body"),
    ("POST", "/undefine"): (handle_undefine, "body"),
    ("POST", "/symbol/rename"): (handle_symbol_rename, "body"),
    ("POST", "/decompile/rename"): (handle_decompile_rename, "body"),
    ("GET", "/datatypes"): (handle_datatypes, "query"),
    ("GET", "/datatype/detail"): (handle_datatype_detail, "query"),
    ("POST", "/datatype/new"): (handle_datatype_new, "body"),
    ("POST", "/datatype/delete"): (handle_datatype_delete, "body"),
    ("POST", "/datatype/member"): (handle_datatype_member, "body"),
    ("GET", "/cfg"): (handle_cfg, "query"),
    ("GET", "/hex"): (handle_hex, "query"),
    ("POST", "/memory/patch"): (handle_memory_patch, "body"),
    ("POST", "/code/disassemble"): (handle_code_disassemble, "body"),
    ("POST", "/code/cycle-integer"): (handle_code_cycle_integer, "body"),
    ("POST", "/code/cycle-string"): (handle_code_cycle_string, "body"),
    ("POST", "/code/make-array"): (handle_code_make_array, "body"),
    ("GET", "/callgraph"): (handle_callgraph, "query"),
    ("GET", "/search/symbols"): (handle_search_symbols, "query"),
    ("GET", "/search/bytes"): (handle_search_bytes, "query"),
    ("GET", "/search/scalars"): (handle_search_scalars, "query"),
    ("GET", "/undo"): (handle_undo, "none"),
    ("GET", "/redo"): (handle_redo, "none"),
    ("GET", "/undostate"): (handle_undostate, "none"),
    ("GET", "/bookmarks"): (handle_bookmarks, "none"),
    ("POST", "/bookmarks"): (handle_bookmark_set, "body"),
    ("DELETE", "/bookmarks"): (handle_bookmark_delete, "body"),
    ("POST", "/upload"): (handle_upload, "upload"),
    ("GET", "/export"): (handle_export, "query"),
}


class Handler(BaseHTTPRequestHandler):
    def _mcp_dispatch(self):
        """处理只读 MCP 请求（JSON-RPC 2.0 over HTTP）。"""
        import sys
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        import mcp
        mcp.bind(sys.modules["__main__"])  # server.py 以脚本运行的“真身”
        out = mcp.handle_mcp(raw)
        if out is None:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._respond(out, 200, "application/json")

    def _dispatch(self):
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length") or 0)
        raw = b""
        body = {}
        if length:
            raw = self.rfile.read(length)
            if raw:
                # 写操作强制 application/json（/upload 为原始字节流，豁免）：
                # 浏览器跨站发 JSON 需预检（OPTIONS，已被 _check_origin 拒绝），
                # text/plain 等简单请求类型在此直接拒绝，堵住跨站写入路径。
                if parsed.path != "/upload":
                    ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                    if ctype != "application/json":
                        raise ApiError(415, "Content-Type must be application/json")
                try:
                    body = json.loads(raw.decode("utf-8"))
                except ValueError:
                    if (self.command, parsed.path) != ("POST", "/upload"):
                        raise ApiError(400, "invalid JSON body")
        entry = ROUTES.get((self.command, parsed.path))
        if entry is None:
            raise ApiError(404, "no route: %s %s" % (self.command, parsed.path))
        handler, kind = entry
        if kind == "upload":
            return handler(self.headers, raw)
        if kind == "body":
            return handler(body)
        if kind == "query":
            return handler(query)
        return handler()

    def _respond(self, payload, status=200, content_type="application/json"):
        if isinstance(payload, bytes):
            data = payload
        elif isinstance(payload, str):
            data = payload.encode("utf-8")
            content_type = "text/plain; charset=utf-8"
        else:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if content_type.startswith("text/html"):
            self.send_header("Cache-Control", "no-cache")  # 静态页实时更新，防浏览器缓存旧版
        self.end_headers()
        self.wfile.write(data)

    def _serve_static(self):
        from urllib.parse import urlparse
        path = urlparse(self.path).path
        if path in ("", "/"):
            path = "/index.html"
        target = (WEB_ROOT / path.lstrip("/")).resolve()
        if not str(target).startswith(str(WEB_ROOT.resolve()) + os.sep):
            raise ApiError(403, "forbidden")
        if not target.is_file():
            raise ApiError(404, "not found: %s" % path)
        content_type = "text/html; charset=utf-8" if target.suffix == ".html" \
            else "application/octet-stream"
        self._respond(target.read_bytes(), 200, content_type)

    def _serve_download(self):
        """下载导出文件（仅 EXPORT_DIR 内的文件，文件名已由服务端生成）。"""
        from urllib.parse import urlparse, parse_qs
        name = parse_qs(urlparse(self.path).query).get("name", [""])[0]
        safe = os.path.basename(name or "")
        target = (EXPORT_DIR / safe).resolve()
        if not safe or not str(target).startswith(str(EXPORT_DIR.resolve()) + os.sep) \
                or not target.is_file():
            raise ApiError(404, "export file not found")
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % safe)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _check_auth(self):
        if not AUTH_TOKEN:
            return
        from urllib.parse import parse_qs, urlparse
        header = self.headers.get("Authorization", "")
        query_tok = parse_qs(urlparse(self.path).query).get("token", [""])[0]
        token = header[7:] if header.startswith("Bearer ") else query_tok
        if token != AUTH_TOKEN:
            raise ApiError(401, "unauthorized")

    def _check_origin(self):
        origin = self.headers.get("Origin", "")
        if not origin:
            return  # 非浏览器客户端（curl 等）无 Origin，放行（仍需令牌）
        if origin.rstrip("/") not in ALLOWED_ORIGINS:
            raise ApiError(403, "cross-origin request rejected")

    def do_OPTIONS(self):
        # 预检响应：仅放行同源；跨站预检直接拒绝（浏览器因此无法发出 JSON 写请求）
        origin = self.headers.get("Origin", "")
        try:
            self._check_origin()
        except ApiError as e:
            self._respond({"error": e.message}, e.status)
            return
        self.send_response(204)
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin.rstrip("/"))
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-File-Name")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        from urllib.parse import urlparse
        try:
            if urlparse(self.path).path == "/download":
                # 二进制下载：不走统一 JSON 响应，带 Content-Disposition
                self._check_origin()
                self._check_auth()
                self._serve_download()
            elif urlparse(self.path).path == "/mcp":
                # 只读 MCP：绑定真身模块后处理 JSON-RPC（供 AI 客户端接入）
                self._check_origin()
                self._check_auth()
                self._mcp_dispatch()
            elif (self.command, urlparse(self.path).path) in ROUTES:
                self._check_origin()
                self._check_auth()
                self._respond(self._dispatch())
            else:
                self._serve_static()
        except ApiError as e:
            self._respond({"error": e.message}, e.status)
        except Exception as e:
            self._respond({"error": "internal: %s" % e}, 500)

    def do_POST(self):
        self.do_GET()

    def do_DELETE(self):
        self.do_GET()

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("ghidra-rpc listening on http://%s:%d" % (HOST, PORT), flush=True)
    server.serve_forever()
