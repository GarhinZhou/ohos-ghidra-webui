# ohos-ghidra-webui

Ghidra 后端 + Web 前端的 OpenHarmony 版本。

## 运行方式

1. 准备 Ghidra 12.0.4 安装目录和 JDK 21；
2. 启动后端：

```sh
sh scripts/pyghidra.sh backend/server.py
```

3. 浏览器打开：

```text
http://127.0.0.1:8765/
```

4. 首次访问输入后端打印的 `Access token`。

## 目录

- `backend/server.py`：HTTP JSON RPC 后端
- `scripts/`：后端启动脚本
- `frontend/web/index.html`：单文件 Web 前端
