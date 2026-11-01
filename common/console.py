"""控制台编码适配（Windows 专用坑）。

背景：Windows 默认控制台编码是 GBK(cp936)，而日志/JSON 里常有 ``→``、
``·`` 之类字符；一旦输出被重定向到管道或 CI 的 UTF-8 文件，就会变成乱码
或被 ``UnicodeEncodeError`` 打断。策略：

* 输出是**管道/文件**（非 tty）→ 强制 UTF-8，保证 CI、重定向、``tee`` 正确；
* 输出是**交互终端** → 保持系统编码，避免在 cp936 控制台里反而显示乱码。

调用点只有三个入口 ``tm-collector`` / ``tm-ui`` / ``tm-doctor``，幂等、无副作用。
"""
from __future__ import annotations

import os
import sys

_done = False


def ensure_utf8_streams() -> None:
    """按"是否 tty"决定输出编码，可重复调用。"""
    global _done
    if _done:
        return
    _done = True
    if os.environ.get("TM_FORCE_NATIVE_ENCODING"):
        return
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is None or stream.isatty():
                continue
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            # 被替换成 StringIO/测试替身时没有 reconfigure，忽略即可
            continue
