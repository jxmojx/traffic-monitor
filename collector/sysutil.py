"""Windows 系统调用小工具（提权检测、外部命令执行）。

集中到一处的原因：``is_admin`` 原来散落在各模块里各写一遍，
外部命令调用的超时、编码、返回码处理也各不相同（原来直接用
``subprocess.run(capture_output=True, text=True)``，在中文系统上
输出是 GBK，读取时偶尔会抛 UnicodeDecodeError）。
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from typing import List, Optional, Sequence


def is_admin() -> bool:
    """当前进程是否具备管理员权限（Windows 抓包与防火墙操作的前置条件）。"""
    if os.name != "nt":
        return True
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run(cmd: Sequence[str], timeout: float = 20.0) -> tuple:
    """执行外部命令，返回 (returncode, stdout, stderr)。

    统一用 utf-8 + replace 解码：Windows 控制台代码页五花八门，
    宁可丢几个字符也不能让一次编码异常把规则引擎打挂。
    """
    try:
        proc = subprocess.run(
            list(cmd), capture_output=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except FileNotFoundError as exc:
        return 127, "", "命令不存在: %s" % exc
    except subprocess.TimeoutExpired:
        return 124, "", "命令执行超时（%ss）" % timeout
    except OSError as exc:
        return 1, "", "命令执行失败: %s" % exc

    def _decode(data: bytes) -> str:
        if not data:
            return ""
        for encoding in ("utf-8", "gbk"):
            try:
                return data.decode(encoding)
            except UnicodeDecodeError:
                continue
        return data.decode("utf-8", "replace")

    return proc.returncode, _decode(proc.stdout), _decode(proc.stderr)


def run_powershell(script: str, timeout: float = 20.0) -> tuple:
    """执行一段 PowerShell 脚本（不使用 profile，避免用户环境干扰）。"""
    exe = "powershell"
    return run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-Command", script], timeout=timeout)


def safe_stem(name: str) -> str:
    """把进程名转成可安全放进防火墙规则名/命令行的片段。"""
    stem = re.sub(r"\.exe$", "", str(name or ""), flags=re.IGNORECASE)
    stem = re.sub(r"[^0-9A-Za-z_.-]", "_", stem)
    return (stem or "proc")[:40]


def elevate_hint() -> str:
    """给出可复制的提权启动提示。"""
    if is_admin():
        return "当前已是管理员权限。"
    return ("当前非管理员权限，抓包与断网控制不可用。\n"
            "  右键以管理员身份运行 run_collector.bat，或执行：\n"
            "  powershell -Command \"Start-Process -Verb RunAs python "
            "'collector\\main.py'\"")


if __name__ == "__main__":
    print("is_admin:", is_admin())
    print("powershell:", run_powershell("$PSVersionTable.PSVersion.Major")[:2][0:2])
    print("safe_stem:", safe_stem("Google Chrome.exe"))
