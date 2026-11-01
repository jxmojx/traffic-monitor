"""部署自检命令 ``tm-doctor``。

为什么单独做一个命令：README 里原来把"为什么抓不到包 / 为什么前端没数据"
写成长串 FAQ，真实使用者（评审老师、面试官、我自己换机器）宁愿跑一条命令
看到一张体检表。这里的检查项刻意分成三级：

* **FAIL**：缺了就跑不起来（依赖缺失、端口被占、目录不可写）；
* **WARN**：能跑但能力降级（非管理员、没装 Npcap、IPC 未启动）；
* **OK**：正常。

用法::

    tm-doctor                # 人读表格
    tm-doctor --json         # 机器读（CI 用）
    tm-doctor --check-ipc    # 额外探测采集端是否在监听
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import sys
from pathlib import Path
from typing import Dict, List, Optional

from common.config import PROJECT_ROOT, load_config
from common.console import ensure_utf8_streams
from common.version import version_string

FAIL, WARN, OK = "FAIL", "WARN", "OK"
_RANK = {OK: 0, WARN: 1, FAIL: 2}


def _check_python() -> Dict[str, str]:
    major, minor = sys.version_info[:2]
    if (major, minor) < (3, 9):
        return {"level": FAIL, "item": "Python",
                "detail": "%s（需要 3.9+）" % sys.version.split()[0]}
    return {"level": OK, "item": "Python",
            "detail": "%s (%s)" % (sys.version.split()[0], sys.executable)}


def _check_dependency(name: str, module: str, fatal: bool = True,
                      hint: str = "") -> Dict[str, str]:
    try:
        mod = __import__(module)
    except Exception as exc:                      # ImportError 或依赖自身的加载错误
        return {"level": FAIL if fatal else WARN, "item": name,
                "detail": "未安装（%s）%s" % (exc, (" → " + hint) if hint else "")}
    version = None
    try:
        from importlib.metadata import version as _v
        version = _v(name.split()[0])
    except Exception:
        # 未注册元数据的模块（例如以源码目录直接运行）才回退到属性
        version = getattr(mod, "__version__", None)
    if version is None:
        version = "已安装"
    return {"level": OK, "item": name, "detail": str(version)}


def _check_writable(path: Path, label: str) -> Dict[str, str]:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".tm_doctor_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return {"level": OK, "item": label, "detail": "可写 %s" % path}
    except OSError as exc:
        return {"level": FAIL, "item": label, "detail": "不可写 %s（%s）" % (path, exc)}


def _check_port(host: str, port: int, label: str) -> Dict[str, str]:
    sock = socket.socket()
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        return {"level": OK, "item": label, "detail": "%s:%s 可绑定" % (host, port)}
    except OSError as exc:
        return {"level": WARN, "item": label,
                "detail": "%s:%s 已被占用（%s）→ 服务可能在跑，或改端口" % (host, port, exc)}
    finally:
        sock.close()


def _check_ipc(host: str, port: int, timeout: float = 1.5) -> Dict[str, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"level": OK, "item": "IPC 采集端",
                    "detail": "%s:%s 已在监听" % (host, port)}
    except OSError:
        return {"level": WARN, "item": "IPC 采集端",
                "detail": "%s:%s 未监听（采集端未启动）" % (host, port)}


def _check_platform() -> Dict[str, str]:
    detail = "%s %s" % (platform.system(), platform.release())
    if os.name != "nt":
        return {"level": WARN, "item": "平台",
                "detail": "%s → 抓包可用（需 root + libpcap），断网规则降级为只告警" % detail}
    return {"level": OK, "item": "平台", "detail": detail}


def _check_admin() -> Dict[str, str]:
    from collector.sysutil import is_admin
    if is_admin():
        return {"level": OK, "item": "管理员权限", "detail": "是"}
    return {"level": WARN, "item": "管理员权限",
            "detail": "否 → 抓包与断网不可用（演示模式仍可跑）"}


def _check_npcap() -> Dict[str, str]:
    if os.name != "nt":
        try:
            import ctypes.util
            lib = ctypes.util.find_library("pcap")
        except Exception:
            lib = None
        return {"level": OK if lib else WARN, "item": "libpcap",
                "detail": lib or "未找到 → 需 apt install libpcap-dev"}
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidates = [system_root / "System32" / "Npcap" / "wpcap.dll",
                  system_root / "System32" / "wpcap.dll"]
    found = [str(p) for p in candidates if p.exists()]
    if found:
        return {"level": OK, "item": "Npcap", "detail": "已安装（%s）" % found[0]}
    return {"level": WARN, "item": "Npcap",
            "detail": "未检测到 → 安装 Npcap 并勾选 WinPcap 兼容模式"}


def _check_database(config) -> Dict[str, str]:
    db_path = Path(config.storage.db_path)
    try:
        import sqlite3
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path))
        try:
            tables = [row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        finally:
            conn.close()
        return {"level": OK, "item": "数据库",
                "detail": "%s（%d 张表）" % (db_path, len(tables))}
    except Exception as exc:
        return {"level": FAIL, "item": "数据库", "detail": "%s 不可用（%s）" % (db_path, exc)}


def collect(config=None, check_ipc: bool = False) -> List[Dict[str, str]]:
    """执行全部检查，返回结果列表（无副作用、可测试）。"""
    cfg = config or load_config()
    checks: List[Dict[str, str]] = [
        _check_platform(),
        _check_python(),
    ]
    checks.append(_check_dependency("Flask", "flask", True, "pip install flask"))
    checks.append(_check_dependency("psutil", "psutil", True, "pip install psutil"))
    checks.append(_check_dependency("scapy", "scapy", False,
                                    "pip install scapy（仅抓包需要）"))
    checks.append(_check_admin())
    checks.append(_check_npcap())
    checks.append(_check_database(cfg))
    checks.append(_check_writable(Path(cfg.storage.db_path).parent, "数据目录"))
    checks.append(_check_writable(Path(cfg.logging.dir), "日志目录"))
    checks.append(_check_writable(Path(cfg.ipc.token_file).parent, "令牌目录"))
    checks.append(_check_port(cfg.ipc.host, cfg.ipc.port, "IPC 端口"))
    checks.append(_check_port(cfg.ui.host, cfg.ui.port, "Web 端口"))
    if check_ipc:
        checks.append(_check_ipc(cfg.ipc.host, cfg.ipc.port))
    return checks


def worst_level(checks: List[Dict[str, str]]) -> str:
    level = OK
    for item in checks:
        if _RANK[item["level"]] > _RANK[level]:
            level = item["level"]
    return level


def render(checks: List[Dict[str, str]], as_json: bool = False) -> str:
    if as_json:
        return json.dumps({
            "version": version_string(),
            "project_root": str(PROJECT_ROOT),
            "level": worst_level(checks),
            "checks": checks,
        }, ensure_ascii=False, indent=2)
    width = max(len(c["item"]) for c in checks)
    lines = ["=" * 78,
             "进程流量监控助手 · 部署自检  %s" % version_string(),
             "项目根目录: %s" % PROJECT_ROOT,
             "=" * 78]
    for c in checks:
        lines.append("[%-4s] %-*s  %s" % (c["level"], width, c["item"], c["detail"]))
    lines.append("-" * 78)
    level = worst_level(checks)
    fails = sum(1 for c in checks if c["level"] == FAIL)
    warns = sum(1 for c in checks if c["level"] == WARN)
    lines.append("结论: %s（FAIL %d / WARN %d / 共 %d 项）"
                 % (level, fails, warns, len(checks)))
    if level == FAIL:
        lines.append("有 FAIL 项时服务无法启动，先处理上面标记 FAIL 的行。")
    elif level == WARN:
        lines.append("WARN 表示能力降级：可用 --demo 或 --no-capture 先跑通链路。")
    lines.append("=" * 78)
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tm-doctor", description="部署自检：依赖、权限、端口、数据库、抓包能力")
    parser.add_argument("--config", help="配置文件路径")
    parser.add_argument("--json", action="store_true", help="输出 JSON（CI 用）")
    parser.add_argument("--check-ipc", action="store_true", help="额外探测采集端是否在监听")
    parser.add_argument("--strict", action="store_true",
                        help="WARN 也算失败（CI 里想强制干净环境时用）")
    args = parser.parse_args(argv)

    ensure_utf8_streams()
    cfg = load_config(args.config) if args.config else load_config()
    checks = collect(cfg, check_ipc=args.check_ipc)
    print(render(checks, as_json=args.json))
    level = worst_level(checks)
    if level == FAIL:
        return 2
    if level == WARN and args.strict:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
