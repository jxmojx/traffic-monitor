"""日志初始化。

改造前全项目用 ``print`` 输出，后台服务没有界面，一旦把窗口关掉或
用计划任务常驻，出问题就完全没有痕迹。这里统一成：

* 控制台 + ``logs/*.log`` 双输出（控制台可按配置关闭）
* 按大小滚动（默认 5MB × 5 份），长期驻留不会撑爆磁盘
* 日志里带线程名（``capture`` / ``aggregate`` / ``ipc-conn``），
  排查并发问题时能直接看出是哪个线程出的错
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

_CONFIGURED = False

FORMAT = "%(asctime)s [%(levelname)s] %(threadName)-12s %(name)s: %(message)s"


class JsonFormatter(logging.Formatter):
    """一行一条 JSON：``{"ts","level","logger","thread","message",...}``。

    容器里采集日志（Loki/ELK/``docker logs | jq``）不需要正则解析人读格式，
    这是 ``logging.json_logs = true`` 时启用的格式。
    """

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc)
                        .isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "thread": record.threadName,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        for key in ("cmd", "pid", "proc", "extra_data"):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        return json.dumps(payload, ensure_ascii=False)


def build_formatter(json_logs: bool = False) -> logging.Formatter:
    return JsonFormatter() if json_logs else logging.Formatter(FORMAT)


def setup_logging(config=None, filename: str = "app.log",
                  level: Optional[str] = None) -> logging.Logger:
    """初始化根日志；重复调用不会叠加 handler。"""
    global _CONFIGURED
    if _CONFIGURED:
        return logging.getLogger("traffic-monitor")

    log_cfg = getattr(config, "logging", None)
    level_name = level or getattr(log_cfg, "level", "INFO")
    log_dir = Path(getattr(log_cfg, "dir", "logs"))
    max_bytes = int(getattr(log_cfg, "max_bytes", 5 * 1024 * 1024))
    backup_count = int(getattr(log_cfg, "backup_count", 5))
    console = bool(getattr(log_cfg, "console", True))
    json_logs = bool(getattr(log_cfg, "json_logs", False))

    root = logging.getLogger()
    root.setLevel(getattr(logging, str(level_name).upper(), logging.INFO))

    formatter = build_formatter(json_logs)

    if log_dir:
        log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            log_dir / filename, maxBytes=max_bytes, backupCount=backup_count,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)

    if console:
        stream = logging.StreamHandler(stream=sys.stdout)
        stream.setFormatter(formatter)
        try:  # Windows 控制台默认 GBK，中文日志会抛 UnicodeEncodeError
            stream.stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
        root.addHandler(stream)

    # scapy / werkzeug 的调试噪音降级
    logging.getLogger("scapy").setLevel(logging.WARNING)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)

    _CONFIGURED = True
    return logging.getLogger("traffic-monitor")


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)


def reset_logging() -> None:
    """测试用：允许重新初始化。"""
    global _CONFIGURED
    _CONFIGURED = False
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass
