"""存活探针：给容器 healthcheck / 反向代理 / 监控系统用的最小客户端。

为什么单独做成模块而不是在 Dockerfile 里写 `python -c` 一行流：

* 一行流里的引号嵌套极易写错，且没法测；
* 探针的判定逻辑（200 与 503 都算"前端活着"）是有业务含义的，值得被注释和测试覆盖。

用法::

    python -m common.healthcheck                    # 默认 http://127.0.0.1:5000/api/health
    python -m common.healthcheck --url http://h:5000/api/health --timeout 3

退出码：0 = 前端存活（200 或 503），1 = 不可用，2 = 参数错误。
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Iterable, Optional, Sequence

DEFAULT_URL = "http://127.0.0.1:5000/api/health"
#: 503 表示"前端活着但采集端没连上"——容器不该因此被反复重启
ALIVE_CODES = (200, 503)


def probe(url: str = DEFAULT_URL, timeout: float = 3.0) -> tuple:
    """返回 ``(是否存活, 描述)``；任何网络异常都判为不存活。"""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            code = getattr(response, "status", response.getcode())
            body = response.read(400).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        code = exc.code
        body = ""
    except Exception as exc:  # noqa: BLE001 - 探针要吃掉所有网络异常
        return False, "%s: %s" % (type(exc).__name__, exc)
    if code not in ALIVE_CODES:
        return False, "HTTP %s %s" % (code, body)
    detail = "HTTP %s" % code
    if code == 503:
        detail += "（采集端未连接，前端仍存活）"
    try:
        payload = json.loads(body) if body.strip().startswith("{") else None
    except ValueError:
        payload = None
    if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
        collector_ok = payload["data"].get("collector_ok")
        if collector_ok is not None:
            detail += "；collector_ok=%s" % collector_ok
    return True, detail


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m common.healthcheck",
        description="探测进程流量监控前端的 /api/health（200/503 视为存活）")
    parser.add_argument("--url", default=DEFAULT_URL, help="健康检查地址")
    parser.add_argument("--timeout", type=float, default=3.0, help="超时秒数")
    parser.add_argument("--quiet", action="store_true", help="只在失败时输出")
    args = parser.parse_args(argv)

    alive, detail = probe(args.url, args.timeout)
    if not args.quiet or not alive:
        stream = sys.stdout if alive else sys.stderr
        stream.write("[%s] %s — %s\n" % ("UP" if alive else "DOWN", args.url, detail))
    return 0 if alive else 1


__all__: Iterable[str] = ["ALIVE_CODES", "DEFAULT_URL", "main", "probe"]

if __name__ == "__main__":
    sys.exit(main())
