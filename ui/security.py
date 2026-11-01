"""前端安全策略（默认安全，不打扰单机使用）。

这个程序在本机干的是"读流量 + 改防火墙"的活，所以真正的风险不是 SQL 注入，
而是**谁能调用写接口**：

* 监听 ``0.0.0.0`` 时，同一局域网任何人都能 ``POST /api/rules`` 把别人的
  浏览器/游戏断网，或者 ``/api/unblock`` 解除自己孩子的限制；
* 浏览器里的其它页面可以对本机 5000 端口发起"盲打"请求（CSRF），
  即使拿不到响应，副作用（改规则、断网）也已经发生；
* 脚本误连点会在几秒内反复调用 PowerShell 改防火墙，把机器拖慢。

因此这里做四件事，全部可通过配置关掉，默认值取"单机使用不打扰、暴露到网络就收紧"：

1. **写接口默认只允许回环来源**（``ui.allow_remote_writes = false``）；
2. **可选共享令牌**（``ui.require_token = true`` 时读取 ``runtime/ui.token``，
   用 ``secrets.compare_digest`` 比对，写请求需带 ``X-TM-Token``）；
3. **写接口限速**（默认 30 次/分钟/IP，超出返回 429，避免脚本刷防火墙）；
4. **统一安全响应头**（CSP 禁内联脚本、禁 iframe、禁 MIME 嗅探）。

CSP 之所以能写成 ``script-src 'self'``，是因为模板里的内联 ``<script>`` 已经
全部搬到了 ``ui/static/*.js``，参数改由 ``data-*`` 属性传递。
"""
from __future__ import annotations

import ipaddress
import logging
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Deque, Dict, Iterable, Optional

from flask import Flask, Response, jsonify, request

from common.protocol import ensure_token

_log = logging.getLogger("ui.security")

#: 写操作（会改系统状态的）方法集合
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

SECURITY_HEADERS = {
    # 禁止浏览器猜测 MIME：CSV 导出被当成 HTML 解析会变成 XSS 跳板
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "form-action 'self'"
    ),
}


class RateLimiter:
    """滑动窗口限速器：``allow(key)`` 返回 False 表示本窗口已超额。

    用 ``deque`` 存时间戳而不是"固定窗口计数器"，避免临界点两侧各放行一批
    （固定窗口在窗口边界的突发流量是允许量的两倍）。
    """

    def __init__(self, limit: int = 30, window_seconds: float = 60.0):
        self.limit = max(1, int(limit))
        self.window = float(window_seconds)
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def allow(self, key: str, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        bucket = self._hits[key]
        cutoff = now - self.window
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.limit:
            return False
        bucket.append(now)
        return True

    def reset(self) -> None:
        self._hits.clear()


def is_loopback(address: Optional[str]) -> bool:
    """``127.0.0.0/8``、``::1`` 视为本机；``None``/空串按本机处理（测试客户端）。"""
    if not address:
        return True
    candidate = address.split("%", 1)[0]          # 去掉 IPv6 的 scope id
    if candidate.startswith("::ffff:"):
        candidate = candidate[7:]
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def token_ok(provided: Optional[str], expected: str) -> bool:
    if not provided or not expected:
        return False
    return secrets.compare_digest(str(provided), str(expected))


def load_write_token(token_file: str) -> str:
    return ensure_token(Path(token_file))


def install_security(app: Flask, cfg, limiter: Optional[RateLimiter] = None,
                     logger: Optional[logging.Logger] = None) -> RateLimiter:
    """把安全策略挂到 Flask 应用上，返回限速器实例（测试可直接检查）。"""
    ui_cfg = getattr(cfg, "ui", None)
    require_token = bool(getattr(ui_cfg, "require_token", False))
    allow_remote = bool(getattr(ui_cfg, "allow_remote_writes", False))
    rate_limit = int(getattr(ui_cfg, "write_rate_per_minute", 30))
    headers_enabled = bool(getattr(ui_cfg, "security_headers", True))
    limiter = limiter or RateLimiter(limit=rate_limit)

    expected_token = ""
    if require_token:
        token_file = getattr(ui_cfg, "token_file", "runtime/ui.token")
        try:
            expected_token = load_write_token(token_file)
        except OSError as exc:      # 目录不可写时不能把整个前端拖挂
            (logger or _log).warning("无法初始化写接口令牌（%s），写接口将保持关闭", exc)
            expected_token = ""

    def deny(message: str, code: int):
        return jsonify({"ok": False, "error": message}), code

    @app.before_request
    def _guard_writes():                       # noqa: D401 - Flask 钩子
        if request.method not in WRITE_METHODS:
            return None
        if not request.path.startswith("/api/"):
            return None
        remote = request.remote_addr
        if not allow_remote and not is_loopback(remote):
            (logger or _log).warning("拒绝来自 %s 的写请求 %s %s",
                                     remote, request.method, request.path)
            return deny("写接口只允许本机调用：请设置 ui.allow_remote_writes=true "
                        "并配置 ui.require_token 后再开放", 403)
        if require_token:
            provided = request.headers.get("X-TM-Token") or \
                       request.args.get("token")
            if not token_ok(provided, expected_token):
                (logger or _log).warning("写请求令牌校验失败 %s %s",
                                         remote, request.path)
                return deny("写接口令牌校验失败（请求头 X-TM-Token）", 401)
        key = "%s|%s" % (remote or "local", request.path)
        if not limiter.allow(key):
            (logger or _log).warning("写请求限速触发 %s %s", remote, request.path)
            return deny("写操作过于频繁（默认 %d 次/分钟），请稍后再试"
                        % limiter.limit, 429)
        return None

    if headers_enabled:
        @app.after_request
        def _security_headers(response: Response) -> Response:   # noqa: D401
            for header, value in SECURITY_HEADERS.items():
                response.headers.setdefault(header, value)
            if request.path.startswith("/api/"):
                response.headers.setdefault("Cache-Control", "no-store")
            return response

    return limiter


__all__: Iterable[str] = [
    "RateLimiter", "SECURITY_HEADERS", "WRITE_METHODS",
    "install_security", "is_loopback", "load_write_token", "token_ok",
]
