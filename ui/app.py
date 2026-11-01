"""前端展示进程（Flask）。

职责边界：本进程**不抓包、不碰数据库**，只把 HTTP 请求翻译成 IPC 命令，
再把结果渲染成页面。这正是任务书要求的"后台采集与前台展示完全分离"。

改造点：
* 所有 IPC 异常都转成结构化 JSON（``{"ok": false, "error": ...}``）并给出
  可操作提示，采集端没启动时页面顶部直接显示"采集服务未连接"，
  而不是让用户对着一个 500 白屏猜；
* 补上 ``/favicon.ico``（原来每次打开页面都在后台打一条 404）；
* 新增 ``/api/health``、``/api/processes``、``/api/proc`` 三个接口，
  分别支撑"系统状态"面板、进程名联想、进程下钻；
* 端口/监听地址从 config.json 读，不再硬编码 5000。
"""
from __future__ import annotations

import os
import sys
import time
from datetime import datetime
from typing import Any, Dict, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, Response, g, jsonify, render_template, request

from common import metrics
from common.config import bootstrap_sys_path, get_config, load_config
from common.console import ensure_utf8_streams
from common.logging_setup import setup_logging
from common.protocol import PROTOCOL_VERSION
from common.version import __version__

bootstrap_sys_path()

from ui.ipc_client import IpcClient, IpcError
from ui.openapi import build_spec
from ui.security import install_security

#: 页面页脚 / 健康检查显示的版本：统一取 ``common.version``，不再手写 "2.0"
APP_VERSION = __version__

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def create_app(config=None, client=None) -> Flask:
    cfg = config or get_config()
    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.config["JSON_AS_ASCII"] = False
    app.config["TM_CONFIG"] = cfg

    state: Dict[str, Any] = {"client": client}
    # 每个 app 一个注册表：测试里反复 create_app() 不会互相污染指标
    reg = metrics.Registry("tm")

    def get_client() -> IpcClient:
        if state["client"] is None:
            state["client"] = IpcClient(config=cfg)
        return state["client"]

    # ------------------------------------------------------------------ 工具
    def ok(data: Any, code: int = 200) -> Tuple[Response, int]:
        return jsonify({"ok": True, "data": data}), code

    def fail(message: str, code: int = 502) -> Tuple[Response, int]:
        return jsonify({"ok": False, "error": message}), code

    # -------------------------------------------------------------- 指标埋点
    @app.before_request
    def _metrics_before():
        g.tm_started = time.perf_counter()

    @app.after_request
    def _metrics_after(response: Response) -> Response:
        started = getattr(g, "tm_started", None)
        # /metrics 自身不计数，避免抓取流量污染 QPS 曲线
        if started is not None and request.path != "/metrics":
            reg.histogram("tm_http_request_seconds", "HTTP 请求耗时（秒）",
                          method=request.method).observe(time.perf_counter() - started)
            reg.counter("tm_http_requests_total", "HTTP 请求总数",
                        method=request.method,
                        status=str(response.status_code)).inc()
            if response.status_code >= 500:
                reg.counter("tm_http_errors_total", "HTTP 5xx 响应数",
                            method=request.method).inc()
        return response

    @app.errorhandler(IpcError)
    def _handle_ipc_error(exc: IpcError):
        # 采集端没启动是最常见的情况，503 让前端可以显示"等待采集服务"
        reg.counter("tm_ipc_errors_total", "IPC 调用失败数",
                    code=str(exc.code)).inc()
        return fail(str(exc), 503 if exc.code == 503 else 502)

    # -------------------------------------------------------------- 安全策略
    # 写接口默认只允许本机、可选令牌、限速、统一安全响应头（见 ui/security.py）
    app.extensions["tm_limiter"] = install_security(app, cfg)

    @app.errorhandler(404)
    def _not_found(_exc):
        if request.path.startswith("/api/"):
            return fail("接口不存在: %s" % request.path, 404)
        return render_template("index.html", poll_seconds=cfg.ui.poll_seconds,
                               version=APP_VERSION, protocol=PROTOCOL_VERSION), 200

    # ------------------------------------------------------------------ 页面
    @app.route("/")
    def index():
        return render_template("index.html",
                               poll_seconds=cfg.ui.poll_seconds,
                               version=APP_VERSION,
                               protocol=PROTOCOL_VERSION)

    @app.route("/favicon.ico")
    def favicon():
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<rect width="32" height="32" rx="7" fill="#1f6feb"/>'
            '<path d="M6 22 L12 13 L17 18 L22 9 L26 14" stroke="#fff" '
            'stroke-width="2.6" fill="none" stroke-linecap="round"/></svg>'
        )
        return Response(svg, mimetype="image/svg+xml",
                        headers={"Cache-Control": "public, max-age=86400"})

    # ------------------------------------------------------------------ 实时
    @app.route("/api/realtime")
    def realtime():
        return ok(get_client().realtime())

    @app.route("/api/processes")
    def processes():
        return ok(get_client().processes())

    # ------------------------------------------------------------------ 历史
    @app.route("/api/dates")
    def dates():
        return ok(get_client().dates())

    @app.route("/api/history")
    def history():
        date = request.args.get("date") or datetime.now().strftime("%Y-%m-%d")
        proto = request.args.get("proto") or None
        if proto and proto.upper() not in ("TCP", "UDP"):
            return fail("proto 只能是 TCP 或 UDP", 400)
        data = get_client().history(date, proto.upper() if proto else None)
        data["hours"] = get_client().hourly(date).get("hours", [])
        return ok(data)

    @app.route("/api/hourly")
    def hourly():
        date = request.args.get("date") or datetime.now().strftime("%Y-%m-%d")
        return ok(get_client().hourly(date))

    @app.route("/api/proc")
    def proc_detail():
        date = request.args.get("date") or datetime.now().strftime("%Y-%m-%d")
        name = (request.args.get("proc_name") or "").strip()
        if not name:
            return fail("缺少 proc_name 参数", 400)
        return ok(get_client().proc_detail(date, name))

    # ------------------------------------------------------------------ 规则
    @app.route("/api/rules", methods=["GET"])
    def list_rules():
        return ok(get_client().get_rules())

    @app.route("/api/rules", methods=["POST"])
    def add_rule():
        payload = request.get_json(silent=True) or {}
        name = str(payload.get("proc_name") or "").strip()
        if not name:
            return fail("进程名不能为空", 400)
        try:
            quota = float(payload.get("quota_mb"))
        except (TypeError, ValueError):
            return fail("配额必须是数字（单位 MB）", 400)
        action = payload.get("action") or "alert"
        if action not in ("alert", "block"):
            return fail("动作只能是 alert 或 block", 400)
        try:
            result = get_client().add_rule(name, quota, action)
        except IpcError as exc:
            return fail(str(exc), 400)
        return ok(result)

    @app.route("/api/rules/delete", methods=["POST"])
    def delete_rule():
        payload = request.get_json(silent=True) or {}
        name = str(payload.get("proc_name") or "").strip()
        if not name:
            return fail("进程名不能为空", 400)
        try:
            return ok(get_client().remove_rule(name))
        except IpcError as exc:
            return fail(str(exc), 400)

    @app.route("/api/unblock", methods=["POST"])
    def unblock():
        payload = request.get_json(silent=True) or {}
        name = str(payload.get("proc_name") or "").strip()
        if not name:
            return fail("进程名不能为空", 400)
        try:
            return ok(get_client().unblock(name))
        except IpcError as exc:
            return fail(str(exc), 400)

    @app.route("/api/alerts")
    def alerts():
        limit = request.args.get("limit", type=int) or 200
        return ok(get_client().alerts(min(limit, 1000)))

    # ------------------------------------------------------------------ 导出
    @app.route("/api/export")
    def export():
        date = request.args.get("date") or datetime.now().strftime("%Y-%m-%d")
        data = get_client().export_csv(date)
        csv_text = data.get("csv") or ""
        response = Response(csv_text, mimetype="text/csv")
        response.headers["Content-Type"] = "text/csv; charset=utf-8"
        response.headers["Content-Disposition"] = (
            'attachment; filename="%s"' % (data.get("filename") or "traffic.csv"))
        return response

    # ------------------------------------------------------------------ 健康
    @app.route("/api/health")
    def health():
        try:
            info = get_client().health()
        except IpcError as exc:
            return jsonify({"ok": False, "error": str(exc),
                            "data": {"collector_ok": False}}), 503
        info["collector_ok"] = True
        info["ui"] = {"version": APP_VERSION, "protocol": PROTOCOL_VERSION,
                      "poll_seconds": cfg.ui.poll_seconds,
                      "now": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
        return jsonify({"ok": True, "data": info})

    # ------------------------------------------------------------------ 指标
    @app.route("/metrics")
    def metrics_endpoint():
        """Prometheus 抓取端点：前端自身指标 + 采集端指标（尽力而为）。

        采集端不可达时**不返回 5xx**：抓取失败会让整个告警链路抖动，
        这里改为 ``tm_collector_up 0``，让"采集端掉了"成为一条可告警的指标。
        """
        collector_up = reg.gauge("tm_collector_up", "采集端 IPC 是否可达（1/0）")
        registry_build = reg.gauge("tm_build_info", "构建信息（值恒为 1）",
                                   version=APP_VERSION,
                                   protocol=str(PROTOCOL_VERSION))
        registry_build.set(1)
        collector_text = ""
        try:
            payload = get_client().request("get_metrics") or {}
        except IpcError:
            collector_up.set(0)
        else:
            collector_up.set(1)
            collector_text = payload.get("text") or ""
        # 注意顺序：先更新 gauge 再 render，否则本次抓取渲染的是上一次的值
        parts = [reg.render()]
        if collector_text:
            parts.append(collector_text if collector_text.endswith("\n")
                         else collector_text + "\n")
        body = "".join(part for part in parts if part)
        return Response(body, mimetype=PROMETHEUS_CONTENT_TYPE)

    # ------------------------------------------------------------------ 契约
    @app.route("/api/openapi.json")
    def openapi_json():
        """机器可读的 OpenAPI 3.0 契约（可导入 Postman/Apifox/Swagger Editor）。"""
        response = jsonify(build_spec())
        response.headers["Cache-Control"] = "no-cache"
        return response

    @app.route("/api/docs")
    def api_docs():
        """自带渲染页：不引 CDN，断网机房也能查接口。"""
        return render_template("api_docs.html",
                               version=APP_VERSION,
                               spec_url="/api/openapi.json")

    return app


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="进程流量监控 - Web 前端")
    parser.add_argument("--config", help="配置文件路径")
    parser.add_argument("--host", help="监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, help="监听端口（默认 5000）")
    parser.add_argument("--ipc-port", type=int, help="采集端 IPC 端口（默认 9527）")
    parser.add_argument("--debug", action="store_true", help="调试模式")
    args = parser.parse_args(argv)

    ensure_utf8_streams()
    cfg = load_config(args.config) if args.config else get_config()
    if args.host:
        cfg.ui.host = args.host
    if args.port:
        cfg.ui.port = args.port
    if args.ipc_port:
        cfg.ipc.port = args.ipc_port

    setup_logging(cfg, filename="ui.log")
    app = create_app(cfg)
    print("=" * 62)
    print("进程流量监控助手 · Web 前端")
    print("=" * 62)
    print("地址    : http://%s:%s" % (cfg.ui.host, cfg.ui.port))
    print("IPC 目标: %s:%s" % (cfg.ipc.host, cfg.ipc.port))
    print("=" * 62)
    app.run(host=cfg.ui.host, port=cfg.ui.port, debug=args.debug, threaded=True,
            use_reloader=args.debug)
    return 0


if __name__ == "__main__":
    sys.exit(main())
