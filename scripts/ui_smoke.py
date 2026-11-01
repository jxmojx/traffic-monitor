"""端到端界面冒烟：真起两个进程，跑通"采集 → IPC → HTTP"整条链路。

与 ``tests/`` 的区别：单测里前端用假 client、采集端用内存库；这里**真启动两个
进程**、真监听端口、真走 TCP，因此能抓到"只在本机部署时才出现"的问题：

* 端口/令牌/数据库路径的默认值是否互相匹配；
* ``/metrics`` 是否真能把采集端指标合并过来（而不是永远渲染 0）；
* 写接口（新增规则 / 删除规则）在真实 Flask 服务下是否还能通过来源与限速检查；
* 前端静态资源与文档页是否随包一起被部署（而不是只在本机仓库里存在）。

用法::

    python scripts/ui_smoke.py            # 全流程，退出码 = 失败项数
    python scripts/ui_smoke.py --keep     # 保留进程与临时目录，便于手动排查
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (ROOT, os.path.join(ROOT, "ui")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

PY = sys.executable
RESULTS = []


def say(title, detail=""):
    line = "==> %s" % title
    if detail:
        line += "：%s" % detail
    print(line, flush=True)


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print("    [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                            ("  — " + detail) if detail else ""), flush=True)
    return ok


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http_get(url, timeout=10.0):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.status, dict(response.headers), response.read()


def http_json(url, timeout=10.0):
    status, headers, body = http_get(url, timeout=timeout)
    return status, headers, json.loads(body.decode("utf-8"))


def http_post(url, payload, timeout=10.0):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="POST",
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def wait_for(predicate, timeout, interval=0.3, label=""):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            if predicate():
                return True, ""
        except Exception as exc:  # noqa: BLE001 - 轮询期间任何异常都算"还没好"
            last = "%s: %s" % (type(exc).__name__, exc)
        time.sleep(interval)
    return False, last or "%s 超时（%.0fs）" % (label or "等待", timeout)


class Runner:
    def __init__(self, keep=False):
        self.keep = keep
        self.tmp = tempfile.mkdtemp(prefix="tm_ui_smoke_")
        self.procs = []
        self.log_paths = []
        self.ipc_port = free_port()
        self.web_port = free_port()
        self.db_path = os.path.join(self.tmp, "traffic.db")

    # ------------------------------------------------------------ 启动/收尾
    def _spawn(self, name, args):
        log_path = os.path.join(self.tmp, "%s.log" % name)
        env = dict(os.environ)
        env.update({
            "PYTHONIOENCODING": "utf-8",
            "TM_LOGGING__LEVEL": "INFO",
            "TM_LOGGING__DIR": os.path.join(self.tmp, "logs"),
            "TM_STORAGE__DB_PATH": self.db_path,
            "TM_IPC__TOKEN_FILE": os.path.join(self.tmp, "ipc.token"),
            "TM_UI__TOKEN_FILE": os.path.join(self.tmp, "ui.token"),
            "TM_COLLECTOR__WINDOW_SECONDS": "3",
            "TM_COLLECTOR__LIVE_SAMPLE_SECONDS": "1.0",
        })
        # Popen 会把文件描述符复制给子进程，父进程这边可以立刻关闭句柄，
        # 子进程继续往同一个文件写；用 with 是为了不在父进程里泄漏 fd。
        with open(log_path, "w", encoding="utf-8") as log_file:
            proc = subprocess.Popen([PY] + args, cwd=ROOT, env=env,
                                    stdout=log_file, stderr=subprocess.STDOUT)
        self.procs.append(proc)
        self.log_paths.append((name, log_path))
        return proc

    def start_collector(self):
        say("启动采集端", "演示模式，IPC 端口 %d" % self.ipc_port)
        self._spawn("collector", ["-m", "collector.main", "--demo",
                                  "--port", str(self.ipc_port)])
        ok, detail = wait_for(self._ipc_alive, 40, label="IPC 就绪")
        return record("采集端 IPC 就绪", ok, detail)

    def _ipc_alive(self):
        from ui.ipc_client import IpcClient
        client = IpcClient(port=self.ipc_port, timeout=3.0)
        payload = client.request("ping")
        return bool(payload)

    def start_ui(self):
        say("启动前端", "HTTP 端口 %d" % self.web_port)
        self._spawn("ui", ["-m", "ui.app", "--port", str(self.web_port),
                           "--ipc-port", str(self.ipc_port)])
        ok, detail = wait_for(self._health_ok, 40, label="HTTP 就绪")
        return record("前端 HTTP 就绪", ok, detail)

    def _health_ok(self):
        status, _, payload = http_json(self.base + "/api/health")
        return status == 200 and payload.get("ok")

    def stop(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if self.keep:
            say("保留现场", self.tmp)
            for name, path in self.log_paths:
                say("  %s 日志" % name, path)
        else:
            import shutil
            shutil.rmtree(self.tmp, ignore_errors=True)

    def dump_logs(self):
        for name, path in self.log_paths:
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8", errors="replace") as handle:
                tail = handle.read().splitlines()[-15:]
            if tail:
                say("%s 日志尾部" % name)
                for line in tail:
                    print("      " + line)

    # ------------------------------------------------------------ 断言
    @property
    def base(self):
        return "http://127.0.0.1:%d" % self.web_port

    def checks(self):
        say("接口与静态资源")
        status, headers, body = http_get(self.base + "/")
        html = body.decode("utf-8", "replace")
        record("首页 200", status == 200, "HTTP %d / %d 字节" % (status, len(body)))
        record("首页含标题与静态脚本",
               "进程流量监控" in html and "/static/app.js" in html)
        record("CSP 安全头", "Content-Security-Policy" in headers,
               headers.get("Content-Security-Policy", "")[:48] + "…")
        record("无内联脚本（CSP 可严格）", "<script>" not in html)

        status, _, payload = http_json(self.base + "/api/realtime")
        data = payload.get("data") or {}
        items = data.get("items") or []
        if not items:
            # 实时面板依赖"最近一个采样窗口"，冷启动时第一次采样还没落地，
            # 这里等一轮采样（默认 1s）而不是直接判失败。
            wait_for(lambda: (http_json(self.base + "/api/realtime")[2]
                              .get("data", {}).get("items")), 20, label="实时采样")
            status, _, payload = http_json(self.base + "/api/realtime")
            data = payload.get("data") or {}
            items = data.get("items") or []
        record("实时接口有数据", status == 200 and bool(items),
               "%d 个进程，归属率 %s%%" % (len(items), data.get("attribution_rate")))

        status, _, payload = http_json(self.base + "/api/health")
        health = payload.get("data") or {}
        record("健康检查报告链路完整", status == 200 and health.get("collector_ok") is True)

        status, _, body = http_get(self.base + "/metrics")
        text = body.decode("utf-8", "replace")
        record("指标含 collector_up=1", "tm_collector_up 1" in text)
        record("指标合并了采集端数据", "tm_sniffer_packets_total" in text)
        record("指标含 IPC 请求计数", "tm_ipc_requests_total" in text)

        status, _, payload = http_json(self.base + "/api/openapi.json")
        record("OpenAPI 契约可获取",
               status == 200 and payload.get("openapi") == "3.0.3",
               "%d 个路径" % len(payload.get("paths", {})))

        status, headers, body = http_get(self.base + "/api/docs")
        record("接口文档页 200", status == 200 and b"docs.js" in body)
        record("文档页不依赖 CDN", b"cdn." not in body)

        say("写接口（新增 → 查询 → 删除）")
        try:
            status, payload = http_post(self.base + "/api/rules",
                                        {"proc_name": "smoke-demo.exe",
                                         "quota_mb": 1, "action": "alert"})
            record("新增规则", status == 200 and payload.get("ok"), payload.get("error", ""))
        except urllib.error.HTTPError as exc:
            record("新增规则", False, "HTTP %d %s" % (exc.code, exc.read()[:120]))
        status, _, payload = http_json(self.base + "/api/rules")
        names = [r.get("proc_name") for r in (payload.get("data") or [])]
        record("规则列表包含新规则", "smoke-demo.exe" in names, ",".join(map(str, names)))
        try:
            status, payload = http_post(self.base + "/api/rules/delete",
                                        {"proc_name": "smoke-demo.exe"})
            record("删除规则", status == 200 and payload.get("ok"))
        except urllib.error.HTTPError as exc:
            record("删除规则", False, "HTTP %d" % exc.code)

        status, headers, body = http_get(self.base + "/api/export")
        record("CSV 导出", status == 200 and "csv" in headers.get("Content-Type", ""),
               "%d 字节" % len(body))

        say("限速与来源限制（真实服务）")
        codes = []
        for _ in range(35):
            try:
                http_post(self.base + "/api/rules/delete", {"proc_name": "nobody.exe"})
                codes.append(200)
            except urllib.error.HTTPError as exc:
                codes.append(exc.code)
        record("写接口触发 429", 429 in codes,
               "200×%d / 429×%d" % (codes.count(200), codes.count(429)))


def main(argv=None):
    parser = argparse.ArgumentParser(description="前端 + 采集端 端到端冒烟")
    parser.add_argument("--keep", action="store_true", help="保留进程与临时目录")
    args = parser.parse_args(argv)

    runner = Runner(keep=args.keep)
    started = time.time()
    try:
        if not runner.start_collector():
            runner.dump_logs()
            return 1
        if not runner.start_ui():
            runner.dump_logs()
            return 1
        runner.checks()
    except Exception as exc:  # noqa: BLE001 - 冒烟脚本要把现场打出来
        import traceback
        traceback.print_exc()
        record("冒烟脚本异常", False, "%s: %s" % (type(exc).__name__, exc))
        runner.dump_logs()
    finally:
        elapsed = time.time() - started
        runner.stop()

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print("\n%s  %d/%d 项通过，用时 %.1fs"
          % ("OK" if passed == total else "FAILED", passed, total, elapsed))
    for name, ok, detail in RESULTS:
        if not ok:
            print("  - 失败：%s %s" % (name, detail))
    return 0 if passed == total else total - passed


if __name__ == "__main__":
    sys.exit(main())
