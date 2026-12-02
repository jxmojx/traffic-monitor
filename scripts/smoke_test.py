"""端到端冒烟测试：真的把两个进程跑起来，验证"部署后能不能用"。

和 ``tests/`` 里的单元测试互补：

* 单元测试验证组件行为（抓包归属、落库 SQL、IPC 帧、HTTP 路由）；
* 冒烟测试验证**部署形态**：能不能用一条命令拉起来、端口/令牌/数据库
  路径是否真的通、页面要的数据拿不拿得到。

不需要管理员权限和 Npcap（用 ``--demo``），也不碰本机现存数据库
（临时目录 + 临时端口），因此可以安全地在任何机器上复现::

    python scripts/smoke_test.py

退出码 0 表示全链路可用。
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (ROOT, os.path.join(ROOT, "ui"), os.path.join(ROOT, "collector")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

# 注意：IpcClient 不能直接用模块级 import 的默认配置。``common.config.get_config()``
# 在 import 时按当时环境缓存 IPC 配置（本项目默认是 ``runtime/ipc.token``）；而本脚本
# 要在临时端口/临时令牌文件上跑，必须在 ``run_smoke()`` 里设置环境变量后，用
# ``get_config(refresh=True)`` 重新加载配置再构造客户端，否则客户端读的是项目默认
# 令牌，与服务端新生成的令牌不一致 → 每个命令都“IPC 令牌校验失败”。

PY = sys.executable


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def say(step: str, detail: str = "") -> None:
    print("[%s] %s%s" % (datetime.now().strftime("%H:%M:%S"), step,
                         ("  " + detail) if detail else ""))


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run_smoke() -> int:
    tmp = tempfile.mkdtemp(prefix="tm_smoke_")
    db_path = os.path.join(tmp, "smoke.db")
    token_file = os.path.join(tmp, "ipc.token")
    port = free_port()

    env = dict(os.environ)
    env.update({
        "PYTHONIOENCODING": "utf-8",
        "TM_IPC__PORT": str(port),
        "TM_IPC__TOKEN_FILE": token_file,
        "TM_COLLECTOR__WINDOW_SECONDS": "5",     # 让落库窗口短一点，冒烟不用等 60s
        "TM_COLLECTOR__LIVE_SAMPLE_SECONDS": "1.0",
        "TM_COLLECTOR__PURGE_INTERVAL_SECONDS": "0",
        "TM_LOGGING__LEVEL": "WARNING",
    })
    # 本进程内客户端也要读到同样的端口/令牌文件：把环境变量同步进 os.environ，
    # 让下方 get_config(refresh=True) 能覆盖 import 时缓存的项目默认配置。
    os.environ.update({
        "TM_IPC__PORT": str(port),
        "TM_IPC__TOKEN_FILE": token_file,
    })
    # 见模块顶部说明：env 必须先设好，再用 get_config(refresh=True) 重新加载，
    # 否则客户端仍用 import 时缓存的项目默认令牌路径。
    from common.config import get_config
    from common.protocol import ensure_token
    from ui.ipc_client import IpcClient, IpcError  # noqa: E402
    # 预写共享令牌文件：采集端子进程的 ensure_token() 会复用已存在的文件，
    # 从而客户端构造时（同样读该文件）与服务端拿到同一个令牌。若等采集端
    # 运行时才写，客户端可能早一步读到"文件还没生成/旧值"。
    ensure_token(token_file)
    cfg = get_config(refresh=True)

    log_path = os.path.join(tmp, "collector.log")
    say("启动采集服务", "端口 %d，数据库 %s" % (port, db_path))
    # 子进程启动后父进程即可关闭写句柄：Popen 已经把 fd 复制给子进程，
    # 日志照常写进 collector.log，这里用 with 保证异常路径也不泄漏句柄。
    with open(log_path, "w", encoding="utf-8") as log_file:
        proc = subprocess.Popen(
            [PY, os.path.join(ROOT, "collector", "main.py"), "--demo",
             "--db", db_path, "--port", str(port)],
            cwd=ROOT, env=env, stdout=log_file, stderr=subprocess.STDOUT,
        )

    client = IpcClient(port=port, token=None, timeout=10.0, config=cfg)
    try:
        # ---- 1. 就绪探测（也是"部署有没有起来"的判据）
        deadline = time.time() + 40
        last_error = ""
        while time.time() < deadline:
            try:
                client.ping()
                break
            except IpcError as exc:
                last_error = str(exc)
                time.sleep(0.4)
        else:
            raise AssertionError("采集服务 40 秒内未就绪：%s" % last_error)
        say("IPC 就绪", "协议 v2，令牌校验开启")

        # ---- 2. 实时速率
        time.sleep(2.5)
        realtime = client.realtime()
        items = realtime.get("items") or []
        check(len(items) > 0, "实时接口没有任何进程数据")
        check(realtime.get("total_in_rate", 0) + realtime.get("total_out_rate", 0) > 0,
              "实时速率为 0，演示流量没有进入聚合器")
        say("实时数据", "%d 个进程/协议组合，合计下行 %.0f B/s 上行 %.0f B/s"
            % (len(items), realtime["total_in_rate"], realtime["total_out_rate"]))
        check(realtime.get("attribution_rate") is not None
              and 0 <= realtime["attribution_rate"] <= 100,
              "归属率不在 0~100 范围内（应为百分数）")
        say("归属率", "%.1f%%" % realtime["attribution_rate"])

        # ---- 3. 规则写入并读回（落库持久化）
        added = client.add_rule("smoke.exe", 10, "alert")
        check(added.get("ok"), "新增规则失败：%s" % added)
        rules = client.get_rules()
        check(any(r["proc_name"] == "smoke.exe" for r in rules), "规则没有写进数据库")
        say("规则持久化", "smoke.exe 已写入并通过 IPC 读回")

        # ---- 4. 等一个落库窗口，验证历史链路
        say("等待落库窗口", "5 秒窗口 + 缓冲")
        time.sleep(7.0)
        dates = client.dates()
        today = datetime.now().strftime("%Y-%m-%d")
        check(today in dates, "落库后日期列表里没有今天：%s" % dates)
        say("日期列表", str(dates[:5]))

        history = client.history(today)
        check(history.get("total_in", 0) + history.get("total_out", 0) > 0,
              "历史接口没有汇总数据")
        say("历史汇总", "下行 %.0f B 上行 %.0f B，%d 个进程"
            % (history["total_in"], history["total_out"], len(history.get("items") or [])))

        hourly = client.hourly(today)
        check(len(hourly.get("hours") or []) == 24, "24 小时趋势不是 24 个点")
        say("24 小时趋势", "24 个点齐全")

        exported = client.export_csv(today)
        check(exported.get("rows", 0) > 0, "CSV 导出为空")
        check(exported["csv"].startswith("\ufeff"), "CSV 缺少 BOM，Excel 会乱码")
        say("CSV 导出", "%d 行，%d 字节，首字符 BOM 正确"
            % (exported["rows"], len(exported["csv"])))

        # ---- 5. 健康检查（页面"系统状态"面板的数据源）
        health = client.health()
        check(health.get("demo") is True, "健康接口没有标记演示模式")
        check((health.get("storage") or {}).get("schema_version") == 2,
              "数据库表结构版本不是 v2")
        say("健康检查", "演示模式=True，schema v2，运行 %s 秒" % health.get("uptime_seconds"))
        return 0
    finally:
        try:
            client.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        log_file.close()
        with open(log_path, encoding="utf-8", errors="replace") as fh:
            tail = fh.read().strip().splitlines()[-8:]
        if tail:
            print("--- 采集端日志（末尾） ---")
            for line in tail:
                print("   " + line)


def main() -> int:
    print("=" * 66)
    print("进程流量监控 · 端到端冒烟测试")
    print("=" * 66)
    try:
        code = run_smoke()
    except AssertionError as exc:
        print("\n[失败] %s" % exc)
        return 1
    except Exception as exc:                        # 环境问题也不要抛栈给用户
        print("\n[异常] %s: %s" % (type(exc).__name__, exc))
        return 2
    print("=" * 66)
    print("[通过] 全链路可用：采集 → 端口映射 → 聚合 → 落库 → IPC → 历史/导出")
    print("=" * 66)
    return code


if __name__ == "__main__":
    sys.exit(main())
