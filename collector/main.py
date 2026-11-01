"""后台采集服务入口。

启动流程：读配置 → 初始化日志 → 环境自检 → 端口映射 → 抓包引擎 →
存储 → 规则引擎 → 聚合器 → IPC 服务 → 等待信号退出（并把最后一个窗口补落库）。

与前端的关系：本进程不提供任何 HTTP 服务，只监听本地 IPC 端口；
``ui/app.py`` 是另一个独立进程，两边通过 ``common/protocol.py`` 通信。
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.config import bootstrap_sys_path, load_config, set_config
from common.console import ensure_utf8_streams
from common.logging_setup import setup_logging
from common.protocol import PROTOCOL_VERSION

bootstrap_sys_path()

import psutil


def _env_check(config, demo: bool = False) -> bool:
    """部署前自检：把"为什么抓不到包"变成一行明确的结论。"""
    ok = True
    print("=" * 62)
    print("进程流量监控助手 · 环境自检")
    print("=" * 62)

    print("Python  : %s" % sys.version.split()[0])
    print("psutil  : %s" % psutil.__version__)
    try:
        import scapy
        print("scapy   : %s" % getattr(scapy, "__version__", "已安装"))
    except ImportError:
        print("scapy   : 未安装  → pip install -r requirements.txt")
        ok = False

    from collector.sysutil import is_admin
    admin = is_admin()
    if demo:
        print("演示模式: 已跳过「管理员 / Npcap」检查（用构造流量跑通链路）")
    else:
        print("管理员  : %s" % ("是" if admin else "否（抓包与断网不可用）"))
        if not admin:
            ok = False

    npcap_dirs = [Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap",
                  Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"]
    found = any((d / name).exists() for d in npcap_dirs
                for name in ("wpcap.dll", "Packet.dll"))
    if not demo:
        print("Npcap   : %s" % ("已安装" if found else "未检测到 → 安装时务必勾选 WinPcap API 兼容模式"))
        if not found:
            ok = False

    db_path = Path(config.storage.db_path)
    print("数据库  : %s（%s）" % (db_path, "已存在" if db_path.exists() else "将自动创建"))

    import socket as _socket
    for label, host, port in (("IPC", config.ipc.host, config.ipc.port),
                              ("Web", config.ui.host, config.ui.port)):
        sock = _socket.socket()
        try:
            sock.bind((host, port))
            print("%-8s: %s:%s 可用" % (label, host, port))
        except OSError as exc:
            print("%-8s: %s:%s 被占用（%s）→ 改 config.json 里的端口" % (label, host, port, exc))
            ok = False
        finally:
            sock.close()

    print("=" * 62)
    print("自检结论: %s" % ("全部通过，可以启动采集" if ok else "存在问题，请先处理上面标记的项"))
    print("=" * 62)
    return ok


def build(config, demo: bool = False):
    """组装采集端各组件（便于测试时单独复用）。

    ``demo=True`` 时把"包从哪来"和"端口表从哪来"换成构造数据，
    下游（批量提交、聚合、落库、IPC、页面）全部是真代码，详见 ``demo.py``。
    """
    from collector.aggregator import Aggregator
    from collector.demo import DemoTraffic
    from collector.ipc_server import IpcServer
    from collector.pid_mapper import PidMapper
    from collector.rules import RulesEngine
    from collector.sniffer import PacketSniffer
    from collector.storage import RuleStore, Storage

    storage = Storage(config=config)
    holder = {}

    def _source():
        # 演示模式下端口表由 DemoTraffic 提供；正常模式走 psutil
        target = holder.get("demo")
        return target.source() if target is not None else []

    mapper = PidMapper(source=_source, config=config) if demo else PidMapper(config=config)
    sniffer = PacketSniffer(mapper, config=config,
                            packet_source=(lambda item: None) if demo else None)
    rule_store = RuleStore(config=config)
    rules = RulesEngine(store=rule_store, config=config)
    aggregator = Aggregator(sniffer, mapper, storage, rules=rules, config=config)
    server = IpcServer(storage=storage, aggregator=aggregator, rules=rules,
                       config=config, demo=demo)
    demo_source = DemoTraffic(mapper, sniffer, config=config) if demo else None
    holder["demo"] = demo_source
    return {
        "storage": storage, "mapper": mapper, "sniffer": sniffer,
        "rules": rules, "rule_store": rule_store,
        "aggregator": aggregator, "server": server, "demo": demo_source,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="进程流量监控 - 后台采集服务",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", help="配置文件路径（默认 config.json）")
    parser.add_argument("--db", help="覆盖数据库路径")
    parser.add_argument("--host", help="IPC 监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, help="IPC 监听端口（默认 9527）")
    parser.add_argument("--log-level", help="日志级别 DEBUG/INFO/WARNING/ERROR")
    parser.add_argument("--check", action="store_true", help="只做环境自检后退出")
    parser.add_argument("--simulate", action="store_true",
                        help="演练模式：超配额只告警，不真正断网（适合演示）")
    parser.add_argument("--no-capture", action="store_true",
                        help="不启动抓包（只跑 IPC 与历史查询，用于无 Npcap 环境）")
    parser.add_argument("--demo", action="store_true",
                        help="演示模式：不需要 Npcap/管理员，用构造流量跑通全链路")
    args = parser.parse_args(argv)

    ensure_utf8_streams()
    config = load_config(Path(args.config) if args.config else None)
    if args.db:
        config.storage.db_path = os.path.abspath(args.db)
    if args.host:
        config.ipc.host = args.host
    if args.port:
        config.ipc.port = args.port
    if args.log_level:
        config.logging.level = args.log_level.upper()
    if args.simulate or args.demo:
        # 演示模式下绝不真的动防火墙，否则会把演示进程的网络掐掉
        config.rules.simulate = True
    set_config(config)

    setup_logging(config, filename="collector.log")
    log = __import__("logging").getLogger("main")

    if args.check:
        return 0 if _env_check(config, demo=args.demo) else 1

    print("=" * 62)
    print("进程流量监控助手 · 后台采集服务")
    print("=" * 62)
    print("IPC   : %s:%s（协议 v%d）" % (config.ipc.host, config.ipc.port, PROTOCOL_VERSION))
    print("数据库: %s" % config.storage.db_path)
    print("窗口  : 落库 %ss / 实时速率 %ss" %
          (config.collector.window_seconds, config.collector.live_sample_seconds))
    print("规则  : %s" % ("演练模式（不真正断网）" if config.rules.simulate else "真实执行"))
    if args.demo:
        print("模式  : 演示模式（构造流量，无需 Npcap/管理员）")
    elif not config.rules.simulate:
        from collector.sysutil import elevate_hint
        print(elevate_hint())
    print("=" * 62)

    components = build(config, demo=args.demo)
    storage = components["storage"]
    mapper = components["mapper"]
    sniffer = components["sniffer"]
    aggregator = components["aggregator"]
    server = components["server"]
    demo = components["demo"]

    log.info("数据库: %s", storage.db_stats())
    storage.purge_old()

    if demo is not None:
        demo.start()                 # 先造出端口表，pid_mapper 首次刷新才有内容
    mapper.start()
    if args.no_capture:
        log.warning("已按 --no-capture 跳过抓包，实时数据将为 0")
    else:
        sniffer.start()          # BPF 过滤条件从 config.collector.bpf_filter 读取
    aggregator.start()
    server.start()

    stop_event = threading.Event()

    def _shutdown(signum, _frame):
        log.info("收到信号 %s，准备退出", signum)
        stop_event.set()

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, _shutdown)
            except (ValueError, OSError):
                pass

    print("采集服务已就绪，按 Ctrl+C 退出。")

    try:
        while not stop_event.wait(1.0):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        print("\n正在退出...")
        server.stop()
        aggregator.stop()
        try:
            written = aggregator.flush_now()      # 补落最后一个未满窗口
            if written:
                log.info("退出前补写 %d 条记录", written)
        except Exception as exc:
            log.warning("退出前补写失败: %s", exc)
        if demo is not None:
            demo.stop()
        sniffer.stop()
        mapper.stop()
        storage.close()
        log.info("已退出")
    return 0


if __name__ == "__main__":
    sys.exit(main())
