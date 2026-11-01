"""集中配置管理。

优先级：内置默认值  <  config.json  <  环境变量 ``TM_<SECTION>__<FIELD>``。

改造前各模块散落着 ``IPC_PORT = 9527``、``window_seconds=60``、
``DB_PATH = os.path.dirname(__file__)/traffic.db`` 这类硬编码常量，
换机器/换端口/换数据库位置都必须改源码。现在统一从这里取，
配置文件缺失时自动回落到默认值，保证"开箱即跑"。
"""
from __future__ import annotations

import dataclasses
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = Path(os.environ.get("TM_CONFIG") or (PROJECT_ROOT / "config.json"))


def _absolute(value: str, base: Optional[Path] = None) -> str:
    """相对路径统一按项目根目录解析，避免受启动时工作目录影响。"""
    p = Path(value)
    if p.is_absolute():
        return str(p)
    return str((base or PROJECT_ROOT) / p)


@dataclass
class CollectorCfg:
    """后台采集服务参数"""

    window_seconds: int = 60          # 落库聚合窗口（秒）
    keep_windows: int = 60            # 实时接口回溯的窗口数
    realtime_minutes: int = 5         # 实时接口默认回溯分钟数
    live_sample_seconds: float = 3.0  # 实时速率采样周期（秒）
    bpf_filter: str = "ip and (tcp or udp)"   # 下沉到内核的抓包过滤条件
    queue_size: int = 50000           # 抓包线程 → 聚合线程的队列容量
    batch_flush_ms: int = 200         # 聚合线程批量汇总间隔（毫秒）
    map_refresh_seconds: float = 5.0  # 端口→PID 映射刷新周期
    port_sticky_ttl: float = 120.0    # 端口→PID 粘滞缓存存活时间（秒）
    name_cache_max: int = 2048        # 进程名缓存上限（防内存无界增长）
    local_ip_refresh_seconds: float = 60.0
    purge_interval_seconds: int = 3600


@dataclass
class IpcCfg:
    """本地 Socket 通信参数"""

    host: str = "127.0.0.1"
    port: int = 9527
    token_file: str = "runtime/ipc.token"
    require_token: bool = True
    max_message_bytes: int = 8 * 1024 * 1024
    conn_timeout: float = 15.0
    max_workers: int = 16


@dataclass
class StorageCfg:
    """SQLite 持久化参数"""

    db_path: str = "collector/traffic.db"
    retention_days: int = 30     # 超过该天数的明细自动清理，默认 30 天
    busy_timeout_ms: int = 5000


@dataclass
class RulesCfg:
    """规则引擎参数"""

    alert_cooldown_seconds: int = 300   # 同一进程同类告警的最小间隔
    netstat_timeout: int = 20           # 调用 PowerShell/netsh 的超时
    simulate: bool = False              # 演练模式：只记录不真正断网


@dataclass
class UiCfg:
    """前端参数"""

    host: str = "127.0.0.1"
    port: int = 5000
    poll_seconds: float = 3.0
    #: 写接口（改规则/解封）是否只允许本机来源；监听 0.0.0.0 时应保持 True
    allow_remote_writes: bool = False
    #: 写接口是否要求共享令牌（``X-TM-Token``）；与 IPC 令牌同一套生成逻辑
    require_token: bool = False
    #: 令牌文件路径（require_token=True 时读取/首次生成）
    token_file: str = "runtime/ui.token"
    #: 写接口限速（每 IP 每路径 每分钟次数），用来兜住脚本误刷防火墙
    write_rate_per_minute: int = 30
    #: 是否附加 CSP / X-Frame-Options 等安全响应头
    security_headers: bool = True


@dataclass
class LoggingCfg:
    """日志参数"""

    level: str = "INFO"
    dir: str = "logs"
    max_bytes: int = 5 * 1024 * 1024
    backup_count: int = 5
    console: bool = True
    #: True 时每条日志输出一行 JSON（便于 Loki/ELK/`jq` 直接消费），默认人读格式
    json_logs: bool = False


@dataclass
class Config:
    collector: CollectorCfg = field(default_factory=CollectorCfg)
    ipc: IpcCfg = field(default_factory=IpcCfg)
    storage: StorageCfg = field(default_factory=StorageCfg)
    rules: RulesCfg = field(default_factory=RulesCfg)
    ui: UiCfg = field(default_factory=UiCfg)
    logging: LoggingCfg = field(default_factory=LoggingCfg)

    def __post_init__(self) -> None:
        # 路径类字段统一转绝对路径，方便任意工作目录下启动
        self.storage.db_path = _absolute(self.storage.db_path)
        self.logging.dir = _absolute(self.logging.dir)
        self.ipc.token_file = _absolute(self.ipc.token_file)
        self.ui.token_file = _absolute(self.ui.token_file)

    # ---------- 序列化 ----------
    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    def dump(self, path: Optional[Path] = None) -> Path:
        path = Path(path or CONFIG_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return path


def _coerce(value: Any, default: Any) -> Any:
    """把 JSON/环境变量里的值转成默认值同类型。"""
    if isinstance(default, bool):
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)
    if isinstance(default, int):
        return int(value)
    if isinstance(default, float):
        return float(value)
    return str(value)


def _fill(section_obj: Any, data: Dict[str, Any]) -> None:
    """只接受已声明的字段，忽略多余键（向前兼容）。"""
    known = {f.name: getattr(section_obj, f.name) for f in dataclasses.fields(section_obj)}
    for key, value in (data or {}).items():
        if key in known and value is not None:
            try:
                setattr(section_obj, key, _coerce(value, known[key]))
            except (TypeError, ValueError):
                pass  # 配置写错不至于让服务起不来，保留默认值


def _apply_env(config: Config) -> None:
    """环境变量覆盖：TM_COLLECTOR__WINDOW_SECONDS=30 之类。"""
    for section_name in (
        "collector", "ipc", "storage", "rules", "ui", "logging"
    ):
        section_obj = getattr(config, section_name)
        for f in dataclasses.fields(section_obj):
            env_key = "TM_%s__%s" % (section_name.upper(), f.name.upper())
            if env_key in os.environ:
                try:
                    setattr(section_obj, f.name, _coerce(os.environ[env_key], f.default))
                except (TypeError, ValueError):
                    pass


def load_config(path: Optional[Path] = None, use_env: bool = True) -> Config:
    """读取配置文件并叠加环境变量；文件不存在时返回全默认配置。"""
    config = Config()
    target = Path(path or CONFIG_PATH)
    if target.exists():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            for section_name in ("collector", "ipc", "storage", "rules", "ui", "logging"):
                if section_name in data:
                    _fill(getattr(config, section_name), data[section_name])
        except (OSError, ValueError):
            pass
    if use_env:
        _apply_env(config)
    config.__post_init__()  # 环境变量可能改写了路径，重新解析
    return config


_CACHED: Optional[Config] = None


def get_config(refresh: bool = False) -> Config:
    """进程内单例，避免每次构造都读盘。"""
    global _CACHED
    if _CACHED is None or refresh:
        _CACHED = load_config()
    return _CACHED


def set_config(config: Config) -> None:
    """测试用：注入配置。"""
    global _CACHED
    _CACHED = config


def bootstrap_sys_path() -> Path:
    """把项目根目录放进 sys.path，供 collector/ 与 ui/ 下的脚本导入 common 包。"""
    import sys

    root = str(PROJECT_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)
    return PROJECT_ROOT


if __name__ == "__main__":
    cfg = load_config()
    print(cfg.dump(PROJECT_ROOT / "config.example.json"))
    print(json.dumps(cfg.to_dict(), ensure_ascii=False, indent=2))
