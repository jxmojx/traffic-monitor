"""进程内指标注册表 + Prometheus 文本格式导出（零依赖）。

为什么自己写而不是引 ``prometheus_client``：这个项目刻意保持"标准库 + Flask +
psutil"的依赖面（作业机和老旧 Windows 上装包很慢），而度量需求只有三种类型
（counter / gauge / histogram），一百多行就能覆盖，且能直接给 ``/metrics`` 用。

约定：
* 指标名自带前缀（``tm_http_requests_total``），本模块不猜语义；
* 同名同标签返回**同一个**对象，因此可以在请求处理里直接
  ``REGISTRY.counter("tm_http_requests_total", "…", method=m)`` 而不担心内存增长；
* 全部操作加锁，可在多个线程（Flask threaded=True）里安全使用。

文本格式对齐 Prometheus 的 exposition format 0.0.4：
``# HELP`` / ``# TYPE`` 每个指标名只输出一次，直方图输出累计 ``_bucket`` + ``_sum``
+ ``_count``。
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

LabelKey = Tuple[Tuple[str, str], ...]


def _label_key(labels: Dict[str, object]) -> LabelKey:
    return tuple(sorted((str(k), str(v)) for k, v in labels.items()))


def _render_labels(key: LabelKey) -> str:
    if not key:
        return ""
    return "{" + ",".join('%s="%s"' % (k, v.replace('"', "'")) for k, v in key) + "}"


class _Base:
    kind = "untyped"

    def __init__(self, name: str, help_text: str, labels: LabelKey):
        self.name = name
        self.help = help_text
        self.labels = labels
        self._lock = threading.Lock()

    def _line(self, suffix: str, value: float) -> str:
        return "%s%s%s %s" % (self.name, suffix, _render_labels(self.labels),
                              _format_number(value))


def _format_number(value: float) -> str:
    if value != value:                       # NaN
        return "NaN"
    if value == int(value) and abs(value) < 1e15:
        return str(int(value))
    return repr(float(value))


class Counter(_Base):
    kind = "counter"

    def __init__(self, name: str, help_text: str, labels: LabelKey):
        super().__init__(name, help_text, labels)
        self._value = 0.0

    def inc(self, amount: float = 1.0) -> None:
        with self._lock:
            self._value += amount

    def value(self) -> float:
        with self._lock:
            return self._value

    def render(self) -> List[str]:
        return [self._line("", self.value())]


class Gauge(_Base):
    kind = "gauge"

    def __init__(self, name: str, help_text: str, labels: LabelKey):
        super().__init__(name, help_text, labels)
        self._value = 0.0

    def set(self, value: float) -> None:
        with self._lock:
            self._value = float(value)

    def inc(self, amount: float = 1.0) -> None:
        with self._lock:
            self._value += amount

    def dec(self, amount: float = 1.0) -> None:
        with self._lock:
            self._value -= amount

    def value(self) -> float:
        with self._lock:
            return self._value

    def render(self) -> List[str]:
        return [self._line("", self.value())]


class Histogram(_Base):
    kind = "histogram"

    def __init__(self, name: str, help_text: str, labels: LabelKey,
                 buckets: Sequence[float] = BUCKETS):
        super().__init__(name, help_text, labels)
        self.buckets = tuple(sorted(float(b) for b in buckets))
        self._counts = [0] * len(self.buckets)
        self._sum = 0.0
        self._count = 0

    def observe(self, value: float) -> None:
        value = float(value)
        with self._lock:
            self._sum += value
            self._count += 1
            for index, bound in enumerate(self.buckets):
                if value <= bound:
                    self._counts[index] += 1
                    break

    def count(self) -> int:
        with self._lock:
            return self._count

    def total(self) -> float:
        with self._lock:
            return self._sum

    def render(self) -> List[str]:
        with self._lock:
            lines = []
            cumulative = 0
            for bound, hit in zip(self.buckets, self._counts):
                cumulative += hit
                lines.append("%s_bucket%s %s" % (
                    self.name,
                    _render_labels(self.labels + (("le", _format_number(bound)),)),
                    cumulative))
            lines.append("%s_bucket%s %s" % (
                self.name,
                _render_labels(self.labels + (("le", "+Inf"),)),
                self._count))
            lines.append(self._line("_sum", self._sum))
            lines.append(self._line("_count", self._count))
            return lines


Metric = object  # 便于类型注解书写


class Registry:
    """指标家族注册表：同名指标共享一个 HELP/TYPE，标签决定序列。"""

    def __init__(self, namespace: str = "tm"):
        self.namespace = namespace
        self._lock = threading.Lock()
        self._series: Dict[Tuple[str, LabelKey], _Base] = {}
        self._families: Dict[str, Dict[str, object]] = {}

    # ---------------------------------------------------------------- 注册
    def _get(self, name: str, help_text: str, kind: str, labels: LabelKey,
             factory) -> _Base:
        key = (name, labels)
        with self._lock:
            existing = self._series.get(key)
            if existing is not None:
                return existing
            metric = factory()
            self._series[key] = metric
            family = self._families.setdefault(
                name, {"kind": kind, "help": help_text, "series": []})
            family["series"].append(metric)
            return metric

    def counter(self, name: str, help_text: str = "", **labels: object) -> Counter:
        lk = _label_key(labels)
        return self._get(name, help_text, "counter", lk,
                         lambda: Counter(name, help_text, lk))  # type: ignore[return-value]

    def gauge(self, name: str, help_text: str = "", **labels: object) -> Gauge:
        lk = _label_key(labels)
        return self._get(name, help_text, "gauge", lk,
                         lambda: Gauge(name, help_text, lk))  # type: ignore[return-value]

    def histogram(self, name: str, help_text: str = "",
                  buckets: Sequence[float] = BUCKETS, **labels: object) -> Histogram:
        lk = _label_key(labels)
        return self._get(name, help_text, "histogram", lk,
                         lambda: Histogram(name, help_text, lk, buckets))  # type: ignore

    # ---------------------------------------------------------------- 导出
    def render(self) -> str:
        lines: List[str] = []
        with self._lock:
            snapshot = [(name, dict(info)) for name, info in self._families.items()]
        for name, info in sorted(snapshot, key=lambda item: item[0]):
            help_text = str(info["help"]).replace("\\", "\\\\").replace("\n", " ")
            lines.append("# HELP %s %s" % (name, help_text))
            lines.append("# TYPE %s %s" % (name, info["kind"]))
            for metric in info["series"]:
                lines.extend(metric.render())
        if not lines:
            return ""
        return "\n".join(lines) + "\n"

    def reset(self) -> None:
        """测试专用：清空全部序列。"""
        with self._lock:
            self._series.clear()
            self._families.clear()

    def names(self) -> List[str]:
        with self._lock:
            return sorted(self._families)


@contextmanager
def timer(histogram: Optional[Histogram]) -> Iterator[None]:
    """``with timer(h): ...`` 记录一段代码的耗时（秒）。"""
    start = time.perf_counter()
    try:
        yield
    finally:
        if histogram is not None:
            histogram.observe(time.perf_counter() - start)


#: 全局注册表：collector 与 ui 各自一个进程，互不干扰。
REGISTRY = Registry("tm")


def render_all(*registries: Registry) -> str:
    """把多个注册表的文本拼接（各进程指标前缀不同，天然不冲突）。"""
    text = "".join(r.render() for r in registries if r is not None)
    return text if text else "# no metrics yet\n"
