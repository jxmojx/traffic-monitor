"""打包与版本一致性测试。

这些断言守护的是"可部署"最容易腐化的地方：

* 版本号三处漂移（``common/version.py`` / ``common/protocol.py`` / ``collector/storage.py``）；
* ``pip install`` 之后 ``ui/templates``、``ui/static`` 是否还在（漏配 ``package-data``
  在本机 editable 模式下不会暴露，但发 wheel 给别人就白屏）；
* ``pyproject.toml`` 里声明的三个入口点是否真的可导入（``tm-collector``/``tm-ui``/``tm-doctor``）。
"""
import importlib
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import common
import common.version as version
from common import console, doctor
from common.protocol import PROTOCOL_VERSION as PROTOCOL_IN_PROTOCOL

UI_DIR = Path(ROOT) / "ui"


class VersionConsistencyTest(unittest.TestCase):
    def test_version_is_semver(self):
        parts = version.__version__.split(".")
        self.assertEqual(len(parts), 3, "版本号应为 MAJOR.MINOR.PATCH")
        for part in parts:
            self.assertTrue(part.isdigit(), "版本段必须为数字: %r" % part)

    def test_protocol_version_single_source(self):
        self.assertEqual(version.PROTOCOL_VERSION, PROTOCOL_IN_PROTOCOL)

    def test_schema_version_matches_storage(self):
        from collector import storage
        self.assertEqual(version.SCHEMA_VERSION, storage.SCHEMA_VERSION)

    def test_package_reexports_version(self):
        self.assertEqual(common.__version__, version.__version__)
        self.assertEqual(common.PROTOCOL_VERSION, version.PROTOCOL_VERSION)

    def test_version_string_shape(self):
        text = version.version_string()
        self.assertIn(version.__version__, text)
        self.assertIn("protocol v%d" % version.PROTOCOL_VERSION, text)
        self.assertIn("schema v%d" % version.SCHEMA_VERSION, text)


class EntryPointTest(unittest.TestCase):
    """pyproject 里声明的入口点：模块可导入、函数存在且可调用。"""

    TARGETS = [
        ("collector.main", "main"),
        ("ui.app", "main"),
        ("common.doctor", "main"),
    ]

    def test_entry_points_importable(self):
        for module_name, attr in self.TARGETS:
            with self.subTest(target="%s:%s" % (module_name, attr)):
                module = importlib.import_module(module_name)
                func = getattr(module, attr, None)
                self.assertTrue(callable(func),
                                "%s:%s 不存在或不可调用" % (module_name, attr))

    def test_pyproject_declares_three_scripts(self):
        text = (Path(ROOT) / "pyproject.toml").read_text(encoding="utf-8")
        for script in ("tm-collector", "tm-ui", "tm-doctor"):
            self.assertIn("%s = " % script, text)
        self.assertIn('packages = ["common", "collector", "ui"]', text)
        self.assertIn("templates/*.html", text)


class PackageDataTest(unittest.TestCase):
    """模板与静态资源必须在包目录内，且被 pyproject 的 package-data 覆盖。"""

    def test_templates_present(self):
        index = UI_DIR / "templates" / "index.html"
        self.assertTrue(index.is_file(), "缺 ui/templates/index.html")
        self.assertGreater(index.stat().st_size, 500)

    def test_static_assets_present(self):
        static = UI_DIR / "static"
        self.assertTrue(static.is_dir())
        names = {p.name for p in static.iterdir() if p.is_file()}
        self.assertIn("app.js", names)
        self.assertIn("style.css", names)

    def test_no_leftover_flat_imports(self):
        """包内不允许再出现 `from storage import ...` 这类裸导入。"""
        bad = []
        for folder in ("collector", "ui", "common", "tests", "scripts", "benchmarks"):
            for path in (Path(ROOT) / folder).rglob("*.py"):
                if "__pycache__" in path.parts:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                for line in text.splitlines():
                    stripped = line.strip()
                    if not (stripped.startswith("from ") or stripped.startswith("import ")):
                        continue
                    for bare in ("storage", "rules", "sniffer", "aggregator", "ipc_server",
                                 "pid_mapper", "sysutil", "demo", "ipc_client", "app"):
                        if stripped.startswith("from %s import " % bare) or \
                                stripped == "import %s" % bare:
                            bad.append("%s: %s" % (path.relative_to(ROOT), stripped))
        self.assertEqual(bad, [], "发现裸模块导入（安装后会 ModuleNotFoundError）")


class ConsoleHelperTest(unittest.TestCase):
    def test_idempotent_and_safe(self):
        console.ensure_utf8_streams()
        console.ensure_utf8_streams()      # 第二次不应抛异常
        self.assertTrue(console._done)

    def test_respects_native_encoding_env(self):
        path = Path(ROOT) / "common" / "console.py"
        self.assertIn("TM_FORCE_NATIVE_ENCODING", path.read_text(encoding="utf-8"))


class DoctorTest(unittest.TestCase):
    def test_collect_returns_wellformed_checks(self):
        checks = doctor.collect()
        self.assertGreaterEqual(len(checks), 10)
        for item in checks:
            self.assertIn(item["level"], (doctor.OK, doctor.WARN, doctor.FAIL))
            self.assertTrue(item["item"])
            self.assertTrue(item["detail"])

    def test_expected_items_present(self):
        items = {c["item"] for c in doctor.collect()}
        for expected in ("平台", "Python", "Flask", "psutil", "数据库"):
            self.assertIn(expected, items)

    def test_worst_level(self):
        ok = [{"level": doctor.OK}]
        self.assertEqual(doctor.worst_level(ok), doctor.OK)
        self.assertEqual(
            doctor.worst_level(ok + [{"level": doctor.WARN}]), doctor.WARN)
        self.assertEqual(
            doctor.worst_level(ok + [{"level": doctor.WARN}, {"level": doctor.FAIL}]),
            doctor.FAIL)

    def test_render_json_is_parseable(self):
        payload = json.loads(doctor.render(doctor.collect(), as_json=True))
        self.assertIn("version", payload)
        self.assertIn("checks", payload)
        self.assertIn(payload["level"], (doctor.OK, doctor.WARN, doctor.FAIL))

    def test_render_table_mentions_conclusion(self):
        text = doctor.render(doctor.collect())
        self.assertIn("结论", text)
        self.assertIn("部署自检", text)

    def test_main_exit_code_matches_level(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = doctor.main(["--json"])
        level = json.loads(buf.getvalue())["level"]
        self.assertEqual(code, 2 if level == doctor.FAIL else 0)


if __name__ == "__main__":
    unittest.main()
