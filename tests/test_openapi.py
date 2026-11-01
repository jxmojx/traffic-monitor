"""OpenAPI 契约的防漂移测试。

手写契约最大的风险是"文档写着 A、代码跑着 B"。这里用一条**双向比对**把它钉住：

1. ``app.url_map`` 里每条 ``/api/*`` 路由都必须在 spec 的 ``paths`` 里出现；
2. spec 里列出的每条路径都必须真实存在于 ``url_map``（否则是废弃文档）；
3. 状态码只允许 200/400/404/502/503 五种（与 ``ui/app.py`` 的约定一致）；
4. 每个操作都要有 ``tags`` 与 ``summary``（前端文档页靠它分组）。

新增接口却忘了写文档时，本文件会直接失败，而不是等人肉 review 发现。
"""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (ROOT, os.path.join(ROOT, "ui")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from common.config import Config
from common.version import PROTOCOL_VERSION, __version__
from ui.app import create_app
from ui.openapi import build_spec

#: 不进契约的路径：页面、图标、文档渲染页
IGNORED = {"/", "/favicon.ico", "/api/docs"}
ALLOWED_CODES = {"200", "400", "404", "502", "503"}


def _app():
    cfg = Config()
    app = create_app(cfg, client=object())
    return app


def _api_routes(app):
    """url_map 里的 (路径, 方法集合)；排除页面/图标/文档渲染页与静态目录。"""
    found = {}
    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static":
            continue
        path = str(rule.rule)
        if path in IGNORED:
            continue
        methods = {m.lower() for m in rule.methods if m not in ("HEAD", "OPTIONS")}
        found.setdefault(path.rstrip("/") or "/", set()).update(methods)
    return found


class OpenApiContractTest(unittest.TestCase):
    def setUp(self):
        self.spec = build_spec()
        self.app = _app()
        self.routes = _api_routes(self.app)

    # ---------------------------------------------------------------- 结构
    def test_top_level_shape(self):
        self.assertEqual(self.spec["openapi"], "3.0.3")
        self.assertEqual(self.spec["info"]["version"], __version__)
        self.assertIn("paths", self.spec)
        self.assertIn("schemas", self.spec["components"])
        self.assertTrue(self.spec["tags"])

    def test_every_api_route_is_documented(self):
        documented = set(self.spec["paths"])
        undocumented = sorted(set(self.routes) - documented)
        self.assertEqual(undocumented, [], "这些接口没有写进 OpenAPI 契约: %s" % undocumented)

    def test_no_phantom_paths_in_spec(self):
        phantom = sorted(set(self.spec["paths"]) - set(self.routes))
        self.assertEqual(phantom, [], "契约里存在已不存在的接口: %s" % phantom)

    def test_methods_match(self):
        for path, methods in self.routes.items():
            for method in methods:
                with self.subTest(path=path, method=method):
                    self.assertIn(method, self.spec["paths"][path],
                                  "%s %s 未在契约中声明" % (method.upper(), path))

    # ---------------------------------------------------------------- 细节
    def test_every_operation_has_tag_and_summary(self):
        for path, operations in self.spec["paths"].items():
            for method, op in operations.items():
                with self.subTest(path=path, method=method):
                    self.assertTrue(op.get("tags"), "%s %s 缺 tags" % (method, path))
                    self.assertTrue(op.get("summary"), "%s %s 缺 summary" % (method, path))
                    self.assertTrue(op.get("responses"), "%s %s 缺 responses" % (method, path))

    def test_status_codes_are_within_contract(self):
        for path, operations in self.spec["paths"].items():
            for method, op in operations.items():
                for code in op.get("responses", {}):
                    with self.subTest(path=path, method=method, code=code):
                        self.assertIn(code, ALLOWED_CODES,
                                      "%s %s 使用了契约外的状态码 %s" % (method, path, code))

    def test_all_refs_resolve(self):
        schemas = self.spec["components"]["schemas"]
        missing = []

        def walk(node):
            if isinstance(node, dict):
                ref = node.get("$ref")
                if ref:
                    name = ref.rsplit("/", 1)[-1]
                    if name not in schemas:
                        missing.append(ref)
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for item in node:
                    walk(item)

        walk(self.spec)
        self.assertEqual(missing, [], "契约引用了不存在的 schema: %s" % missing)

    def test_tags_used_by_operations_are_declared(self):
        declared = {t["name"] for t in self.spec["tags"]}
        used = set()
        for operations in self.spec["paths"].values():
            for op in operations.values():
                used.update(op.get("tags") or [])
        self.assertEqual(sorted(used - declared), [],
                         "这些 tag 未在顶层 tags 中声明")

    def test_schema_includes_protocol_and_units_hint(self):
        text = str(self.spec)
        self.assertIn("B/s", text, "速率字段应写清单位")
        self.assertIn(str(PROTOCOL_VERSION), text)


class DocsRoutesTest(unittest.TestCase):
    def setUp(self):
        self.client = _app().test_client()

    def test_openapi_json_served(self):
        response = self.client.get("/api/openapi.json")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["openapi"], "3.0.3")
        self.assertEqual(payload["info"]["version"], __version__)
        self.assertEqual(response.headers.get("Cache-Control"), "no-cache")

    def test_docs_page_renders_without_cdn(self):
        response = self.client.get("/api/docs")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("/api/openapi.json", html)
        self.assertIn("接口文档", html)
        for cdn in ("cdn.jsdelivr", "unpkg.com", "cdnjs."):
            self.assertNotIn(cdn, html, "文档页不应依赖外部 CDN")


if __name__ == "__main__":
    unittest.main()
