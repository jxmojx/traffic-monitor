"""令牌位置回归测试：服务端与前端必须读同一个文件。

背景（真实踩坑）：早期 ``IpcServer._load_token`` 把令牌路径写死为
``<项目根>/runtime/ipc.token``，而前端 ``IpcClient`` 按 ``ipc.token_file``
配置读。只要配置或 ``TM_IPC__TOKEN_FILE`` 指到别处，两边拿到不同令牌，
前端所有请求都变成"IPC 令牌校验失败"——而单元测试里双方都不带令牌，
所以这个 bug 一直被掩盖，直到端到端脚本（``scripts/ui_smoke.py``）
真起两个进程才暴露。

这里用"配置指向临时目录 → 服务端生成 → 客户端读同一配置"的路径把它钉住。
"""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (ROOT, os.path.join(ROOT, "ui")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from collector.ipc_server import IpcServer
from common.config import Config
from common.protocol import ensure_token, read_token, token_ok
from tests.helpers import TempDir


class TokenLocationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TempDir()
        self.token_file = self.tmp.path("nested", "ipc.token")

    def tearDown(self):
        os.environ.pop("TM_IPC_TOKEN", None)
        self.tmp.cleanup()

    def make_config(self, require_token=True):
        cfg = Config()
        cfg.ipc.require_token = require_token
        cfg.ipc.token_file = self.token_file
        return cfg

    def test_server_creates_token_at_configured_path(self):
        server = IpcServer(config=self.make_config())
        self.assertTrue(os.path.exists(self.token_file),
                        "令牌应生成在 ipc.token_file 指定的位置")
        self.assertEqual(server.token, read_token(self.token_file))

    def test_server_reuses_existing_token_file(self):
        ensure_token(self.token_file)
        existing = read_token(self.token_file)
        server = IpcServer(config=self.make_config())
        self.assertEqual(server.token, existing, "已有令牌必须复用，不能让旧前端突然失联")

    def test_client_and_server_share_token(self):
        from ui.ipc_client import IpcClient

        cfg = self.make_config()
        server = IpcServer(config=cfg)
        client = IpcClient(config=cfg)
        self.assertTrue(token_ok(client.token, server.token),
                        "同一份配置下客户端与服务端令牌必须一致")

    def test_server_does_not_leak_to_project_runtime_dir(self):
        project_token = os.path.join(ROOT, "runtime", "ipc.token")
        before = os.path.getmtime(project_token) if os.path.exists(project_token) else None
        IpcServer(config=self.make_config())
        after = os.path.getmtime(project_token) if os.path.exists(project_token) else None
        self.assertEqual(before, after, "不应再往项目 runtime 目录写令牌")

    def test_env_token_overrides_file(self):
        os.environ["TM_IPC_TOKEN"] = "env-token-123"
        server = IpcServer(config=self.make_config())
        self.assertEqual(server.token, "env-token-123")

    def test_token_disabled_means_no_token(self):
        server = IpcServer(config=self.make_config(require_token=False))
        self.assertIsNone(server.token, "require_token=false 时不应校验令牌")
        self.assertFalse(os.path.exists(self.token_file), "关闭令牌时不该生成文件")


if __name__ == "__main__":
    unittest.main()
