"""测试：TCP 帧协议的边界处理。

这一组用例直接对应本项目修掉的第一个真实缺陷：
原实现"一行一个 JSON" + ``conn.recv(65536)`` 一次解析，
在分片、粘包和大响应三种情况下必然出错。
"""
from __future__ import annotations

import os
import socket
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ROOT, os.path.join(ROOT, "collector"), os.path.join(ROOT, "ui")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from common.protocol import (HEADER, PROTOCOL_VERSION, ProtocolError,
                             encode_message, ensure_token, make_error, make_ok,
                             make_request, read_token, recv_exact, recv_message,
                             send_message, token_ok)


class TestFraming(unittest.TestCase):
    def test_encode_decode_roundtrip(self):
        payload = {"cmd": "ping", "params": {"中文键": "值"}}
        data = encode_message(payload)
        self.assertEqual(int.from_bytes(data[:4], "big"), len(data) - 4)
        self.assertEqual(data[4:].decode("utf-8"), '{"cmd":"ping","params":{"中文键":"值"}}')

    def test_oversized_message_rejected(self):
        with self.assertRaises(ProtocolError):
            encode_message({"blob": "x" * 100}, max_bytes=10)

    def test_zero_length_frame_rejected(self):
        left, right = socket.socketpair()
        try:
            left.sendall(HEADER.pack(0))
            with self.assertRaises(ProtocolError):
                recv_message(right)
        finally:
            left.close()
            right.close()

    def test_peer_close_returns_none(self):
        left, right = socket.socketpair()
        try:
            left.close()
            self.assertIsNone(recv_message(right))
        finally:
            right.close()


class TestStreamBoundaries(unittest.TestCase):
    def test_fragmented_request_reassembled(self):
        """核心回归：请求被切成 1 字节一段到达时也必须完整还原。"""
        left, right = socket.socketpair()
        message = make_request("get_history", {"date": "2026-09-24"})
        raw = encode_message(message)

        def sender():
            for i in range(len(raw)):
                right.sendall(raw[i:i + 1])
                if i % 7 == 0:
                    time.sleep(0.001)

        thread = threading.Thread(target=sender)
        thread.start()
        try:
            received = recv_message(left)
        finally:
            thread.join(5)
            left.close()
            right.close()
        self.assertEqual(received, message)

    def test_two_requests_in_one_send(self):
        """粘包：两个请求合并在一次 sendall 里，必须能分别读出。"""
        left, right = socket.socketpair()
        first = make_request("ping")
        second = make_request("get_dates")
        right.sendall(encode_message(first) + encode_message(second))
        try:
            self.assertEqual(recv_message(left), first)
            self.assertEqual(recv_message(left), second)
        finally:
            left.close()
            right.close()

    def test_large_response_not_truncated(self):
        """导出 CSV 这类大响应用例：>64KB 也不能被截断。"""
        left, right = socket.socketpair()
        big = {"csv": "a,b,c\n" * 20000}          # 约 120KB
        send_message(right, big)
        try:
            received = recv_message(left)
        finally:
            left.close()
            right.close()
        self.assertIsNotNone(received)
        self.assertEqual(len(received["csv"]), len(big["csv"]))

    def test_recv_exact_loop(self):
        left, right = socket.socketpair()

        def sender():
            for chunk in (b"abc", b"de", b"f"):
                right.sendall(chunk)
                time.sleep(0.002)

        thread = threading.Thread(target=sender)
        thread.start()
        try:
            self.assertEqual(recv_exact(left, 6), b"abcdef")
        finally:
            thread.join(5)
            left.close()
            right.close()


class TestEnvelope(unittest.TestCase):
    def test_ok_envelope(self):
        envelope = make_ok({"a": 1})
        self.assertEqual(envelope["errCode"], 0)
        self.assertEqual(envelope["v"], PROTOCOL_VERSION)
        self.assertEqual(envelope["data"], {"a": 1})

    def test_error_envelope(self):
        envelope = make_error(404, "未知命令")
        self.assertEqual(envelope["errCode"], 404)
        self.assertEqual(envelope["errMsg"], "未知命令")
        self.assertNotIn("data", envelope)


class TestToken(unittest.TestCase):
    def test_deny_without_token(self):
        self.assertFalse(token_ok(None, "secret"))
        self.assertFalse(token_ok("", "secret"))
        self.assertFalse(token_ok("wrong", "secret"))

    def test_allow_with_token(self):
        self.assertTrue(token_ok("secret", "secret"))
        self.assertTrue(token_ok(None, None))        # 未启用鉴权

    def test_ensure_token_is_stable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "runtime", "ipc.token")
            first = ensure_token(path)
            second = ensure_token(path)
            self.assertEqual(first, second)
            self.assertGreaterEqual(len(first), 32)
            self.assertEqual(read_token(path), first)


if __name__ == "__main__":
    unittest.main(verbosity=2)
