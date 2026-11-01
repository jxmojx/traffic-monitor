"""本地 IPC 帧协议。

协议格式（v2）：

    +--------+--------+--------+--------+----------------------------+
    | 4 字节大端无符号整数：JSON 体长度 | UTF-8 JSON 体（\n 可选）    |
    +--------+--------+--------+--------+----------------------------+

改造前是"一行一个 JSON"，服务端用 ``conn.recv(65536)`` 读一次就直接
``json.loads``，有两个硬伤：

1. **半包**：一个请求被 TCP 切成两段到达时，``json.loads`` 直接抛异常；
2. **粘包**：客户端把两个请求合并在一个报文里发来时，第二个请求被丢弃。

导出 CSV（单次响应可达数百 KB）在弱网/高负载下极易踩到第 1 点。
长度前缀把"读多少"变成显式信息，彻底消除对边界的猜测；
配合 ``recv_exact`` 循环读，任何分片都能正确重组。
"""
from __future__ import annotations

import json
import os
import secrets
import socket
from pathlib import Path
from typing import Any, Dict, Optional

HEADER = __import__("struct").Struct("!I")
PROTOCOL_VERSION = 2
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
MAX_TOKEN_LEN = 128


class ProtocolError(RuntimeError):
    """帧格式非法、超长或 JSON 解析失败。"""


class TokenError(RuntimeError):
    """IPC 共享令牌校验失败（调用方无权执行该命令）。"""


# --------------------------------------------------------------------------
# 帧编解码
# --------------------------------------------------------------------------
def encode_message(obj: Dict[str, Any], max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(body) > max_bytes:
        raise ProtocolError("消息体过大: %d > %d 字节" % (len(body), max_bytes))
    return HEADER.pack(len(body)) + body


def recv_exact(sock: socket.socket, size: int) -> bytes:
    """循环读取，直到读满 size 字节或对端关闭。

    这是修复半包问题的核心：TCP 是字节流，``recv`` 只保证"至少返回 1 字节"，
    不能假设一次就拿到完整数据。
    """
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(min(remaining, 65536))
        if not chunk:
            raise ConnectionError("连接在对端关闭前未读满 %d 字节" % remaining)
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_message(
    sock: socket.socket, max_bytes: int = DEFAULT_MAX_BYTES
) -> Optional[Dict[str, Any]]:
    """读一个完整帧；对端正常关闭返回 None。"""
    header = sock.recv(HEADER.size)
    if not header:
        return None
    if len(header) < HEADER.size:
        header += recv_exact(sock, HEADER.size - len(header))
    (length,) = HEADER.unpack(header)
    if length <= 0:
        raise ProtocolError("帧长度为 0")
    if length > max_bytes:
        raise ProtocolError("帧长度超限: %d > %d" % (length, max_bytes))
    body = recv_exact(sock, length)
    try:
        msg = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProtocolError("JSON 解析失败: %s" % exc) from exc
    if not isinstance(msg, dict):
        raise ProtocolError("帧内容必须是 JSON 对象")
    return msg


def send_message(
    sock: socket.socket, obj: Dict[str, Any], max_bytes: int = DEFAULT_MAX_BYTES
) -> int:
    data = encode_message(obj, max_bytes)
    sock.sendall(data)
    return len(data)


# --------------------------------------------------------------------------
# 请求 / 响应构造
# --------------------------------------------------------------------------
def make_request(cmd: str, params: Optional[Dict[str, Any]] = None,
                 token: Optional[str] = None) -> Dict[str, Any]:
    msg: Dict[str, Any] = {"v": PROTOCOL_VERSION, "cmd": cmd, "params": params or {}}
    if token:
        msg["token"] = token
    return msg


def make_ok(data: Any) -> Dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "errCode": 0, "data": data}


def make_error(code: int, message: str) -> Dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "errCode": code, "errMsg": message}


# --------------------------------------------------------------------------
# 本地回环接口鉴权
# --------------------------------------------------------------------------
def ensure_token(token_file: str | Path) -> str:
    """读取（或首次生成）本机 IPC 令牌。

    只监听 127.0.0.1 并不能阻止本机其它进程调用 ``add_rule`` /
    ``unblock`` 这类会改系统防火墙状态的高危命令；加一层共享令牌，
    把攻击面收敛到"能读本项目 runtime 目录的同一用户"。
    """
    path = Path(token_file)
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        if token:
            return token
    path.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(24)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(token, encoding="utf-8")
    os.replace(tmp, path)  # 原子替换，避免两个进程同时生成时读到半个文件
    return token


def read_token(token_file: str | Path) -> Optional[str]:
    path = Path(token_file)
    try:
        token = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return token or None


def token_ok(provided: Any, expected: Optional[str]) -> bool:
    if not expected:
        return True
    if not isinstance(provided, str) or len(provided) > MAX_TOKEN_LEN:
        return False
    # 定长比较，避免时序侧信道
    return secrets.compare_digest(provided, expected)
