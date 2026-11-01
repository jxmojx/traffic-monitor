"""OpenAPI 3.0 契约（手写 + 测试防漂移）。

为什么手写而不自动生成：自动生成只能反映"有哪些路由"，给不出字段语义、
单位、取值范围，而这些正是前后端联调时最容易扯皮的部分。代价是可能与真实
路由脱节，所以 ``tests/test_openapi.py`` 里有一条**双向比对**断言：
``app.url_map`` 里的每条 ``/api/*`` 都必须出现在 spec 里，反之亦然。

对外暴露：
* ``GET /api/openapi.json`` —— 机器可读契约，可导入 Postman / Apifox / Swagger Editor；
* ``GET /api/docs``         —— 自带渲染页（不依赖 CDN，断网机房也能看）。
"""
from __future__ import annotations

from typing import Any, Dict

from common.version import __version__

TAGS = [
    {"name": "实时", "description": "当前速率榜单，3 秒粒度"},
    {"name": "历史", "description": "按天/按小时的归档查询"},
    {"name": "规则", "description": "配额规则与断网操作"},
    {"name": "运维", "description": "健康检查、导出与元信息"},
]


def _envelope(schema: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "allOf": [
            {"$ref": "#/components/schemas/Envelope"},
            {"type": "object", "properties": {"data": schema}},
        ]
    }


def _ok(schema: Dict[str, Any], description: str = "成功") -> Dict[str, Any]:
    return {"description": description,
            "content": {"application/json": {"schema": _envelope(schema)}}}


def _err(description: str) -> Dict[str, Any]:
    return {"description": description,
            "content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/ErrorEnvelope"}}}}


_REF = lambda name: {"$ref": "#/components/schemas/%s" % name}  # noqa: E731

_DATE_PARAM = {"name": "date", "in": "query", "required": False,
               "schema": {"type": "string", "format": "date"},
               "example": "2026-09-24",
               "description": "日期 YYYY-MM-DD，默认今天"}


def build_spec() -> Dict[str, Any]:
    """构造完整 OpenAPI 文档（纯函数，便于测试）。"""
    schemas: Dict[str, Any] = {
        "Envelope": {
            "type": "object",
            "required": ["ok", "data"],
            "properties": {
                "ok": {"type": "boolean", "example": True},
                "data": {"description": "业务数据，结构由各接口决定"},
            },
        },
        "ErrorEnvelope": {
            "type": "object",
            "required": ["ok", "error"],
            "properties": {
                "ok": {"type": "boolean", "example": False},
                "error": {"type": "string", "example": "采集服务未连接"},
            },
        },
        "RealtimeItem": {
            "type": "object",
            "properties": {
                "pid": {"type": "integer", "example": 4321},
                "name": {"type": "string", "example": "chrome.exe"},
                "exe": {"type": "string", "example": r"C:\Program Files\Chrome\chrome.exe"},
                "proto": {"type": "string", "enum": ["TCP", "UDP"]},
                "in_bytes": {"type": "integer", "description": "窗口内累计下行字节"},
                "out_bytes": {"type": "integer", "description": "窗口内累计上行字节"},
                "in_rate": {"type": "number", "description": "下行速率 B/s"},
                "out_rate": {"type": "number", "description": "上行速率 B/s"},
                "total_rate": {"type": "number", "description": "总速率 B/s"},
            },
        },
        "Realtime": {
            "type": "object",
            "properties": {
                "ts": {"type": "string", "example": "2026-09-24 10:00:03"},
                "sample_seconds": {"type": "number", "description": "采样间隔（秒）"},
                "items": {"type": "array", "items": _REF("RealtimeItem")},
                "total_in_rate": {"type": "number"},
                "total_out_rate": {"type": "number"},
                "unattributed_bytes": {"type": "integer",
                                       "description": "无法归属到进程的字节数"},
                "attribution_rate": {"type": "number",
                                     "description": "归属成功率百分比"},
                "capture_state": {"type": "string",
                                  "enum": ["running", "stopped", "idle", "error"]},
                "queue_dropped": {"type": "integer", "description": "队列丢弃报文数"},
            },
        },
        "HistoryItem": {
            "type": "object",
            "properties": {
                "proc_name": {"type": "string", "example": "chrome.exe"},
                "exe": {"type": "string"},
                "proto": {"type": "string", "enum": ["TCP", "UDP"]},
                "in_bytes": {"type": "integer"},
                "out_bytes": {"type": "integer"},
                "in_pkts": {"type": "integer"},
                "out_pkts": {"type": "integer"},
            },
        },
        "HourItem": {
            "type": "object",
            "properties": {
                "hour": {"type": "string", "example": "13"},
                "in_bytes": {"type": "integer"},
                "out_bytes": {"type": "integer"},
                "in_pkts": {"type": "integer"},
                "out_pkts": {"type": "integer"},
            },
        },
        "Rule": {
            "type": "object",
            "properties": {
                "proc_name": {"type": "string", "example": "chrome.exe"},
                "quota_mb": {"type": "number", "description": "当日配额（MB）"},
                "action": {"type": "string", "enum": ["alert", "block"]},
                "enabled": {"type": "boolean"},
                "used_mb": {"type": "number", "description": "当日已用（MB）"},
                "blocked": {"type": "boolean", "description": "当前是否已被断网"},
            },
        },
        "RuleInput": {
            "type": "object",
            "required": ["proc_name", "quota_mb"],
            "properties": {
                "proc_name": {"type": "string", "example": "chrome.exe"},
                "quota_mb": {"type": "number", "example": 500},
                "action": {"type": "string", "enum": ["alert", "block"],
                           "default": "alert"},
            },
        },
        "ProcNameInput": {
            "type": "object",
            "required": ["proc_name"],
            "properties": {"proc_name": {"type": "string", "example": "chrome.exe"}},
        },
        "Alert": {
            "type": "object",
            "properties": {
                "ts": {"type": "string"},
                "proc_name": {"type": "string"},
                "message": {"type": "string"},
                "level": {"type": "string", "enum": ["warning", "blocked"]},
                "action": {"type": "string", "enum": ["alert", "block"]},
            },
        },
        "Health": {
            "type": "object",
            "properties": {
                "collector_ok": {"type": "boolean"},
                "demo": {"type": "boolean"},
                "uptime_seconds": {"type": "integer"},
                "ipc": {"type": "object", "description": "IPC 请求/错误计数"},
                "storage": {"type": "object", "description": "数据库统计"},
                "ui": {"type": "object", "properties": {
                    "version": {"type": "string"},
                    "protocol": {"type": "integer"},
                    "poll_seconds": {"type": "number"},
                    "now": {"type": "string"},
                }},
            },
        },
    }

    paths: Dict[str, Any] = {
        "/api/realtime": {
            "get": {
                "tags": ["实时"], "summary": "实时速率榜单",
                "description": "返回最近一个采样窗口内各进程的收发速率（B/s）。"
                               "采集端未启动时返回 503。",
                "responses": {"200": _ok(_REF("Realtime")),
                              "503": _err("采集服务未连接")},
            }
        },
        "/api/processes": {
            "get": {
                "tags": ["实时"], "summary": "已知进程名列表",
                "description": "供前端做输入联想与规则下拉。",
                "responses": {"200": _ok({"type": "array",
                                          "items": {"type": "object"}})},
            }
        },
        "/api/dates": {
            "get": {
                "tags": ["历史"], "summary": "有数据的日期列表",
                "responses": {"200": _ok({"type": "array",
                                          "items": {"type": "string"}})},
            }
        },
        "/api/history": {
            "get": {
                "tags": ["历史"], "summary": "某天按进程汇总",
                "parameters": [_DATE_PARAM,
                               {"name": "proto", "in": "query", "required": False,
                                "schema": {"type": "string", "enum": ["TCP", "UDP"]},
                                "description": "只看某协议"}],
                "responses": {
                    "200": _ok({"type": "object", "properties": {
                        "date": {"type": "string"},
                        "items": {"type": "array", "items": _REF("HistoryItem")},
                        "protocols": {"type": "array", "items": {"type": "object"}},
                        "hours": {"type": "array", "items": _REF("HourItem")},
                        "total_in": {"type": "integer"},
                        "total_out": {"type": "integer"},
                    }}),
                    "400": _err("proto 取值非法"),
                },
            }
        },
        "/api/hourly": {
            "get": {
                "tags": ["历史"], "summary": "某天按小时汇总",
                "parameters": [_DATE_PARAM],
                "responses": {"200": _ok({"type": "object", "properties": {
                    "date": {"type": "string"},
                    "hours": {"type": "array", "items": _REF("HourItem")},
                }})},
            }
        },
        "/api/proc": {
            "get": {
                "tags": ["历史"], "summary": "单进程当天明细",
                "parameters": [_DATE_PARAM,
                               {"name": "proc_name", "in": "query", "required": True,
                                "schema": {"type": "string"}, "example": "chrome.exe"}],
                "responses": {"200": _ok({"type": "object",
                                          "description": "该进程按协议的收发明细"}),
                              "400": _err("缺少 proc_name")},
            }
        },
        "/api/rules": {
            "get": {
                "tags": ["规则"], "summary": "规则列表",
                "responses": {"200": _ok({"type": "array",
                                          "items": _REF("Rule")})},
            },
            "post": {
                "tags": ["规则"], "summary": "新增/覆盖规则",
                "requestBody": {"required": True, "content": {
                    "application/json": {"schema": _REF("RuleInput")}}},
                "responses": {"200": _ok({"type": "object"}),
                              "400": _err("参数校验失败（进程名为空/配额非数字/动作非法）")},
            },
        },
        "/api/rules/delete": {
            "post": {
                "tags": ["规则"], "summary": "删除规则并解除阻断",
                "requestBody": {"required": True, "content": {
                    "application/json": {"schema": _REF("ProcNameInput")}}},
                "responses": {"200": _ok({"type": "object"}),
                              "400": _err("进程名为空")},
            }
        },
        "/api/unblock": {
            "post": {
                "tags": ["规则"], "summary": "手动解除断网",
                "description": "清空该进程的阻断状态并重置当日用量统计。",
                "requestBody": {"required": True, "content": {
                    "application/json": {"schema": _REF("ProcNameInput")}}},
                "responses": {"200": _ok({"type": "object"}),
                              "400": _err("进程名为空")},
            }
        },
        "/api/alerts": {
            "get": {
                "tags": ["规则"], "summary": "告警记录",
                "parameters": [{"name": "limit", "in": "query", "required": False,
                                "schema": {"type": "integer", "default": 200,
                                           "maximum": 1000}}],
                "responses": {"200": _ok({"type": "array",
                                          "items": _REF("Alert")})},
            }
        },
        "/api/export": {
            "get": {
                "tags": ["运维"], "summary": "导出当日 CSV",
                "parameters": [_DATE_PARAM],
                "responses": {"200": {
                    "description": "CSV 文件",
                    "content": {"text/csv": {"schema": {"type": "string"}}}}},
            }
        },
        "/api/health": {
            "get": {
                "tags": ["运维"], "summary": "健康检查",
                "description": "采集端不可达时返回 503 且 ``data.collector_ok=false``，"
                               "便于探针区分「前端活着」与「链路完整」。",
                "responses": {"200": _ok(_REF("Health")),
                              "503": _err("采集服务未连接")},
            }
        },
        "/metrics": {
            "get": {
                "tags": ["运维"], "summary": "Prometheus 指标",
                "description": "前端自身指标 + 通过 IPC 合并的采集端指标。"
                               "采集端掉线时仍返回 200，只把 ``tm_collector_up`` 置 0。",
                "responses": {"200": {
                    "description": "Prometheus 文本格式 0.0.4",
                    "content": {"text/plain": {"schema": {"type": "string"}}}}},
            }
        },
        "/api/openapi.json": {
            "get": {
                "tags": ["运维"], "summary": "本契约文档",
                "responses": {"200": _ok({"type": "object"},
                                         "OpenAPI 文档")},
            }
        },
    }

    return {
        "openapi": "3.0.3",
        "info": {
            "title": "进程流量监控助手 API",
            "version": __version__,
            "description": (
                "采集端（无 HTTP）与前端（Flask）之间的契约说明。"
                "所有 JSON 接口统一返回 ``{\"ok\": true, \"data\": ...}``，"
                "失败返回 ``{\"ok\": false, \"error\": \"<可直接展示的中文提示>\"}``；"
                "HTTP 状态码只用 200/400/404/502/503 五种。"
            ),
        },
        "servers": [{"url": "http://127.0.0.1:5000", "description": "本机默认"}],
        "tags": TAGS,
        "paths": paths,
        "components": {"schemas": schemas},
    }
