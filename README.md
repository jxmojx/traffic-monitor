# 进程流量监控助手 v3.0

Windows 桌面级的**进程级网络流量监控与配额控制**系统：后台采集进程抓包、把流量
归属到具体进程、按窗口落库、按配额用防火墙断网；前台是一个独立的 Web 进程，
只通过本地 Socket 向采集端取数——**采集与展示完全分离**，任一方崩溃/重启都不影响另一方。

> 课程项目「个人电脑应用进程流量监控」的第三次迭代。v1 能演示，v2 能长期跑，
> v3 解决的是"**别人能不能装上、运维能不能看懂、接口能不能对接**"：
> 可 `pip install` 的三个命令行入口、部署自检、Prometheus 指标、OpenAPI 契约、
> 写接口三级防护、容器与 systemd/计划任务、CI 三平台矩阵、304 个离线用例。

| 项目 | 状态 |
| --- | --- |
| 语言 / 运行时 | Python 3.9+（Windows 10/11 主力，Linux 可跑演示与前端） |
| 版本 | 3.0.0（IPC 协议 v2、SQLite schema v2） |
| 测试 | **304 个离线用例，≈22 s**，零网络依赖、不需要管理员/Npcap |
| 端到端 | **19 项全链路冒烟全绿**（真起采集端 + 前端两个进程） |
| 静态检查 | `ruff check .` 零告警 |
| 许可证 | MIT |

---

## 30 秒上手（演示模式，不需要 Npcap、不需要管理员）

```bash
python -m pip install -e .        # 装三个入口：tm-collector / tm-ui / tm-doctor
tm-doctor                         # 部署自检：13 项，缺什么直接告诉你
tm-collector --demo               # 终端 1：演示流量驱动真实队列/聚合/落库/IPC
tm-ui                             # 终端 2：http://127.0.0.1:5000
```

真实监控只需把第一行换成管理员终端里的 `tm-collector`（需先装
[Npcap](https://npcap.com/) 并勾选 *WinPcap API-compatible Mode*）。
不想装包也行：`python collector\main.py` / `python ui\app.py` 仍可直接运行。

---

## 关键指标（本机实测，非估算）

| 指标 | 数值 | 测量方式 |
| --- | --- | --- |
| 报文入队吞吐 | **445,289 包/秒** | `python benchmarks/bench.py`，`offer()` 路径，单线程 |
| 归属计算吞吐（含队列排空） | **96,685 包/秒** | 同上，`take_delta()` 全量归属 |
| 一个窗口落库耗时 | **≈3.5 ms / 300 行** | 60 秒窗口，SQLite WAL |
| 日汇总查询（2 万行库） | **1.96 ms** | `query_day_summary` + 索引 |
| 24 小时趋势查询 | **0.66 ms** | 冗余 `hour` 列，无 `substr()` 全表扫 |
| IPC 往返 | **821 次/秒（1.2 ms/次）** | 长度前缀帧 + JSON |
| 前端轮询压力 | 3 秒/次 ≈ **0.03%** 的 IPC 余量 | 单机 20 个页面也不成问题 |
| 离线测试 | **304 个用例，≈22 s** | `python -m unittest discover -s tests -t .` |
| 端到端冒烟 | **19/19 项，≈3 s** | `python scripts/ui_smoke.py` |

复现：`python benchmarks/bench.py`（`--json` 可导出）、`python scripts/ui_smoke.py`。
完整数据见本机归档 `D:\网络项目\docs\测试与性能报告.md` 与 `D:\网络项目\docs\部署与验证报告.md`（不随仓库分发）；面向最终用户的操作说明见 [docs/使用手册.md](docs/使用手册.md)。

---

## v3 做了什么

| 方向 | 具体改动 | 解决的真实问题 |
| --- | --- | --- |
| **可安装** | `pyproject.toml` + 三个 console entry（`tm-collector`/`tm-ui`/`tm-doctor`）+ 包内绝对导入 + wheel 含模板/静态资源 | 原来只能 `git clone` 后在项目目录里 `python xxx.py`；装到别处就 `ModuleNotFoundError` |
| **可诊断** | `tm-doctor`：平台/Python/依赖/Npcap/管理员/库可读写/目录可写/端口占用，13 项一眼看全 | "为什么抓不到包"原来靠客服式答疑，现在是 Exit code |
| **可观测** | `/metrics`（Prometheus 0.0.4，11 个指标 / 23 条时间序列）+ JSON 结构化日志 | 出问题只能翻日志猜；现在吞吐、丢包、归属率、IPC 错误率、HTTP 延迟都可画图 |
| **可对接** | 手写 OpenAPI 3.0.3 契约 + `/api/openapi.json` + 自带渲染页 `/api/docs` | 接口靠读代码猜字段与单位（"这个数是 B 还是 B/s？"） |
| **可信任** | 写接口三重防护（本机来源 / 可选令牌 / 滑窗限速）+ CSP `script-src 'self'` + 安全响应头 | 任何本机进程和任意网页都能通过 9527/5000 提交规则、触发断网 |
| **可交付** | Dockerfile + compose 演示栈 + systemd unit + Windows 服务/计划任务脚本 + Makefile/PowerShell 任务入口 | 部署文档写得再细，也抵不过一条能跑的 `docker compose up` |
| **可持续** | GitHub Actions（Linux+Windows × Python 3.9/3.11/3.12）、ruff、pre-commit、CI 内真构建镜像并探针 | 改一行不确定坏没坏；现在 PR 上就有答案 |
| **可验证** | 新增 118 个用例（打包/指标/OpenAPI/安全/部署/令牌位置）+ 全链路冒烟脚本 | 上述能力若没有测试，半年后必然退化 |

**过程中被端到端脚本抓出的真 bug**：`IpcServer` 把 IPC 令牌路径写死成
`<项目根>/runtime/ipc.token`，不读 `ipc.token_file` 配置。单测里客户端根本不带令牌
所以一直全绿，直到 `scripts/ui_smoke.py` 真起两个进程，前端每个请求都返回
「IPC 令牌校验失败」才暴露。这条现在是 `tests/test_token_location.py` 的 6 个用例。

---

## 架构：C/S 完全分离 + 本地 Socket IPC

```
┌──────────────────────────┐        ┌───────────────────────────┐
│  采集进程（管理员）       │        │  前端进程（普通权限）      │
│  tm-collector            │        │  tm-ui  (Flask)            │
│                          │        │                            │
│  Npcap ─▶ PacketSniffer  │        │  HTTP ─▶ IpcClient         │
│          （有界队列+批量）│        │         （长度前缀帧）      │
│              │            │        │            │               │
│        PidMapper（端口→PID）       │            │               │
│              │            │        │            │               │
│         Aggregator ──────┼────────┼──▶ 127.0.0.1:9527           │
│         60s 落库 / 3s 速率│        │         （共享令牌校验）    │
│              │            │        │            │               │
│         Storage(SQLite)   │        │  浏览器（零 CDN 依赖）      │
│         RulesEngine(防火墙)│        │  /metrics  ← Prometheus     │
└──────────────────────────┘        └───────────────────────────┘
        │  common/: 配置分层 · 长度前缀协议 · 日志 · 指标 · 版本
        └─ tm-doctor: 部署自检（不启动任何服务，只读环境）
```

设计要点：

* **IPC 用 4 字节大端长度前缀帧**，不是"一行一 JSON"。一行一 JSON 在 TCP 上无法
  区分半包与粘包，导出上百 KB 的 CSV 时必踩；新协议对分片/合并都成立，
  同时保留旧行协议的读入分支（老客户端不用改）。
* **共享令牌**：`runtime/ipc.token` 自动生成，`ping` 之外所有命令都要带令牌，
  避免本机任意网页/程序通过 9527 端口拿到进程流量明细。
* **两条时间线**：60 秒落库窗口（历史真相）+ 3 秒速率采样（实时画面）。
  v1 把 5 分钟累计字节当"实时流量"显示，单位其实是字节而不是字节/秒。
* **前端零第三方依赖**：图表用 SVG 手写，不用 CDN，内网/断网环境也能打开。
* **可观测性不引入外部依赖**：`common/metrics.py` 是零依赖的 Prometheus 文本实现
  （Counter/Gauge/Histogram + 标签），换掉 prometheus-client 只是为了
  "装一个监控库不能成为装不上的理由"。

---

## 目录结构

```
traffic-monitor/
├── common/                  # 两个进程共享的地基
│   ├── config.py            #   数据类配置：默认值 < config.json < 环境变量
│   ├── protocol.py          #   长度前缀帧、请求/响应信封、令牌
│   ├── metrics.py           #   零依赖 Prometheus 指标（Counter/Gauge/Histogram）
│   ├── logging_setup.py     #   文件轮转 + 控制台 + 可选 JSON 行
│   ├── doctor.py            #   tm-doctor：13 项部署自检
│   ├── healthcheck.py       #   容器 HEALTHCHECK 探针（200/503 判活）
│   ├── console.py           #   Windows 控制台 UTF-8 兜底
│   └── version.py           #   版本号唯一事实源（3.0.0 / 协议 v2 / schema v2）
├── collector/               # 采集端（需管理员）
│   ├── main.py              #   入口：环境自检、装配、优雅退出
│   ├── sniffer.py           #   抓包：AsyncSniffer + 有界队列 + 批量提交
│   ├── pid_mapper.py        #   端口 ↔ PID：粘滞缓存、LRU 名字缓存
│   ├── aggregator.py        #   聚合：窗口落库 + 实时速率两条线
│   ├── storage.py           #   SQLite：schema v2、自动迁移、WAL、retention
│   ├── rules.py             #   配额规则：落库、告警、防火墙阻断/解除
│   ├── ipc_server.py        #   IPC 服务：17 个命令 + 旧行协议兼容 + 令牌
│   ├── demo.py              #   演示流量生成（无需 Npcap/管理员）
│   └── sysutil.py           #   提权检测、外部命令执行、规则名安全化
├── ui/                      # 前端进程（无需管理员）
│   ├── app.py               #   Flask 路由：HTTP → IPC 翻译 + 指标埋点
│   ├── openapi.py           #   OpenAPI 3.0.3 契约（手写，含字段语义与单位）
│   ├── security.py          #   写接口防护、CSP/安全头、滑动窗口限速
│   ├── ipc_client.py        #   IPC 客户端（令牌 + 超时 + 错误码）
│   ├── templates/           #   index.html（主界面）、api_docs.html（接口文档）
│   └── static/              #   app.js / docs.js / style.css / docs.css / echarts
├── tests/                   # 304 个离线用例（20 个文件）
├── benchmarks/bench.py      # 性能基准
├── scripts/                 # smoke_test.py（采集端）、ui_smoke.py（全链路）、dev.ps1
├── deploy/                  # systemd unit、Windows 服务/计划任务脚本
├── docs/                    # 仅使用手册.md，完整文档归档在仓库外（本机 D:\网络项目\docs\）
├── .github/workflows/ci.yml # 三平台测试 + doctor + 镜像构建与探针
├── Dockerfile, docker-compose.yml
├── Makefile, pyproject.toml, .pre-commit-config.yaml, .gitattributes
├── config.example.json      # 全部配置项（与 dataclass 双向校验，见 test_config_example.py）
└── run_*.bat                # 一键脚本：优先 tm-* 命令，未安装时回退 python 模块
```

---

## 安装与运行

### 0. 三种安装方式

```bash
python -m pip install -e .                # 开发/本机（可编辑）
python -m pip install -e ".[dev,capture]" # 开发 + ruff/wheel/scapy
python -m pip install dist/*.whl          # 部署（先 make wheel 构建）
```

> 三个坑：① 用 `python -m pip` 而不是裸 `pip`（这台机器上 `pip` 可能来自 conda，
> 和 `python` 不是同一个解释器）；② Python 3.9 上如果 setuptools < 61，
> 可编辑安装会报 `missing the 'build_editable' hook`，去掉 `--no-build-isolation`
> 让 pip 自己拉新版 setuptools 即可；③ 装完先跑 `tm-doctor`，比看文档快。

### 1. 方式 A：真实监控（推荐，需要管理员 + Npcap）

```bat
run_collector.bat        :: 右键 → 以管理员身份运行（脚本也会自动申请提权）
run_ui.bat               :: 另开一个窗口
```

浏览器打开 <http://127.0.0.1:5000>。

### 2. 方式 B：演示模式（不需要 Npcap、不需要管理员）

```bash
tm-collector --demo
tm-ui
```

演示模式用**构造流量**驱动真实的队列、聚合、落库与 IPC，页面右上角会显示
"演示模式"横幅。答辩机、评审老师电脑、CI 环境都能直接跑。

### 3. 方式 C：只看历史数据

```bash
tm-collector --no-capture    # 只开 IPC 与历史查询
tm-ui
```

---

## 可观测性

### `/metrics`（Prometheus 文本格式）

| 指标 | 类型 | 含义 |
| --- | --- | --- |
| `tm_sniffer_packets_total` / `tm_sniffer_attributed_total` | counter | 收包数 / 成功归属数 → 归属率 |
| `tm_sniffer_dropped_total` | counter | 队列满导致丢弃的包（背压信号） |
| `tm_unattributed_bytes_total` | counter | 无法归属的字节（QUIC/UDP 短连接等） |
| `tm_windows_written_total` / `tm_records_written_total` | counter | 落库窗口数 / 行数 |
| `tm_rule_alerts_total{action}` / `tm_rule_blocks_total` | counter | 配额告警与断网次数 |
| `tm_ipc_requests_total{cmd,result}` | counter | 每个 IPC 命令的 ok/error/busy |
| `tm_http_requests_total{method,status}` / `tm_http_request_seconds{method}` | counter / histogram | 前端 QPS 与延迟分布 |
| `tm_ipc_errors_total{code}` / `tm_http_errors_total{method}` | counter | IPC 与 5xx 错误 |
| `tm_collector_up` | gauge | 采集端是否可达（**1/0**，抓取本身不 5xx） |
| `tm_build_info{version,protocol}` | gauge | 版本与协议版本 |

设计选择：采集端掉线时 `/metrics` 仍返回 200 并把 `tm_collector_up` 置 0——
让"采集端挂了"变成一条**可告警的指标**，而不是让抓取失败引发连锁告警。

### JSON 结构化日志

```bash
TM_LOGGING__JSON_LOGS=true tm-collector --demo | jq -r '.level + " " + .logger + " " + .message'
```

每条一行 JSON：`ts/level/logger/thread/message/exception`，并把 `cmd/pid/proc/extra_data`
透传，可直接喂 Loki/ELK。

---

## API 契约

* 机器可读：`GET /api/openapi.json`（OpenAPI 3.0.3，14 条路径 + 11 个 schema）
* 人可读：`GET /api/docs`（自带渲染页，**不引 CDN**，断网机房也能看）

为服务器手写而不是自动生成的理由写在 `ui/openapi.py` 的模块注释里：自动生成只能
回答"有哪些路由"，回答不了"`in_rate` 的单位是 B/s 还是 B"——而那正是联调扯皮的
地方。契约与实现的漂移由 `tests/test_openapi.py` 兜住（双向比对 `app.url_map`、
校验所有 `$ref` 可解析、速率字段必须写明 `B/s`）。

统一响应壳：

```json
{"ok": true,  "data": { ... }}
{"ok": false, "error": "采集服务未连接"}
```

---

## 安全模型

| 层 | 措施 | 为什么需要 |
| --- | --- | --- |
| 传输 | IPC 共享令牌（`secrets.compare_digest`）、长度上限、连接超时 | 9527 是本机端口，任何进程都能连 |
| 写接口 | ① 默认只允许**回环地址**来源；② 可选令牌 `X-TM-Token`；③ 30 次/分钟滑动窗口限速 | 浏览器里任意网页都能 `POST /api/rules` —— 那等于让网页给本机断网 |
| 响应头 | CSP `default-src 'self'; script-src 'self'`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`/api/*` 加 `Cache-Control: no-store` | 前端零 CDN 也意味着**零内联脚本**才允许严格 CSP，所以把 `window.__TM__` 搬到了 `<body data-*>`. |
| 运行 | systemd `NoNewPrivileges` + `ProtectSystem=strict` + `ReadWritePaths`；容器 `USER tm`（UID 10001，非 root） | 采集端要 `CAP_NET_RAW`，越权面越小越好 |

开关都在配置里（`TM_UI__ALLOW_REMOTE_WRITES` / `TM_UI__REQUIRE_TOKEN` /
`TM_UI__WRITE_RATE_PER_MINUTE` / `TM_UI__SECURITY_HEADERS`），默认值按"最安全且不挡
本机使用"来定：本机可用、远程默认拒绝。

---

## 部署

### Docker / Compose（零依赖看效果、CI 演示、前端独立部署）

```bash
docker build -t traffic-monitor:3.0 .
docker run -d -p 5000:5000 --name tm traffic-monitor:3.0

# 或者直接起"采集端(演示) + 前端"两个容器
docker compose up --build
```

镜像定位写在 Dockerfile 头部：**容器看不到宿主机网卡，断网也只作用于容器命名空间**，
所以它用于演示与前端独立部署；真实抓包仍建议裸机/管理员权限运行。
`HEALTHCHECK` 调 `python -m common.healthcheck`（200/503 判活，避免"采集端未连接"
被误判成容器死了而被反复重启）。

### Linux systemd

```bash
sudo cp deploy/systemd/traffic-monitor-*.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now traffic-monitor-collector traffic-monitor-web
```

采集端 unit 带 `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`。
注意：Linux 没有 Windows 防火墙后端，`action=block` 会降级为告警（文档与代码都写明）。

### Windows 开机自启

```powershell
# 管理员 PowerShell
powershell -ExecutionPolicy Bypass -File deploy\windows\install-service.ps1 -Action install
powershell -ExecutionPolicy Bypass -File deploy\windows\install-service.ps1 -Action status
```

有 NSSM 就用真服务（`AppExit Default Restart`），没有则退回**计划任务**
（`-RunLevel Highest`、`-AtStartup`、`-RestartCount 3`）。
采集端必须跑在**当前用户会话**里才能看到该用户的进程，所以别用 SYSTEM 服务。

---

## 配置

复制 `config.example.json` 为 `config.json` 后按需修改；所有字段都可以用环境变量
覆盖（`TM_<段名>__<字段名>`，全大写），便于容器/CI 注入：

```bash
TM_IPC__PORT=9600 TM_STORAGE__RETENTION_DAYS=7 TM_COLLECTOR__WINDOW_SECONDS=30 tm-collector
```

| 段 | 关键字段 | 说明 |
| --- | --- | --- |
| `collector` | `window_seconds` / `live_sample_seconds` | 落库窗口 60s、实时采样 3s |
| | `bpf_filter` | 内核层过滤，默认 `ip and (tcp or udp)` |
| | `queue_size` / `batch_flush_ms` | 有界队列与批量提交节奏（背压可观测） |
| | `port_sticky_ttl` | 端口映射粘滞时间，解决短连接"刚建立就消失" |
| `ipc` | `host` / `port` / `require_token` / `token_file` | 默认仅 `127.0.0.1:9527`；令牌路径可配置（见上文 bug） |
| `storage` | `db_path` / `retention_days` | 默认保留 30 天，自动清理 |
| `rules` | `simulate` | 演练模式：超配额只告警、不真断网 |
| `ui` | `host` / `port` / `poll_seconds` | 默认 `127.0.0.1:5000`，3 秒轮询 |
| | `allow_remote_writes` / `require_token` / `write_rate_per_minute` / `security_headers` | v3 写接口防护 |
| `logging` | `level` / `dir` / `max_bytes` / `json_logs` | 按大小轮转，默认 5MB × 5 |

---

## 数据模型（schema v2）

```sql
CREATE TABLE traffic_stats (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,              -- 'YYYY-MM-DD HH:MM:SS'
  day TEXT NOT NULL,             -- 冗余：按天查询不再 substr() 全表扫
  hour TEXT NOT NULL,            -- 冗余：24 小时趋势直接 GROUP BY
  window_epoch INTEGER NOT NULL, -- 冗余：时间窗比较走整数索引
  pid INTEGER, proc_name TEXT, exe TEXT, proto TEXT,   -- exe/proto 用于下钻与分流
  in_bytes INTEGER, out_bytes INTEGER, in_pkts INTEGER, out_pkts INTEGER
);
```

* **自动迁移**：v1 老库启动时自动 `ALTER TABLE` 补齐新列并回填，不需要手动删库；
* **WAL + busy_timeout**：采集端写、前端读并发，不再出现 `database is locked`；
* **线程本地连接**：每次查询新建连接会拖慢轮询，长连接按线程缓存并随线程关闭；
* 规则、告警、当日用量全部落库，**重启不丢**（v1 全在内存里）。

---

## 测试与质量门

```bash
make test        # 等价：python -m unittest discover -s tests -t . -v
make lint        # ruff check .
pwsh scripts/dev.ps1 ui-smoke    # 全链路冒烟（Windows）
```

304 个用例，**不需要管理员权限、不需要 Npcap、不产生真实网络流量**：

| 层 | 文件 | 覆盖的关键行为 |
| --- | --- | --- |
| 协议 | `test_protocol.py` | 分片重组、粘包、120KB 响应不截断、令牌校验 |
| 存储 | `test_storage.py` | v1→v2 迁移、补零趋势、BOM、retention、规则落库 |
| 抓包 | `test_sniffer.py` | 方向判断、未归属统计、队列背压、双计数器语义 |
| 归属 | `test_pid_mapper.py` | 粘滞缓存、短连接回声、LRU 上限、快照失败降级 |
| 规则 | `test_rules.py` | 配额触发、冷却、防火墙回读校验、解除后可再次阻断 |
| 聚合 | `test_aggregator.py` | 速率=B/s、窗口落库、幂等 flush、健康信息 |
| IPC | `test_ipc.py` | 真实 TCP：半包、粘包、超长帧、并发、规则全生命周期 |
| 前端 | `test_ui.py` | 路由包装、参数校验 400、采集端离线 503、CSV 下载头 |
| 配置 | `test_config.py` | 环境变量覆盖、路径绝对化、坏配置回退、`safe_stem` |
| 打包 | `test_packaging.py` | 版本三处一致、入口点可导入、wheel 含模板、**禁止裸导入** |
| 指标/日志 | `test_metrics.py` `test_observability.py` | 渲染格式、直方图分桶、`collector_up` 不缓存、JSON 日志字段 |
| 契约 | `test_openapi.py` | 路由↔spec 双向比对、`$ref` 可解析、单位必须写 `B/s` |
| 安全 | `test_security.py` | 远端写 403、令牌 401、限速 429、CSP 无内联脚本 |
| 部署 | `test_deploy.py` | Dockerfile/compose/systemd/服务脚本契约、探针 200/503/500/拒连 |
| 令牌 | `test_token_location.py` | 服务端与前端必须读同一个 `token_file`（真 bug 回归） |
| 配置示例 | `test_config_example.py` | 示例文件与 dataclass 双向一致、默认值必须安全、无明文密钥 |
| 换行符 | `test_line_endings.py` | `.gitattributes` 规则、Windows 脚本必须 CRLF、bat 必须 `chcp 65001` |

端到端冒烟（真的拉起两个进程）：

```bash
python scripts/ui_smoke.py        # 19 项：首页/CSP/实时/健康/指标/契约/规则/CSV/限速
python scripts/smoke_test.py      # 采集端单进程链路
```

---

## 性能基准

```bash
python benchmarks/bench.py                     # 全部
python benchmarks/bench.py --only ipc query    # 指定项
python benchmarks/bench.py --json bench.json   # 导出 JSON 写报告
```

指标含义：`ingest` 是抓包回调入队速度，`attribution` 是归属计算速度，
`storage` 是窗口落库，`query` 是 2 万行库上的查询延迟，`csv` 是导出，
`ipc`/`socket` 给出 IPC 相对纯 TCP 的开销比（约 32 倍差距，主要花在 JSON 编解码）。

---

## CI

`.github/workflows/ci.yml` 四个 job：

1. **test**：`ubuntu-latest` + `windows-latest` × Python 3.9 / 3.11 / 3.12（6 组），
   跑 `ruff check` + 全量单测 + 构建 wheel 并校验包内资源；
2. **deploy-check**：Windows 上跑 `tm-doctor --json`，出现 FAIL 即失败
   （Npcap/管理员按设计是 WARN，所以不用 `--strict`）；
3. **docker**：真构建镜像 → 起容器 → 循环调 `common.healthcheck` 等就绪 →
   `curl /api/openapi.json` 与 `/metrics` 断言；
4. 失败即阻断合并。

本地等价入口：`make <task>` 或 `pwsh scripts/dev.ps1 <task>`（两边命令一一对应，
避免"文档写的命令在 Windows 跑不起来"）。

---

## 常见问题

| 现象 | 原因与处理 |
| --- | --- |
| 页面显示"采集服务未连接" | 先 `tm-doctor`（看端口/权限/Npcap），再 `tm-collector --check` |
| 前端所有请求都报"IPC 令牌校验失败" | 两端 `ipc.token_file` 不一致。v3 已修（服务端现在读配置），若自定义过路径请确认两边一致 |
| `Could not open requirements file` | 没在项目目录里执行。`cd /d E:\网络项目\traffic-monitor` 后再装 |
| 装完依赖仍报 `No module named 'flask'` | `pip` 与 `python` 不是同一个解释器，用 `python -m pip` |
| 实时图表一直为 0 | 没有管理员权限（`tm-doctor`/`--check` 会明确提示）或 Npcap 没勾 WinPcap 兼容模式 |
| 归属率偏低、未归属流量多 | 正常：QUIC、DNS、UDP 短连接没有对应 TCP 端口。`系统状态`页列出未归属最多的端口 |
| 断网规则不生效 | 采集端必须管理员运行；目标进程若由子进程转发（如 `msedgewebview2.exe`），要把子进程一并加规则 |
| 9527 / 5000 被占用 | 改 `config.json` 的 `ipc.port` / `ui.port`，或用 `--port` 临时覆盖 |
| 浏览器控制台报 CSP 拦截 | 说明你往里加了内联 `<script>`/`onclick=`。模板里所有脚本都在 `ui/static/*.js`，配置走 `data-*` |
| 想清空历史数据 | 停采集端后删除数据库文件（或调小 `storage.retention_days`） |
| 换机器/换目录后没数据 | 路径全部相对项目根解析：确认 `config.json` 写的是相对路径，或用环境变量覆盖 |
| 容器里没有任何流量 | 预期行为：容器看不到宿主机网卡。看效果用 compose，真抓包用裸机 |

---

**Q：导出的 CSV 很大时为什么失败？**
A：CSV 走 IPC 一次性返回，受 `ipc.max_message_bytes`（默认 8 MB）限制。
一天 1440 个窗口 × 上百个进程时可能接近上限，表现为前端 502/400。
两种处理：调大 `max_message_bytes`（两端共享配置，改一处即可），
或按小时分段导出。真要支持千万行应该改成流式游标 + chunked response，
那是下一版的事，没做就不写成"支持"。

**Q：为什么仓库里要放 `.gitattributes`？**
A：见下面那条——`.bat` 被存成 LF 时 cmd.exe 会解析出错。git 的 `core.autocrlf`
在不同机器上结果不同，与其靠约定，不如把规则写进仓库，并用
`tests/test_line_endings.py` 在工作区里真的读字节校验。

---

## 相对 v1/v2 的优化

完整动机、改法与验证方式见本机归档 `D:\网络项目\docs\优化报告.md`，摘要：

**正确性（12 项）**：IPC 半包/粘包、导出解析截断、`get_recent` 不按时间过滤、
防火墙只拦新建连接、解除阻断后永不重新阻断、同名进程规则互相覆盖、
防火墙规则名冲突、v1 老库无法建索引、迁移回填把 NULL 写成 0、
实时值单位错（字节当字节/秒）、速率与累计混用、`attribution_rate` 单位不一致。

**稳定性（8 项）**：每包一次全局锁 → 有界队列 + 批量提交；线程本地 sqlite 连接
泄漏（Windows 删库 `WinError 32`）；探针失败导致服务起不来；空闲时抓包线程退不掉；
无 WAL / 无 busy_timeout；无 retention；日志无轮转；退出不补落最后一个窗口。

**工程化（v3，8 项）**：打包与三个入口、`tm-doctor` 自检、Prometheus 指标 +
JSON 日志、OpenAPI 契约 + 文档页、写接口三级防护 + 严格 CSP、容器/systemd/计划任务、
CI 三平台矩阵 + 镜像探针、令牌路径缺陷修复。

**可运维（6 项）**：环境自检、演示模式、开机自启脚本、`/api/health` 状态面板、
配置分层（默认 < 文件 < 环境变量）、优雅退出。

**可验证（4 项）**：304 个离线用例、两个端到端冒烟、性能基准、契约/接口文档化。

**体验（5 项）**：前端零 CDN、图表可下钻到单进程逐小时、Tab 切换停止轮询、
窗口缩放自适应、采集端离线时的明确提示而非白屏。

---

## 文档

| 文档 | 内容 |
| --- | --- |
| [README.md](README.md) | 项目介绍、特性、架构、安装、指标、FAQ（本文件） |
| [docs/使用手册.md](docs/使用手册.md) | 面向最终用户的安装、启动、界面操作、自启、FAQ |
| [CHANGELOG.md](CHANGELOG.md) | 3.0.0 变更清单 |
| 归档文档（仓库外，本机 `D:\网络项目\docs\`，不随仓库分发） | 优化报告 / 部署手册 / 部署与验证报告 / 测试与性能报告 / ARCHITECTURE / 演示脚本 / 简历素材 |

---

## 简历要点（摘要）

> **进程级网络流量监控系统（Python / Scapy / SQLite / Flask / Docker / GitHub Actions）**
> · 独立完成 C/S 架构：采集端与展示端两个独立进程，本地 Socket（4 字节长度前缀帧 +
> 共享令牌）通信，任一端重启不影响另一端；
> · 抓包回调只做字段提取入有界队列、聚合线程批量提交，实测入队 44.5 万包/秒、
> 归属 9.7 万包/秒，60 秒窗口落库 3.5 ms；端口→PID 归属用粘滞缓存 + LRU 提升短连接命中率；
> · 存储层设计 schema v2（冗余 day/hour/window_epoch + 复合索引 + WAL + 线程本地连接），
> 2 万行库日汇总 1.96 ms，支持 v1 库自动迁移与 30 天 retention；
> · 用 Windows 防火墙实现进程级配额断网，按 exe 路径哈希命名规则并回读校验，
> 修复"解除即永久失效"的状态机缺陷；
> · **工程化交付**：`pyproject.toml` + 3 个 console 入口、`tm-doctor` 13 项部署自检、
> `/metrics`（Prometheus 11 指标）+ JSON 日志、手写 OpenAPI 3.0.3 契约与文档页、
> 写接口三级防护（回环来源/令牌/滑窗限速）+ 严格 CSP、Docker/compose/systemd/计划任务；
> · **质量保证**：304 个离线用例（打包/指标/契约/安全/部署/令牌位置）+ 19 项全链路冒烟，
> GitHub Actions 三平台矩阵（Linux+Windows × Py3.9/3.11/3.12）+ 镜像构建探针 + ruff 零告警；
> · 过程中由端到端脚本发现并修复"IPC 令牌路径写死导致前端全部 401"的真实缺陷，并补成回归测试。
