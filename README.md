# 进程流量监控助手 v2.0

Windows 桌面级的**进程级网络流量监控与配额控制**系统。后台采集进程抓取本机报文、
把流量归属到具体进程、按窗口落库并用防火墙执行"超额断网"；前台是一个独立的
Web 进程，只通过本地 Socket 向采集端取数——**采集与展示完全分离**，
任一方崩溃/重启都不影响另一方。

> 课程项目「个人电脑应用进程流量监控」的重构版：原版能演示但经不起真实流量与
> 长期运行（见 [相对 v1 的优化](#相对-v1-的优化)），本版按"能部署、能维护、
> 能量化"的标准重写了采集、存储、IPC 与前端四层，并补齐 175 个离线测试与性能基准。

---

## 关键指标（本机实测，非估算）

| 指标 | 数值 | 测量方式 |
| --- | --- | --- |
| 报文入队吞吐 | **445,289 包/秒** | `benchmarks/bench.py`，`offer()` 路径，单线程 |
| 归属计算吞吐（含队列排空） | **96,685 包/秒** | 同上，`take_delta()` 全量归属 |
| 一个窗口落库耗时 | **≈3.5 ms / 300 行** | 60 秒窗口，SQLite WAL |
| 日汇总查询（2 万行库） | **1.96 ms** | `query_day_summary` + 索引 |
| 24 小时趋势查询 | **0.66 ms** | 冗余 `hour` 列，无 `substr()` 全表扫 |
| IPC 往返 | **821 次/秒（1.2 ms/次）** | 长度前缀帧 + JSON |
| 前端轮询压力 | 3 秒/次 ≈ **0.03%** 的 IPC 余量 | 单机 20 个页面也不成问题 |
| 离线测试 | **175 个用例，20 秒跑完** | `python -m unittest discover -s tests -t .` |

复现：`python benchmarks/bench.py`（结果可 `--json` 导出）、`python scripts/smoke_test.py`。

---

## 架构：C/S 完全分离 + 本地 Socket IPC

```
┌──────────────────────────┐        ┌───────────────────────────┐
│  采集进程（管理员）       │        │  前端进程（普通权限）      │
│  collector/main.py       │        │  ui/app.py  (Flask)        │
│                          │        │                            │
│  Npcap ─▶ PacketSniffer  │        │  HTTP ─▶ IpcClient         │
│          （有界队列+批量）│        │         （长度前缀帧）      │
│              │            │        │            │               │
│        PidMapper（端口→PID）       │            │               │
│              │            │        │            │               │
│         Aggregator ──────┼────────┼──▶ 127.0.0.1:9527           │
│         60s 落库 / 3s 速率│        │         （共享令牌校验）    │
│              │            │        │            │               │
│         Storage(SQLite)   │        │      浏览器（零 CDN 依赖） │
│         RulesEngine(防火墙)│        │                            │
└──────────────────────────┘        └───────────────────────────┘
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

---

## 目录结构

```
traffic-monitor/
├── common/                 # 两个进程共享的地基
│   ├── config.py           #   数据类配置：默认值 < config.json < 环境变量
│   ├── protocol.py         #   长度前缀帧、请求/响应信封、令牌
│   └── logging_setup.py    #   文件轮转 + 控制台日志
├── collector/             # 采集端（需管理员）
│   ├── main.py             #   入口：环境自检、装配、优雅退出
│   ├── sniffer.py          #   抓包：AsyncSniffer + 有界队列 + 批量提交
│   ├── pid_mapper.py       #   端口 ↔ PID：粘滞缓存、LRU 名字缓存
│   ├── aggregator.py       #   聚合：窗口落库 + 实时速率两条线
│   ├── storage.py          #   SQLite：schema v2、自动迁移、WAL、retention
│   ├── rules.py            #   配额规则：落库、告警、防火墙阻断/解除
│   ├── ipc_server.py       #   IPC 服务：长度前缀帧 + 旧行协议兼容
│   ├── demo.py             #   演示流量生成（无需 Npcap/管理员）
│   └── sysutil.py          #   提权检测、外部命令执行、规则名安全化
├── ui/                    # 前端进程（无需管理员）
│   ├── app.py              #   Flask 路由：只做 HTTP → IPC 翻译
│   ├── ipc_client.py       #   IPC 客户端（带令牌与超时）
│   ├── templates/index.html
│   └── static/{app.js,style.css}
├── tests/                 # 175 个离线用例（无 Npcap/无提权可跑）
├── benchmarks/bench.py    # 性能基准
├── scripts/               # 冒烟测试、开机自启注册
├── docs/                  # 优化报告 / 部署手册 / 测试与性能 / 简历素材
├── config.example.json    # 配置示例（复制为 config.json）
├── requirements.txt
├── run_collector.bat      # 一键启动采集（自动提权）
├── run_ui.bat             # 一键启动前端
├── run_demo.bat           # 演示模式（无需 Npcap/管理员）
└── run_tests.bat          # 一键跑测试
```

---

## 快速开始

### 0. 安装依赖

**先进入项目目录**，并且用 `python -m pip` 而不是裸 `pip`：

```bat
cd /d E:\网络项目\traffic-monitor
python -m pip install -r requirements.txt
```

> 两个常见坑：
>
> 1. **不在项目目录里跑** —— 报 `Could not open requirements file: [Errno 2] No such file
>    or directory: 'requirements.txt'`。要么先 `cd /d 项目目录`，要么写全路径
>    `python -m pip install -r E:\网络项目\traffic-monitor\requirements.txt`。
> 2. **`pip` 和 `python` 不是同一个解释器** —— 这台机器上 `pip` 可能来自 conda、
>    `python` 可能是另一个版本，装进去的包运行项目时根本看不到。用
>    `python -m pip` 能保证「装给谁、就用谁」。装完验证：
>
>    ```bat
>    python -c "import flask, psutil, scapy; print(flask.__version__)"
>    ```
>
>    想看项目实际会用哪个解释器：`python collector\main.py --check`。

> Windows 抓包还需要 **Npcap**（[下载](https://npcap.com/)），安装时务必勾选
> **"Install Npcap in WinPcap API-compatible Mode"**，否则 scapy 找不到网卡。

### 1. 方式 A：真实监控（推荐，需要管理员）

```bat
run_collector.bat        :: 右键 → 以管理员身份运行（脚本也会自动申请提权）
run_ui.bat               :: 另开一个窗口
```

浏览器打开 <http://127.0.0.1:5000>。

### 2. 方式 B：演示模式（不需要 Npcap、不需要管理员）

```bat
run_demo.bat
run_ui.bat
```

演示模式用**构造流量**驱动真实的队列、聚合、落库与 IPC，页面右上角会显示
"演示模式"横幅。答辩机、评审老师电脑、CI 环境都能直接跑。

### 3. 方式 C：只看历史数据

```bat
python collector\main.py --no-capture    # 只开 IPC 与历史查询
python ui\app.py                          # 前端照常
```

---

## 部署：开机自启

```powershell
# 以管理员身份运行 PowerShell
powershell -ExecutionPolicy Bypass -File scripts\install_service.ps1 -Action install
powershell -ExecutionPolicy Bypass -File scripts\install_service.ps1 -Action status
powershell -ExecutionPolicy Bypass -File scripts\install_service.ps1 -Action uninstall
```

注册两个**计划任务**（不是 Windows 服务——服务跑在 SYSTEM 会话里看不到当前用户
的进程，抓包也抓不到该用户的流量）：

| 任务 | 权限 | 作用 |
| --- | --- | --- |
| `TMCollector` | 最高权限 | 登录即启动采集端，自动提权，崩溃后 1 分钟重试 |
| `TMUi` | 普通权限 | 登录即启动 Web 前端 |

---

## 配置

复制 `config.example.json` 为 `config.json` 后按需修改；所有字段都可以用环境变量
覆盖（`TM_<段名>__<字段名>`，全大写），便于容器/CI 注入：

```bat
set TM_IPC__PORT=9600
set TM_STORAGE__RETENTION_DAYS=7
set TM_COLLECTOR__WINDOW_SECONDS=30
```

| 段 | 关键字段 | 说明 |
| --- | --- | --- |
| `collector` | `window_seconds` / `live_sample_seconds` | 落库窗口 60s、实时采样 3s |
| | `bpf_filter` | 内核层过滤，默认 `ip and (tcp or udp)` |
| | `queue_size` / `batch_flush_ms` | 有界队列与批量提交节奏（背压可观测） |
| | `port_sticky_ttl` | 端口映射粘滞时间，解决短连接"刚建立就消失" |
| `ipc` | `host` / `port` / `require_token` | 默认仅 `127.0.0.1:9527`，令牌默认开启 |
| `storage` | `db_path` / `retention_days` | 默认保留 30 天，自动清理 |
| `rules` | `simulate` | 演练模式：超配额只告警、不真断网 |
| `ui` | `host` / `port` / `poll_seconds` | 默认 `127.0.0.1:5000`，3 秒轮询 |
| `logging` | `level` / `dir` / `max_bytes` | 按大小轮转，默认 5MB × 5 |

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

## 测试

```bat
run_tests.bat
:: 或
python -m unittest discover -s tests -t . -v
python -m unittest tests.test_ipc -v        :: 只跑某一层
```

175 个用例，**不需要管理员权限、不需要 Npcap、不产生真实网络流量**：

| 层 | 用例数 | 覆盖的关键行为 |
| --- | --- | --- |
| `test_protocol.py` | 13 | 分片重组、粘包、120KB 响应不截断、令牌校验 |
| `test_storage.py` | 18 | v1→v2 迁移、补零趋势、BOM、retention、规则落库 |
| `test_sniffer.py` | 14 | 方向判断、未归属统计、队列背压、双计数器语义 |
| `test_pid_mapper.py` | 13 | 粘滞缓存、短连接回声、LRU 上限、快照失败降级 |
| `test_rules.py` | 20 | 配额触发、冷却、防火墙回读校验、**解除后可再次阻断** |
| `test_aggregator.py` | 16 | 速率=B/s、窗口落库、幂等 flush、健康信息 |
| `test_ipc.py` | 31 | 真实 TCP 联调：半包、粘包、超长帧、并发、规则全生命周期 |
| `test_ui.py` | 29 | 路由包装、参数校验 400、采集端离线 503、CSV 下载头 |
| `test_config.py` | 21 | 环境变量覆盖、路径绝对化、坏配置回退、`safe_stem` |

另有端到端冒烟测试（真的拉起两个进程）：

```bat
python scripts\smoke_test.py
:: [通过] 全链路可用：采集 → 端口映射 → 聚合 → 落库 → IPC → 历史/导出
```

---

## 性能基准

```bat
python benchmarks\bench.py                     :: 全部
python benchmarks\bench.py --only ipc query    :: 指定项
python benchmarks\bench.py --json bench.json   :: 导出 JSON 写报告
```

指标含义：`ingest` 是抓包回调入队速度，`attribution` 是归属计算速度，
`storage` 是窗口落库，`query` 是 2 万行库上的查询延迟，`csv` 是导出，
`ipc`/`socket` 给出 IPC 相对纯 TCP 的开销比（约 32 倍差距，主要花在 JSON 编解码）。

---

## 常见问题

| 现象 | 原因与处理 |
| --- | --- |
| 页面显示"采集服务未连接" | 采集端没起/端口不对：先 `python collector\main.py --check` 自检 |
| `Could not open requirements file` | 没在项目目录里执行。`cd /d E:\网络项目\traffic-monitor` 后再装 |
| 装完依赖仍报 `No module named 'flask'` | `pip` 与 `python` 不是同一个解释器，改用 `python -m pip install -r requirements.txt` |
| 实时图表一直为 0 | 没有管理员权限（`--check` 会明确提示）或 Npcap 没装/没勾 WinPcap 兼容模式 |
| 归属率偏低、未归属流量多 | 正常现象：QUIC、DNS、UDP 短连接没有对应 TCP 端口。`系统状态`页会列出未归属最多的端口 |
| 断网规则不生效 | 采集端必须管理员运行；目标进程若由子进程转发（如 `msedgewebview2.exe`），要把子进程一并加规则 |
| 9527 / 5000 被占用 | 改 `config.json` 的 `ipc.port` / `ui.port`，或用 `--port` 临时覆盖 |
| 想清空历史数据 | 停采集端后删除 `collector/traffic.db`（或调小 `storage.retention_days`） |
| 换机器/换目录后没数据 | 路径全部相对项目根解析：确认 `config.json` 里写的是相对路径，或用环境变量覆盖 |

---

## 相对 v1 的优化

完整动机、改法与验证方式见 [docs/优化报告.md](docs/优化报告.md)，摘要：

**正确性（12 项）**：IPC 半包/粘包、导出解析截断、`get_recent` 不按时间过滤、
防火墙只拦新建连接、解除阻断后永不重新阻断、同名进程规则互相覆盖、
防火墙规则名冲突、v1 老库无法建索引（`no such column: day`）、迁移回填把 NULL
写成 0、实时值单位错（字节当字节/秒）、速率与累计混用、`attribution_rate` 单位不一致。

**稳定性（8 项）**：每包一次全局锁 → 有界队列 + 批量提交；线程本地 sqlite 连接
泄漏（Windows 删库 `WinError 32`）；探针失败导致服务起不来；空闲时抓包线程退不掉；
无 WAL / 无 busy_timeout；无 retention；日志无轮转；退出不补落最后一个窗口。

**可运维（6 项）**：环境自检、演示模式、开机自启脚本、`/api/health` 状态面板、
配置分层（默认 < 文件 < 环境变量）、优雅退出。

**可验证（4 项）**：175 个离线用例、端到端冒烟、性能基准、数据/接口约定文档化。

**体验（5 项）**：前端零 CDN、图表可下钻到单进程逐小时、Tab 切换停止轮询、
窗口缩放自适应、采集端离线时的明确提示而非白屏。

---

## 文档

| 文档 | 内容 |
| --- | --- |
| [docs/优化报告.md](docs/优化报告.md) | 逐项缺陷 → 改法 → 验证，含"为什么这么改" |
| [docs/部署手册.md](docs/部署手册.md) | 环境准备、部署步骤、验收清单、回滚 |
| [docs/测试与性能报告.md](docs/测试与性能报告.md) | 测试矩阵与基准数据（可复现） |
| [docs/演示脚本.md](docs/演示脚本.md) | 按 v2 界面写的 3 分钟录制脚本与讲解词 |
| [docs/简历素材.md](docs/简历素材.md) | 写进简历的 5 条要点 + 面试追问应答 |

---

## 简历要点（摘要）

> **进程级网络流量监控系统（Python / Scapy / SQLite / Flask）**
> · 独立完成 C/S 架构设计：采集端与展示端两个独立进程，通过本地 Socket
> （4 字节长度前缀帧 + 共享令牌）通信，任一端重启不影响另一端；
> · 用 Npcap 抓包 + `GetExtendedTcpTable` 端口反查实现进程级流量归属，
> 引入 120 秒粘滞缓存与 LRU 名字缓存，短连接场景归属率显著提升；
> · 抓包回调只做字段提取并入有界队列，聚合线程批量提交，实测入队 44.5 万包/秒、
> 归属 9.7 万包/秒，一个 60 秒窗口落库仅 3.5 ms；
> · 存储层设计 schema v2（冗余 day/hour/window_epoch + 复合索引 + WAL），
> 2 万行库上日汇总查询 1.96 ms，并支持 v1 库自动迁移；
> · 用 Windows 防火墙 `New-NetFirewallRule` 实现进程级配额断网，按 exe 路径哈希
> 命名规则、回读校验、解除后清理状态，修复"解除即永久失效"的状态机缺陷；
> · 补齐 175 个离线单元测试与端到端冒烟（无 Npcap/无提权可跑），
> 以及可复现的性能基准脚本。

