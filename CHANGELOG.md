# 变更记录

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)：
版本号在 `common/version.py` 中维护（**唯一事实源**），IPC 协议版本与 SQLite schema
版本各自独立演进，均随 wheel 一起声明。

---

## [3.0.0] - 2026-10-26

主题：**从"能跑"到"能交付"**。功能面基本不变，补齐的是安装、诊断、可观测性、
接口契约、安全边界、部署工件与质量门——目标是从"课程作业"变成"别人能装、能运维、
能对接"的仓库。

### 新增

**打包与入口**
- `pyproject.toml`（setuptools 后端，动态版本取 `common/version.py`）；
  console 入口 `tm-collector` / `tm-ui` / `tm-doctor`；
  extras：`capture`（scapy）、`dev`（ruff、wheel）；
  包数据包含 `ui/templates/*.html`、`ui/static/*`。
- `collector/__init__.py`、`ui/__init__.py`，`common/version.py`（`__version__`、
  `PROTOCOL_VERSION`、`SCHEMA_VERSION`、`version_string()`）。
- `common/console.py`：Windows 控制台 UTF-8 兜底（`ensure_utf8_streams()`，幂等，
  `TM_FORCE_NATIVE_ENCODING` 可关闭）。

**诊断**
- `common/doctor.py` + `tm-doctor`：13 项部署自检（平台、Python、Flask、psutil、
  scapy、管理员、Npcap/libpcap、数据库可读写、数据/日志/令牌目录、IPC 与 Web 端口），
  支持 `--json` / `--check-ipc` / `--strict`，退出码 2=FAIL、1=WARN+strict。
- `common/healthcheck.py`：容器 `HEALTHCHECK` 探针，`200`/`503` 判活
  （采集端未连接不等于前端死亡）。

**可观测性**
- `common/metrics.py`：零依赖 Prometheus 文本实现（Counter/Gauge/Histogram，
  多标签、多注册表合并、直方图累计桶）。
- 采集端指标：收包/归属/丢弃、落库窗口与行数、未归属字节、规则告警与断网次数。
- 前端 `/metrics`：HTTP QPS 与延迟直方图、5xx、IPC 错误、`tm_collector_up`、
  `tm_build_info`；抓取自身不计数；采集端掉线仍返回 200。
- `get_metrics` IPC 命令（前端合并采集端指标）。
- `common/logging_setup.py` 新增 `JsonFormatter`，`logging.json_logs` 开关。

**接口契约**
- `ui/openapi.py`：手写 OpenAPI 3.0.3（14 条路径、11 个 schema，字段含单位与语义）。
- `GET /api/openapi.json`、`GET /api/docs`（自带渲染页，零 CDN）；
  `ui/templates/api_docs.html` + `ui/static/docs.{css,js}`。

**安全**
- `ui/security.py`：写接口三道闸——回环来源限制（默认拒绝远程写）、可选令牌
  （`X-TM-Token`，`secrets.compare_digest`）、滑动窗口限速（默认 30 次/分钟）；
  统一安全响应头（CSP `script-src 'self'`、`X-Frame-Options`、`nosniff`、
  `Referrer-Policy`、`COOP`），`/api/*` 加 `Cache-Control: no-store`。
- 新配置：`ui.allow_remote_writes` / `require_token` / `token_file` /
  `write_rate_per_minute` / `security_headers`。

**部署**
- `Dockerfile`（非 root、HEALTHCHECK、`EXPOSE 5000 9527`）、`docker-compose.yml`
  （采集端演示 + 前端）、`.dockerignore`。
- `deploy/systemd/traffic-monitor-{collector,web}.service`（capability 约束、
  `ProtectSystem=strict`、`Restart=on-failure`）。
- `deploy/windows/install-service.ps1`（NSSM 服务，缺省退回计划任务）。
- `Makefile`、`scripts/dev.ps1`（Windows 等价任务入口）、`.editorconfig`、`LICENSE`（MIT）。

**质量门**
- `.github/workflows/ci.yml`：Linux+Windows × Python 3.9/3.11/3.12 矩阵；
  `ruff check` + 全量单测 + wheel 资源校验；`deploy-check`（`tm-doctor --json`）；
  `docker`（真构建镜像、起容器、跑探针与 `/metrics` 断言）。
- `.pre-commit-config.yaml`（ruff + 基础卫生 + 提交前不跑 22s 单测，
  单测挂 `pre-push`）。
- `scripts/ui_smoke.py`：全链路冒烟（真起采集端 + 前端两个进程，19 项断言，
  含写接口与限速）。
- 新增测试：`test_packaging.py`、`test_metrics.py`、`test_observability.py`、
  `test_openapi.py`、`test_security.py`、`test_deploy.py`、`test_token_location.py`、
  `test_config_example.py`、`test_line_endings.py`。

**仓库卫生（发布前复查补的）**
- `config.example.json` 补齐 v3 新增的 5 个 `ui` 字段与 `logging.json_logs`；
  新增 `test_config_example.py`（6 条）做**双向校验**：示例里不能有未知键、
  dataclass 的每个字段都必须出现在示例里、默认值哨兵（拒绝远程写 / 有限速 / 只绑回环）、
  示例中不得出现明文密钥。此前示例落后于代码 6 个字段，而"少写字段"不会让任何测试
  失败——它只是让示例变成误导性文档。
- `.gitattributes`：`*.bat/*.cmd/*.ps1` → CRLF，源码与配置 → LF，产物 → binary。
  新增 `test_line_endings.py`（4 条）在 Windows 工作区真的读字节校验，
  并要求每个 `.bat` 都带 `chcp 65001`。

### 修复

- **IPC 令牌路径写死**：`IpcServer._load_token()` 原来固定读
  `<项目根>/runtime/ipc.token`，忽略 `ipc.token_file`。改配置
  （或 `TM_IPC__TOKEN_FILE`）后服务端与前端读写不同文件，前端**每个请求**
  都返回「IPC 令牌校验失败」。单测因双方都不带令牌而一直全绿，由
  `scripts/ui_smoke.py` 真起两进程时暴露；现已由 `tests/test_token_location.py`
  6 个用例锁定。
- `APP_VERSION` 曾硬编码 `"2.0"`，现统一取 `common.version.__version__`。
- `/metrics` 曾在 `render()` 之后才更新 gauge，导致 `tm_collector_up` /
  `tm_build_info` 永远滞后一次抓取。
- Flask `__version__` 的 DeprecationWarning：优先 `importlib.metadata.version()`。
- **Windows 脚本换行符**：`run_*.bat` 被存成 LF 后，cmd.exe 把 `cd /d "%~dp0"`
  那一行的引号解析错，最终报「'D:\...' 不是内部或外部命令」。已统一 CRLF，
  并用 `.gitattributes` + `test_line_endings.py` 锁住。
- **配置示例与代码漂移**：`config.example.json` 缺 v3 的 6 个字段，靠
  `test_config_example.py` 的双向校验兜住后续漂移。
- **PowerShell 脚本缺 UTF-8 BOM**：`scripts/*.ps1`、`deploy/windows/*.ps1` 无 BOM，
  Windows PowerShell 5.1 按 GBK 解码中文，双字节"吃掉"了后续引号，报
  「字符串缺少终止符」，脚本无法运行。三个脚本已补 BOM（CRLF 一并规范），
  并由 `test_line_endings.py` 校验。

### 变更

- **包结构**：所有裸兄弟导入（`from storage import ...`）改为包内绝对导入
  （`from collector.storage import ...`），共 44 处；`python collector\main.py`
  与 `python ui\app.py` 仍可直接运行。
- **前端模板不再有内联脚本**：`window.__TM__` 改为 `<body data-poll-seconds=...>`
  传递，`app.js` 从 `dataset` 读取；CSP 因此可严格为 `script-src 'self'`。
- `tests/test_ui.py::test_index_renders` 改为断言 `data-poll-seconds` 与
  `/static/app.js`（原断言内联脚本已不存在）。
- `common/__init__.py` 不再硬编码版本号，改为从 `common.version` 再导出。
- 静态检查基线：`ruff check .` 从 584 条告警降到 0（忽略风格现代化类规则，
  保留真实缺陷类规则，理由见 `docs/ARCHITECTURE.md` D7）。

### 兼容性

- **IPC 协议仍为 v2**：长度前缀帧不变，保留旧行协议读入分支，升级时可只重启一端。
- **SQLite schema 仍为 v2**：v1 库启动自动迁移的逻辑未改动。
- CLI 参数、`config.json` 字段、`/api/*` 响应壳（`{"ok":true,"data":...}`）保持兼容；
  `ui` 段新增字段全部有默认值，旧配置文件可直接用。
- `run_*.bat` 保留，但改为**优先调用 `tm-collector`/`tm-ui`，未安装时回退
  `python collector\main.py`**；`scripts/install_service.ps1` 保留旧参数名，
  内部转调 `deploy/windows/install-service.ps1`（不再维护两份注册逻辑）。

### 已知限制

- Linux 无 Windows 防火墙后端：`rules.action=block` 降级为告警（systemd unit 注释已写明）。
- 容器内无法抓宿主机网卡、断网只作用于容器命名空间（镜像定位为演示/前端独立部署）。
- 本次交付环境无 Docker，镜像由 CI job 验证，未在本机跑过 `docker build`。
- CSV 导出走 IPC 一次性返回，受 `ipc.max_message_bytes`（默认 8 MB）约束；
  极端数据量下需调大该值或按小时分段导出（未实现流式导出）。

---

## [2.0.0] - 2026-09

- 采集/展示彻底拆分为两个进程，IPC 改长度前缀帧 + 共享令牌 + 旧协议兼容；
- 抓包回调去锁，改有界队列 + 批量提交；聚合拆"60s 落库 / 3s 实时"两条线；
- SQLite schema v2（冗余 day/hour/window_epoch + 复合索引 + WAL + 线程本地连接 +
  v1 自动迁移 + retention）；
- 修复防火墙"解除后永不重新阻断"等状态机缺陷，规则/告警/用量落库；
- 前端零 CDN、图表下钻、离线提示；补齐 175 个离线用例、基准脚本、部署文档。

## [1.0.0] - 2026-06

- 课程项目初版：单进程抓包 + Tkinter/Web 混排展示，规则存内存。
