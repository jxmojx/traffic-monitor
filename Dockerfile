# 进程流量监控助手 —— 容器镜像
#
# 说明（重要）：本项目的抓包依赖 Npcap 且必须拿到"宿主机网卡"，容器里看不到
# 宿主机流量，防火墙断网也只能作用于容器自己的网络命名空间。因此镜像的定位是
# **零依赖看效果 / CI 演示 / 前端独立部署**：
#
#   docker compose up --build          # 采集端用 --demo 合成数据 + 前端
#
# 真实抓包仍需裸机运行（见 README「部署」一节）。把这一点写进 Dockerfile 而不是
# 藏在文档角落，是为了避免有人以为 `docker run` 就能监控本机流量。

FROM python:3.11-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONIOENCODING=utf-8

WORKDIR /app

# 先拷元数据再拷源码：改代码不会让依赖层缓存失效
COPY pyproject.toml README.md LICENSE ./
COPY common ./common
COPY collector ./collector
COPY ui ./ui

# 只装运行依赖（capture extra 不装：容器里没有 Npcap，装了也用不上）
RUN python -m pip install .

# 非 root 运行；数据/日志/令牌目录统一放 /app 下，方便挂载卷
RUN useradd --system --uid 10001 --create-home --home-dir /app tm \
    && mkdir -p /app/data /app/logs /app/runtime \
    && chown -R tm:tm /app

USER tm

# 默认走"前端"，采集端口由 compose 里的另一个服务提供
ENV TM_STORAGE__DB_PATH=/app/data/traffic.db \
    TM_LOGGING__DIR=/app/logs \
    TM_IPC__TOKEN_FILE=/app/runtime/ipc.token \
    TM_UI__TOKEN_FILE=/app/runtime/ui.token

EXPOSE 5000 9527

# 健康检查用 /api/health：前端活着即返回 200/503（503 表示采集端未连上，
# 但容器本身没挂），判定逻辑见 common/healthcheck.py（有单测覆盖）。
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-m", "common.healthcheck", "--quiet"]

CMD ["tm-ui", "--host", "0.0.0.0", "--port", "5000"]
