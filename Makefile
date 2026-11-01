# 常用命令集合。
#
# Windows 上没有 make 时用等价脚本：`pwsh scripts/dev.ps1 <task>`
# （两边命令一致，避免"文档写的命令跑不起来"这种常见坑）。
#
# 用法：
#   make install      安装运行依赖（可编辑安装）
#   make install-dev  安装开发依赖（ruff/wheel/scapy）
#   make test         全量单元测试
#   make lint         代码风格检查
#   make fmt          自动修复可修的风格问题
#   make wheel        构建 wheel 到 dist/
#   make doctor       部署自检
#   make demo         演示模式起采集端（无需管理员/Npcap）
#   make ui           起前端（另开一个终端跑 demo）
#   make smoke        采集端 IPC 冒烟（单进程 + 假客户端）
#   make ui-smoke     全链路冒烟（真起采集端 + 前端两个进程）
#   make clean        清理缓存与构建产物

PY ?= python
PORT ?= 9527
WEB_PORT ?= 5000

.PHONY: help install install-dev test lint fmt wheel doctor demo ui smoke ui-smoke clean

help:
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/ — /'

install:  ## 安装运行依赖
	$(PY) -m pip install -e .

install-dev:  ## 安装开发依赖
	$(PY) -m pip install -e ".[dev,capture]"

test:  ## 全量单元测试
	$(PY) -m unittest discover -s tests -t . -v

lint:  ## 代码风格检查
	$(PY) -m ruff check .

fmt:  ## 自动修复可修的风格问题
	$(PY) -m ruff check . --fix

wheel:  ## 构建 wheel
	$(PY) -m pip wheel . -w dist --no-deps

doctor:  ## 部署自检
	tm-doctor

demo:  ## 演示模式启动采集端
	tm-collector --demo --port $(PORT)

ui:  ## 启动前端
	tm-ui --port $(WEB_PORT) --ipc-port $(PORT)

smoke:  ## 采集端 IPC 冒烟
	$(PY) scripts/smoke_test.py

ui-smoke:  ## 全链路冒烟（采集端 + 前端）
	$(PY) scripts/ui_smoke.py

clean:  ## 清理缓存与构建产物
	rm -rf build dist *.egg-info .ruff_cache .pytest_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
