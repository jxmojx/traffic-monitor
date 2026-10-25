"""离线测试包。

设计原则：**不需要管理员权限、不需要 Npcap、不产生真实网络流量**。
抓包层用注入的 ``packet_source`` 喂构造报文，防火墙用注入的
``runner`` + ``dry_run``，数据库全部落在临时目录。

在项目根目录运行全部用例::

    python -m unittest discover -s tests -t . -v

单独跑某一层::

    python -m unittest tests.test_ipc -v
"""

import logging

# 被测代码会正常输出告警（例如规则触发时的"超过配额"提示）。
# 测试关注的是断言结果，不需要这些噪音，统一压到 CRITICAL 以上。
logging.disable(logging.CRITICAL)
