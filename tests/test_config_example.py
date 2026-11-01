"""配置示例与 dataclass 的一致性测试。

为什么需要这个文件：`config.example.json` 是这个项目唯一的"配置文档"，
但它和 `common/config.py` 里的 dataclass 是两个事实源——v3 给 `ui` 段加了
五个安全字段、给 `logging` 段加了 `json_logs`，示例文件当时没有跟上。
示例文件落后不会让程序报错（缺字段就取默认值），所以没有任何测试会失败，
用户照着示例写配置时才发现"文档里没有这个开关"。

这里做双向校验：
  1. 示例里出现的键必须是真实字段（防拼错、防删字段后示例残留）；
  2. 每个段落里的真实字段都必须在示例里出现（防新增字段忘记写进示例）。

如果确实有字段不该写进示例（例如调试专用的、或希望"示例里干脆不出现"的），
把它加进 EXEMPT 并写明原因，而不是让示例默默少一项。
"""
import dataclasses
import json
import os
import unittest

from common.config import Config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "config.example.json")

# 允许不出现在示例里的字段：键为 "段.字段"，值为原因。
EXEMPT = {
    # 目前没有任何豁免项。留这个字典是为了让"为什么不写进示例"这件事
    # 必须显式表态，而不是靠人记得。
}


def _section_fields(section):
    instance = getattr(Config(), section)
    return [f.name for f in dataclasses.fields(instance)]


class ConfigExampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(EXAMPLE, encoding="utf-8") as fh:
            cls.example = json.load(fh)

    def test_sections_match(self):
        """示例的段落集合必须与 Config 的字段集合完全一致。"""
        declared = sorted(self.example)
        actual = sorted(f.name for f in dataclasses.fields(Config))
        self.assertEqual(declared, actual)

    def test_no_unknown_keys(self):
        """示例里不能出现不存在的字段（拼错的名字会被静默忽略）。"""
        for section in self.example:
            unknown = sorted(set(self.example[section]) - set(_section_fields(section)))
            self.assertEqual(unknown, [], "%s 段出现未知配置项：%s" % (section, unknown))

    def test_all_fields_documented(self):
        """每个真实字段都要在示例里出现，否则等于没有文档。"""
        missing = []
        for section in self.example:
            for field in _section_fields(section):
                key = "%s.%s" % (section, field)
                if key in EXEMPT:
                    continue
                if field not in self.example[section]:
                    missing.append(key)
        self.assertEqual(missing, [], "以下配置项没有写进 config.example.json：%s" % missing)

    def test_example_loads_without_override(self):
        """示例必须能被真实加载器接受，且能顶替默认值。"""
        from common import config as config_mod

        cfg = config_mod.load_config(EXAMPLE, use_env=False)
        self.assertEqual(cfg.collector.window_seconds, 60)
        self.assertEqual(cfg.ui.write_rate_per_minute, 30)
        self.assertFalse(cfg.logging.json_logs)
        # 令牌路径在 __post_init__ 里被绝对化，示例写的是相对路径
        self.assertTrue(os.path.isabs(cfg.ui.token_file))
        self.assertTrue(os.path.isabs(cfg.ipc.token_file))

    def test_ui_security_defaults_are_safe(self):
        """示例（也就是默认值）必须是安全的：不开远端写、不开令牌、限速有限。"""
        ui = self.example["ui"]
        self.assertFalse(ui["allow_remote_writes"])
        self.assertTrue(ui["write_rate_per_minute"] > 0)
        self.assertTrue(ui["security_headers"])
        self.assertEqual(ui["host"], "127.0.0.1")

    def test_no_plaintext_secret_in_example(self):
        """示例里不能出现看起来像密钥的字段——令牌一律走文件。"""
        text = json.dumps(self.example, ensure_ascii=False).lower()
        for word in ("secret", "password", "api_key", "apikey"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
