"""换行符守卫测试。

为什么值得单独测：`.bat` 文件被存成 LF 时，cmd.exe 的解析会出错——v3 就踩过一次，
`cd /d "%~dp0"` 那一行被拆坏，最终把带引号的路径当成命令执行，报
「'D:\\...\\' 不是内部或外部命令」。这个错误在 Linux CI 上永远发现不了
（Linux 根本不跑 .bat），在 Windows 上也只有在真的双击运行时才暴露。

所以这里做两件事：
  1. 静态检查 `.gitattributes` 里仍然声明了 bat/ps1 → CRLF、py/md → LF；
  2. 在 Windows 工作区里真的读文件字节，确认 bat/ps1 是 CRLF。
     （非 Windows 上文件可能是 LF——由 git 检出时按 .gitattributes 转换，
     因此这一项在非 Windows 上跳过。）
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GITATTRIBUTES = os.path.join(ROOT, ".gitattributes")


def _read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


class LineEndingTest(unittest.TestCase):
    def _gitattributes_text(self):
        with open(GITATTRIBUTES, encoding="utf-8") as fh:
            return fh.read()

    def _assert_rule(self, pattern, rule):
        # 不比较对齐空格：用正则只看"这一行声明了什么"
        import re

        text = self._gitattributes_text()
        hits = re.findall(r"^%s\s+%s$" % (re.escape(pattern), re.escape(rule)),
                          text, flags=re.MULTILINE)
        self.assertTrue(hits, ".gitattributes 缺少规则：%s -> %s" % (pattern, rule))

    def test_gitattributes_declares_crlf_for_windows_scripts(self):
        for suffix in ("*.bat", "*.cmd", "*.ps1"):
            self._assert_rule(suffix, "text eol=crlf")

    def test_gitattributes_declares_lf_for_sources(self):
        for suffix in ("*.py", "*.md", "*.json"):
            self._assert_rule(suffix, "text eol=lf")

    @unittest.skipUnless(sys.platform == "win32", "只在 Windows 工作区检查 bat/ps1 字节")
    def test_windows_scripts_use_crlf(self):
        targets = ["run_collector.bat", "run_demo.bat", "run_tests.bat", "run_ui.bat",
                   os.path.join("scripts", "install_service.ps1"),
                   os.path.join("scripts", "dev.ps1"),
                   os.path.join("deploy", "windows", "install-service.ps1")]
        problems = []
        for rel in targets:
            path = os.path.join(ROOT, rel)
            if not os.path.exists(path):
                problems.append("%s 不存在" % rel)
                continue
            data = _read_bytes(path)
            if b"\r\n" not in data:
                problems.append("%s 是 LF 换行（cmd.exe 会解析出错）" % rel)
            if b"\n" in data.replace(b"\r\n", b""):
                problems.append("%s 混用了裸 LF" % rel)
        self.assertEqual(problems, [])

    @unittest.skipUnless(sys.platform == "win32", "只在 Windows 工作区检查编码")
    def test_powershell_scripts_have_utf8_bom(self):
        """`.ps1` 必须带 UTF-8 BOM。

        Windows PowerShell 5.1 对没有 BOM 的脚本按系统代码页（简中 GBK）解码，
        中文注释会变成乱码，更糟的是 GBK 的双字节会"吃掉"紧跟其后的 ASCII 引号，
        最后报「字符串缺少终止符」——脚本直接跑不起来（v3 复查时就撞到了）。
        BOM 是让 PowerShell 5.1 和 7 都按 UTF-8 读的唯一可靠信号。
        """
        import glob

        paths = sorted(glob.glob(os.path.join(ROOT, "scripts", "*.ps1"))
                       + glob.glob(os.path.join(ROOT, "deploy", "**", "*.ps1"), recursive=True))
        self.assertTrue(paths, "没有找到任何 .ps1，检查测试路径")
        bom = b"\xef\xbb\xbf"
        problems = []
        for path in paths:
            data = _read_bytes(path)
            rel = os.path.relpath(path, ROOT)
            if not data.startswith(bom):
                problems.append("%s 缺少 UTF-8 BOM" % rel)
            try:
                data[len(bom):].decode("utf-8")
            except UnicodeDecodeError as exc:
                problems.append("%s 不是合法 UTF-8：%s" % (rel, exc))
        self.assertEqual(problems, [])

    def test_every_bat_has_chcp_65001(self):
        """批处理里凡是要打印中文的，都必须先 chcp，否则控制台是乱码。"""
        import glob

        for path in sorted(glob.glob(os.path.join(ROOT, "*.bat"))):
            data = _read_bytes(path).decode("utf-8", "replace").lower()
            self.assertIn("chcp 65001", data, "%s 缺少 chcp 65001" % os.path.basename(path))


if __name__ == "__main__":
    unittest.main()
