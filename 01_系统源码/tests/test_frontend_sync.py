# -*- coding: utf-8 -*-
"""前端源文件与生成模块的同步性校验。

前端现在是「frontend/*.html 真实源文件 + _frontend_gen.py 生成模块」的结构。
这引入一个新的失败模式：**改了 HTML 却忘记重新生成** —— 此时本地跑起来仍是
旧页面、也不会有任何报错，与历史上「改了源码没重构建」属同一类静默失效。
本文件负责把这个坑挡住。
"""
import os  # 导入 os 模块供路径处理使用
import subprocess  # 导入 subprocess 模块供调用生成器校验模式使用
import sys  # 导入 sys 模块供解释器路径使用

# 本文件位于 01_系统源码/tests/，源码目录为其上一层
CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(CODE_DIR, "tools", "embed_frontend.py")  # 生成/校验工具
FRONTEND = os.path.join(CODE_DIR, "frontend")  # 前端源目录

PAGE_FILES = ["activation.html", "login.html", "change_password.html", "dashboard.html"]
PAGE_CONSTS = ["ACTIVATION_HTML", "LOGIN_HTML", "CHANGE_PASSWORD_HTML", "DASHBOARD_HTML"]


def test_generated_module_is_in_sync():
    """_frontend_gen.py 必须与 frontend/*.html 保持一致。

    不同步时给出可直接复制运行的修复命令，避免开发者只看到「失败」却不知怎么做。
    """
    r = subprocess.run([sys.executable, TOOL, "--check"], capture_output=True, text=True)
    assert r.returncode == 0, (
        "前端生成模块与源文件不同步：\n%s%s\n修复命令：python 01_系统源码/tools/embed_frontend.py"
        % (r.stdout, r.stderr)
    )


def test_frontend_source_files_exist():
    """四个页面源文件必须存在且非空，防止误删或误清空。"""
    for fn in PAGE_FILES:
        p = os.path.join(FRONTEND, fn)
        assert os.path.isfile(p), "缺少前端源文件：%s" % p
        assert os.path.getsize(p) > 1000, "前端源文件过小，可能被清空：%s" % p


def test_server_no_longer_embeds_html():
    """回归防线：ntp_server.py 不得再内嵌大段 HTML。

    一旦有人图省事把页面又写回 Python 字符串，本用例立即失败 ——
    那会重新引入「git diff 无法按行审阅前端」「编辑器无 HTML/JS 高亮」
    「py_compile 查不出 JS 语法错误」三个已知问题。
    """
    with open(os.path.join(CODE_DIR, "ntp_server.py"), encoding="utf-8") as f:
        src = f.read()
    for name in PAGE_CONSTS:
        assert ('%s = r"""' % name) not in src, "ntp_server.py 又内嵌了 %s 定义" % name
    assert "from _frontend_gen import" in src, "ntp_server.py 未从 _frontend_gen 导入页面常量"


def test_pages_importable_with_expected_placeholders():
    """页面占位符必须完好 —— 服务端靠字符串替换向页面注入内容。"""
    import _frontend_gen as g  # 导入生成的页面模块
    assert "{{DEFAULT_CRED_HINT}}" in g.LOGIN_HTML, "登录页缺少默认账号提示占位符"
    assert "{{SKIP_BUTTON}}" in g.CHANGE_PASSWORD_HTML, "改密页缺少跳过按钮占位符"
    assert "<!DOCTYPE html>" in g.DASHBOARD_HTML, "面板页内容异常"
    assert "/api/status" in g.DASHBOARD_HTML, "面板页未拉取状态接口，内容可能被截断"


def test_html_structure_not_truncated():
    """基本结构自检：挡住最常见的破坏 —— 抽离时截断、误删闭合标签导致整页白屏。"""
    import _frontend_gen as g  # 导入生成的页面模块
    for name in PAGE_CONSTS:
        html = getattr(g, name)
        assert html.lstrip().startswith("<!DOCTYPE html>"), "%s 缺少 DOCTYPE" % name
        assert html.rstrip().endswith("</html>"), "%s 未以 </html> 结束（疑被截断）" % name
        assert html.count("<html") == html.count("</html>"), "%s 的 html 标签不配对" % name
        assert html.count("<body") == html.count("</body>"), "%s 的 body 标签不配对" % name
        assert html.count("<script") == html.count("</script>"), "%s 的 script 标签不配对" % name
