# -*- coding: utf-8 -*-
"""静态检查守门测试：未定义名必须为零。

背景（真实事故，v1.2.13 交付包）
--------------------------------
`ntp_server.py` 里有 8 处使用 `zipfile`，但**从未 import 它**。三个面板功能
（导出配置 / 导入配置 / 下载诊断包）因此在现场全部返回 500（NameError）。

它为什么能躲过所有既有防线：
  - `py_compile` 不报 —— 语法完全合法；
  - `import ntp_server` 不报 —— Python 只在执行到那一行时才抛 NameError；
  - 单测不报 —— 这三个功能此前一条单测都没有。
"测试全绿" 与 "三个功能全废" 同时成立，缺陷直达客户。

本文件把这类缺陷系统性挡住：用 01_系统源码/tools/check_undefined.py 对整个 01_系统源码/ 目录做
纯静态扫描（不执行代码，不受测试覆盖率限制），并做反向验证确保这个检查器
本身不会"永远绿"。
"""
import os  # 路径处理
import re  # 正则（硬编码 node 路径扫描）
import sys  # 解析器路径
import tempfile  # 反向验证用的临时目录

import pytest  # 测试框架

HERE = os.path.dirname(os.path.abspath(__file__))          # 01_系统源码/tests
CODE_DIR = os.path.dirname(HERE)                           # 代码
TOOLS_DIR = os.path.join(CODE_DIR, "tools")                # 01_系统源码/tools
sys.path.insert(0, TOOLS_DIR)                              # 让 check_undefined 可被导入

import check_undefined as cu  # noqa: E402  导入被测检查器


def test_checker_catches_undefined_name():
    """反向验证：故意写一个未定义名，检查器必须报出来。

    若这条失败，说明检查器是"永远绿"的摆设 —— 那它给出的"零缺陷"结论毫无价值。
    同时验证**不误报**：正确使用 import 名与局部变量的函数不能被报出来。
    """
    src = (
        "import os\n"
        "\n"
        "def good():\n"
        "    x = 1\n"
        "    return x + len(os.sep)\n"
        "\n"
        "def bad():\n"
        "    return missing_name_here + 1\n"
    )
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "sample.py")
        with open(p, "w", encoding="utf-8") as f:
            f.write(src)
        problems = cu.check_file(p)
    joined = "\n".join(problems)
    assert "missing_name_here" in joined, f"未定义名未被报出（检查器失效）：{problems}"
    assert "good" not in joined, f"正常代码被误报：{problems}"


def test_checker_handles_nested_scopes():
    """嵌套作用域不能被误判：内层函数读外层局部变量（闭包）是合法的。"""
    src = (
        "import json\n"
        "\n"
        "def outer():\n"
        "    limit = 3\n"
        "    def inner():\n"
        "        return limit + 1\n"
        "    return inner()\n"
        "\n"
        "class C:\n"
        "    LIMIT = 1\n"
        "    def m(self):\n"
        "        return json.dumps(self.LIMIT)\n"
    )
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "sample.py")
        with open(p, "w", encoding="utf-8") as f:
            f.write(src)
        problems = cu.check_file(p)
    assert problems == [], f"嵌套作用域被误判：{problems}"


def test_checker_catches_sibling_method_local_leak():
    """反向验证（v1.6.2 现场第一缺陷的作用域类别）：

    一个方法里引用了**兄弟方法/嵌套函数的局部名** —— v1.6.2 的 web.py 中
    do_POST 引用 `_skip_pw`，而该名字的计算在路由分层重构时被误留在了
    `_post_password_change_routes` 尾部。旧版检查器把类体里所有方法的局部名
    全部误并入模块级绑定，这类错误永远查不出（现场表现为：面板密码为出厂
    默认值时，所有需登录 POST 一律 500 internal_error）。
    """
    src = (
        "class H:\n"
        "    def helper(self):\n"
        "        _skip_pw = True  # 局部名\n"
        "        return _skip_pw\n"
        "\n"
        "    def do_post(self):\n"
        "        if not _skip_pw:  # 引用了兄弟方法的局部 —— 运行时 NameError\n"
        "            return False\n"
        "        return True\n"
    )
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "sample.py")
        with open(p, "w", encoding="utf-8") as f:
            f.write(src)
        problems = cu.check_file(p)
    joined = "\n".join(problems)
    assert "_skip_pw" in joined and "do_post" in joined, (
        f"兄弟方法局部名泄漏未被报出（检查器对 v1.6.2 类缺陷失效）：{problems}")


def test_checker_catches_missing_global_in_augassign():
    """反向验证（v1.6.2 现场第二缺陷的作用域类别）：

    函数对**模块级计数器**做 `x += 1` 却漏写 `global x` —— v1.2.13 起潜伏在
    ntp_server.sync_loop 的 `_offset_over_count`：函数内另一分支有赋值，使该名
    成为局部变量，偏差越限时首次执行 += 即 UnboundLocalError，同步线程死亡。
    合法形态（先赋值再 +=、参数自增、nonlocal 计数）不得误报。
    """
    src = (
        "_count = 0\n"
        "_ok = 0\n"
        "\n"
        "\n"
        "def bad():\n"
        "    if _ok:\n"
        "        _count += 1  # 漏写 global —— 函数内另一分支的赋值救不了这一行\n"
        "    else:\n"
        "        _count = 0\n"
        "\n"
        "\n"
        "def good_declared():\n"
        "    global _count\n"
        "    _count += 1\n"
        "\n"
        "\n"
        "def good_local_first():\n"
        "    n = 0\n"
        "    n += 1\n"
        "    return n\n"
        "\n"
        "\n"
        "def good_param(n):\n"
        "    while n:\n"
        "        n >>= 1\n"
        "\n"
        "\n"
        "def good_nonlocal():\n"
        "    cleared = 0\n"
        "\n"
        "    def inner():\n"
        "        nonlocal cleared\n"
        "        cleared += 1\n"
        "\n"
        "    inner()\n"
        "    return cleared\n"
    )
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "sample.py")
        with open(p, "w", encoding="utf-8") as f:
            f.write(src)
        problems = cu.check_file(p)
    joined = "\n".join(problems)
    assert "_count" in joined and "bad" in joined, (
        f"漏写 global 的增强赋值未被报出（检查器对 sync_loop 类缺陷失效）：{problems}")
    for good in ("good_declared", "good_local_first", "good_param", "good_nonlocal"):
        assert good not in joined, f"合法形态 {good} 被误报：{problems}"


def test_checker_rejects_star_import():
    """星号导入必须显式报错，而不是静默漏检（无法静态推断它引入了什么名字）。"""
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "sample.py")
        with open(p, "w", encoding="utf-8") as f:
            f.write("from os.path import *\n\n\ndef f():\n    return sep\n")
        with pytest.raises(ValueError):
            cu.check_file(p)


def test_no_undefined_names_in_codebase():
    """全量扫描：整个 01_系统源码/ 目录不得存在未定义名。

    这是本次真正的守门断言 —— 任何一次模块拆分/改名漏项都会被它拦住。
    """
    files = cu.collect_targets(["--all"])
    assert len(files) >= 20, f"扫描到的文件太少（{len(files)}），--all 的路径逻辑可能失效"
    problems = []
    for p in files:
        problems.extend(cu.check_file(p))
    assert problems == [], "代码库存在未定义名：\n" + "\n".join(problems)


def test_dynamic_write_whitelist_is_documented():
    """`globals()["x"] = ...` 这类动态写入必须逐个登记在白名单里。

    为什么值得一条测试：白名单是"隐藏写入"的审计清单。源码中新增一处动态写入
    而不登记，会让静态检查产生**漏检**（假阴性）—— 这类失效没有声音，只能靠测试守住。
    """
    # 扫描范围：**主模块 + 全部域模块**。原先只扫 ntp_server.py，P3 拆域后
    # 动态写入可能出现在任何一个域模块里（本测试就是这么漏掉一处真缺陷的，见下）。
    import re
    pat = r'globals\(\)\[\s*"([A-Za-z_][A-Za-z_0-9.]*)"\s*\]\s*='
    found = {}      # 名字 -> 出现在哪个文件
    for fn in sorted(os.listdir(CODE_DIR)):
        if not fn.endswith(".py") or fn.startswith("_"):
            continue
        with open(os.path.join(CODE_DIR, fn), encoding="utf-8") as f:
            src = f.read()
        for name in re.findall(pat, src):
            found.setdefault(name, []).append(fn)
    missing = {k: v for k, v in found.items() if k not in cu.KNOWN_DYNAMIC_WRITES}
    assert not missing, (
        f"源码中的动态写入未登记进 KNOWN_DYNAMIC_WRITES：{missing}；"
        "未登记会让静态检查对这名字失效（漏检），请补登记并说明用途"
    )


def test_no_duplicate_top_level_definitions():
    """同一个模块里不得有**两个同名**的顶层函数/变量定义。

    Python 允许重名：后定义的**静默覆盖**先定义的，前者成为永不可达的死代码。
    这比"删掉它"更危险 —— 有人改了先那份、测试也可能针对它，但**运行时跑的永远是后那份**，
    于是"改了没效果"且零报错。本项目就有一处：`check_license_expiry` 定义了两次，
    先那份（只更新状态）被后那份（还处理试用期到期、停服务、到期前提醒）完整覆盖。

    静态检查（py_compile / import）都不会对此有任何提示，只能靠显式扫描。
    """
    import ast
    skip = {"build_release.py", "install_service.py", "ntp_service.py", "license_crypto.py"}
    bad = []
    for fn in sorted(os.listdir(CODE_DIR)):
        if not fn.endswith(".py") or fn.startswith("_") or fn in skip:
            continue
        tree = ast.parse(open(os.path.join(CODE_DIR, fn), encoding="utf-8").read())
        seen = {}
        for n in tree.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                seen.setdefault(n.name, []).append(n.lineno)
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    for x in ast.walk(t):
                        if isinstance(x, ast.Name):
                            seen.setdefault(x.id, []).append(n.lineno)
        for name, linenos in sorted(seen.items()):
            if len(linenos) > 1:
                bad.append(f"{fn}: {name} 定义于 {linenos}（后者会静默覆盖前者）")
    assert not bad, "存在同名重复定义（先定义的那份是死代码）：\n  " + "\n  ".join(bad)


def test_no_qualified_name_is_written_through_globals_dict():
    """`globals()["a.b"] = ...` 一定是错的 —— 它创建的是名为 "a.b" 的键，不是属性。

    这是 P3 拆域时**实际炸出来的真缺陷**：主模块里原本写着
    `globals()["_time_offset"] = ...`（在同模块内有效，等于给模块全局赋值）。
    holdover 域搬走后，搬迁脚本按规则把 `_time_offset` 改写成 `ns._time_offset`，
    于是变成 `globals()["ns._time_offset"] = ...` —— 它只是往 globals 字典里塞了一个
    带点的键，**真正的 `_time_offset` 从来没被写过**。

    后果：holdover 期间的外推偏移完全失效（面板偏移恒为上次同步值），而服务一切正常、
    零报错。能发现它是因为有一条测试断言"进入 holdover 后偏移应按漂移率外推"。

    结论：`globals()[...]` 这类动态写入在跨模块搬迁时是**静默失效**的，
    能不用就不用 —— 这里两处已改为直接赋值。
    """
    import re
    bad = []
    for fn in sorted(os.listdir(CODE_DIR)):
        if not fn.endswith(".py") or fn.startswith("_"):
            continue
        with open(os.path.join(CODE_DIR, fn), encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                if re.search(r'globals\(\)\[\s*"[A-Za-z_][A-Za-z_0-9]*\.', line):
                    bad.append(f"{fn}:{i}: {line.strip()[:70]}")
    assert not bad, "出现了 globals() 写入限定名（不会写属性，只会造一个带点的键）：\n  " + "\n  ".join(bad)


def test_no_cross_domain_ns_ref_leakage():
    """守门：域模块里不得残留指向已搬走/本模块符号的 `ns.X`（含同文件盲区）。

    历史：panelread 并入 report.py 后，定义 `_mask_config_text` 却用 `ns._mask_config_text`
    调用 —— `ns` 是主模块，根本没有该属性，运行到那一行才 AttributeError。旧版
    `check_cross_refs.py` 用 `m != f[:-3]` 把"同文件内的符号"整个排除，这种漏改永远隐形。
    本测试把盲区固化：运行 build/check_cross_refs.py，必须零漏改；并做反向验证确认它
    不是"永远绿"。
    """
    import importlib.util  # 动态加载 build 脚本（不在包结构内）
    build_dir = os.path.join(os.path.dirname(CODE_DIR), "build")
    xref = os.path.join(build_dir, "check_cross_refs.py")
    if not os.path.exists(xref):
        # build/ 为可重建的构建缓存（.gitignore 忽略），按清理要求删除后本检查跳过；
        # 恢复 build 目录（运行 build_release.py）即自动重新生效，不会掩盖真实漏改。
        pytest.skip(f"build/check_cross_refs.py 不存在（{xref}），跳过跨域引用检查")
    spec = importlib.util.spec_from_file_location("xref_check", xref)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # 反向验证：注入一个同文件盲区探针文件，检查器必须报红（不是永远绿）
    # 注意：文件名不能以 _ 开头（check_cross_refs 会把 _ 前缀文件当内部模块跳过）
    probe = os.path.join(CODE_DIR, "zzzxrefprobe.py")
    with open(probe, "w", encoding="utf-8") as f:
        f.write("import ntp_server as ns\n\n\ndef probe_local():\n    return ns.probe_local\n")
    try:
        rc_bad = mod.main()
        assert rc_bad == 1, "检查器未能识别同文件盲区 ns.probe_local —— 它仍是永远绿的摆设"
    finally:
        os.remove(probe)  # 不论正反验证结果，探针必须清掉

    # 正查：干净树上必须零漏改
    rc = mod.main()
    assert rc == 0, "存在跨域/同文件 ns.X 漏改（见上方输出），应先修再提交"


# ======================================================================
# 已移除标准库模块守门（v1.4.5 新增）
# ======================================================================

# Python 3.13 起从标准库移除（PEP 594 及更早的 PEP 3108 等）。引用了它们，
# 在 3.13+ 解释器上执行到该行即 ModuleNotFoundError。
REMOVED_STDLIB_MODULES = frozenset([
    "cgi", "cgitb", "crypt", "imghdr", "mailcap", "msilib", "nis", "nntplib",
    "ossaudiodev", "pipes", "sndhdr", "spwd", "sunau", "telnetlib", "uu",
    "xdrlib", "audioop", "chunk", "aifc", "asynchat", "asyncore", "smtpd",
    "distutils",
])


def _iter_code_py_files():
    """遍历 01_系统源码/ 下全部 .py（跳过缓存与构建产物目录）。"""
    for dirpath, dirnames, filenames in os.walk(CODE_DIR):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", "build", "dist", ".pytest_cache")]
        for fn in filenames:
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


def _removed_module_imports_in(path):
    """返回该文件里引用已移除标准库模块的位置清单（AST 判定，不受注释/字符串干扰）。"""
    import ast  # 局部导入：仅本测试需要
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=path)
    hits = []
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [a.name.split(".")[0] for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            names = [node.module.split(".")[0]]
        for n in names:
            if n in REMOVED_STDLIB_MODULES:
                hits.append((node.lineno, n))
    return hits


def test_removed_module_detector_catches_import():
    """反向验证：检查器必须能报出 `import cgi`，且不误报注释里的同名文字。

    若这条失败，说明本守门是"永远绿"的摆设，它给出的"零引用"结论毫无价值。
    """
    with tempfile.TemporaryDirectory() as d:
        bad = os.path.join(d, "bad_sample.py")
        with open(bad, "w", encoding="utf-8") as f:
            f.write("import cgi\n")
        assert _removed_module_imports_in(bad), "检查器漏报了 import cgi"

        also_bad = os.path.join(d, "bad_from.py")
        with open(also_bad, "w", encoding="utf-8") as f:
            f.write("from telnetlib import Telnet\n")
        assert _removed_module_imports_in(also_bad), "检查器漏报了 from telnetlib import ..."

        good = os.path.join(d, "good_sample.py")
        with open(good, "w", encoding="utf-8") as f:
            # 注释与字符串里提到 cgi 是合法的（本文件自身就有），不应被判为引用
            f.write("# cgi 模块已在 Python 3.13 移除\nMSG = 'import cgi'\nimport os\n")
        assert not _removed_module_imports_in(good), f"误报了非 import 的同名文字：{_removed_module_imports_in(good)}"


def test_no_removed_stdlib_imports_in_codebase():
    """守门：全库不得 import Python 3.13 已移除的标准库模块。

    背景（真实事故，v1.4.4 现场）
    -----------------------------
    面板「上传授权文件（.lic）→ 文件激活」在生产环境恒报"网络错误"，授权无法生效。
    根因是 `/api/activate` 的 multipart 分支仍在用 `import cgi` —— 而构建解释器是
    Python 3.14，`cgi` 自 3.13 起已从标准库移除，该行必然 ModuleNotFoundError；
    请求处理协程中途抛出未捕获异常 → 连接被断开 → 前端 `r.json()` 解析失败 →
    catch 统一显示"网络错误"。lic 文件本身合法，与内容无关。

    为什么既有防线全部漏过：
      - `py_compile` / 启动自检不报 —— 该 import 写在函数体内，只有"有人上传文件"才执行；
      - 单测不报 —— `/api/activate` 只有鉴权断言，无功能用例；
      - 静态未定义名检查器不报 —— `import cgi` 在它眼里恰好是"定义"，反而更"干净"。

    同一仓库里 `_multipart_parts`（web.py:64）的注释早已写明白"cgi 在 3.13 已被移除"，
    但 /api/activate 分支漏改 —— 说明"知道"不足以阻止复发，必须机械化拦截。
    """
    hits = []
    for path in _iter_code_py_files():
        for lineno, name in _removed_module_imports_in(path):
            hits.append(f"{os.path.relpath(path, CODE_DIR)}:{lineno} -> {name}")
    assert not hits, (
        "以下位置引用了 Python 3.13 已移除的标准库模块（运行时必 ImportError，"
        "且通常只在对应功能被使用时才暴露）：\n  " + "\n  ".join(hits)
    )


# ======================================================================
# 前端门禁自身有效性守门（v1.6.5 新增）
# ======================================================================

# 托管 node 目录名形如 `versions/<版本号>/node.exe`。曾有 5 处硬编码具体版本号，
# node 一升级目录消失，后果是**门禁静默失效**（详见 tools/node_locator.py 文档）。
_NODE_VERSION_PATH_RE = re.compile(r"binaries[\\/]node[\\/]versions[\\/][^\\/\r\n\"']+[\\/]node\.exe")


def test_no_hardcoded_node_version_path():
    """守门：任何 .py 都不得硬编码带版本号的 node 路径，必须走 tools/node_locator。

    这条挡的是"门禁自己坏掉且不留痕迹"：node 升级后，
    `e2e/check_js.py` 会在第一条检查前抛 FileNotFoundError（看着像环境问题，
    构建链不判失败），4 条前端行为用例会静默 skip —— 上一次运行结果仍显示
    "1362 passed, 1 skipped"，看上去一切正常，实际那些用例已很久没跑。
    """
    hits = []
    for path in _iter_code_py_files():
        rel = os.path.relpath(path, CODE_DIR)
        if rel == os.path.join("tools", "node_locator.py"):
            continue  # 定位实现本身要提到这种路径形态（文档与探测逻辑），豁免
        with open(path, encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                # 注释/文档里作为"反面例子"提及是允许的，只查真正的字符串字面量
                code = line.split("#", 1)[0]
                if _NODE_VERSION_PATH_RE.search(code):
                    hits.append(f"{rel}:{i}: {line.strip()[:90]}")
    assert not hits, (
        "以下位置硬编码了带版本号的 node 路径（node 一升级门禁即静默失效）：\n  "
        + "\n  ".join(hits)
        + "\n修复：改用 tools/node_locator.py 的 find_node()"
    )


def test_node_locator_resolves_to_existing_file_or_raises():
    """node 定位器自身必须可靠：要么给出真实存在的文件，要么明确抛错。

    分支各测一半：环境变量可指定时用它；无论哪条路径，都不允许
    "返回一个不存在的路径"（那正是本次事故的形态 —— 门禁拿着坏路径去跑）。
    """
    import importlib
    sys.path.insert(0, os.path.join(CODE_DIR, "tools"))
    node_locator = importlib.import_module("node_locator")

    with tempfile.TemporaryDirectory() as d:
        fake = os.path.join(d, "node.exe")
        open(fake, "wb").close()
        old = os.environ.get(node_locator.ENV_KEY)
        os.environ[node_locator.ENV_KEY] = fake
        try:
            assert node_locator.find_node(required=True) == fake, "环境变量指定的 node 未被采用"
        finally:
            if old is None:
                os.environ.pop(node_locator.ENV_KEY, None)
            else:
                os.environ[node_locator.ENV_KEY] = old

    # 环境变量无效时应回退到托管目录 / PATH；只在真找不到时才允许 None
    got = node_locator.find_node(required=False)
    assert got is None or os.path.isfile(got), \
        f"定位器返回了不存在的路径：{got}（门禁会拿着它去跑，等于没跑）"

    # 反向验证：required=True 在找不到时必须抛错，而不是静默返回 None
    old = os.environ.get(node_locator.ENV_KEY)
    os.environ[node_locator.ENV_KEY] = os.path.join(tempfile.gettempdir(), "_no_such_node.exe")
    real_expanduser = node_locator.os.path.expanduser

    def _fake_expanduser(p):
        # 把托管目录指到一个空目录，强制"全都不存在"
        return p.replace("~", os.path.join(tempfile.gettempdir(), "_empty_home"), 1)

    node_locator.os.path.expanduser = _fake_expanduser
    try:
        with pytest.raises(FileNotFoundError):
            node_locator.find_node(required=True)
        assert node_locator.find_node(required=False) is None
    finally:
        node_locator.os.path.expanduser = real_expanduser
        if old is None:
            os.environ.pop(node_locator.ENV_KEY, None)
        else:
            os.environ[node_locator.ENV_KEY] = old


def test_node_gates_actually_run():
    """两个 node 门禁必须**真的跑起来**并通过（而不是因环境问题静默失效）。

    【这条要挡的真事故】`e2e/check_js.py` 与 `e2e/e2e_topo_graph.py` 都曾硬编码
    带版本号的 node 路径；node 升级后目录消失，前者抛 FileNotFoundError（发生在
    第一条检查之前，构建链不判失败），后者同样起不来。两者都不会在
    "测试全绿"上留任何痕迹 —— 门禁恰好在最该起作用的时候坏掉，且静默。

    node 定位修好后它们真的跑了起来，于是暴露出 `e2e_topo_graph.py` 的 harness
    缺 TOKEN 桩（设计令牌体系引入时漏同步）。也就是说：**这个门禁从未执行过**。
    本测试把它纳入常规测试，让"门禁失效"变成一条会红的测试而不是一段无人知晓的历史。
    """
    import importlib
    import importlib.util
    sys.path.insert(0, os.path.join(CODE_DIR, "tools"))
    node_locator = importlib.import_module("node_locator")
    node = node_locator.find_node(required=False)
    if not node:
        pytest.skip("未找到 Node（可用 WIN_NTP_NODE 指定），跳过 node 门禁实跑验证")

    for fn in ("check_js.py", "e2e_topo_graph.py"):
        path = os.path.join(CODE_DIR, "e2e", fn)
        assert os.path.exists(path), f"门禁脚本不存在：{path}"

    # 语法门禁：真的调一次 main，退出码必须是 0
    js_gate = os.path.join(CODE_DIR, "e2e", "check_js.py")
    spec = importlib.util.spec_from_file_location("gate_js2", js_gate)
    js_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(js_mod)
    assert js_mod.main() == 0, "e2e/check_js.py 未通过（前端 JS 语法有错）"

    # 拓扑图形门禁：退出码必须是 0（harness 缺桩/常量缺失都会在这里暴露）
    topo = os.path.join(CODE_DIR, "e2e", "e2e_topo_graph.py")
    spec = importlib.util.spec_from_file_location("gate_topo", topo)
    topo_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(topo_mod)
    assert topo_mod.main() == 0, (
        "e2e/e2e_topo_graph.py 未通过 —— 注意该门禁历史上因 node 路径失效从未真正执行过，"
        "harness 可能长期与前端脱节（缺 DOM 桩 / 缺常量 / 拼接顺序错误都会在此暴露）"
    )

    # 客户端 MAC 列渲染门禁：加了列就必须同步 colspan、且空值不得渲染成 undefined
    mac = os.path.join(CODE_DIR, "e2e", "e2e_client_mac.py")
    spec = importlib.util.spec_from_file_location("gate_mac", mac)
    mac_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mac_mod)
    assert mac_mod.main() == 0, (
        "e2e/e2e_client_mac.py 未通过 —— 客户端表的 MAC 列渲染有误"
        "（常见原因：加了列忘了同步 colspan、或空 MAC 渲染成 undefined）"
    )

