# -*- coding: utf-8 -*-
"""路由鉴权声明表单元测试。

核心目的：把「新增路由必须显式声明鉴权级别」变成一条无法绕过的机械纪律。

背景：原实现里一条路由的鉴权级别由它在 do_GET/do_POST 中的**代码位置**决定
—— 写在第几道关卡之前就获得第几级权限。新增路由若复制粘贴到靠前位置，
会静默获得更宽的访问权限，且没有任何测试会提示。现改为 ROUTE_AUTH 显式
声明 + fail-closed 默认值，本文件负责保证「声明」这一动作不会被遗忘。
"""
import os  # 导入 os 模块供定位源码文件使用
import re  # 导入 re 模块供提取路由字面量使用

import ntp_server as ns  # 导入被测模块
import web  # Web 面板服务器域（P3 拆分后：Handler / do_GET / do_POST / _route_level 的真正所有者）

# 被测源码文件绝对路径（本文件位于 01_系统源码/tests/，源码在上一层）
SERVER_PY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ntp_server.py")
WEB_PY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web.py")


def _source() -> str:
    """读取服务端源码全文（主模块 + Web 域模块拼接，路由表与 Handler 现分处两文件）。"""
    with open(SERVER_PY, encoding="utf-8") as f:  # 使用上下文管理器自动管理资源
        main_src = f.read()  # 主模块源码（含路由鉴权声明表 ROUTE_AUTH）
    with open(WEB_PY, encoding="utf-8") as f:
        web_src = f.read()  # Web 域源码（含 do_GET / do_POST 入口函数体）
    return main_src + "\n" + web_src  # 拼接后两处路由字面量均可被提取


def _handler_bodies() -> str:
    """截取 do_GET 与 do_POST 两个入口函数的函数体源码。

    只扫描这两个函数，避免把注释、文档字符串、前端 HTML 里的路径字面量
    （例如面板 JS 里的 fetch("/api/status")）误判为服务端路由。
    """
    src = _source()  # 源码全文
    # 扫描 Handler 类的**所有**方法，而不是写死 do_GET / do_POST 两个入口。
    #
    # 为什么改：路由分发已按鉴权层级下沉到 _get_authed_routes() 等子方法，
    # 若仍只扫入口函数，这些路由会从提取视野里消失 —— 本文件就会退化成
    # "永远绿的摆设"（提取不到任何未登记项，自然也发现不了漏登记）。
    # 只取类内方法（缩进 4 空格），天然避开顶层函数与前端 HTML/JS 里的同名字符串。
    parts = []  # 收集各方法体
    # 边界：下一个同级方法/类（"\n    def|class"）或任何顶层内容（"\n\S"）为止。
    # 只写 "\n\S" 是不够的 —— 下一个方法以 "\n    def" 开头，"\n" 后仍是空格，
    # 会被当成"还在当前块内"，结果是整个类被吞成一块。
    for m in re.finditer(r"\n    def \w+\(self\b.*?(?=\n    (?:def|class)|\n\S|\Z)", src, re.S):
        parts.append(m.group(0))  # 向列表追加元素
    assert len(parts) >= 3, (
        "Handler 方法体提取过少（%d 个），源码结构可能已变，需同步本测试" % len(parts)
    )
    return "\n".join(parts)  # 返回结果给调用方


def _route_literals():
    """提取入口函数内出现的所有路由字面量。

    返回值中，前缀路由以 "*" 结尾标记（如 "/api/clients/*"）。
    """
    body = _handler_bodies()  # 仅入口函数体
    found = set()  # 设置/更新变量值
    for m in re.finditer(r'p\.path\s*==\s*"(/[^"]*)"', body):  # 精确匹配 p.path == "/x"
        found.add(m.group(1))  # 收集精确路径
    for m in re.finditer(r'p\.path\.startswith\(\s*"(/[^"]*)"', body):  # 前缀匹配
        found.add(m.group(1) + "*")  # 用 * 标记前缀
    # 排除关卡内的通用判断：p.path.startswith("/api/") 用于区分「API 响应还是页面
    # 重定向」，本身不是一条路由；真正的前缀路由是 /api/managed-clients/ 这类具体前缀。
    found.discard("/api/*")  # 不计入路由清单
    return found  # 返回结果给调用方


# ---------- 核心纪律：路由必须登记 ----------

def test_every_route_is_declared():
    """源码中出现的每条路由都必须登记鉴权级别。

    这是本文件最重要的用例：新增路由而忘记登记时，此处立即失败。
    未登记的路由虽然会被 fail-closed 默认值保护（不会暴露），
    但会让「本该公开的接口要求登录」，属功能性故障，仍需显式声明。
    """
    undeclared = []  # 未登记清单
    for lit in sorted(_route_literals()):  # 遍历源码中出现的路由字面量
        if lit.endswith("*"):  # 前缀路由
            prefix = lit[:-1]  # 去掉标记符
            if not any(p == prefix for _, p, _ in ns.ROUTE_AUTH_PREFIX):  # 条件判断：条件成立时执行
                undeclared.append(lit)  # 收集未登记项
        else:  # 精确路由
            if not any(k.endswith(" " + lit) for k in ns.ROUTE_AUTH):  # 条件判断：条件成立时执行
                undeclared.append(lit)  # 收集未登记项
    assert not undeclared, (
        "以下路由未在 ROUTE_AUTH / ROUTE_AUTH_PREFIX 中声明鉴权级别，请在 ntp_server.py "
        "的路由鉴权声明表中补登记（未登记将按最严的 AUTH_LOGIN 处理）：\n  "
        + "\n  ".join(undeclared)
    )


def test_undeclared_route_defaults_to_login():
    """fail-closed：未登记的路由不得放行，必须取最严级别。"""
    assert web._route_level("GET", "/api/does-not-exist") == ns.AUTH_LOGIN
    assert web._route_level("POST", "/api/does-not-exist") == ns.AUTH_LOGIN
    # 已登记为 GET 的路径，用其他方法访问时同样按最严级别处理
    assert web._route_level("DELETE", "/api/status") == ns.AUTH_LOGIN
    assert web._route_level("PUT", "/api/machine-code") == ns.AUTH_LOGIN


def test_route_literals_actually_found():
    """自检：若提取逻辑失效（例如正则不再匹配），必须让测试失败而非静默通过。

    否则本文件会退化成「永远绿的摆设」—— 提取不到任何路由，
    test_every_route_is_declared 自然也就无从发现未登记项。
    """
    lits = _route_literals()  # 提取结果
    assert len(lits) >= 30, "提取到的路由字面量过少（%d 条），提取逻辑可能已失效" % len(lits)
    assert "/api/status" in lits  # 抽查一条确定存在的路由
    assert "/api/config" in lits


# ---------- 鉴权级别的具体约束 ----------

def test_public_routes_are_minimal():
    """完全公开的路由必须保持最小集合。

    一旦有人把业务接口改成 AUTH_PUBLIC，此用例立即失败 —— 这是防止
    「为了图方便把接口开成公开」的最后一道防线。
    """
    public = {k for k, v in ns.ROUTE_AUTH.items() if v == ns.AUTH_PUBLIC}  # 公开路由集合
    assert public == {"GET /api/machine-code", "POST /api/activate"}, public


def test_psk_routes_declared():
    """预共享密钥路由集合固定（受管客户端专用，不走面板会话）。"""
    psk = {k for k, v in ns.ROUTE_AUTH.items() if v == ns.AUTH_PSK}  # PSK 路由集合
    assert psk == {"GET /api/client/pkg", "POST /api/client/heartbeat"}, psk


def test_sensitive_write_routes_require_login():
    """敏感写接口必须全部要求登录（回归防线）。

    历史缺陷：/api/config、/api/restart 等曾缺少会话校验，局域网内任意
    主机可直接修改配置或重启服务。
    """
    for key in ("POST /api/config", "POST /api/restart", "POST /api/reload",
                "POST /api/change-password", "POST /api/skip-password-change",
                "GET /api/diagnose", "GET /api/config/export", "POST /api/config/import",
                "POST /api/ntp/test"):
        assert ns.ROUTE_AUTH.get(key) == ns.AUTH_LOGIN, "敏感接口级别不足：%s" % key
    # /api/download/client 已随 v1.3.1 改为免登录（AUTH_ACTIVATED），从上面的敏感清单
    # 移出——它只是内网取客户端安装包，不触碰配置与数据，见 test_downloads.py 的守卫。


def test_health_and_metrics_not_fully_public():
    """健康/指标端点属「需激活」而非完全公开：未激活机器不应探测到内部状态。"""
    for key in ("GET /health", "GET /ready", "GET /metrics", "GET /login"):
        assert ns.ROUTE_AUTH.get(key) == ns.AUTH_ACTIVATED, key


def test_activation_page_reachable_without_activation():
    """激活页必须能在「未激活」状态下访问，否则无法完成授权（死锁）。"""
    assert ns.ROUTE_AUTH.get("GET /activate") == ns.AUTH_IP_ONLY
    assert ns.ROUTE_AUTH.get("GET /api/machine-code") == ns.AUTH_PUBLIC
    assert ns.ROUTE_AUTH.get("POST /api/activate") == ns.AUTH_PUBLIC


def test_prefix_routes_resolve():
    """前缀路由应正确解析（路径含变量段，无法精确匹配）。"""
    assert web._route_level("POST", "/api/managed-clients/upgrade") == ns.AUTH_LOGIN
    assert web._route_level("POST", "/api/managed-clients/device_acl") == ns.AUTH_LOGIN
    assert web._route_level("POST", "/api/clients/192.168.1.9/note") == ns.AUTH_LOGIN
    # 前缀不应误伤其他路径
    assert web._route_level("GET", "/api/managed-clients") == ns.AUTH_LOGIN  # 精确登记的那条
    assert web._route_level("GET", "/api/clients") == ns.AUTH_LOGIN


# ---------- 守卫存在性（防止「位置决定权限」回潮） ----------

def test_level_guards_present_on_non_login_branches():
    """非 AUTH_LOGIN 级别的分支必须带 level 守卫。

    若某分支漏了守卫，且又写在关卡之前，就会绕过鉴权 —— 这正是本次重构
    要消除的「位置决定权限」。此处把该约束固化为可执行的检查。
    """
    src = _source()  # 源码全文（主模块 + Web 域拼接）
    # Web 域（web.py）引用主模块鉴权常量必须走 ns.AUTH_X，故守卫文本带 ns. 前缀
    expected_guards = [
        'level == ns.AUTH_PUBLIC and p.path == "/api/machine-code"',
        'level == ns.AUTH_IP_ONLY and p.path == "/activate"',
        'level == ns.AUTH_ACTIVATED and p.path == "/login"',
        'level == ns.AUTH_ACTIVATED and p.path == "/metrics"',
        'level == ns.AUTH_ACTIVATED and p.path == "/health"',
        'level == ns.AUTH_ACTIVATED and p.path == "/ready"',
        'level == ns.AUTH_PSK and p.path == "/api/client/pkg"',
        'level == ns.AUTH_PUBLIC and p.path == "/api/activate"',
        'level == ns.AUTH_ACTIVATED and p.path == "/api/login"',
        'level == ns.AUTH_PSK and p.path == "/api/client/heartbeat"',
    ]
    for frag in expected_guards:  # 遍历循环处理集合元素
        assert frag in src, "该分支缺少 level 守卫，存在「位置决定权限」风险：%s" % frag


def test_gate_conditions_are_level_driven():
    """三处关卡条件必须基于 level 判断，而不是路径字面量比较。"""
    src = _source()  # 源码全文
    for frag in ("if level > ns.AUTH_PUBLIC:",
                 # 授权状态已随 P3 拆域搬到 licensing 域，域外一律 licensing.xxx；
                 # AUTH_X / LICENSE_REQUIRED 是主模块常量，Web 域引用须走 ns.
                 "if level > ns.AUTH_IP_ONLY and not licensing._activated and ns.LICENSE_REQUIRED:",
                 "if level >= ns.AUTH_LOGIN and not self._is_authed():"):
        assert frag in src, "关卡条件未改为 level 驱动：%s" % frag
