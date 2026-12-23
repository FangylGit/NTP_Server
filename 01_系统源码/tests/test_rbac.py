# -*- coding: utf-8 -*-
"""多用户 / 角色权限（RBAC）/ API 访问令牌 单元测试。

覆盖四件容易"改了不生效、且零报错"的事：
  1) 角色阶梯判据（含未知角色必须被拒，而不是被当作高权限）；
  2) 用户表的真读写（建 / 改角色 / 停用 / 删除，以及"停用后不能登录"）；
  3) 登录判定顺序 —— 库内账号存在即只认它自己的口令，不回落引导账号（提权防线）；
  4) 令牌只存摘要、过期即失效、吊销即失效。
"""
import os  # 导入 os 模块供本程序使用
import tempfile  # 导入 tempfile 模块供本程序使用
import time  # 导入 time 模块供本程序使用

import pytest  # 导入 pytest 供夹具使用

import ntp_server as ns  # 导入被测模块
import storage  # 存储域：用户表 / 令牌表的真正所有者
import web  # Web 域：路由角色解析函数
import webauth  # 认证域


@pytest.fixture()
def tmp_db():
    """给用例一块临时 SQLite（真建表、真读写），用完把连接与配置还原。

    为什么必须还原 storage._db：它是全进程唯一的写连接，若留在用例的临时库上，
    后续用例（尤其是走 HTTP 的集成用例）会写进一个已被删掉的目录。
    """
    ns.cfg = dict(ns.DEFAULTS)
    saved_db = storage._db  # 保存原连接
    saved_path = ns.cfg.get("db_path")  # 保存原路径
    saved_sessions = dict(webauth._sessions)  # 保存会话表
    with tempfile.TemporaryDirectory() as td:  # 临时目录
        ns.cfg["db_path"] = os.path.join(td, "ntp.db")  # 指向临时库
        storage.init_db()  # 真建表
        try:  # 开启异常捕获块，保护易错代码
            yield
        finally:  # 无论是否异常都执行，用于收尾
            try:  # 开启异常捕获块，保护易错代码
                if storage._db is not None and storage._db is not saved_db:  # 条件判断：条件成立时执行
                    storage._db.close()  # 关闭临时连接
            except Exception:  # 捕获异常，防止程序中断并记录
                pass  # 占位，保持语法完整
            storage._db = saved_db  # 还原连接
            ns.cfg["db_path"] = saved_path  # 还原路径
            webauth._sessions.clear()  # 清空会话
            webauth._sessions.update(saved_sessions)  # 还原会话


# ---------- 角色阶梯 ----------

def test_role_rank_and_unknown_role_is_rejected():
    """角色阶梯顺序正确；未知角色一律视为不达标（fail-closed）。"""
    assert ns.role_rank(ns.ROLE_VIEWER) == 0
    assert ns.role_rank(ns.ROLE_OPERATOR) == 1
    assert ns.role_rank(ns.ROLE_ADMIN) == 2
    assert ns.role_rank("") == -1  # 空角色
    assert ns.role_rank("root") == -1  # 不存在的角色名不得被当作高权限
    assert ns.role_rank("ADMIN") == 2  # 大小写不敏感
    assert not ns.role_at_least("", ns.ROLE_VIEWER), "空角色不得通过任何关卡"
    assert not ns.role_at_least("root", ns.ROLE_VIEWER), "未知角色不得通过任何关卡"
    assert not ns.role_at_least("viewer", "root"), "未知的所需角色不得被满足"


def test_role_at_least_ladder():
    """阶梯包含关系：admin ⊃ operator ⊃ viewer。"""
    assert ns.role_at_least(ns.ROLE_ADMIN, ns.ROLE_VIEWER)
    assert ns.role_at_least(ns.ROLE_ADMIN, ns.ROLE_OPERATOR)
    assert ns.role_at_least(ns.ROLE_ADMIN, ns.ROLE_ADMIN)
    assert ns.role_at_least(ns.ROLE_OPERATOR, ns.ROLE_VIEWER)
    assert not ns.role_at_least(ns.ROLE_OPERATOR, ns.ROLE_ADMIN)
    assert ns.role_at_least(ns.ROLE_VIEWER, ns.ROLE_VIEWER)
    assert not ns.role_at_least(ns.ROLE_VIEWER, ns.ROLE_OPERATOR)
    assert not ns.role_at_least(ns.ROLE_VIEWER, ns.ROLE_ADMIN)


def test_route_min_role_levels_and_fail_closed():
    """各路由的最低角色要求，且未登记路由必须取最严（admin）。"""
    assert web._route_min_role("GET", "/api/status") == ns.ROLE_VIEWER
    assert web._route_min_role("GET", "/api/report") == ns.ROLE_VIEWER
    assert web._route_min_role("POST", "/api/config") == ns.ROLE_OPERATOR
    assert web._route_min_role("POST", "/api/reload") == ns.ROLE_OPERATOR
    assert web._route_min_role("POST", "/api/restart") == ns.ROLE_ADMIN
    assert web._route_min_role("GET", "/api/users") == ns.ROLE_ADMIN
    assert web._route_min_role("POST", "/api/tokens") == ns.ROLE_ADMIN
    # 前缀路由
    assert web._route_min_role("POST", "/api/clients/192.168.1.5/note") == ns.ROLE_OPERATOR
    assert web._route_min_role("POST", "/api/managed-clients/upgrade") == ns.ROLE_OPERATOR
    # fail-closed：未登记一律最严
    assert web._route_min_role("GET", "/api/does-not-exist") == ns.ROLE_ADMIN
    assert web._route_min_role("DELETE", "/api/status") == ns.ROLE_ADMIN


def test_every_login_route_has_a_role_declared():
    """凡是要登录的路由都必须声明最低角色 —— 否则只读账号会被全站 403。"""
    missing = []
    for key, lvl in ns.ROUTE_AUTH.items():  # 遍历循环处理集合元素
        if lvl >= ns.AUTH_LOGIN and key not in ns.ROUTE_MIN_ROLE:  # 条件判断：条件成立时执行
            missing.append(key)
    for m, prefix, lvl in ns.ROUTE_AUTH_PREFIX:  # 前缀路由
        if lvl >= ns.AUTH_LOGIN and not any(  # 条件判断：条件成立时执行
                pm == m and pp == prefix for pm, pp, _ in ns.ROUTE_MIN_ROLE_PREFIX):
            missing.append(f"{m} {prefix}*")
    assert not missing, "以下需登录的路由未声明最低角色（将按 admin 处理，只读账号会被拒）：\n  " + \
                        "\n  ".join(sorted(missing))


# ---------- 口令复杂度 ----------

def test_check_password_strength_rules():
    """口令复杂度：≥8 位、含字母与数字、不得为出厂默认口令。"""
    assert webauth.check_password_strength("Abcd1234")[0] is True
    assert webauth.check_password_strength("abcdefgh")[0] is False  # 无数字
    assert webauth.check_password_strength("12345678")[0] is False  # 无字母
    assert webauth.check_password_strength("Abc123")[0] is False  # 太短
    assert webauth.check_password_strength("admin@123")[0] is False  # 出厂默认
    assert webauth.check_password_strength("")[0] is False
    assert webauth.check_password_strength("Ａｂｃｄ１２３４")[0] is True  # 全角自动转半角


# ---------- 用户表 CRUD ----------

def test_user_crud_roundtrip(tmp_db):
    """建用户 → 能登录并拿到角色 → 改角色 → 改口令 → 停用 → 删除。"""
    ok, msg = webauth.create_user("ops01", "OpsPass123", ns.ROLE_OPERATOR)
    assert ok, msg
    # 真读回来（不是只写不读）
    assert webauth.verify_user("ops01", "OpsPass123") == ns.ROLE_OPERATOR
    assert webauth.get_user("ops01")["role"] == ns.ROLE_OPERATOR
    assert any(u["username"] == "ops01" for u in webauth.list_users())

    assert webauth.set_user_role("ops01", ns.ROLE_ADMIN)[0] is True
    assert webauth.verify_user("ops01", "OpsPass123") == ns.ROLE_ADMIN

    assert webauth.set_user_password("ops01", "NewPass456")[0] is True
    assert webauth.verify_user("ops01", "OpsPass123") is None  # 旧口令失效
    assert webauth.verify_user("ops01", "NewPass456") == ns.ROLE_ADMIN

    assert webauth.set_user_enabled("ops01", False)[0] is True
    assert webauth.verify_user("ops01", "NewPass456") is None, "停用账号不得登录"

    assert webauth.set_user_enabled("ops01", True)[0] is True
    assert webauth.verify_user("ops01", "NewPass456") == ns.ROLE_ADMIN

    assert webauth.delete_user("ops01")[0] is True
    assert webauth.get_user("ops01") is None


def test_create_user_rejects_bad_input(tmp_db):
    """用户名非法 / 角色非法 / 口令太弱 / 重名，都要被拒。"""
    assert webauth.create_user("ab", "GoodPass123", ns.ROLE_VIEWER)[0] is False  # 太短
    assert webauth.create_user("bad name", "GoodPass123", ns.ROLE_VIEWER)[0] is False  # 含空格
    assert webauth.create_user("okuser", "GoodPass123", "root")[0] is False  # 角色非法
    assert webauth.create_user("okuser", "weak", ns.ROLE_VIEWER)[0] is False  # 口令太弱
    assert webauth.create_user("okuser", "GoodPass123", ns.ROLE_VIEWER)[0] is True
    assert webauth.create_user("okuser", "GoodPass123", ns.ROLE_VIEWER)[0] is False  # 重名


def test_delete_user_kills_its_sessions(tmp_db):
    """删除账号后，它的在线会话必须立即失效（不能"删了还能用"）。"""
    assert webauth.create_user("temp01", "GoodPass123", ns.ROLE_VIEWER)[0] is True
    token = webauth.create_session("temp01", ns.ROLE_VIEWER)
    assert webauth.validate_session(token) is True
    assert webauth.delete_user("temp01")[0] is True
    assert webauth.validate_session(token) is False, "账号已删，会话却还有效"


def test_disabled_account_does_not_fall_through_to_builtin_admin(tmp_db):
    """提权防线：库内存在同名账号时，只认它自己的口令，不回落内置引导账号。

    否则"建一个与 admin_user 同名的弱口令只读账号"就能变成提权/降权攻击面；
    同理，被停用的同名账号必须直接失败，而不能顺着往下走通引导账号。
    """
    ns.cfg["admin_user"] = "admin"
    ns.cfg["admin_password"] = "BuiltinPass123"
    webauth.init_auth()  # 生成内置引导账号的校验信息

    assert webauth.verify_user("admin", "BuiltinPass123") == ns.ROLE_ADMIN  # 表内无同名账号
    assert webauth.create_user("admin", "TablePass123", ns.ROLE_VIEWER)[0] is True  # 表内出现同名
    assert webauth.verify_user("admin", "BuiltinPass123") is None, "不得回落到内置引导账号"
    assert webauth.verify_user("admin", "TablePass123") == ns.ROLE_VIEWER  # 只认表内口令与角色
    assert webauth.set_user_enabled("admin", False)[0] is True  # 停用
    assert webauth.verify_user("admin", "TablePass123") is None, "停用后不得登录"
    assert webauth.verify_user("admin", "BuiltinPass123") is None, "停用后也不得回落引导账号"


# ---------- 会话角色 ----------

def test_session_carries_role(tmp_db):
    """会话必须带角色，且能被读出来；无效令牌返回空串。"""
    token = webauth.create_session("whoever", ns.ROLE_OPERATOR)
    assert webauth.get_session_role(token) == ns.ROLE_OPERATOR
    assert webauth.get_session_username(token) == "whoever"
    assert webauth.get_session_role("not-a-token") == ""
    assert webauth.get_session_username("") == ""
    # 不传角色时按管理员处理（兼容拆域前的单账号语义）
    t2 = webauth.create_session("legacy")
    assert webauth.get_session_role(t2) == ns.ROLE_ADMIN


# ---------- API 令牌 ----------

def test_api_token_roundtrip(tmp_db):
    """签发 → 校验通过 → 列表只给前缀 → 吊销 → 校验失败。"""
    ok, msg, plain = webauth.create_api_token("Zabbix 采集", ns.ROLE_VIEWER, 0, "admin")
    assert ok, msg
    assert plain.startswith("ntp_")

    info = webauth.verify_api_token(plain)
    assert info and info["role"] == ns.ROLE_VIEWER and info["name"] == "Zabbix 采集"

    listed = webauth.list_api_tokens()
    assert len(listed) == 1
    assert listed[0]["prefix"].startswith("ntp_")
    assert plain not in str(listed), "列表不得泄露完整令牌（只能给前缀）"

    webauth.touch_api_token(info["id"], "10.0.0.9")
    listed = webauth.list_api_tokens()
    assert listed[0]["last_ip"] == "10.0.0.9"
    assert listed[0]["last_used"] > 0

    assert webauth.revoke_api_token(info["id"])[0] is True
    assert webauth.verify_api_token(plain) is None, "已吊销的令牌仍然可用"


def test_api_token_expiry_and_validation(tmp_db):
    """过期令牌按无效处理；非法角色/空名称/非法 id 都要被拒。"""
    assert webauth.create_api_token("bad", "root")[0] is False  # 角色非法
    assert webauth.create_api_token("", ns.ROLE_VIEWER)[0] is False  # 名称为空

    ok, _msg, plain = webauth.create_api_token("短期", ns.ROLE_OPERATOR, 1, "admin")
    assert ok
    assert webauth.verify_api_token(plain) is not None
    # 直接把到期时间改成过去，验证"过期即失效"
    with storage._db_lock:
        storage._db.execute("UPDATE api_tokens SET expires_at = ?", (time.time() - 10,))
        storage._db.commit()
    assert webauth.verify_api_token(plain) is None, "过期令牌不得通过校验"
    assert webauth.list_api_tokens()[0]["expired"] is True

    assert webauth.revoke_api_token(999999)[0] is False  # 不存在的 id


def test_api_token_unknown_token_rejected(tmp_db):
    """未签发过的令牌一律无效；库不可用时也不得放行。"""
    assert webauth.verify_api_token("ntp_deadbeef") is None
    assert webauth.verify_api_token("") is None
    assert webauth.verify_api_token(None) is None


def test_api_endpoints_require_admin_role(tmp_db):
    """用户/令牌接口的角色要求必须是 admin（这是提权最直接的入口）。"""
    for key in ("GET /api/users", "POST /api/users", "GET /api/tokens", "POST /api/tokens"):
        assert ns.ROUTE_AUTH.get(key) == ns.AUTH_LOGIN, f"{key} 未要求登录"
        assert ns.ROUTE_MIN_ROLE.get(key) == ns.ROLE_ADMIN, f"{key} 的角色要求不是 admin"


def test_users_api_payload_shape(tmp_db):
    """用户管理接口的返回结构（面板据此渲染），并说明内置引导账号。"""
    ns.cfg["admin_user"] = "admin"
    data = webauth.api_users_get()
    assert set(data["roles"]) == {ns.ROLE_VIEWER, ns.ROLE_OPERATOR, ns.ROLE_ADMIN}
    assert data["builtin_admin"] == "admin"
    assert data["builtin_admin_note"]  # 必须有说明，否则"列表里为什么没有 admin"会反复被问
    assert webauth.create_user("u001", "GoodPass123", ns.ROLE_OPERATOR)[0] is True
    assert any(u["username"] == "u001" for u in webauth.api_users_get()["users"])


def test_users_api_prevents_self_lockout(tmp_db):
    """不允许把自己停用/删除/降级（否则单一管理员会把自己锁在门外）。"""
    for action in ("delete", "set_enabled", "set_role"):  # 遍历自锁动作
        code, payload = webauth.api_users_post(
            {"action": [action], "username": ["me"]}, operator="me")
        assert code == 200
        assert payload["ok"] is False, f"{action} 应当被拒绝"


def test_tokens_api_returns_plaintext_once(tmp_db):
    """令牌接口在签发时返回明文，列表接口不再返回。"""
    code, payload = webauth.api_tokens_post(
        {"action": ["create"], "name": ["Ansible"], "role": [ns.ROLE_OPERATOR]},
        operator="admin")
    assert code == 200 and payload["ok"] is True
    plain = payload["token"]
    assert webauth.verify_api_token(plain) is not None
    assert plain not in str(webauth.api_tokens_get()), "列表接口不得再返回明文"


def test_password_strength_no_longer_duplicated_in_web():
    """口令复杂度校验必须只有一份实现（web 域应调用 webauth，而不是内联再写一遍）。"""
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "web.py"), encoding="utf-8").read()
    assert "webauth.check_password_strength" in src, "改密未走统一的复杂度校验"
    assert "not any(c.isalpha() for c in pw_norm)" not in src, "web.py 仍留有内联的复杂度判断"
