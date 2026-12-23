# -*- coding: utf-8 -*-
"""超级管理员（现场恢复账号）与强制改密跳过功能单元测试。

超管明文口令**不入版本库**：源码内只保留 PBKDF2 摘要，明文由本机文件
`01_系统源码/tests/_super_admin_local.py` 提供（已被 .gitignore 排除）。
该文件缺失时，依赖明文的用例自动 skip，其余用例照常运行。
"""
import pytest  # 导入 pytest 以使用 skipif 标记

import ntp_server as ns  # 导入被测模块
import webauth  # 域模块：符号已从主模块搬到这里

try:  # 尝试载入本机专属的超管明文凭据
    from _super_admin_local import SUPER_ADMIN_PASSWORD, SUPER_ADMIN_USER  # 本机文件，不入库
except ImportError:  # 新检出的工作副本没有该文件
    SUPER_ADMIN_USER = None  # 无明文可用
    SUPER_ADMIN_PASSWORD = None  # 无明文可用

# 需要明文才能验证「登录成功」路径的用例统一加此标记
needs_secret = pytest.mark.skipif(
    not SUPER_ADMIN_PASSWORD,
    reason="缺少 01_系统源码/tests/_super_admin_local.py（含超管明文，已被 .gitignore 排除）",
)


def _reset():
    """重置测试相关全局状态。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    webauth._sessions = {}  # 清空会话
    webauth._password_hash = ""  # 清空密码哈希


# ---------- 超级管理员认证 ----------

@needs_secret
def test_super_admin_login_always_works():
    """超级管理员在任何配置下都能登录（含配置密码被改/哈希未初始化场景）。"""
    _reset()
    ns.cfg["admin_user"] = "custom_admin"
    ns.cfg["admin_password"] = "SomeOtherPass99"
    webauth.init_auth()  # 按自定义配置计算哈希
    assert webauth.check_credentials(SUPER_ADMIN_USER, SUPER_ADMIN_PASSWORD) is True


@needs_secret
def test_super_admin_works_without_init():
    """即使密码哈希未初始化（极端场景），超级管理员也可登录。"""
    _reset()
    assert webauth._password_hash == ""  # 哈希未初始化
    assert webauth.check_credentials(SUPER_ADMIN_USER, SUPER_ADMIN_PASSWORD) is True


@needs_secret
def test_super_admin_wrong_password_rejected():
    """超级管理员密码错误时应拒绝。"""
    _reset()
    assert webauth.check_credentials(SUPER_ADMIN_USER, "WrongPass123") is False


@needs_secret
def test_super_admin_username_case_sensitive():
    """用户名必须精确匹配（防大小写绕过）。"""
    _reset()
    assert webauth.check_credentials(SUPER_ADMIN_USER.capitalize(), SUPER_ADMIN_PASSWORD) is False
    assert webauth.check_credentials(SUPER_ADMIN_USER.upper(), SUPER_ADMIN_PASSWORD) is False


@needs_secret
def test_normal_admin_still_works():
    """普通管理员账号认证不受超管逻辑影响。"""
    _reset()
    ns.cfg["admin_user"] = "admin"
    ns.cfg["admin_password"] = "MyPass123"
    webauth.init_auth()
    assert webauth.check_credentials("admin", "MyPass123") is True
    assert webauth.check_credentials("admin", SUPER_ADMIN_PASSWORD) is False  # 超管密码不能用于普通账号


def test_is_super_admin_helper():
    """超管判定辅助函数。

    说明：这里直接写用户名明文是刻意的 —— **用户名不是机密**。它是通用词，
    且只知用户名无法登录（仍需口令）。真正的机密是口令，其明文已移出版本库。
    """
    assert webauth._is_super_admin("administrator") is True
    assert webauth._is_super_admin("admin") is False
    assert webauth._is_super_admin("") is False
    assert webauth._is_super_admin(None) is False


# ---------- 跳过强制改密 ----------

def test_skip_flag_stored_in_session():
    """跳过标记应写入会话对象（仅本次会话有效）。"""
    _reset()
    token = webauth.create_session("admin")  # 创建会话
    assert webauth._sessions[token].get("skip_pw_change", False) is False  # 初始无标记
    webauth._sessions[token]["skip_pw_change"] = True  # 模拟 /api/skip-password-change
    assert webauth._sessions[token]["skip_pw_change"] is True


def test_skip_button_html_contains_handler():
    """跳过按钮应绑定 skipChange 并调用跳过接口。"""
    assert "skipChange()" in ns._SKIP_BUTTON_HTML
    assert "/api/skip-password-change" in ns.CHANGE_PASSWORD_HTML


def test_skip_button_placeholder_present():
    """改密页应包含跳过按钮占位符（服务端条件注入）。"""
    assert "{{SKIP_BUTTON}}" in ns.CHANGE_PASSWORD_HTML
