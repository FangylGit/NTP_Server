# -*- coding: utf-8 -*-
"""登录页右下角「免登录下载」功能的守卫测试（v1.3.1 新增）。

挡住的失效模式：
1. 校时脚本 / 说明文档的嵌入内容被改坏 —— 例如 Windows .bat 换行变成 LF
   （cmd 解析括号块 / 标签会出错）、脚本缺关键命令、文档被清空；
2. 下载路由的鉴权级别被误改回 AUTH_LOGIN —— 会导致未登录无法下载，违背需求；
3. 登录页漏掉某个下载入口。
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ntp_server as ns  # noqa: E402  主模块（ROUTE_AUTH / AUTH_ACTIVATED）
import _frontend_gen as g  # noqa: E402  嵌入的脚本 / 文档 / 页面常量
import web  # noqa: E402  Web 域（_route_level / _content_disposition）


# ---------- 嵌入资源内容 ----------

def test_windows_script_crlf_and_key_commands():
    """Windows 脚本：CRLF 换行 + 设置地址/周期/立即同步三要素齐全。"""
    s = g.NTP_WINDOWS_SCRIPT
    assert "@echo off" in s
    for key in ("w32tm", "manualpeerlist", "SpecialPollInterval", "/resync"):
        assert key in s, "Windows 脚本缺少关键命令/字段：%s" % key
    assert "NTP_SERVER" in s and "SYNC_INTERVAL" in s  # 可配置的地址与周期
    assert "\r\n" in s, "bat 未使用 CRLF 换行"
    assert s.count("\n") == s.count("\r\n"), "bat 存在裸 LF 换行，cmd 可能解析失败"


def test_linux_script_supports_chrony_and_ntp():
    """Linux 脚本：chrony / ntp 双服务兼容 + minpoll/maxpoll 周期。"""
    s = g.NTP_LINUX_SCRIPT
    assert s.lstrip().startswith("#!/bin/sh")
    assert "chrony" in s and "ntpd" in s
    assert "minpoll" in s and "maxpoll" in s
    assert "NTP_SERVER" in s
    assert "\r\n" not in s, "sh 脚本应使用 LF 换行"


def test_guide_document_covers_windows_and_linux():
    """说明文档必须覆盖 Windows / Linux 两种设置方式与验证命令。"""
    s = g.NTP_SETUP_GUIDE
    assert "NTP 校时设置说明" in s
    for key in ("Windows", "Linux", "w32tm", "chrony", "ntpq", "SpecialPollInterval"):
        assert key in s, "说明文档缺少关键章节/命令：%s" % key


# ---------- 鉴权级别 ----------

def test_download_routes_are_activated_level():
    """四个下载路由都必须免登录（AUTH_ACTIVATED：IP 白名单 + 已激活，无需登录）。"""
    for route in ("GET /api/download/ntp-windows",
                  "GET /api/download/ntp-linux",
                  "GET /api/download/ntp-guide",
                  "GET /api/download/client"):
        assert ns.ROUTE_AUTH.get(route) == ns.AUTH_ACTIVATED, \
            "下载路由 %s 不是 AUTH_ACTIVATED（未登录将无法下载）" % route


def test_download_routes_resolve_to_activated():
    """_route_level 实际解析结果与声明表一致（防止声明与实现脱节）。"""
    for path in ("/api/download/ntp-windows", "/api/download/ntp-linux",
                 "/api/download/ntp-guide", "/api/download/client"):
        assert web._route_level("GET", path) == ns.AUTH_ACTIVATED, path


def test_download_routes_do_not_require_role():
    """免登录下载不应再被 RBAC 角色关卡约束（角色关卡仅对 AUTH_LOGIN 生效）。"""
    for route in ("GET /api/download/ntp-windows",
                  "GET /api/download/ntp-linux",
                  "GET /api/download/ntp-guide",
                  "GET /api/download/client"):
        assert route not in ns.ROUTE_MIN_ROLE, \
            "下载路由 %s 不应再登记角色要求（已免登录）" % route


# ---------- 登录页入口 ----------

def test_login_page_lists_all_download_links():
    """登录页右下角必须包含全部四个下载入口。"""
    for link in ("/api/download/ntp-windows", "/api/download/ntp-linux",
                 "/api/download/ntp-guide", "/api/download/client"):
        assert link in g.LOGIN_HTML, "登录页缺少下载入口：%s" % link


# ---------- 下载响应头（RFC 5987 中文文件名） ----------

def test_content_disposition_ascii_filename():
    assert web._content_disposition("set_ntp_windows.bat") == \
        'attachment; filename="set_ntp_windows.bat"'


def test_content_disposition_chinese_filename_rfc5987():
    disp = web._content_disposition("NTP校时设置说明.md")
    assert 'filename="download"' in disp  # 老浏览器回退名
    assert "filename*=UTF-8''" in disp     # RFC 5987 编码原名
    assert "%" in disp                      # 中文已被百分号编码
