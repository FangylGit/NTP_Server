# -*- coding: utf-8 -*-
"""配置解析单元测试。"""
import os  # 导入 os 模块供本程序使用
import tempfile  # 导入 tempfile 模块供本程序使用

import ntp_server as ns  # 导入被测模块
import adminops  # 域模块：符号已从主模块搬到这里
import config  # 配置加载域：load_config 的真正所有者（P3 拆分后）


def test_load_config_defaults_remain():
    """空配置文件不应覆盖默认值。"""
    ns.cfg = dict(ns.DEFAULTS)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".ini", delete=False, encoding="utf-8") as f:
        f.write("[server]\n")
        path = f.name
    try:
        config.load_config(path)
        assert ns.cfg["ntp_port"] == ns.DEFAULTS["ntp_port"]
        assert ns.cfg["log_level"] == "INFO"
    finally:
        os.unlink(path)


def test_load_config_overrides():
    """配置文件应正确覆盖默认值。"""
    ns.cfg = dict(ns.DEFAULTS)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".ini", delete=False, encoding="utf-8") as f:
        f.write("[server]\nntp_port = 1123\nhttp_port = 18081\n")
        f.write("[logging]\nlog_level = DEBUG\nlog_max_size_mb = 20\nlog_max_files = 10\nlog_eventlog = false\n")
        f.write("[alarm]\nsync_fail_threshold = 5\noffset_threshold_ms = 200\n")
        path = f.name
    try:
        config.load_config(path)
        assert ns.cfg["ntp_port"] == 1123
        assert ns.cfg["http_port"] == 18081
        assert ns.cfg["log_level"] == "DEBUG"
        assert ns.cfg["log_max_size_mb"] == 20
        assert ns.cfg["log_max_files"] == 10
        assert ns.cfg["log_eventlog"] is False
        assert ns.cfg["alarm_sync_fail_threshold"] == 5
        assert ns.cfg["alarm_offset_threshold_ms"] == 200
    finally:
        os.unlink(path)


def test_api_config_get_hides_password():
    """api_config_get 不应返回 admin_password 明文。"""
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["admin_password"] = "secret123"
    result = adminops.api_config_get()
    assert result["admin_password"] == ""


def test_config_schema_invariant():
    """保存 schema 的每个 (段, ini键) 必须在加载字段表里能找到（单一数据源护栏）。

    P3 收口把配置加载（CONFIG_FIELDS）与保存（CONFIG_SCHEMA）都收进 config.py。
    这条测试结构性杜绝「只改了一边」导致的「漏登记即失效」—— 一旦 CONFIG_SCHEMA
    里出现 CONFIG_FIELDS 没有的 (段, ini键)，立即失败。
    """
    assert config._schema_invariant_ok(), \
        "CONFIG_SCHEMA 的某个 (段, ini键) 不在 CONFIG_FIELDS 中，加载/保存两边已脱节"
