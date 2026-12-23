# -*- coding: utf-8 -*-
"""时间工具单元测试。"""
import time  # 导入 time 模块供本程序使用

import ntp_server as ns  # 导入被测模块


def test_served_now_local_mode():
    """clock_source=local 时 served_now 应接近 time.time()。"""
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["clock_source"] = "local"
    now = ns.served_now()
    assert abs(now - time.time()) < 1.0


def test_served_now_upstream_mode():
    """clock_source=upstream 时 served_now 应包含偏移量。"""
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["clock_source"] = "upstream"
    ns._time_offset = 0.5
    now = ns.served_now()
    assert abs(now - (time.time() + 0.5)) < 1e-3


def test_get_offset_returns_global_offset():
    """get_offset 应返回模块级 _time_offset。"""
    ns._time_offset = 0.123
    assert abs(ns.get_offset() - 0.123) < 1e-9
