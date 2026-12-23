# -*- coding: utf-8 -*-
"""显示时区/夏令时与同步倒计时字段单元测试。"""
import time  # 导入 time 模块供本程序使用
from datetime import datetime, timezone  # 从 datetime 模块导入指定对象

import ntp_server as ns  # 导入被测模块
import report  # 域模块：符号已从主模块搬到这里
import modbus  # Modbus 域（P3 拆分后：域状态/函数的真正所有者）


def _reset():
    """重置测试相关全局状态。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    ns._time_offset = 0.0  # 偏移归零
    ns._last_sync_attempt = 0.0  # 清空同步尝试记录
    ns._last_sync_ok = False  # 清空同步结果
    ns._synced = False  # 未同步
    ns._syncing = False  # 不在同步中
    ns._next_sync_at = 0.0  # 清空下一轮同步基准（由同步线程写入）


# ---------- 显示时区 ----------

def test_served_local_dt_default_china():
    """默认时区应为 UTC+8（中国北京时间）。"""
    _reset()
    dt = ns.served_local_dt()
    utc_now = datetime.now(timezone.utc).replace(tzinfo=None)
    diff_h = (dt - utc_now).total_seconds() / 3600.0
    assert abs(diff_h - 8.0) < 0.01  # 与 UTC 差 8 小时


def test_served_local_dt_custom_offset():
    """自定义时区偏移应生效。"""
    _reset()
    ns.cfg["display_tz_offset"] = 0.0  # UTC
    dt = ns.served_local_dt()
    utc_now = datetime.now(timezone.utc).replace(tzinfo=None)
    diff_h = (dt - utc_now).total_seconds() / 3600.0
    assert abs(diff_h) < 0.01  # 与 UTC 一致


def test_served_local_dt_dst_adds_one_hour():
    """夏令时开启应额外 +1 小时。"""
    _reset()
    ns.cfg["display_tz_offset"] = -5.0  # 美国东部标准时间
    ns.cfg["display_dst"] = True  # 夏令时 → 东部夏令时 -4
    dt = ns.served_local_dt()
    utc_now = datetime.now(timezone.utc).replace(tzinfo=None)
    diff_h = (dt - utc_now).total_seconds() / 3600.0
    assert abs(diff_h - (-4.0)) < 0.01  # -5 + 1 = -4


def test_modbus_registers_use_display_tz():
    """Modbus 寄存器的小时应按显示时区换算。"""
    _reset()
    ns.cfg["display_tz_offset"] = 8.0
    regs = modbus._modbus_time_registers()
    utc_hour = datetime.now(timezone.utc).hour  # 当前 UTC 小时
    expected = (utc_hour + 8) % 24  # UTC+8 小时
    assert regs[3] == expected


# ---------- 同步倒计时字段 ----------

def test_api_status_sync_fields_present():
    """api_status 应包含上次同步结果、下次同步时刻与"正在同步"标志。"""
    _reset()
    ns._last_sync_attempt = time.time() - 100  # 100 秒前尝试过
    ns._last_sync_ok = True  # 成功
    ns.cfg["sync_interval"] = 300
    st = report.api_status()
    assert st["last_sync_ok"] is True
    assert st["last_sync_attempt"] > 0
    assert st["syncing"] is False  # 默认不在同步中
    # 同步线程尚未写入基准时，回退为「尝试时刻 + 间隔」
    assert abs(st["next_sync_at"] - (ns._last_sync_attempt + 300)) < 1
    assert st["display_tz_offset"] == 8.0
    assert st["display_dst"] is False


def test_api_status_prefers_thread_next_sync_at():
    """同步线程已写入基准时应优先采用（该基准已计入单轮查询耗时，修复了倒计时提前归零）。"""
    _reset()
    ns._last_sync_attempt = time.time() - 100  # 旧算法会得到"尝试时刻+300"，与线程值不同
    ns.cfg["sync_interval"] = 300
    ns._next_sync_at = time.time() + 42.0  # 线程在本轮结束、进入休眠前写入
    ns._syncing = True  # 标记正在同步
    st = report.api_status()
    assert abs(st["next_sync_at"] - ns._next_sync_at) < 0.001  # 采用线程基准
    assert st["syncing"] is True  # 面板据此显示"同步中…"


def test_api_status_no_sync_yet():
    """尚未同步时 next_sync_at 应为 0（面板显示 —）。"""
    _reset()
    st = report.api_status()
    assert st["next_sync_at"] == 0
    assert st["last_sync_ok"] is False
