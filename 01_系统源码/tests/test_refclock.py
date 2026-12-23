# -*- coding: utf-8 -*-
"""参考源域（refclock）单元测试。

本测试覆盖几件"看着像能用、其实会静默出错"的事，确保接线前逻辑就正确：

1) NMEA 校验和：正确语句应被接受，单字节改动导致校验和不匹配应被拒
   （校验和错不拒绝，会把噪声当真定位，授时基准直接带偏）。
2) parse_nmea_sentence 对 RMC/GGA 的解析：
   - RMC status="V"（接收机没锁定）必须能解析但标记为无效定位；
   - GGA fix_quality=0（无定位）必须能解析且 fix_quality=0；
   - 经纬度四象限符号（北纬/南纬、东经/西经）必须正确，坐标格式 ddmm.mmmm 拆分不能错。
3) 未启用时 start_refclock() 是空操作，refclock_status()["running"] 仍然为 False
   （曾经有模块在禁用态仍起线程，悄悄占资源/抢串口）。
4) get_reference_time() 三种关键语义：无定位返回 None、超龄返回 None、新鲜定位返回正确值
   （超龄不返回 None 会让上层拿过期基准去校时，是最隐蔽的错误）。
5) stop_refclock() 幂等：未启动/已停止时反复调用都不抛异常、running 始终 False。

注意：本测试**绝不打开真实串口**（CI 无硬件）。定位状态通过直接设置模块级全局注入，
所有用例通过 autouse 夹具备份/还原 ns.cfg 并重置模块状态，互不污染。
"""
import threading  # 验证 stop 幂等时涉及线程对象判定
import time  # 注入新鲜/超龄定位的时间戳

import pytest  # pytest 框架（夹具与断言）
import ntp_server as ns  # 主模块（配置按属性访问；测试里整体替换 ns.cfg）
import refclock  # 被测域


def _make_line(body: str) -> str:
    """按 NMEA 异或规则给 body 补上 *XX 校验段，造一条合法语句（便于单测构造样例）。"""
    calc = 0
    for ch in body:
        calc ^= ord(ch)
    return "$" + body + "*%02X" % calc


def _corrupt(line: str) -> str:
    """把一条合法语句的某个数据字节改掉，使其校验和失效（用于负面测试）。"""
    # 改第 12 个字符（位于 body 内），校验段不变 => 校验和不匹配
    idx = min(12, len(line) - 1)
    ch = line[idx]
    bad = "X" if ch != "X" else "Y"
    return line[:idx] + bad + line[idx + 1:]


@pytest.fixture(autouse=True)
def _restore_state():
    """每个用例前后：备份 ns.cfg，重置 refclock 模块级状态，避免用例间相互污染。

    备份/还原 ns.cfg 是项目约定（见 test_modbus.py）：主模块与测试都会整体替换 cfg，
    我们不把本用例的配置漏给其它用例。模块级全局也一并归零，保证定位注入干净。
    """
    saved = ns.cfg
    ns.cfg = dict(ns.DEFAULTS)
    # ---- 重置 refclock 模块状态 ----
    refclock._refclock_running = False
    refclock._thread = None
    refclock._ser = None
    refclock._stop_event = threading.Event()
    refclock._has_fix = False
    refclock._ref_utc = None
    refclock._last_fix_ts = 0.0
    refclock._satellites = 0
    refclock._last_sentence = ""
    refclock._sentences_ok = 0
    refclock._sentences_bad = 0
    refclock._error = ""
    refclock._pps_requested = False
    yield
    ns.cfg = saved


# ======================================================================
# 1) 校验和
# ======================================================================
def test_checksum_ok_true():
    """合法 NMEA 语句（校验和正确）应被 nmea_checksum_ok 接受。"""
    line = _make_line("GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W")
    assert refclock.nmea_checksum_ok(line) is True


def test_checksum_ok_false_on_corruption():
    """单字节改动导致校验和不匹配时，nmea_checksum_ok 必须返回 False。"""
    good = _make_line("GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W")
    bad = _corrupt(good)
    assert bad != good
    assert refclock.nmea_checksum_ok(bad) is False


def test_checksum_ok_rejects_no_star():
    """没有 *XX 校验段的语句应被拒（非法语句）。"""
    assert refclock.nmea_checksum_ok("$GPRMC,123519,A") is False


# ======================================================================
# 2) parse_nmea_sentence
# ======================================================================
def test_parse_rmc_valid():
    """RMC 有效定位（status=A）应解析出正确类型/UTC/经纬度/日期。"""
    line = _make_line("GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W")
    d = refclock.parse_nmea_sentence(line)
    assert d is not None
    assert d["type"] == "RMC"
    assert d["status"] == "A"
    assert d["lat"] == 48.1173  # 4807.038 -> 48 + 7.038/60
    assert d["lon"] == 11.516666666666667  # 01131.000 -> 11 + 31/60
    assert d["date"] == "2094-03-23"  # ddmmyy=230394 -> 日23 月03 年(2000+94)
    assert d["time"] == "12:35:19"
    assert isinstance(d["utc"], float) and d["utc"] > 0


def test_parse_rmc_invalid_status_v():
    """RMC status='V'（接收机未锁定）必须能解析，但 status 标记为 V（调用方据此判无效）。"""
    line = _make_line("GPRMC,123519,V,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W")
    d = refclock.parse_nmea_sentence(line)
    assert d is not None
    assert d["type"] == "RMC"
    assert d["status"] == "V"  # 关键：无效定位也要能识别，不能当成有效


def test_parse_gga_valid_and_fix_quality():
    """GGA 应解析出卫星数与定位质量；fix_quality=1 表示有定位。"""
    line = _make_line("GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,")
    d = refclock.parse_nmea_sentence(line)
    assert d is not None
    assert d["type"] == "GGA"
    assert d["sats"] == 8
    assert d["fix_quality"] == 1
    assert d["alt"] == 545.4


def test_parse_gga_fix_quality_zero():
    """GGA fix_quality=0（无定位）必须能解析且 fix_quality=0（get_reference_time 据此返回 None）。"""
    line = _make_line("GPGGA,123519,4807.038,N,01131.000,E,0,00,0.9,545.4,M,46.9,M,,")
    d = refclock.parse_nmea_sentence(line)
    assert d is not None
    assert d["type"] == "GGA"
    assert d["fix_quality"] == 0
    assert d["sats"] == 0


def test_parse_ignores_unknown_sentence():
    """GSV 等非 RMC/GGA 语句应返回 None，避免无关语句污染定位。"""
    line = _make_line("GPGSV,3,1,12,01,40,083,46*")
    assert refclock.parse_nmea_sentence(line) is None


# ======================================================================
# 3) nmea_lat_lon 四象限
# ======================================================================
def test_lat_lon_four_quadrants():
    """经纬度四象限：北纬/东经为正，南纬/西经为负；经度 3 位度也能正确拆分。"""
    # 北纬东经（常见北半球）
    assert refclock.nmea_lat_lon("4807.038", "N") == 48.1173
    assert refclock.nmea_lat_lon("01131.000", "E") == 11.516666666666667
    # 南纬西经（必须为负）
    assert refclock.nmea_lat_lon("4807.038", "S") == -48.1173
    assert refclock.nmea_lat_lon("01131.000", "W") == -11.516666666666667
    # 南纬东经 / 北纬西经组合（南半球东经）
    assert refclock.nmea_lat_lon("3312.345", "S") < 0
    assert refclock.nmea_lat_lon("15112.345", "E") > 0


def test_lat_lon_invalid():
    """空字段或非法半球字母应返回 None，不能把"无定位"伪装成"赤道定位"。"""
    assert refclock.nmea_lat_lon("", "N") is None
    assert refclock.nmea_lat_lon("4807.038", "") is None
    assert refclock.nmea_lat_lon("4807.038", "X") is None


# ======================================================================
# 4) 未启用时空操作
# ======================================================================
def test_start_noop_when_disabled():
    """未启用时 start_refclock() 是空操作，refclock_status()["running"] 为 False。"""
    ns.cfg["refclock_enabled"] = False  # 默认值本就是 False，显式确认
    refclock.start_refclock()
    assert refclock.refclock_status()["running"] is False
    assert refclock._thread is None


# ======================================================================
# 5) get_reference_time 三种语义
# ======================================================================
def test_get_reference_time_none_without_fix():
    """无有效定位时 get_reference_time() 返回 None。"""
    refclock._has_fix = False
    refclock._ref_utc = None
    assert refclock.get_reference_time() is None


def test_get_reference_time_none_when_stale():
    """超龄（超过 refclock_max_age_s）时返回 None，不让上层拿过期基准授时。"""
    ns.cfg["refclock_max_age_s"] = 5.0
    refclock._has_fix = True
    refclock._ref_utc = 1700000000.0
    refclock._last_fix_ts = time.time() - 100.0  # 100 秒前，远超 5 秒
    assert refclock.get_reference_time() is None


def test_get_reference_time_fresh_value():
    """有新鲜定位时返回定位本身的 UTC POSIX 秒（与注入值一致）。"""
    ns.cfg["refclock_max_age_s"] = 5.0
    parsed = refclock.parse_nmea_sentence(
        _make_line("GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W"))
    refclock._has_fix = True
    refclock._ref_utc = parsed["utc"]
    refclock._last_fix_ts = time.time()  # 刚刚收到
    got = refclock.get_reference_time()
    assert got is not None
    assert abs(got - parsed["utc"]) < 1e-6


# ======================================================================
# 6) stop 幂等
# ======================================================================
def test_stop_idempotent():
    """未启动/已停止时反复 stop_refclock() 不抛异常，running 始终 False。"""
    refclock.stop_refclock()
    assert refclock.refclock_status()["running"] is False
    refclock.stop_refclock()  # 第二次仍安全
    assert refclock.refclock_status()["running"] is False
    assert refclock._thread is None


def test_reload_stops_when_disabled():
    """配置热重载：禁用态下若之前在跑，reload 应把它停下（这里未跑，调用安全）。"""
    ns.cfg["refclock_enabled"] = False
    refclock.reload_refclock()
    assert refclock.refclock_status()["running"] is False
