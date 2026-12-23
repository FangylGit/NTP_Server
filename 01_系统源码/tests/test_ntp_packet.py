# -*- coding: utf-8 -*-
"""NTP 协议包构造/解析单元测试。"""
import struct  # 导入 struct 模块供本程序使用
import time  # 导入 time 模块供本程序使用

import ntp_server as ns  # 导入被测模块
import ntp_udp  # NTP 授时域（P3 拆分后：协议/ACL/worker 域状态与函数的真正所有者）


def ntp_to_unix(b: bytes) -> float:
    """将 8 字节 NTP 时间戳转回 Unix 秒。"""
    sec, frac = struct.unpack("!II", b)
    return sec + frac / 2**32 - ns.NTP_EPOCH


def test_unix_to_ntp_and_back():
    """unix_to_ntp 转换后反算误差应小于 1 微秒。"""
    now = time.time()
    ntp_bytes = ns.unix_to_ntp(now)
    assert len(ntp_bytes) == 8
    back = ntp_to_unix(ntp_bytes)
    assert abs(back - now) < 1e-6


def test_build_response_header():
    """build_response 应生成 48 字节且头部字段正确。"""
    ns.cfg = dict(ns.DEFAULTS)
    ns._synced = True
    ns._last_sync = time.time()
    req = bytearray(48)
    req[0] = (ns.MODE_CLIENT << 3) | ns.MODE_CLIENT  # 版本/模式占位
    resp = ntp_udp.build_response(bytes(req), time.time())
    assert len(resp) == 48
    li_vn_mode = resp[0]
    vn = (li_vn_mode >> 3) & 0x07
    mode = li_vn_mode & 0x07
    assert vn == ns.VN_VERSION
    assert mode == ns.MODE_SERVER
    assert resp[1] == ns.cfg["stratum"]


def test_ntp_packet_parse_basic():
    """NTP 响应包的简单字段校验。"""
    ns.cfg = dict(ns.DEFAULTS)
    ns._synced = True
    ns._last_sync = time.time()
    req = bytearray(48)
    req[0] = (4 << 3) | 3  # v4, client
    resp = ntp_udp.build_response(bytes(req), time.time())
    sec, frac = struct.unpack("!II", resp[40:48])
    assert sec > ns.NTP_EPOCH
