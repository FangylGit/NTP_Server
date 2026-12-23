# -*- coding: utf-8 -*-
"""Modbus TCP 响应单元测试。"""
import struct  # 导入 struct 模块供本程序使用

import ntp_server as ns  # 导入被测模块
import modbus  # Modbus 域（P3 拆分后：域状态/函数的真正所有者）


def test_modbus_exception_response():
    """Modbus 异常响应应包含正确的事务 ID、功能码 | 0x80、异常码。"""
    req = struct.pack("!HHHBBHH", 0x1234, 0, 6, 2, 0x03, 0, 8)
    resp = modbus._modbus_exception(req, 2, 0x03, 0x02)
    tid, pid, length, unit = struct.unpack("!HHHB", resp[:7])
    assert tid == 0x1234
    assert pid == 0
    assert unit == 2
    assert resp[7] == 0x83
    assert resp[8] == 0x02


def test_modbus_handle_illegal_function():
    """非 0x03 功能码应返回 0x01 非法功能码异常。"""
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["modbus_unit_id"] = 2
    ns.cfg["modbus_base_addr"] = 0
    req = struct.pack("!HHHBBHH", 0x0001, 0, 6, 2, 0x04, 0, 1)
    resp = modbus._modbus_handle_request(req)
    assert resp is not None
    assert resp[7] == 0x84
    assert resp[8] == 0x01


def test_modbus_handle_valid_read():
    """合法的 0x03 读保持寄存器请求应返回 8 个 word。"""
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["modbus_unit_id"] = 2
    ns.cfg["modbus_base_addr"] = 0
    modbus._modbus_tls = type("TLS", (), {"addr": ("127.0.0.1", 12345)})()
    req = struct.pack("!HHHBBHH", 0x0002, 0, 6, 2, 0x03, 0, 8)
    resp = modbus._modbus_handle_request(req)
    assert resp is not None
    tid, pid, length, unit = struct.unpack("!HHHB", resp[:7])
    assert tid == 0x0002
    assert unit == 2
    assert resp[7] == 0x03
    byte_count = resp[8]
    assert byte_count == 16  # 8 个寄存器 * 2 字节
    assert len(resp) == 9 + byte_count


def test_modbus_handle_bad_address():
    """超出范围的寄存器地址应返回 0x02 非法数据地址异常。"""
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["modbus_unit_id"] = 2
    ns.cfg["modbus_base_addr"] = 0
    modbus._modbus_tls = type("TLS", (), {"addr": ("127.0.0.1", 12345)})()
    req = struct.pack("!HHHBBHH", 0x0003, 0, 6, 2, 0x03, 100, 8)
    resp = modbus._modbus_handle_request(req)
    assert resp is not None
    assert resp[7] == 0x83
    assert resp[8] == 0x02
