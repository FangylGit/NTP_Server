# -*- coding: utf-8 -*-
"""Modbus 告警状态字与客户端同步审计单元测试。"""
import os  # 导入 os 模块供本程序使用
import struct  # 导入 struct 模块供本程序使用
import tempfile  # 导入 tempfile 模块供本程序使用
import time  # 导入 time 模块供本程序使用

import ntp_server as ns  # 导入被测模块
import licensing  # 域模块：符号已从主模块搬到这里
import holdover  # 域模块：符号已从主模块搬到这里
import upstream  # 域模块：符号已从主模块搬到这里
import modbus  # Modbus 域（P3 拆分后：域状态/函数的真正所有者）
import storage  # 存储与审计域（P3 拆分后这些符号的真正所有者）


def _reset():
    """重置测试相关全局状态。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    ns._synced = False  # 未同步
    ns._sync_fail_count = 0  # 无失败
    ns._time_offset = 0.0  # 偏移归零
    holdover._holdover = False  # 非 holdover
    holdover._holdover_expired = False  # 未超时
    upstream._slew_active = False  # 微调未激活
    licensing._activated = True  # 已激活
    licensing._in_grace = False  # 非试用期
    licensing._activation_info = {"expire_date": "PERMANENT"}  # 永久授权
    storage._audit_last = {}  # 清空审计节流记录


# ---------- Modbus 告警状态字 ----------

def test_status_word_not_synced():
    """未同步时应置 NOT_SYNCED 位与综合告警位。"""
    _reset()
    word = modbus._modbus_status_word()
    assert word & modbus.MODBUS_ALARM_NOT_SYNCED
    assert word & modbus.MODBUS_ALARM_MASTER


def test_status_word_synced_clean():
    """已同步且无异常时状态字应为 0。"""
    _reset()
    ns._synced = True
    assert modbus._modbus_status_word() == 0


def test_status_word_sync_fail():
    """连续失败超阈值应置 SYNC_FAIL 位。"""
    _reset()
    ns._synced = True
    ns.cfg["alarm_sync_fail_threshold"] = 3
    ns._sync_fail_count = 5
    word = modbus._modbus_status_word()
    assert word & modbus.MODBUS_ALARM_SYNC_FAIL
    assert word & modbus.MODBUS_ALARM_MASTER


def test_status_word_offset_over():
    """偏差超阈值应置 OFFSET 位。"""
    _reset()
    ns._synced = True
    ns.cfg["alarm_offset_threshold_ms"] = 100
    ns._time_offset = 0.25  # 250ms 超阈值
    word = modbus._modbus_status_word()
    assert word & modbus.MODBUS_ALARM_OFFSET


def test_status_word_holdover_bits():
    """holdover 与超时应分别置位。"""
    _reset()
    ns._synced = True
    holdover._holdover = True
    holdover._holdover_expired = True
    word = modbus._modbus_status_word()
    assert word & modbus.MODBUS_ALARM_HOLDOVER
    assert word & modbus.MODBUS_ALARM_HOLDOVER_EXPIRED


def test_status_word_license_abnormal():
    """未激活应置 LICENSE 位；剩余 ≤7 天也应置位。"""
    _reset()
    ns._synced = True
    licensing._activated = False
    assert modbus._modbus_status_word() & modbus.MODBUS_ALARM_LICENSE


def test_status_word_slew_info_bit_no_master():
    """slew 是信息位，单独置位时不应触发综合告警。"""
    _reset()
    ns._synced = True
    upstream._slew_active = True
    word = modbus._modbus_status_word()
    assert word & modbus.MODBUS_ALARM_SLEW
    assert not (word & modbus.MODBUS_ALARM_MASTER)


def test_status_registers_layout():
    """状态寄存器应为 4 个，偏移按补码存储。"""
    _reset()
    ns._synced = True
    ns._time_offset = -0.316  # -316ms
    regs = modbus._modbus_status_registers()
    assert len(regs) == 4
    assert regs[1] == (-316) & 0xFFFF  # 负偏移补码
    assert regs[2] == 0  # 无失败
    assert regs[3] == 0  # 状态码正常


def test_modbus_reg_count_extended():
    """寄存器总数应扩展为 12（8 时间 + 4 状态）。"""
    assert modbus.MODBUS_REG_COUNT == 12


# ---------- 客户端同步审计 ----------

def _build_ntp_request(client_tx_unix: float) -> bytes:
    """构造 48 字节 NTP 客户端请求，Transmit Timestamp 填指定 Unix 时间。"""
    pkt = bytearray(48)  # 48 字节请求
    pkt[0] = (0 << 6) | (4 << 3) | 3  # LI=0, VN=4, Mode=3
    ntp_ts = client_tx_unix + ns.NTP_EPOCH  # 转 NTP 时戳
    struct.pack_into("!II", pkt, 40, int(ntp_ts), int((ntp_ts % 1) * 2 ** 32))  # 填时戳
    return bytes(pkt)


def test_sync_audit_records_apparent_offset():
    """审计应记录客户端表观偏差。"""
    _reset()
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "t.db")
        storage.init_db()
        recv_ts = time.time()
        req = _build_ntp_request(recv_ts - 0.5)  # 客户端慢 500ms
        storage.record_sync_audit("192.168.1.50", recv_ts, req)
        rows = storage.api_sync_audit("10")
        assert len(rows) == 1
        assert rows[0]["client_ip"] == "192.168.1.50"
        assert abs(rows[0]["apparent_offset_ms"] - 500.0) < 50  # 约 500ms
        storage._db.close()
        storage._db = None


def test_sync_audit_throttled_per_client():
    """60 秒内同客户端只记一条。"""
    _reset()
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "t.db")
        storage.init_db()
        recv_ts = time.time()
        req = _build_ntp_request(recv_ts)
        storage.record_sync_audit("192.168.1.51", recv_ts, req)
        storage.record_sync_audit("192.168.1.51", recv_ts + 1, req)  # 1 秒后重复
        storage.record_sync_audit("192.168.1.52", recv_ts + 1, req)  # 另一客户端
        rows = storage.api_sync_audit("10")
        assert len(rows) == 2  # 节流生效：两个客户端各一条
        storage._db.close()
        storage._db = None


def test_sync_audit_invalid_tx_marked_null():
    """客户端时戳无效时偏差记为 NULL。"""
    _reset()
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "t.db")
        storage.init_db()
        recv_ts = time.time()
        req = bytes(48)  # 全 0 报文（时戳无效）
        storage.record_sync_audit("192.168.1.53", recv_ts, req)
        rows = storage.api_sync_audit("10")
        assert len(rows) == 1
        assert rows[0]["apparent_offset_ms"] is None
        assert rows[0]["client_tx"] is None
        storage._db.close()
        storage._db = None


def test_sync_audit_garbage_offset_discarded():
    """偏差超 24 小时的垃圾数据不记录偏差值。"""
    _reset()
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "t.db")
        storage.init_db()
        recv_ts = time.time()
        req = _build_ntp_request(recv_ts - 90000)  # 客户端时戳差 25 小时
        storage.record_sync_audit("192.168.1.54", recv_ts, req)
        rows = storage.api_sync_audit("10")
        assert rows[0]["apparent_offset_ms"] is None
        storage._db.close()
        storage._db = None
