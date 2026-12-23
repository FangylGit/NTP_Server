# -*- coding: utf-8 -*-
"""NTP 对称密钥认证与时钟防篡改监控单元测试。"""
import struct  # 导入 struct 模块供本程序使用
import time  # 导入 time 模块供本程序使用

import ntp_server as ns  # 导入被测模块
import ntp_udp  # NTP 授时域（P3 拆分后：协议/ACL/worker 域状态与函数的真正所有者）
import tamper  # 时钟防篡改域（P3 拆分后：双锚点状态与检测函数的真正所有者）


def _reset():
    """重置测试相关全局状态。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    ns.cfg["alarm_file"] = ""  # 不写告警文件
    ns.cfg["alarm_webhook"] = ""  # 不调 webhook
    ntp_udp._auth_fail_count = 0  # 认证失败计数清零
    tamper._tamper_anchor_wall = 0.0  # 清空防篡改锚点
    tamper._tamper_anchor_mono = 0.0  # 清空防篡改锚点


def _build_authed_request(key_id: int, secret: bytes, tamper: bool = False) -> bytes:
    """构造带 RFC 5905 MAC 的 NTP 客户端请求（48 字节头 + 4B KeyID + 16B MD5）。

    :param tamper: True 时故意使用错误摘要（模拟密钥错误或报文篡改）
    """
    pkt = bytearray(48)  # 48 字节报文头
    pkt[0] = (0 << 6) | (4 << 3) | 3  # LI=0, VN=4, Mode=3
    ntp_ts = time.time() + ns.NTP_EPOCH  # 当前 NTP 时戳
    struct.pack_into("!II", pkt, 40, int(ntp_ts), 0)  # 填发送时戳
    pkt += struct.pack("!I", key_id)  # 追加 Key ID
    if tamper:  # 条件判断：条件成立时执行
        pkt += b"\x00" * 16  # 错误摘要
    else:  # 以上条件均不成立时执行
        pkt += ntp_udp.compute_ntp_mac(secret, bytes(pkt[:48]))  # 正确摘要
    return bytes(pkt)


# ---------- 密钥解析 ----------

def test_parse_auth_keys_basic():
    """标准格式应正确解析为字典。"""
    keys = ntp_udp.parse_auth_keys("1:secret1, 2:secret2")
    assert keys == {1: b"secret1", 2: b"secret2"}


def test_parse_auth_keys_tolerates_garbage():
    """格式错误的条目应被跳过。"""
    keys = ntp_udp.parse_auth_keys("abc, 1:good, x:bad, 2:")
    assert keys == {1: b"good"}


def test_parse_auth_keys_empty():
    """空配置返回空字典。"""
    assert ntp_udp.parse_auth_keys("") == {}
    assert ntp_udp.parse_auth_keys(None) == {}


# ---------- MAC 验证 ----------

def test_verify_valid_mac():
    """正确密钥签名的请求应验证通过。"""
    _reset()
    ns.cfg["ntp_auth_keys"] = "1:TopSecret123"
    req = _build_authed_request(1, b"TopSecret123")
    result = ntp_udp.verify_request_auth(req)
    assert result is not None
    assert result[0] == 1
    assert result[1] == b"TopSecret123"


def test_verify_wrong_digest_rejected():
    """摘要错误的请求应被拒绝。"""
    _reset()
    ns.cfg["ntp_auth_keys"] = "1:TopSecret123"
    req = _build_authed_request(1, b"TopSecret123", tamper=True)
    assert ntp_udp.verify_request_auth(req) is None


def test_verify_unknown_key_id_rejected():
    """未知 Key ID 应被拒绝。"""
    _reset()
    ns.cfg["ntp_auth_keys"] = "1:TopSecret123"
    req = _build_authed_request(99, b"TopSecret123")
    assert ntp_udp.verify_request_auth(req) is None


def test_verify_plain_request_returns_none():
    """未携带 MAC 的 48 字节请求返回 None（非失败，用于 optional 模式判断）。"""
    _reset()
    ns.cfg["ntp_auth_keys"] = "1:TopSecret123"
    assert ntp_udp.verify_request_auth(bytes(48)) is None


# ---------- 响应签名往返 ----------

def test_signed_response_roundtrip():
    """签名响应应为 68 字节且摘要可被客户端验证。"""
    _reset()
    ns.cfg["ntp_auth_keys"] = "1:SharedKey999"
    req = _build_authed_request(1, b"SharedKey999")
    sign_key = ntp_udp.verify_request_auth(req)
    resp = ntp_udp.build_response(req, time.time(), sign_key=sign_key)
    assert len(resp) == 68  # 48 头 + 4 KeyID + 16 MD5
    key_id = struct.unpack("!I", resp[48:52])[0]
    assert key_id == 1
    # 客户端侧验证：MD5(key || resp[:48]) == resp[52:68]
    assert ntp_udp.compute_ntp_mac(b"SharedKey999", resp[:48]) == resp[52:68]


def test_unsigned_response_stays_48_bytes():
    """不签名时响应保持 48 字节（向后兼容）。"""
    _reset()
    resp = ntp_udp.build_response(bytes(48), time.time())
    assert len(resp) == 48


# ---------- 时钟防篡改 ----------

def test_tamper_no_alarm_when_stable():
    """时钟稳定时不应报篡改。"""
    _reset()
    tamper.reset_tamper_anchor()
    assert tamper.check_clock_tamper() is False


def test_tamper_detects_external_change():
    """锚点 wall 被人为偏移（模拟外部改钟）应报篡改并重锚。"""
    _reset()
    tamper.reset_tamper_anchor()
    # 模拟外部把系统时间调快 10 秒：直接篡改锚点使期望 wall 与实际差 10s
    tamper._tamper_anchor_wall -= 10.0
    assert tamper.check_clock_tamper() is True
    # 重锚后再次检查应恢复平静
    assert tamper.check_clock_tamper() is False


def test_tamper_below_threshold_quiet():
    """低于阈值的正常漂移（如 slew 微调）不误报。"""
    _reset()
    ns.cfg["tamper_threshold_s"] = 2.0
    tamper.reset_tamper_anchor()
    tamper._tamper_anchor_wall -= 0.5  # 0.5 秒偏移（微调量级）
    assert tamper.check_clock_tamper() is False


def test_tamper_disabled_no_check():
    """禁用防篡改监控时不检查。"""
    _reset()
    ns.cfg["tamper_check_enabled"] = False
    tamper.reset_tamper_anchor()
    tamper._tamper_anchor_wall -= 100.0
    assert tamper.check_clock_tamper() is False
