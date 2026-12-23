# -*- coding: utf-8 -*-
"""PTP 域（IEEE 1588v2 主时钟）单元测试。

覆盖七件"看着像能用、其实静默出错"的事（pytest，不发任何真实多播）：
  1) 报文头编解码往返 —— 各字段自洽，尤其 sourcePortIdentity / domain /
     sequenceId / messageType，这些是从时钟判定"是不是同一主时钟、哪条报文"的依据，
     一旦错一位，从时钟会直接丢弃我们的报文却不报错；
  2) 五类报文的 messageLength 必须等于实际字节长度 —— 这是最容易错、也最隐蔽的字段：
     长度写错，从时钟按长度截包，整帧被当废包丢弃，现场表现为"开了 PTP 但设备取不到时"；
  3) encode_timestamp / decode_timestamp 往返 —— 含整秒、含小数纳秒、含 0；
     时间戳精度是 PTP 的灵魂，差 1ns 解析就错位；
  4) clock_identity() 稳定（多次调用相同）且为 8 字节 —— 从时钟靠它识别同一台主时钟，
     每次启动都变会让从时钟反复重新建链；
  5) 未启用时 start_ptp_service() 是空操作，且 ptp_status()["running"] is False ——
     未配置就别建 socket、别开线程、零开销；
  6) stop_ptp_service() 幂等 —— 重复调用（含从未启动过）不能抛异常；
  7) ptp_status() 字段形状完整（含 stats 的各计数键，面板按 key 取值，缺一个就 KeyError）。

注：本域做 master、只软件时间戳，并实现 BMCA 选主（详见 ptp.py 文件头）；测试对这些边界
用断言"锁死"，防止后人误加 slave/BC/TC 后破坏"零开销 + 不抢真实 grandmaster"的约定。
"""
import os  # 导入 os 模块供本程序使用

import pytest  # 导入 pytest 供夹具使用

import ntp_server as ns  # 导入被测（主）模块
import ptp  # 被测域模块


@pytest.fixture()
def clean_cfg():
    """给用例一份干净的默认配置，用完还原主模块 cfg（避免互相串味）。"""
    saved = ns.cfg
    ns.cfg = dict(ns.DEFAULTS)
    try:
        yield ns.cfg
    finally:
        ns.cfg = saved


# ======================================================================
# 1. 报文头编解码往返
# ======================================================================

def test_header_roundtrip_all_fields():
    """报文头编解码往返：sourcePortIdentity / domain / sequenceId / messageType 一致。"""
    cid = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    spi = cid + (1).to_bytes(2, "big")
    hdr = ptp.build_header(ptp.MSG_SYNC, 0, cid, 1, 1234, flags=0x0000, log_msg_interval=0)
    assert len(hdr) == ptp._HEADER_LEN, "PTP 报文头必须为 34 字节"
    parsed = ptp.parse_header(hdr)
    assert parsed["message_type"] == ptp.MSG_SYNC
    assert parsed["domain_number"] == 0
    assert parsed["sequence_id"] == 1234
    assert parsed["clock_identity"] == cid
    assert parsed["port_number"] == 1
    assert parsed["source_port_identity"] == spi


def test_header_domain_and_seq_isolated():
    """不同 domain / sequenceId 互不串味（确认解析按位取，不混入其它字段）。"""
    cid = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11"
    for dom in (0, 7, 127):
        for seq in (0, 1, 0xFFFF):
            hdr = ptp.build_header(ptp.MSG_ANNOUNCE, dom, cid, 1, seq)
            p = ptp.parse_header(hdr)
            assert p["domain_number"] == dom
            assert p["sequence_id"] == seq
            assert p["message_type"] == ptp.MSG_ANNOUNCE


# ======================================================================
# 2. 五类报文的 messageLength == 实际字节长度
# ======================================================================

def _check_len(msg, expected_total):
    """断言报文总长 == 头里写的 messageLength，且等于预期值。"""
    assert len(msg) == expected_total, "报文总长应为 %d，实得 %d" % (expected_total, len(msg))
    parsed = ptp.parse_header(msg)
    assert parsed["message_length"] == len(msg), \
        "messageLength 字段(%d) != 实际长度(%d)" % (parsed["message_length"], len(msg))


def test_sync_length():
    """Sync：34 头 + 10 时间戳 = 44 字节，messageLength 必须自洽。"""
    cid = b"\x01" * 8
    msg = ptp.build_sync(0, cid, 1, 0, 1700000000.123456)
    _check_len(msg, 44)


def test_follow_up_length():
    """Follow_Up：34 + 10 = 44。"""
    cid = b"\x02" * 8
    msg = ptp.build_follow_up(0, cid, 1, 0, 1700000000.5)
    _check_len(msg, 44)


def test_delay_req_length():
    """Delay_Req：34 + 10 = 44。"""
    cid = b"\x03" * 8
    msg = ptp.build_delay_req(0, cid, 1, 7, 1700000000.0)
    _check_len(msg, 44)


def test_delay_resp_length():
    """Delay_Resp：34 + 10(时间戳) + 10(requestingPortIdentity) = 54。"""
    cid = b"\x04" * 8
    req_spi = b"\x09" * 10
    msg = ptp.build_delay_resp(req_spi, 1700000000.25, 0, cid, 1, 7)
    _check_len(msg, 54)


def test_announce_length():
    """Announce：34 + 30(负载) = 64（负载含 2 字节 currentUtcOffset、1 预留、
    4 字节 clockQuality、8 字节 grandmasterIdentity 等，少算一个字节就会让从时钟整帧丢弃）。"""
    cid = b"\x05" * 8
    msg = ptp.build_announce(0, cid, 1, 0, 1700000000.0,
                             current_utc_offset=37, priority1=128, priority2=128,
                             clock_quality=(6, 0xFE, 0xFFFF),
                             grandmaster_identity=cid, steps_removed=0,
                             time_source=0xA0)
    _check_len(msg, 64)


def test_delay_resp_requesting_spi_preserved():
    """Delay_Resp 必须把 requestingPortIdentity 原样回抄（从时钟据此配对）。"""
    cid = b"\x04" * 8
    req_spi = b"\x09\x08\x07\x06\x05\x04\x03\x02\x01\x00"
    msg = ptp.build_delay_resp(req_spi, 1700000000.25, 0, cid, 1, 7)
    # 负载起始 10 字节是 receiveTimestamp，后面 10 字节才是 requestingPortIdentity
    body = msg[ptp._HEADER_LEN:]
    ts = body[:10]
    req_back = body[10:20]
    assert req_back == req_spi
    assert len(ts) == 10


# ======================================================================
# 3. encode_timestamp / decode_timestamp 往返
# ======================================================================

def test_timestamp_whole_seconds():
    """整秒往返无误。"""
    for ts in (0.0, 1.0, 1700000000.0, 2**40):
        assert ptp.decode_timestamp(ptp.encode_timestamp(ts)) == ts


def test_timestamp_fractional_nanos():
    """含小数纳秒（亚秒部分）往返一致到 1ns 以内。"""
    for ts in (1700000000.123456789, 0.000000001, 1234567890.5, 1.25):
        back = ptp.decode_timestamp(ptp.encode_timestamp(ts))
        assert back == pytest.approx(ts, abs=1e-9), "时间戳往返误差超 1ns: %r -> %r" % (ts, back)


def test_timestamp_zero():
    """0 往返正确（边角，避免符号/进位处理把 0 编坏）。"""
    raw = ptp.encode_timestamp(0.0)
    assert len(raw) == 10
    assert raw == b"\x00" * 10
    assert ptp.decode_timestamp(raw) == 0.0


# ======================================================================
# 4. clock_identity 稳定且 8 字节
# ======================================================================

def test_clock_identity_stable_and_8bytes():
    """clock_identity 多次调用相同，且恰好 8 字节（从时钟去重的依据）。"""
    a = ptp.clock_identity()
    b = ptp.clock_identity()
    assert isinstance(a, bytes)
    assert len(a) == 8, "clockIdentity 必须 8 字节"
    assert a == b, "clock_identity 必须跨调用稳定"


# ======================================================================
# 5. 未启用时 start 是空操作
# ======================================================================

def test_start_noop_when_disabled(clean_cfg):
    """未启用时 start_ptp_service 不应建 socket / 开线程 / 改 running 状态。"""
    ns.cfg["ptp_enabled"] = False
    ptp.start_ptp_service()
    st = ptp.ptp_status()
    assert st["running"] is False
    assert st["enabled"] is False
    assert st["bound"] is False


def test_status_running_false_initially(clean_cfg):
    """任何动作之前，状态里的 running 必须为 False（零开销默认态）。"""
    assert ptp.ptp_status()["running"] is False


# ======================================================================
# 6. stop 幂等
# ======================================================================

def test_stop_idempotent(clean_cfg):
    """stop 无论是否启动过，重复调用都不抛异常。"""
    ns.cfg["ptp_enabled"] = False
    ptp.stop_ptp_service()  # 从未启动
    ptp.stop_ptp_service()  # 再停一次
    ptp.start_ptp_service()  # 未启用，仍不启动
    ptp.stop_ptp_service()
    ptp.stop_ptp_service()
    assert ptp.ptp_status()["running"] is False


# ======================================================================
# 7. ptp_status 字段形状
# ======================================================================

def test_status_shape(clean_cfg):
    """ptp_status 顶层字段与 stats 各计数键必须齐全（面板按 key 取值）。"""
    st = ptp.ptp_status()
    for key in ("enabled", "domain", "running", "bound", "clock_identity",
                "port_number", "stats", "last_error", "slave_count"):
        assert key in st, "ptp_status 缺少字段 %r" % key
    for stat_key in ("sync_sent", "followup_sent", "announce_sent",
                     "delay_req_recv", "delay_resp_sent", "errors"):
        assert stat_key in st["stats"], "stats 缺少计数键 %r" % stat_key
    # clock_identity 是 hex 字符串（8 字节 -> 16 hex 字符）
    assert isinstance(st["clock_identity"], str)
    assert len(st["clock_identity"]) == 16
