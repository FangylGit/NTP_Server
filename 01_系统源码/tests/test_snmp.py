# -*- coding: utf-8 -*-
"""SNMP 只读代理域单元测试。

覆盖五件"看着像能用、其实静默出错"的事：
  1) BER 编解码子集的自洽 —— 编出来的能被自己解回来（含大数长度域、负数 INTEGER、
     多字节 OID 段）；
  2) GET / GETNEXT / GETBULK 的语义 —— 尤其 GETBULK 的重复段，它是网管做表遍历的
     主力，写错了在 Zabbix/PRTG 里"发现不了设备"却不报错；
  3) 团体字校验 —— 不符必须静默丢弃，绝不回包（回包等于向扫描者确认"这里开了 SNMP"）；
  4) SNMPv3 noAuthNoPriv 的 discovery —— engineID 为空时必须回 Report 交出本机
     engineID，否则管理端无法继续；
  5) Trap —— 未启用 / 未配目标时必须零开销返回 False，且不影响调用方（告警主链路）。

注：本域刻意**不实现** SET（写操作）与 v3 的 authPriv/authNoPriv，测试里对这两点
用断言"锁死"，防止后人误加。
"""
import os  # 导入 os 模块供本程序使用

import pytest  # 导入 pytest 供夹具使用

import ntp_server as ns  # 导入被测（主）模块
import snmp  # 被测域模块


@pytest.fixture()
def clean_cfg():
    """给用例一份干净的默认配置，用完还原主模块 cfg（避免互相串味）。

    注：产品出厂默认值 snmp_community 已不再硬编码 "public"（见 H3，改为首次运行随机生成）；
    测试统一显式配置 "public" 作为已知团体字，与请求侧的默认 community 保持一致。
    """
    saved = ns.cfg
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["snmp_community"] = "public"  # 测试统一用 public 作为已知团体字
    try:
        yield ns.cfg
    finally:
        ns.cfg = saved


# ======================================================================
# 1. BER 编解码自洽
# ======================================================================

def test_ber_int_roundtrip_small():
    """小正整数编解码自洽。"""
    for v in (0, 1, 5, 127, 128, 255, 256, 65535):
        raw = snmp._enc_int(v)
        tag, val, _ = snmp._dec_tlv(raw, 0)
        assert tag == snmp._T_INTEGER
        assert snmp._dec_int(val) == v, f"INTEGER {v} 往返不一致"


def test_ber_int_negative_roundtrip():
    """负 INTEGER 编解码自洽（两补码最小长度）。"""
    for v in (-1, -2, -128, -129, -32768):
        raw = snmp._enc_int(v)
        _, val, _ = snmp._dec_tlv(raw, 0)
        assert snmp._dec_int(val) == v, f"负数 INTEGER {v} 往返不一致"


def test_ber_int_positive_high_bit_padding():
    """最高位为 1 的正数必须补 0x00，否则会被解成负数（经典 BER 坑）。"""
    raw = snmp._enc_int(128)
    _, val, _ = snmp._dec_tlv(raw, 0)
    assert val == b"\x00\x80", f"128 的编码应为 00 80，实得 {val!r}"
    assert snmp._dec_int(val) == 128


def test_ber_len_long_form():
    """长度 >= 128 走长形式，且能被解回。"""
    payload = b"A" * 300
    raw = snmp._tlv(snmp._T_OCTET, payload)
    tag, val, nxt = snmp._dec_tlv(raw, 0)
    assert tag == snmp._T_OCTET
    assert val == payload
    assert nxt == len(raw)


def test_ber_oid_roundtrip():
    """OID 编解码自洽（覆盖多字节段 >127）。"""
    oids = [
        "1.3.6.1.2.1.1.1.0",
        "1.3.6.1.4.1.99999.1.14.0",
        "1.3.6.1.4.1.99999.1.1000.0",   # 含多字节段
        "2.5.4.3",
    ]
    for o in oids:
        raw = snmp._enc_oid(o)
        tag, val, _ = snmp._dec_tlv(raw, 0)
        assert tag == snmp._T_OID
        assert snmp._dec_oid(val) == o, f"OID {o} 往返不一致（实得 {snmp._dec_oid(val)}）"


def test_ber_oid_first_byte_dispatch():
    """OID 首字节的三分支（<40 / <80 / >=80）都要能正确还原前两段。"""
    assert snmp._dec_oid(bytes([0 * 40 + 5])) == "0.5"          # 0.x
    assert snmp._dec_oid(bytes([1 * 40 + 3])) == "1.3"          # 1.x
    assert snmp._dec_oid(bytes([2 * 40 + 0])) == "2.0"          # 2.x


def test_ber_dec_tlv_rejects_truncated():
    """截断的报文必须抛错，而不是把残值当合法值返回。"""
    with pytest.raises(ValueError):
        snmp._dec_tlv(b"\x30", 0)                 # 缺长度域
    with pytest.raises(ValueError):
        snmp._dec_tlv(b"\x30\x05\x01", 0)         # 值域越界


def test_ber_enc_octets_str_and_bytes():
    """OCTET STRING 对 str 用 UTF-8、对 bytes 原样（中文设备名不能乱码）。"""
    raw = snmp._enc_octets("授时服务器")
    _, val, _ = snmp._dec_tlv(raw, 0)
    assert val.decode("utf-8") == "授时服务器"
    raw2 = snmp._enc_octets(b"\x01\x02")
    _, val2, _ = snmp._dec_tlv(raw2, 0)
    assert val2 == b"\x01\x02"


def test_ber_app_types_encoded_unsigned():
    """Counter32 / Gauge32 / TimeTicks 一律按无符号 4 字节编码。"""
    for enc, tag in ((snmp._enc_counter32, snmp._T_COUNTER32),
                     (snmp._enc_gauge32, snmp._T_GAUGE32),
                     (snmp._enc_timeticks, snmp._T_TIMETICKS)):
        raw = enc(123456)
        t, val, _ = snmp._dec_tlv(raw, 0)
        assert t == tag
        assert snmp._dec_uint(val) == 123456


# ======================================================================
# 2. MIB 与取值
# ======================================================================

def test_mib_sorted_oids_is_sorted():
    """_SORTED_OIDS 必须真的有序 —— GETNEXT/GETBULK 的"下一个"全靠它。"""
    keys = [tuple(int(x) for x in o.split(".")) for o in snmp._SORTED_OIDS]
    assert keys == sorted(keys), "_SORTED_OIDS 未按数值排序"


def test_next_oid_walks_whole_mib():
    """从比首个 OID 小的哨兵出发，逐个 NEXT 必须能走完全部 OID 且不重复。"""
    seen = []
    cur = "1.3.6.1.2.1.1.0"  # 比 sysDescr 小一点
    while True:
        nxt = snmp._next_oid(cur)
        if nxt is None:
            break
        seen.append(nxt)
        cur = nxt
    assert seen == snmp._SORTED_OIDS, "GETNEXT 遍历顺序与排序表不一致"
    assert len(set(seen)) == len(seen), "GETNEXT 出现重复 OID（会死循环）"


def test_resolve_value_unknown_oid_is_none():
    """未知 OID 取值为 None（由调用方决定按 noSuchName 语义处理）。"""
    assert snmp._resolve_value("1.3.6.1.4.1.99999.9.9.9") is None


def test_resolve_value_swallows_getter_exception(monkeypatch):
    """单个取值函数抛异常必须降级为"无值"，绝不打挂整轮 GETBULK。

    网管一次 GETBULK 取几十个 OID；任何一个抛异常都会让整轮采集失败 ——
    这在现场表现为"设备时有时无"，极难排查。
    """
    def boom():
        raise RuntimeError("模拟某个指标取不到")
    oid = snmp._GROUP + ".1.0"
    saved = snmp._MIB[oid]
    try:
        snmp._MIB[oid] = (snmp._enc_gauge32, boom)
        assert snmp._resolve_value(oid) is None, "取值异常没有被降级为 None"
    finally:
        snmp._MIB[oid] = saved


def test_sys_descr_contains_version():
    """sysDescr 要带上版本号（网管列表里那一行必须能区分版本）。"""
    raw = snmp._resolve_value(snmp._SYSDESCR_OID)
    _, val, _ = snmp._dec_tlv(raw, 0)
    assert str(ns.VERSION) in val.decode("utf-8"), \
        f"sysDescr 未包含版本 {ns.VERSION}"


def test_sys_uptime_is_non_negative_ticks():
    """sysUpTime 为 TimeTicks 且不为负（monotonic 差值理论上非负）。"""
    raw = snmp._resolve_value(snmp._SYSUPTIME_OID)
    tag, val, _ = snmp._dec_tlv(raw, 0)
    assert tag == snmp._T_TIMETICKS
    assert snmp._dec_uint(val) >= 0


# ======================================================================
# 3. PDU 语义：GET / GETNEXT / GETBULK
# ======================================================================

def _build_get(oids, request_id=1, community="public", version=1, pdu_tag=snmp._PDU_GET):
    """拼一个真实请求报文，走 _handle_request 全程（而不是只测内部函数）。"""
    vbs = b"".join(snmp._varbind(o, snmp._tlv(snmp._T_NULL, b"")) for o in oids)
    pdu = snmp._encode_pdu(pdu_tag, request_id, snmp._tlv(snmp._T_SEQ, vbs))
    return snmp._encode_v2_message(community, pdu, version)


def _parse_response(data):
    """把响应解成 (version, community, pdu_tag, request_id, error_status,
    error_index, [(oid, value_bytes), ...])。"""
    _, outer, _ = snmp._dec_tlv(data, 0)
    _, ver, p = snmp._dec_tlv(outer, 0)
    _, comm, p = snmp._dec_tlv(outer, p)
    pdu_tag, pdu, _ = snmp._dec_tlv(outer, p)
    _, rid, q = snmp._dec_tlv(pdu, 0)
    _, es, q = snmp._dec_tlv(pdu, q)
    _, ei, q = snmp._dec_tlv(pdu, q)
    vbs = snmp._parse_varbinds(pdu, 0)
    return (snmp._dec_int(ver), comm.decode("utf-8"), pdu_tag,
            snmp._dec_int(rid), snmp._dec_int(es), snmp._dec_int(ei), vbs)


def test_get_returns_value_for_known_oid(clean_cfg):
    """GET 一个已知 OID：回 Response，且 varbind 的 OID 与请求一致。"""
    oid = snmp._SYSDESCR_OID
    resp = snmp._handle_request(_build_get([oid]), ("127.0.0.1", 12345))
    ver, comm, tag, rid, es, ei, vbs = _parse_response(resp)
    assert tag == snmp._PDU_RESPONSE
    assert ver == 1 and comm == "public"
    assert rid == 1 and es == 0
    assert vbs[0][0] == oid
    # 取值非空
    _, val, _ = snmp._dec_tlv(vbs[0][1], 0)
    assert val, "sysDescr 取值为空"


def test_get_unknown_oid_uses_nosuchobject(clean_cfg):
    """GET 未知 OID：按 v2c noSuchObject 宽松返回（而不是整包 error-status）。

    宽松返回的价值：网管批量 GET 里夹了一个写错的 OID 时，其余指标仍能拿到。
    """
    oid = "1.3.6.1.4.1.99999.9.9.9"
    resp = snmp._handle_request(_build_get([oid]), ("127.0.0.1", 12345))
    _, _, tag, _, es, _, vbs = _parse_response(resp)
    assert tag == snmp._PDU_RESPONSE
    assert vbs[0][0] == oid
    t, val, _ = snmp._dec_tlv(vbs[0][1], 0)
    assert t == 0x80 and val == b"", "未知 OID 应回 noSuchObject（0x80 空值）"


def test_getnext_returns_strictly_greater_oid(clean_cfg):
    """GETNEXT：返回严格大于请求 OID 的下一个 MIB 节点。"""
    first = snmp._SORTED_OIDS[0]
    resp = snmp._handle_request(_build_get([first], pdu_tag=snmp._PDU_GETNEXT),
                                ("127.0.0.1", 12345))
    _, _, tag, _, _, _, vbs = _parse_response(resp)
    assert tag == snmp._PDU_RESPONSE
    assert vbs[0][0] == snmp._SORTED_OIDS[1], \
        f"GETNEXT 未返回下一个 OID：{vbs[0][0]}"


def test_getnext_past_end_returns_endofmibview(clean_cfg):
    """GETNEXT 越过最后一个 OID：回 endOfMibView，而不是回绕到第一个。"""
    last = snmp._SORTED_OIDS[-1]
    # 构造一个比末位更大的 OID
    bigger = last + ".1"
    resp = snmp._handle_request(_build_get([bigger], pdu_tag=snmp._PDU_GETNEXT),
                                ("127.0.0.1", 12345))
    _, _, _, _, _, _, vbs = _parse_response(resp)
    t, val, _ = snmp._dec_tlv(vbs[0][1], 0)
    assert t == snmp._ERR_END_OF_MIB, "越过末尾应回 endOfMibView"
    assert vbs[0][0] == bigger, "endOfMibView 的 varbind 应回显请求 OID"


def test_getbulk_repeats_tail_and_respects_non_repeaters(clean_cfg):
    """GETBULK：前 non_repeaters 个各取一次，其余按 max_repetitions 重复。

    这是网管做表遍历的主力。做法：请求 1 个 non-repeater + 1 个 repeater，
    max-repetitions=2，断言 varbind 总数为 1 + 2 = 3，且第一个是单次 NEXT。
    """
    base = snmp._SORTED_OIDS[0]
    vbs = (snmp._varbind(base, snmp._tlv(snmp._T_NULL, b"")) +
           snmp._varbind(snmp._SORTED_OIDS[1], snmp._tlv(snmp._T_NULL, b"")))
    # GETBULK 的 PDU 值域：request-id + non-repeaters + max-repetitions + varbindlist
    pdu = snmp._tlv(snmp._PDU_GETBULK,
                    snmp._enc_int(7) + snmp._enc_int(1) + snmp._enc_int(2) +
                    snmp._tlv(snmp._T_SEQ, vbs))
    data = snmp._encode_v2_message("public", pdu, version=1)
    resp = snmp._handle_request(data, ("127.0.0.1", 12345))
    _, _, tag, rid, _, _, out = _parse_response(resp)
    assert tag == snmp._PDU_RESPONSE and rid == 7
    assert len(out) == 3, f"GETBULK 应回 1+2=3 个 varbind，实得 {len(out)}"
    # 第一个（non-repeater）应是单次 NEXT
    assert out[0][0] == snmp._SORTED_OIDS[1]
    # 后续重复段：OID 严格递增
    seq = [tuple(int(x) for x in o.split(".")) for o, _ in out]
    assert seq == sorted(seq), "GETBULK 输出的 OID 未严格递增"


def test_getbulk_caps_max_repetitions(clean_cfg):
    """GETBULK 的 max-repetitions 必须封顶（防被构造报文打爆）。"""
    base = snmp._SORTED_OIDS[0]
    vbs = snmp._varbind(base, snmp._tlv(snmp._T_NULL, b""))
    pdu = snmp._tlv(snmp._PDU_GETBULK,
                    snmp._enc_int(1) + snmp._enc_int(0) + snmp._enc_int(100000) +
                    snmp._tlv(snmp._T_SEQ, vbs))
    data = snmp._encode_v2_message("public", pdu, version=1)
    resp = snmp._handle_request(data, ("127.0.0.1", 12345))
    _, _, _, _, _, _, out = _parse_response(resp)
    # 上限 64，且不会超过 MIB 总条目数
    assert len(out) <= 64, f"max-repetitions 未封顶：{len(out)}"
    assert len(out) <= len(snmp._MIB)


def test_set_is_rejected_readonly(clean_cfg):
    """SET（写操作）必须被拒 —— 本代理刻意只读，配置变更只能走面板（有审计）。"""
    vbs = snmp._varbind(snmp._SYSDESCR_OID, snmp._enc_octets("x"))
    pdu = snmp._encode_pdu(snmp._PDU_SET, 3, snmp._tlv(snmp._T_SEQ, vbs))
    data = snmp._encode_v2_message("public", pdu, version=1)
    resp = snmp._handle_request(data, ("127.0.0.1", 12345))
    _, _, tag, rid, es, ei, out = _parse_response(resp)
    assert tag == snmp._PDU_RESPONSE
    assert es == snmp._ERR_NO_ACCESS, "SET 应回 noAccess 错误码"
    assert ei == 1
    t, _, _ = snmp._dec_tlv(out[0][1], 0)
    assert t == snmp._ERR_NO_ACCESS, "SET 的 varbind 值应为 noAccess"


# ======================================================================
# 4. 团体字校验与报文健壮性
# ======================================================================

def test_wrong_community_silently_dropped(clean_cfg):
    """团体字不符：静默丢弃（返回空），绝不回包。

    回包 = 向扫描者确认"这台开了 SNMP"，是安全上的实质差别。
    """
    clean_cfg["snmp_community"] = "s3cret"
    data = _build_get([snmp._SYSDESCR_OID], community="public")
    assert snmp._handle_request(data, ("127.0.0.1", 12345)) == b""


def test_oversized_packet_dropped(clean_cfg):
    """超过 _MAX_PDU 的报文直接丢弃（防构造包打爆解析）。"""
    data = b"\x30" + b"\x00" * (snmp._MAX_PDU + 1)
    assert snmp._handle_request(data, ("127.0.0.1", 12345)) == b""


def test_non_sequence_outer_dropped(clean_cfg):
    """外层不是 SEQUENCE：丢弃，不抛异常。"""
    assert snmp._handle_request(b"\x02\x01\x00", ("127.0.0.1", 12345)) == b""


def test_v1_request_works(clean_cfg):
    """SNMPv1（version=0）也应正常响应（老网管/老 PLC 仍在用 v1）。"""
    resp = snmp._handle_request(_build_get([snmp._SYSDESCR_OID], version=0),
                                ("127.0.0.1", 12345))
    ver, _, tag, _, _, _, _ = _parse_response(resp)
    assert ver == 0 and tag == snmp._PDU_RESPONSE


# ======================================================================
# 5. SNMPv3（仅 noAuthNoPriv）
# ======================================================================

def test_v3_discovery_returns_report_with_engine_id(clean_cfg):
    """engineID 为空 → 必须回 Report 并交出本机 engineID（否则管理端无法继续）。"""
    clean_cfg["snmp_v3_user"] = "monitor"
    snmp._snmp_engine_id = snmp._build_engine_id()
    # 构造 discovery 请求：msgID + 空 engineID + 空 user
    vbs = snmp._varbind(snmp._USM_UNKNOWN_ENGINE_IDS, snmp._tlv(snmp._T_NULL, b""))
    pdu = snmp._encode_pdu(snmp._PDU_GET, 42, snmp._tlv(snmp._T_SEQ, vbs))
    scoped = snmp._encode_v3_scoped_pdu(b"", "", pdu)
    data = snmp._encode_v3_message(42, 0x04, b"", "", scoped)
    resp = snmp._handle_request(data, ("127.0.0.1", 12345))
    assert resp, "discovery 未回包"
    m = snmp._parse_v3_message(resp)
    assert m["pdu_tag"] == snmp._PDU_REPORT, "discovery 应回 Report"
    assert m["engine_id"] == snmp._snmp_engine_id, \
        "Report 里的 engineID 与本机 engineID 不一致"


def test_v3_wrong_user_is_rejected(clean_cfg):
    """v3 用户名不符：回 Report（不泄露指标），且不返回正常 Response。"""
    clean_cfg["snmp_v3_user"] = "monitor"
    snmp._snmp_engine_id = snmp._build_engine_id()
    vbs = snmp._varbind(snmp._SYSDESCR_OID, snmp._tlv(snmp._T_NULL, b""))
    pdu = snmp._encode_pdu(snmp._PDU_GET, 43, snmp._tlv(snmp._T_SEQ, vbs))
    scoped = snmp._encode_v3_scoped_pdu(snmp._snmp_engine_id, "", pdu)
    data = snmp._encode_v3_message(43, 0x00, snmp._snmp_engine_id, "intruder", scoped)
    resp = snmp._handle_request(data, ("127.0.0.1", 12345))
    m = snmp._parse_v3_message(resp)
    assert m["pdu_tag"] == snmp._PDU_REPORT, "非法用户不得拿到正常响应"


def test_v3_valid_user_gets_response(clean_cfg):
    """v3 用户名正确且 engineID 已知：应返回正常的 scoped Response。"""
    clean_cfg["snmp_v3_user"] = "monitor"
    snmp._snmp_engine_id = snmp._build_engine_id()
    vbs = snmp._varbind(snmp._SYSDESCR_OID, snmp._tlv(snmp._T_NULL, b""))
    pdu = snmp._encode_pdu(snmp._PDU_GET, 44, snmp._tlv(snmp._T_SEQ, vbs))
    scoped = snmp._encode_v3_scoped_pdu(snmp._snmp_engine_id, "", pdu)
    data = snmp._encode_v3_message(44, 0x00, snmp._snmp_engine_id, "monitor", scoped)
    resp = snmp._handle_request(data, ("127.0.0.1", 12345))
    m = snmp._parse_v3_message(resp)
    assert m["pdu_tag"] == snmp._PDU_RESPONSE, "合法 v3 请求未拿到响应"
    assert m["user"] == "monitor"


def test_v3_engine_id_is_stable():
    """engineID 由机器码派生，多次调用必须一致（管理端靠它识别同一台设备）。"""
    a = snmp._build_engine_id()
    b = snmp._build_engine_id()
    assert a == b, "engineID 不稳定（每次重启都变会让网管重复发现设备）"
    assert len(a) >= 8, "engineID 过短"


def test_v3_message_has_empty_auth_priv(clean_cfg):
    """明确锁死：本代理只做 noAuthNoPriv —— USM 的认证/加密参数必须为空。

    若后人给 v3 加了认证参数却未实现对应校验，测试应先失败，而不是静默放行。
    """
    scoped = snmp._encode_v3_scoped_pdu(b"", "", b"")
    data = snmp._encode_v3_message(1, 0x00, b"", "u", scoped)
    _, outer, _ = snmp._dec_tlv(data, 0)
    _, _, p = snmp._dec_tlv(outer, 0)   # version
    _, _, p = snmp._dec_tlv(outer, p)   # header
    _, usm_raw, _ = snmp._dec_tlv(outer, p)
    _, usm, _ = snmp._dec_tlv(usm_raw, 0)
    _, _, up = snmp._dec_tlv(usm, 0)    # engineID
    _, _, up = snmp._dec_tlv(usm, up)   # boots
    _, _, up = snmp._dec_tlv(usm, up)   # engineTime
    _, _, up = snmp._dec_tlv(usm, up)   # user
    _, auth, up = snmp._dec_tlv(usm, up)
    _, priv, _ = snmp._dec_tlv(usm, up)
    assert auth == b"" and priv == b"", "noAuthNoPriv 下认证/加密参数必须为空"


# ======================================================================
# 6. Trap 上报
# ======================================================================

def test_trap_disabled_returns_false(clean_cfg):
    """未启用 Trap：必须零开销返回 False（告警主链路不应有副作用）。"""
    clean_cfg["snmp_trap_enabled"] = False
    clean_cfg["snmp_trap_target"] = "127.0.0.1:1162"
    assert snmp.send_trap("ERROR", "t", "m") is False


def test_trap_enabled_but_no_target_returns_false(clean_cfg):
    """启用 Trap 但未配接收地址：返回 False，不抛异常。"""
    clean_cfg["snmp_trap_enabled"] = True
    clean_cfg["snmp_trap_target"] = ""
    assert snmp.send_trap("ERROR", "t", "m") is False


def test_trap_target_parsing():
    """Trap 目标解析："主机" 缺省 162；"主机:端口" 取指定端口；空 → None。"""
    assert snmp._parse_trap_target("") is None
    assert snmp._parse_trap_target("   ") is None
    assert snmp._parse_trap_target("10.0.0.5") == ("10.0.0.5", 162)
    assert snmp._parse_trap_target("10.0.0.5:1162") == ("10.0.0.5", 1162)
    # 端口非法 → 退回默认端口，不抛异常
    assert snmp._parse_trap_target("10.0.0.5:abc") == ("10.0.0.5", 162)


def test_trap_target_parsing_ipv6():
    """IPv6 目标必须被正确识别（否则现场填了 v6 地址会静默失败）。"""
    assert snmp._parse_trap_target("fe80::1") == ("fe80::1", 162)
    assert snmp._parse_trap_target("[fe80::1]:1162") == ("fe80::1", 1162)
    assert snmp._parse_trap_target("[fe80::1]") == ("fe80::1", 162)
    # 裸 IPv6 不能被切成 "fe80:" + 端口 1
    assert snmp._parse_trap_target("2001:db8::5") == ("2001:db8::5", 162)


def test_trap_sends_wellformed_v2c(clean_cfg, monkeypatch):
    """启用且配了目标：必须发出结构正确的 v2c Trap，并返回 True。"""
    clean_cfg["snmp_trap_enabled"] = True
    clean_cfg["snmp_trap_target"] = "127.0.0.1:1162"
    clean_cfg["snmp_trap_community"] = "trapc"
    sent = {}

    class FakeSock:
        def sendto(self, data, addr):
            sent["data"] = data
            sent["addr"] = addr

        def close(self):
            pass

    monkeypatch.setattr(snmp.socket, "socket", lambda *a, **k: FakeSock())
    before = snmp._snmp_stats["traps"]
    assert snmp.send_trap("ERROR", "上游失联", "已连续 3 轮失败") is True
    assert sent["addr"] == ("127.0.0.1", 1162)
    assert snmp._snmp_stats["traps"] == before + 1, "Trap 计数未增加"

    # 解析发出去的报文：version=1(v2c)、community 正确、PDU 是 v2 Trap
    _, outer, _ = snmp._dec_tlv(sent["data"], 0)
    _, ver, p = snmp._dec_tlv(outer, 0)
    _, comm, p = snmp._dec_tlv(outer, p)
    pdu_tag, pdu, _ = snmp._dec_tlv(outer, p)
    assert snmp._dec_int(ver) == 1, "Trap 版本应为 v2c(1)"
    assert comm.decode("utf-8") == "trapc"
    assert pdu_tag == snmp._PDU_V2_TRAP
    vbs = snmp._parse_varbinds(pdu, 0)
    oids = [o for o, _ in vbs]
    assert "1.3.6.1.2.1.1.3.0" in oids, "Trap 缺少 sysUpTime.0（Trap 必备）"
    assert "1.3.6.1.6.3.1.1.4.1.0" in oids, "Trap 缺少 snmpTrapOID.0"
    assert snmp._TRAP_VB_LEVEL in oids
    assert snmp._TRAP_VB_TITLE in oids
    assert snmp._TRAP_VB_MESSAGE in oids


def test_trap_failure_is_swallowed(clean_cfg, monkeypatch):
    """Trap 发送失败必须被吞掉（记录日志即可），绝不把异常抛回告警主链路。"""
    clean_cfg["snmp_trap_enabled"] = True
    clean_cfg["snmp_trap_target"] = "127.0.0.1:1162"

    def boom(*a, **k):
        raise OSError("模拟网络不可达")

    monkeypatch.setattr(snmp.socket, "socket", boom)
    assert snmp.send_trap("ERROR", "t", "m") is False


# ======================================================================
# 7. 启停与热重载
# ======================================================================

def test_start_noop_when_disabled(clean_cfg):
    """未启用时 start 必须什么都不做（不绑端口）。"""
    clean_cfg["snmp_enabled"] = False
    snmp.stop_snmp_service()  # 先确保干净
    snmp.start_snmp_service()
    assert snmp._snmp_socket is None
    assert snmp._snmp_running is False


def test_stop_is_idempotent(clean_cfg):
    """stop 可重复调用（热重载会走到这里），不得抛异常。"""
    snmp.stop_snmp_service()
    snmp.stop_snmp_service()
    assert snmp._snmp_socket is None


def test_reload_stops_when_disabled(clean_cfg):
    """热重载：配置从"启用"改为"关闭"，代理应停下。"""
    clean_cfg["snmp_enabled"] = True
    try:
        snmp.start_snmp_service()  # 真起一份（端口若被占则 _snmp_running 保持 False）
        if snmp._snmp_running:
            clean_cfg["snmp_enabled"] = False
            snmp.reload_snmp()
            assert snmp._snmp_running is False, "关闭后代理仍在运行"
            assert snmp._snmp_socket is None
    finally:
        snmp.stop_snmp_service()


def test_snmp_status_shape(clean_cfg):
    """snmp_status() 的字段形状（面板/ /metrics 依赖它）。"""
    clean_cfg["snmp_enabled"] = True
    clean_cfg["snmp_port"] = 1610
    clean_cfg["snmp_community"] = "ro"
    clean_cfg["snmp_v3_user"] = "monitor"
    st = snmp.snmp_status()
    assert st["enabled"] is True
    assert st["port"] == 1610
    assert st["community"] == "ro"
    assert st["v3_user"] == "monitor"
    assert st["oid_count"] == len(snmp._MIB)
    assert isinstance(st["stats"], dict)
    for k in ("requests", "responses", "errors", "traps"):
        assert k in st["stats"]
