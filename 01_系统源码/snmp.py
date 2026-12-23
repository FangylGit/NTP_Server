# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】让单位的网管平台能"看到"这台服务器
# ======================================================================
# 很多机房有统一监控软件，它用一种叫 SNMP 的问法查设备状态。本文件就是
# 应答这种问法：对方问"你现在时间偏多少、收了多少请求、上游是谁"，本机
# 按编号把答案送回去；出告警时还能主动推一条通知过去。
# 默认关闭，开启后守在 161 端口；只能查、不能通过它改设置。
# 大致流程：收一个查询包 → 认出对方问的是哪个编号 → 从运行状态里取对应
# 数值 → 按格式打包回送。主动通知由告警模块调用 send_trap 发出。
# 关键判断：设置里的开关没打开时，start_snmp_service 直接返回。
# ======================================================================
"""SNMP 只读代理域（v1.2.15 新增）：让本授时服务器被网管/SCADA 纳管。

本模块是**同一个进程内的一个域**，不是独立服务。

■ 为什么要有这个域
    工业现场的时间服务器，几乎都要进组态软件 / SCADA / 网管平台；这些系统
    纳管设备的方式就是 SNMP。在只有 Prometheus 与 Webhook 的情况下，客户
    的网管侧根本"看不见"这台设备 —— 功能再全也进不了他的监控大屏。

■ 本域提供什么
    · 只读代理（UDP 端口默认 161）：支持 SNMPv1 / v2c 的 GET / GETNEXT /
      GETBULK，以及 **SNMPv3 noAuthNoPriv**（即"用户名 + 无认证无加密"）。
    · 指标表：设备与授时状态（偏移、请求数、上游、stratum、holdover、授权剩余…），
      外加 system 组（sysDescr / sysUpTime / sysName）。
    · Trap 上报：告警触发时按 SNMPv2c Trap 推给网管（alarm 域调用本域 send_trap）。

■ 明确**不**实现的部分（不要误以为有）
    · SNMPv3 的 authPriv / authNoPriv 加密与认证（需要 USM 的 HMAC 密钥本地化
      与 AES/DES 加解密，属于独立工作量）。若客户网管强制要求 v3 认证，
      当前版本无法满足 —— 这是已知边界，写在这里以免现场误判。
    · SET（写操作）。本代理刻意只读：授时服务器的配置变更必须走面板（有审计）。

■ 与主模块的约定（详见 alarm.py 文件头的完整说明）
    1) 本域状态（_snmp_*）在本文件内是普通模块级全局；域外一律以 snmp.xxx 访问。
    2) 主模块的东西一律按属性写 ns.xxx，且**不得在导入期访问** ns 的任何属性
       （那时主模块还没执行完）—— 指标采集全部发生在收发报文的调用期。
    3) `import ntp_server as ns` 是循环引用，靠主模块顶部的模块别名守卫成立。

■ 企业 OID 说明
    `_ENTERPRISE_OID` 默认 `1.3.6.1.4.1.99999`，其中的 99999 是**占位号**。
    正式对外交付前应替换为厂商在 IANA 注册的私有企业号（PEN），否则会与
    其他厂商的 MIB 冲突。MIB 节点定义见 `_MIB` 表。
"""
import hashlib  # 由机器码派生 v3 engineID
import logging
import os  # 取主机名
import socket  # UDP 收发与 Trap 外发
import threading  # 代理线程
import secrets  # 团体字随机生成（替代硬编码 public）
import time  # sysUpTime 与日志节流

import ntp_server as ns  # 主模块（运行态与配置按属性访问；详见文件头约定第 2 条）

# ======================================================================
# SNMP 报文常量（BER 标签与 PDU 类型）
# ======================================================================
_T_INTEGER = 0x02          # INTEGER
_T_OCTET = 0x04            # OCTET STRING
_T_NULL = 0x05             # NULL
_T_OID = 0x06              # OBJECT IDENTIFIER
_T_SEQ = 0x30              # SEQUENCE
_T_COUNTER32 = 0x41        # Counter32（应用类型）
_T_GAUGE32 = 0x42          # Gauge32 / Unsigned32
_T_TIMETICKS = 0x43        # TimeTicks
_T_COUNTER64 = 0x46        # Counter64

# PDU 类型
_PDU_GET = 0xA0
_PDU_GETNEXT = 0xA1
_PDU_RESPONSE = 0xA2
_PDU_SET = 0xA3
_PDU_GETBULK = 0xA5
_PDU_V2_TRAP = 0xA7
_PDU_REPORT = 0xA8

# 错误码
_ERR_NO_ERROR = 0
_ERR_TOO_BIG = 1
_ERR_NO_SUCH_NAME = 2
_ERR_BAD_VALUE = 3
_ERR_GEN_ERR = 5
_ERR_NO_ACCESS = 6
_ERR_END_OF_MIB = 0x02  # v2c 的 endOfMibView 在 varbind 值里用 0x82 表示

# M11：企业 OID 抽为构建期可配置常量（默认占位号 99999）。
# build_release.py 出包时通过环境变量 NTP_SNMP_PEN 注入厂商真实 IANA PEN，
# 所有 OID 自动跟随，无需在 snmp.py 与 gen_snmp_mib.py 两处分别改（杜绝漂移）。
_ENTERPRISE_PEN = os.environ.get("NTP_SNMP_PEN", "99999")
_ENTERPRISE_OID = "1.3.6.1.4.1." + _ENTERPRISE_PEN
_GROUP = _ENTERPRISE_OID + ".1"    # 授时指标组
_TRAP_GROUP = _ENTERPRISE_OID + ".2"  # 告警 Trap 组

_SYSDESCR_OID = "1.3.6.1.2.1.1.1.0"
_SYSUPTIME_OID = "1.3.6.1.2.1.1.3.0"
_SYSCONTACT_OID = "1.3.6.1.2.1.1.4.0"
_SYSNAME_OID = "1.3.6.1.2.1.1.5.0"
_SYSLOCATION_OID = "1.3.6.1.2.1.1.6.0"

# v3 discovery：usmStatsUnknownEngineIDs 计数器（告知管理端"先来取我的 engineID"）
_USM_UNKNOWN_ENGINE_IDS = "1.3.6.1.6.3.15.1.1.4.0"
# 用户名不符时回应的计数器（语义区别于 engineID 未知）
_USM_UNKNOWN_USER_NAMES = "1.3.6.1.6.3.15.1.1.5.0"


# ======================================================================
# BER 编解码（只实现 SNMP 用得到的子集）
# ======================================================================

def _ber_len(n: int) -> bytes:
    """编码 BER 长度域（<128 用短形式，否则长形式）。"""
    if n < 0x80:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0xFF]) + out
        n >>= 8
    return bytes([0x80 | len(out)]) + out


def _tlv(tag: int, value: bytes) -> bytes:
    """按 TLV 打包一个 BER 元素。"""
    return bytes([tag]) + _ber_len(len(value)) + value


def _enc_int(value: int) -> bytes:
    """编码 BER INTEGER（有符号，最小长度两补码）。"""
    v = int(value)
    if v == 0:
        return _tlv(_T_INTEGER, b"\x00")
    if v > 0:
        length = (v.bit_length() + 7) // 8
        # 最高位为 1 时要补一个 0x00，否则会被解成负数
        if v >> (8 * length - 1):
            length += 1
    else:
        length = 1
        while not (-(1 << (8 * length - 1)) <= v < (1 << (8 * length - 1))):
            length += 1
    raw = (v & ((1 << (8 * length)) - 1)).to_bytes(length, "big")
    return _tlv(_T_INTEGER, raw)


def _enc_octets(value) -> bytes:
    """编码 BER OCTET STRING（str 按 UTF-8，bytes 原样）。"""
    if isinstance(value, str):
        value = value.encode("utf-8")
    return _tlv(_T_OCTET, value or b"")


def _enc_oid(oid: str) -> bytes:
    """编码 BER OBJECT IDENTIFIER。"""
    parts = [int(x) for x in str(oid).strip(".").split(".")]
    if len(parts) < 2:
        raise ValueError("OID 至少需要两段: %r" % (oid,))
    body = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        if p < 0:
            raise ValueError("OID 段不能为负: %r" % (oid,))
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.insert(0, (p & 0x7F) | 0x80)
            p >>= 7
        body += bytes(chunk)
    return _tlv(_T_OID, body)


def _dec_tlv(buf: bytes, pos: int = 0):
    """解一个 TLV，返回 (tag, value_bytes, next_pos)。"""
    if pos >= len(buf):
        raise ValueError("BER 数据不完整")
    tag = buf[pos]
    pos += 1
    if pos >= len(buf):
        raise ValueError("BER 长度域缺失（数据被截断）")
    ln = buf[pos]
    pos += 1
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or pos + n > len(buf):
            raise ValueError("BER 长度域非法")
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + ln > len(buf):
        raise ValueError("BER 值域越界")
    return tag, buf[pos:pos + ln], pos + ln


def _dec_int(value: bytes) -> int:
    """解码 BER INTEGER（有符号）。"""
    if not value:
        return 0
    return int.from_bytes(value, "big", signed=True)


def _dec_uint(value: bytes) -> int:
    """解码 BER 无符号整数（Counter32 / Gauge32 / TimeTicks）。"""
    if not value:
        return 0
    return int.from_bytes(value, "big", signed=False)


def _dec_oid(value: bytes) -> str:
    """解码 BER OBJECT IDENTIFIER 为点分字符串。"""
    if not value:
        return ""
    first = value[0]
    if first < 40:
        parts = [0, first]
    elif first < 80:
        parts = [1, first - 40]
    else:
        parts = [2, first - 80]
    cur = 0
    for b in value[1:]:
        cur = (cur << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(cur)
            cur = 0
    return ".".join(str(x) for x in parts)


def _enc_counter32(v: int) -> bytes:
    return _tlv(_T_COUNTER32, max(0, int(v)).to_bytes(4, "big"))


def _enc_gauge32(v: int) -> bytes:
    return _tlv(_T_GAUGE32, max(0, int(v)).to_bytes(4, "big"))


def _enc_timeticks(v: int) -> bytes:
    return _tlv(_T_TIMETICKS, max(0, int(v)).to_bytes(4, "big"))


# ======================================================================
# MIB：OID -> (编码函数, 取值函数)
#   取值函数在**调用期**读 ns / 依赖域，绝不在导入期访问 ns 属性。
# ======================================================================

def _sys_descr() -> str:
    """sysDescr：设备描述（网管列表里显示的那一行）。"""
    return "NTP_Server v%s - Windows industrial NTP time server" % ns.VERSION


def _sys_uptime_ticks() -> int:
    """sysUpTime：以 TimeTicks（1/100 秒）表示的运行时长。"""
    return int(max(0.0, time.monotonic() - ns._start_mono) * 100)


def _sys_name() -> str:
    """sysName：配置优先，未配置取主机名。"""
    name = (ns.cfg.get("snmp_sysname", "") or "").strip()
    if name:
        return name
    try:
        return socket.gethostname()
    except Exception:
        return "win-ntp-server"


def _sys_location() -> str:
    """sysLocation：本机出口 IP（现场"这台是哪台"最有效的定位信息）。"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return ""


def _m_offset_ms() -> int:
    """当前时钟偏移（毫秒，**正值=本机慢**，负值=本机快；带符号 INTEGER）。

    为什么这里必须是 _enc_int 而不是 _enc_gauge32（v1.5.0 修正的真实缺陷）：
      Gauge32 是无符号 32 位，`_enc_gauge32` 内部做 `max(0, int(v))` ——
      于是 offset<0（本机快）会被**静默截成 0**。现场网管看到的本机偏移
      永远 >=0，"本机快"这一半状态在网管侧**完全不可见**，
      基于该 OID 配的阈值告警永远不可能触发（"本机快"方向没有任何告警）。
      符号约定与 report.py / 面板一致：正=本机慢（见 upstream.sync_once 的
      `offset = server_time - (t_send + t_recv)/2`，以及
      `step_system_clock` 的 `corrected = time.time() + offset`）。
    """
    return int(round(ns.get_offset() * 1000.0))


def _m_requests_total() -> int:
    """NTP 请求累计数（Counter32）。"""
    import storage  # 局部导入：计数器归存储域所有
    return int(storage._ntp_requests_total)


def _m_stratum() -> int:
    """当前 stratum。"""
    return int(ns.cfg.get("stratum", 1))


def _m_sync_ok() -> int:
    """上次同步是否成功（1=成功，0=失败）。"""
    return 1 if ns._last_sync_ok else 0


def _m_sync_fail_count() -> int:
    """连续同步失败轮数。"""
    return int(ns._sync_fail_count)


def _m_holdover() -> int:
    """是否处于 holdover 保持模式（1=是）。"""
    import holdover  # 局部导入：保持模式状态归 holdover 域所有
    return 1 if holdover._holdover else 0


def _m_holdover_expired() -> int:
    """保持模式是否已超时（1=时间已不可信，NTP 应答已标 LI=3）。"""
    import holdover  # 局部导入
    return 1 if getattr(holdover, "_holdover_expired", False) else 0


def _m_time_quality() -> int:
    """时间质量等级：0=正常，1=降级，2=不可同步（与 /metrics 同一判定源）。"""
    import redundancy  # 局部导入：避免启动期循环依赖
    try:
        return {"normal": 0, "degraded": 1, "unsynchronized": 2}.get(
            redundancy.degrade_level(), 0)
    except Exception:
        return 0  # 取不到时按"正常"回报，不让一个指标打挂整轮采集


def _m_license_days_left() -> int:
    """授权剩余天数（-1=永久，-2=未知）。"""
    import licensing  # 局部导入：授权状态归授权域所有
    days = licensing.license_days_left()
    return -1 if days is None else int(days)


def _m_clients_online() -> int:
    """在线纯授时设备数（近 client_offline_seconds 内有请求的客户端）。"""
    import report  # 局部导入：客户端台账归报表域所有
    try:
        # with_mac=False：SNMP 轮询是高频路径，没必要为它查邻居表
        rows = report.api_clients(with_mac=False)
        if isinstance(rows, dict):
            rows = rows.get("clients", [])
        return sum(1 for c in rows if c.get("online"))
    except Exception:
        return 0


def _m_active_alarms() -> int:
    """当前"进行中"的告警条数（网管据此直接开故障单）。"""
    import alarm  # 局部导入：告警归告警域所有
    return len(alarm.list_active_alarms())


def _m_root_delay_ms() -> int:
    """根延迟（毫秒）。"""
    return int(round(float(ns._root_delay or 0.0) * 1000))


def _m_root_dispersion_ms() -> int:
    """根离散度（毫秒）。"""
    return int(round(float(ns._root_dispersion or 0.0) * 1000))


def _m_upstream() -> str:
    """当前选中的上游服务器（空=未同步）。"""
    return str(ns._upstream or "")


def _m_modbus_enabled() -> int:
    """Modbus 转发是否启用（1=是）。"""
    return 1 if ns.cfg.get("modbus_enabled", False) else 0


def _m_ref_id() -> str:
    """上游参考源标识（GPS/PPS/LOCL…）。"""
    return str(ns._ref_id or "")


# OID -> (编码函数, 取值函数)
_MIB = {
    _SYSDESCR_OID: (_enc_octets, _sys_descr),
    _SYSUPTIME_OID: (_enc_timeticks, _sys_uptime_ticks),
    _SYSNAME_OID: (_enc_octets, _sys_name),
    _SYSLOCATION_OID: (_enc_octets, _sys_location),
    _SYSCONTACT_OID: (_enc_octets, lambda: ""),
    _GROUP + ".1.0": (_enc_int, _m_offset_ms),             # 时钟偏移 ms（带符号！见下）
    _GROUP + ".2.0": (_enc_counter32, _m_requests_total),   # NTP 请求累计
    _GROUP + ".3.0": (_enc_octets, _m_upstream),            # 当前上游
    _GROUP + ".4.0": (_enc_int, _m_stratum),                # stratum
    _GROUP + ".5.0": (_enc_int, _m_sync_ok),                # 上次同步结果
    _GROUP + ".6.0": (_enc_int, _m_sync_fail_count),        # 连续失败轮数
    _GROUP + ".7.0": (_enc_int, _m_holdover),               # holdover 状态
    _GROUP + ".8.0": (_enc_int, _m_license_days_left),      # 授权剩余天数
    _GROUP + ".9.0": (_enc_int, _m_clients_online),         # 在线授时设备
    _GROUP + ".10.0": (_enc_int, _m_active_alarms),         # 进行中告警数
    _GROUP + ".11.0": (_enc_int, _m_root_delay_ms),         # 根延迟 ms
    _GROUP + ".12.0": (_enc_int, _m_root_dispersion_ms),    # 根离散度 ms
    _GROUP + ".13.0": (_enc_int, _m_modbus_enabled),        # Modbus 转发开关
    _GROUP + ".14.0": (_enc_octets, _m_ref_id),             # 参考源标识
    _GROUP + ".15.0": (_enc_int, _m_time_quality),          # 时间质量等级 0/1/2
    _GROUP + ".16.0": (_enc_int, _m_holdover_expired),      # 保持模式是否已超时
}

# 排序后的 OID 列表：GETNEXT / GETBULK 依赖它找"下一个"
_SORTED_OIDS = sorted(_MIB.keys(), key=lambda o: tuple(int(x) for x in o.split(".")))

# 告警 Trap 的 varbind OID
_TRAP_VB_LEVEL = _TRAP_GROUP + ".1.0"
_TRAP_VB_TITLE = _TRAP_GROUP + ".2.0"
_TRAP_VB_MESSAGE = _TRAP_GROUP + ".3.0"
_TRAP_VB_OID = _TRAP_GROUP + ".0.1"   # trapOid（snmpTrapOID.0 的企业扩展）

# ---- 运行态 ----
_snmp_socket = None            # 代理 UDP socket（stop 时关闭以释放端口）
_snmp_thread = None            # 代理线程句柄
_snmp_running = False          # 线程退出标志
_snmp_engine_id = b""          # v3 本机 engineID（启动时按机器码派生）
_snmp_stats = {"requests": 0, "responses": 0, "errors": 0, "traps": 0}
_snmp_stats_lock = threading.Lock()
_V3_LAST_REPORT = 0.0          # 上次回复 discovery Report 的时间（日志节流）


def snmp_status() -> dict:
    """返回 SNMP 运行状态（供面板与 /metrics 展示）。"""
    return {
        "enabled": bool(ns.cfg.get("snmp_enabled", False)),
        "port": int(ns.cfg.get("snmp_port", 161)),
        "running": _snmp_running,
        "bound": _snmp_socket is not None,
        "community": ns.cfg.get("snmp_community", ""),
        "v3_user": ns.cfg.get("snmp_v3_user", ""),
        "v1v2c_enabled": bool(ns.cfg.get("snmp_v1v2c_enabled", True)),
        "trap_enabled": bool(ns.cfg.get("snmp_trap_enabled", False)),
        "trap_target": ns.cfg.get("snmp_trap_target", ""),
        "stats": dict(_snmp_stats),
        "oid_count": len(_MIB),
    }


# ======================================================================
# 报文构造
# ======================================================================

def _varbind(oid: str, value_bytes: bytes) -> bytes:
    """打包一个 varbind：SEQUENCE { OID, value }。"""
    return _tlv(_T_SEQ, _enc_oid(oid) + value_bytes)


def _encode_pdu(pdu_tag: int, request_id: int, varbinds: bytes,
                error_status: int = 0, error_index: int = 0) -> bytes:
    """打包 PDU。"""
    return _tlv(pdu_tag,
                _enc_int(request_id) + _enc_int(error_status) + _enc_int(error_index) + varbinds)


def _encode_v2_message(community: str, pdu: bytes, version: int = 1) -> bytes:
    """打包 SNMPv1(version=0) / v2c(version=1) 报文。"""
    return _tlv(_T_SEQ, _enc_int(version) + _enc_octets(community) + pdu)


def _resolve_value(oid: str):
    """取 OID 的值并编码；OID 不在 MIB 中返回 None。

    取值函数出错一律降级为"该 OID 无值"，绝不让一个指标的异常打挂整个代理 ——
    网管一次 GETBULK 会取几十个 OID，任何一个抛异常都会导致整轮采集失败。
    """
    entry = _MIB.get(oid)
    if entry is None:
        return None
    encoder, getter = entry
    try:
        return encoder(getter())
    except Exception as e:
        logging.debug("SNMP 取值失败 %s: %s", oid, e)
        return None


def _next_oid(oid: str):
    """返回 MIB 中严格大于 oid 的下一个 OID；没有则返回 None。"""
    key = tuple(int(x) for x in oid.split(".")) if oid else (0,)
    for cand in _SORTED_OIDS:
        if tuple(int(x) for x in cand.split(".")) > key:
            return cand
    return None


def _parse_varbinds(pdu_value: bytes, offset: int):
    """从 PDU 值域里解出 varbind 列表，返回 [(oid, raw_value_bytes), ...]。"""
    # PDU 值域 = request-id + error-status + error-index + varbindlist
    _, _, pos = _dec_tlv(pdu_value, offset)  # request-id
    _, _, pos = _dec_tlv(pdu_value, pos)     # error-status
    _, _, pos = _dec_tlv(pdu_value, pos)     # error-index
    tag, vb_list, _ = _dec_tlv(pdu_value, pos)
    if tag != _T_SEQ:
        raise ValueError("varbindlist 不是 SEQUENCE")
    out = []
    p = 0
    while p < len(vb_list):
        t, one, p = _dec_tlv(vb_list, p)
        if t != _T_SEQ:
            raise ValueError("varbind 不是 SEQUENCE")
        _, oid_raw, q = _dec_tlv(one, 0)
        out.append((_dec_oid(oid_raw), one[q:]))
    return out


def _handle_get(varbinds, request_id: int):
    """处理 GET：逐个取值，缺失的按 noSuchName 语义处理。"""
    parts, err_status, err_index = [], _ERR_NO_ERROR, 0
    for i, (oid, _) in enumerate(varbinds):
        val = _resolve_value(oid)
        if val is None:
            # v2c 用 noSuchObject 宽松返回，比整包报错更友好（网管不会整轮失败）
            parts.append(_varbind(oid, _tlv(0x80, b"")))
        else:
            parts.append(_varbind(oid, val))
    return _encode_pdu(_PDU_RESPONSE, request_id, _tlv(_T_SEQ, b"".join(parts)),
                       err_status, err_index)


def _handle_getnext(varbinds, request_id: int, repetitions: int = 1):
    """处理 GETNEXT（repetitions>1 时用于 GETBULK 的重复段）。"""
    parts = []
    cur = [oid for oid, _ in varbinds]
    for _ in range(max(1, repetitions)):
        if not cur:
            break
        nxt_all = []
        for oid in cur:
            nxt = _next_oid(oid)
            if nxt is None:
                parts.append(_varbind(oid, _tlv(_ERR_END_OF_MIB, b"")))  # endOfMibView
                nxt_all.append(None)
            else:
                val = _resolve_value(nxt)
                parts.append(_varbind(nxt, val if val is not None else _tlv(_ERR_END_OF_MIB, b"")))
                nxt_all.append(nxt)
        cur = [x for x in nxt_all if x is not None]
    return _encode_pdu(_PDU_RESPONSE, request_id, _tlv(_T_SEQ, b"".join(parts)))


def _handle_getbulk(varbinds, request_id: int, non_repeaters: int, max_repetitions: int):
    """处理 GETBULK：前 non_repeaters 个各取一次 NEXT，其余按 max_repetitions 重复。

    GETBULK 是网管做"表遍历"的主力（一次拿几十个 OID），实现得对不对直接决定
    在 Zabbix/PRTG 里能不能正常发现这台设备。
    """
    nr = max(0, min(int(non_repeaters), len(varbinds)))
    reps = max(0, min(int(max_repetitions), 64))  # 上限 64，避免被构造的报文打爆
    parts = []
    for oid, _ in varbinds[:nr]:  # 非重复段：各取一次
        nxt = _next_oid(oid)
        if nxt is None:
            parts.append(_varbind(oid, _tlv(_ERR_END_OF_MIB, b"")))
        else:
            val = _resolve_value(nxt)
            parts.append(_varbind(nxt, val if val is not None else _tlv(_ERR_END_OF_MIB, b"")))
    rep_oids = [oid for oid, _ in varbinds[nr:]]  # 重复段
    cur = list(rep_oids)
    for _ in range(reps):
        if not cur:
            break
        nxt_all = []
        for oid in cur:
            nxt = _next_oid(oid)
            if nxt is None:
                parts.append(_varbind(oid, _tlv(_ERR_END_OF_MIB, b"")))
                nxt_all.append(None)
            else:
                val = _resolve_value(nxt)
                parts.append(_varbind(nxt, val if val is not None else _tlv(_ERR_END_OF_MIB, b"")))
                nxt_all.append(nxt)
        cur = [x for x in nxt_all if x is not None]
    return _encode_pdu(_PDU_RESPONSE, request_id, _tlv(_T_SEQ, b"".join(parts)))


# ======================================================================
# SNMPv3（仅 noAuthNoPriv）
# ======================================================================

def _build_engine_id() -> bytes:
    """按机器码派生本机 engineID（稳定不变，管理端才能持续识别同一台设备）。"""
    try:
        import licensing  # 局部导入：机器码归授权域所有
        seed = licensing.get_machine_code() or "win-ntp-server"
    except Exception:
        seed = "win-ntp-server"
    digest = hashlib.sha1(seed.encode("utf-8")).digest()[:10]
    # 格式：0x80 | 企业号(31位) + 格式字节 0x05(八位组) + 数据
    return bytes([0x80, 0x00, 0x00, 0x05, 0x05]) + digest


def _encode_v3_scoped_pdu(engine_id: bytes, context_name: str, pdu: bytes) -> bytes:
    """打包 v3 的 scopedPDU。"""
    return _tlv(_T_SEQ, _enc_octets(engine_id) + _enc_octets(context_name) + pdu)


def _encode_v3_message(msg_id: int, msg_flags: int, engine_id: bytes,
                       user: str, scoped: bytes, boots: int = 0, engine_time: int = 0) -> bytes:
    """打包 SNMPv3 报文（securityModel=3，认证/加密参数一律为空）。"""
    usm = _tlv(_T_SEQ,
               _enc_octets(engine_id) + _enc_int(boots) + _enc_int(engine_time) +
               _enc_octets(user) + _enc_octets(b"") + _enc_octets(b""))
    header = _tlv(_T_SEQ,
                  _enc_int(msg_id) + _enc_int(65507) + _enc_octets(bytes([msg_flags])) + _enc_int(3))
    return _tlv(_T_SEQ, _enc_int(3) + header + _enc_octets(usm) + scoped)


def _encode_v3_report(msg_id: int, engine_id: bytes, user: str,
                      counter_oid: str = _USM_UNKNOWN_ENGINE_IDS) -> bytes:
    """回复 discovery Report：交出本机 engineID，管理端据此继续后续请求。

    counter_oid 默认 usmStatsUnknownEngineIDs（发现阶段）；用户名不符时由调用方
    传 usmStatsUnknownUserNames，以符合 SNMPv3 USM 语义。
    """
    vb = _varbind(counter_oid,
                  _tlv(_T_COUNTER32, (1).to_bytes(4, "big")))
    pdu = _encode_pdu(_PDU_REPORT, msg_id, _tlv(_T_SEQ, vb))
    # msgFlags=0x04：reportable（不加认证标记，因为本代理只用 noAuthNoPriv）
    return _encode_v3_message(msg_id, 0x04, engine_id, user,
                              _encode_v3_scoped_pdu(engine_id, "", pdu))


def _parse_v3_message(data: bytes):
    """解析 v3 报文，返回 dict（msg_id / msg_flags / engine_id / user / scoped_pdu）。"""
    tag, outer, _ = _dec_tlv(data, 0)
    if tag != _T_SEQ:
        raise ValueError("v3 报文外层不是 SEQUENCE")
    _, ver_raw, p = _dec_tlv(outer, 0)
    if _dec_int(ver_raw) != 3:
        raise ValueError("不是 SNMPv3 报文")
    _, header, p = _dec_tlv(outer, p)
    _, msg_id_raw, hp = _dec_tlv(header, 0)
    _, _max_size, hp = _dec_tlv(header, hp)
    _, flags_raw, hp = _dec_tlv(header, hp)
    msg_id = _dec_int(msg_id_raw)
    msg_flags = flags_raw[0] if flags_raw else 0
    _, usm_raw, p = _dec_tlv(outer, p)
    # msgSecurityParameters 是 OCTET STRING 包裹的 SEQUENCE
    _, usm, _ = _dec_tlv(usm_raw, 0)
    _, engine_id, up = _dec_tlv(usm, 0)
    _, _boots, up = _dec_tlv(usm, up)
    _, _etime, up = _dec_tlv(usm, up)
    _, user_raw, up = _dec_tlv(usm, up)
    _, scoped, _ = _dec_tlv(outer, p)
    _, _ctx_engine, sp = _dec_tlv(scoped, 0)
    _, _ctx_name, sp = _dec_tlv(scoped, sp)
    tag2, pdu_raw, _ = _dec_tlv(scoped, sp)
    return {"msg_id": msg_id, "msg_flags": msg_flags, "engine_id": engine_id,
            "user": user_raw.decode("utf-8", "replace"), "pdu_tag": tag2, "pdu_raw": pdu_raw}


# ======================================================================
# 请求分发
# ======================================================================

_MAX_PDU = 8 * 1024  # 请求报文大小上限，超过直接丢弃（防构造包打爆解析）

def _handle_request(data: bytes, addr) -> bytes:
    """处理一个 SNMP 请求，返回响应字节；无法处理时返回 b""。"""
    if len(data) > _MAX_PDU:
        with _snmp_stats_lock:
            _snmp_stats["errors"] += 1
        return b""

    tag, outer, _ = _dec_tlv(data, 0)
    if tag != _T_SEQ:
        return b""
    _, ver_raw, pos = _dec_tlv(outer, 0)
    version = _dec_int(ver_raw)

    # ---- SNMPv3 分支 ----
    if version == 3:
        m = _parse_v3_message(data)
        want_user = (ns.cfg.get("snmp_v3_user", "") or "").strip()
        # discovery：engineID 为空 → 回 Report 告知本机 engineID
        if not m["engine_id"]:
            now = time.time()
            global _V3_LAST_REPORT
            if now - _V3_LAST_REPORT > 60:  # 日志节流，避免被扫描刷屏
                logging.info("SNMPv3 discovery 请求来自 %s，已回复本机 engineID", addr[0])
                _V3_LAST_REPORT = now
            return _encode_v3_report(m["msg_id"], _snmp_engine_id, m["user"])
        if not want_user or m["user"] != want_user:
            logging.warning("SNMPv3 用户名不符，拒绝 %s（收到 %r）", addr[0], m["user"])
            return _encode_v3_report(m["msg_id"], _snmp_engine_id, m["user"],
                                     counter_oid=_USM_UNKNOWN_USER_NAMES)
        if m["pdu_tag"] not in (_PDU_GET, _PDU_GETNEXT):
            return _encode_v3_report(m["msg_id"], _snmp_engine_id, m["user"])
        vbs = _parse_varbinds(m["pdu_raw"], 0)
        inner = _handle_get(vbs, m["msg_id"]) if m["pdu_tag"] == _PDU_GET \
            else _handle_getnext(vbs, m["msg_id"])
        # _handle_get / _handle_getnext 返回的是**裸 Response PDU**（不是整包 v2 报文），
        # 直接套进 v3 信封即可。切勿再"剥一层"去取 PDU —— 那会把 error-index 当成 PDU。
        scoped = _encode_v3_scoped_pdu(_snmp_engine_id, "", inner)
        return _encode_v3_message(m["msg_id"], 0x00, _snmp_engine_id, m["user"], scoped)

    # ---- SNMPv1 / v2c 分支 ----
    # 合规可选项：snmp_v1v2c_enabled=false 时关闭明文团体字协议，仅保留 SNMPv3（noAuthNoPriv）
    if not ns.cfg.get("snmp_v1v2c_enabled", True):
        return b""  # 已禁用 v1/v2c：静默丢弃，避免向扫描者暴露设备存在
    _, community_raw, pos = _dec_tlv(outer, pos)
    community = community_raw.decode("utf-8", "replace")
    expect = ns.cfg.get("snmp_community", "")
    if community != expect:
        # 团体字不符：静默丢弃（不回错误信息，避免向扫描者确认"这台有 SNMP"）
        logging.debug("SNMP 团体字不符，丢弃来自 %s 的请求", addr[0])
        with _snmp_stats_lock:
            _snmp_stats["errors"] += 1
        return b""

    pdu_tag, pdu_raw, _ = _dec_tlv(outer, pos)
    vbs = _parse_varbinds(pdu_raw, 0)
    # request-id 在 PDU 值域第 0 个 TLV
    _, rid_raw, _ = _dec_tlv(pdu_raw, 0)
    request_id = _dec_int(rid_raw)

    if pdu_tag == _PDU_GET:
        pdu = _handle_get(vbs, request_id)
    elif pdu_tag == _PDU_GETNEXT:
        pdu = _handle_getnext(vbs, request_id)
    elif pdu_tag == _PDU_GETBULK and version == 1:  # GETBULK 只在 v2c 存在
        # GETBULK PDU 值域依次为：request-id / non-repeaters / max-repetitions / varbindlist。
        # request-id 已在上面读过，这里必须**先跳过它**再取两个参数 —— 少跳一格会把
        # request-id 当成 non-repeaters、把 varbindlist 当成 max-repetitions，
        # 结果是"回包数量对不上"，在 Zabbix/PRTG 里表现为发现不了设备却不报错。
        _, _, q = _dec_tlv(pdu_raw, 0)      # 跳过 request-id
        _, nr_raw, q = _dec_tlv(pdu_raw, q)  # non-repeaters
        _, mr_raw, q = _dec_tlv(pdu_raw, q)  # max-repetitions
        pdu = _handle_getbulk(vbs, request_id, _dec_int(nr_raw), _dec_int(mr_raw))
    else:
        # SET 及其他：本代理刻意只读
        pdu = _encode_pdu(_PDU_RESPONSE, request_id, _tlv(_T_SEQ, b"".join(
            _varbind(o, _tlv(_ERR_NO_ACCESS, b"")) for o, _ in vbs)),
            _ERR_NO_ACCESS, 1)
    return _encode_v2_message(community, pdu, version)


# ======================================================================
# 代理主循环
# ======================================================================

def _snmp_loop():
    """代理主循环：收包 → 处理 → 回包。异常只记日志，绝不让线程退出。"""
    global _snmp_running, _snmp_socket
    logging.info("SNMP 只读代理已启动，监听 UDP %d（团体字已配置）",
                 int(ns.cfg.get("snmp_port", 161)))
    while _snmp_running:
        try:
            data, addr = _snmp_socket.recvfrom(65535)
        except OSError:
            break  # socket 已关闭（stop 时主动关，属正常退出路径）
        if not data:
            continue
        try:
            resp = _handle_request(data, addr)
            if resp:
                _snmp_socket.sendto(resp, addr)
                with _snmp_stats_lock:
                    _snmp_stats["requests"] += 1
                    _snmp_stats["responses"] += 1
        except Exception as e:
            with _snmp_stats_lock:
                _snmp_stats["errors"] += 1
            logging.debug("SNMP 请求处理失败（来自 %s）: %s", addr[0], e)
    logging.info("SNMP 代理主循环已退出")


def start_snmp_service():
    """启动 SNMP 只读代理（由 main 在已激活时调用；未启用则什么都不做）。"""
    global _snmp_socket, _snmp_thread, _snmp_running, _snmp_engine_id
    if not ns.cfg.get("snmp_enabled", False):
        return
    if _snmp_running:
        return  # 已在运行，避免热重载时起两份
    port = int(ns.cfg.get("snmp_port", 161))
    _snmp_engine_id = _build_engine_id()
    try:
        _snmp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _snmp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _snmp_socket.bind(("0.0.0.0", port))
    except OSError as e:
        # 端口占用（常见原因：另一份实例在跑、或系统自带 SNMP 服务已占 161）
        logging.error("SNMP 代理启动失败：无法绑定 UDP %d（%s）", port, e)
        import alarm
        alarm.infra_failure("SNMP 端口绑定",
                            "UDP %d 绑定失败：%s，网管侧取不到本机指标" % (port, e))
        _snmp_socket = None
        return
    community = (ns.cfg.get("snmp_community", "") or "").strip()
    if not community:
        # 出厂为空：运行时兜底随机生成（持久化由 main 的 ensure_secret_persisted 负责，此处仅防直接调用 start 时空团体字）
        community = secrets.token_hex(8)
        ns.cfg["snmp_community"] = community
        logging.warning("SNMP 团体字未配置，已临时使用随机值（建议经安装流程固化持久化）")
    elif community == "public":
        logging.warning("SNMP 团体字仍为默认值 public，建议在现场改为非默认值")
    _snmp_running = True
    import alarm
    alarm.infra_recovered("SNMP 端口绑定", "SNMP 代理已成功启动")
    _snmp_thread = threading.Thread(target=_snmp_loop, daemon=True)
    _snmp_thread.start()


def stop_snmp_service():
    """停止 SNMP 代理（关闭 socket 以立即释放端口）。"""
    global _snmp_running, _snmp_socket
    _snmp_running = False
    if _snmp_socket is not None:
        try:
            _snmp_socket.close()
        except Exception:
            pass
        _snmp_socket = None


def reload_snmp():
    """配置热重载后按需重启代理（开关或端口变了才动）。"""
    was = _snmp_running
    want = bool(ns.cfg.get("snmp_enabled", False))
    if was and not want:
        stop_snmp_service()
        logging.info("配置已关闭 SNMP，代理已停止")
    elif not was and want:
        start_snmp_service()
    elif was and want:
        stop_snmp_service()
        start_snmp_service()


# ======================================================================
# Trap 上报（SNMPv2c Trap，供告警域调用）
# ======================================================================

def _parse_trap_target(raw: str):
    """解析 "主机" / "主机:端口" / "[IPv6]:端口"；缺省端口 162（SNMP Trap 标准端口）。

    三种写法都要支持，否则现场填了 IPv6 地址会被解析成一个不存在的主机名而静默失败：
      · "10.0.0.5"          → ("10.0.0.5", 162)
      · "10.0.0.5:1162"     → ("10.0.0.5", 1162)
      · "fe80::1"           → ("fe80::1", 162)     裸 IPv6（冒号多于一个 → 整体当主机）
      · "[fe80::1]:1162"    → ("fe80::1", 1162)
    端口非法（如 ":abc"）退回缺省端口，不抛异常。
    """
    s = (raw or "").strip()
    if not s:
        return None
    # [IPv6]:port 形式
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:  # 预期：外部输入（配置/参数/报文）格式错误
                return host, 162
        return host, 162
    # 裸 IPv6（含多个冒号）→ 整体当主机，用缺省端口
    if s.count(":") > 1:
        return s, 162
    if ":" in s:
        host, _, port_s = s.rpartition(":")
        try:
            return host.strip(), int(port_s)
        except ValueError:  # 预期：外部输入（配置/参数/报文）格式错误
            return host.strip(), 162
    return s, 162


def send_trap(level: str, title: str, message: str) -> bool:
    """把一条告警按 SNMPv2c Trap 推给网管。未启用时零开销返回 False。

    失败只记 debug 日志 —— Trap 是"额外手段"，它挂了不该影响告警主链路
    （本地日志/告警文件/企微/邮件已在前面的步骤里落好）。
    """
    if not ns.cfg.get("snmp_trap_enabled", False):
        return False
    if not ns.cfg.get("snmp_v1v2c_enabled", True):
        return False  # v1/v2c 已禁用：SNMPv2c Trap 一并关闭，避免明文团体字外发（合规）
    target = _parse_trap_target(ns.cfg.get("snmp_trap_target", ""))
    if target is None:
        logging.debug("SNMP Trap 已启用但未配置接收地址，跳过")
        return False
    host, port = target
    community = ns.cfg.get("snmp_trap_community", "")
    uptime = _sys_uptime_ticks()
    try:
        vbs = [
            _varbind("1.3.6.1.2.1.1.3.0", _enc_timeticks(uptime)),   # sysUpTime.0（Trap 必备）
            _varbind("1.3.6.1.6.3.1.1.4.1.0", _enc_oid(_TRAP_VB_OID)),  # snmpTrapOID.0
            _varbind(_TRAP_VB_LEVEL, _enc_octets(str(level))),
            _varbind(_TRAP_VB_TITLE, _enc_octets(str(title))),
            _varbind(_TRAP_VB_MESSAGE, _enc_octets(str(message))),
            _varbind(_SYSNAME_OID, _enc_octets(_sys_name())),
        ]
        pdu = _encode_pdu(_PDU_V2_TRAP, int(time.time()) & 0x7FFFFFFF,
                          _tlv(_T_SEQ, b"".join(vbs)))
        data = _encode_v2_message(community, pdu, version=1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.sendto(data, (host, port))
        finally:
            s.close()
        with _snmp_stats_lock:
            _snmp_stats["traps"] += 1
        logging.info("SNMP Trap 已发送到 %s:%d（%s %s）", host, port, level, title)
        return True
    except Exception as e:
        logging.debug("SNMP Trap 发送失败（%s:%d）: %s", host, port, e)
        return False
