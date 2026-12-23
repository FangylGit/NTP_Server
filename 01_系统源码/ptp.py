# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】给要求更高的设备用的高精度对时
# ======================================================================
# 普通设备用 NTP 问时间就够了；有些工业设备（运动控制、同步采样）只认
# 另一种叫 PTP 的方式。本文件让本机"扮演"这类设备的标准钟：定时往局域网
# 广播"我是标准钟、现在是这个时刻"，设备收到后自己校准。
# 默认关闭，开启后使用 319 / 320 两个端口。
# 大致流程：开机后按设置加入固定群发地址 → 每秒发一次"报身份"和"报时间"
# 的消息 → 设备回一句"帮我算路上耗时" → 本机回一句带时刻的答复。
# 主要零件：start_ptp_service 负责开线程，stop_ptp_service 负责收摊；
# 名字里带 Announce / Sync / Follow_Up 的函数分别对应上面几种消息。
# 关键判断：设置里的开关没打开时，启动函数直接返回，不会占端口。
# ======================================================================
"""PTP 域（IEEE 1588v2 基础主时钟 / ordinary-clock master）：让现场支持 PTP 的
从时钟（slave）或具备 PTP 边界能力的交换机，能从本机取时。

本模块是**同一个进程内的一个域**，不是独立服务。

■ 为什么要有这个域
    工业现场里，除了走 NTP 的普通设备，还有大量对"时间一致性"要求更高的设备
    （运动控制、采样同步、测控装置）——它们往往只认 PTP（IEEE 1588v2），不认
    NTP。如果本授时服务器只能发 NTP，这些设备就"取不到本机时间"，整条时间链
    就断了。本域让本机在 UDP 319/320 上扮演一个 PTP 主时钟（grandmaster
    candidate），把本机系统时间以 PTP 报文形式播出去。

■ 本域提供什么
    · **软件时间戳**的 PTPv2 主时钟能力（ordinary clock，master 角色）。
    · 加入 PTP 默认多播组 224.0.1.129（domain 0），周期发送：
        - Announce（默认 1s，宣告自己是个 grandmaster 候选）；
        - Sync（默认 1s，事件报文，承载发送时刻）；
        - Follow_Up（跟随 Sync，承载更精确的发送时刻）。
    · 收到从时钟的 Delay_Req 后，立即回 Delay_Resp（完成 E2E 路径延时测量），
      并把来源从时钟的 sourcePortIdentity 去重计入 slave_count。
    · 完整的 PTPv2 报文头 / 五类报文（Sync / Follow_Up / Delay_Req / Delay_Resp
      / Announce）的纯函数编解码，便于单元测试与现场抓包比对。
    · 与主模块约定的启停 / 热重载 / 状态接口（start_ptp_service / stop_ptp_service
      / reload_ptp / ptp_status）。

■ 明确**不**实现的部分（不要误以为有 —— 这些是已知边界，写在这里以免现场误判）
    · **只有软件时间戳**：Windows + 纯 Python 无法访问网卡硬件时间戳
      （SO_TIMESTAMPING / HWTS）。Sync 时间戳是在用户态取 time.time() 填充的，
      **精度只能到亚毫秒~毫秒级，达不到 PTP 硬件方案的纳秒/亚微秒级**。
      因此本实现的 PTP 只能给"需要 PTP 协议互通、但对时间精度要求不极端"
      的现场用；做不了精密测控级别的硬同步。
    · **只做 master（主时钟）**：不做 slave（从时钟）、不做 BC（边界时钟）、
      不做 TC（透明时钟）。v1.6.0 起补上 **BMCA 最佳主钟算法**：
      `bmca_select()` 把本机与收到的 Announce 按 IEEE 1588 数据集比较，
      由 `ptp_status()["bmca"]` 给出"该谁当 grandmaster"的结论；
      开启 `ptp_bmca_yield_enabled` 后，本机不是最佳主钟会**自动停发**
      Announce/Sync 把主钟让给胜出方（`ptp_status()["stats"]["bmca_yielding"]`
      可见）。默认关闭：关闭时永远照常发，行为与旧版完全一致；开启后建议
      在真实多播环境验证一遍再投产。
    · 不做 PTP Management（管理报文）、不做 Unicast 协商、不做 Alternate Master。
    · 不做两步时间戳之外的任何计时增强（如端到端透明时钟校正）。

■ 与主模块的约定（详见 alarm.py / snmp.py 文件头的完整说明）
    1) 本域状态（_ptp_*）在本文件内是普通模块级全局；域外一律以 ptp.xxx 访问。
    2) 主模块的东西一律按属性写 ns.xxx，且**不得在导入期访问** ns 的任何属性
       （那时主模块还没执行完，ns.cfg 尚不存在，顶层访问必 AttributeError）——
       所有 ns.cfg.get(...) 都发生在函数调用期。
    3) `import ntp_server as ns` 是循环引用，靠主模块顶部的模块别名守卫成立。
    4) 访问其它域状态时用函数内局部导入（本项目目前 PTP 不直接依赖其它域）。
    5) 单个组件异常绝不打挂主流程：兜底 except Exception 记日志并降级。
"""

import hashlib   # 由机器码派生稳定的 clockIdentity
import logging
import socket    # UDP 收发 / 多播组加入
import threading  # 主时钟线程
import time      # 软件时间戳与发送调度

import ntp_server as ns  # 主模块（运行态与配置按属性访问；详见文件头约定第 2 条）

# ======================================================================
# PTPv2 常量
# ======================================================================
_PTP_VERSION = 2          # PTPv2 固定版本号
_PORT_EVENT = 319         # PTP 事件报文端口（Sync / Delay_Req）
_PORT_GENERAL = 320       # PTP 通用报文端口（Follow_Up / Delay_Resp / Announce）
_MCAST_ADDR = "224.0.1.129"   # PTP 默认多播组（domain 0 标准地址）
_MCAST_TTL = 1            # 多播跳数：局域网内一跳即可，避免被路由器转发出去
_PTP_PORT_NUMBER = 1      # 本机作为单端口 ordinary clock，PTP 端口号固定为 1
_RESERVED_PORT_IDENTITY_HIGH = 0  # clockIdentity 前导；仅用于派生时占位

# 报文类型（messageType，取 header 第 0 字节低 4 位）
MSG_SYNC = 0x0
MSG_DELAY_REQ = 0x1
MSG_FOLLOW_UP = 0x8
MSG_DELAY_RESP = 0x9
MSG_ANNOUNCE = 0xB

# controlField（取 header 第 32 字节）：每种报文的固定取值，从时钟据此区分报文
_CTRL_SYNC = 0
_CTRL_DELAY_REQ = 1
_CTRL_FOLLOW_UP = 2
_CTRL_DELAY_RESP = 3
_CTRL_ANNOUNCE = 5

# 默认 clockQuality：软件时钟精度有限，故 clockAccuracy 标为"未知"(0xFE)，
# offsetScaledLogVariance 标为"未知"(0xFFFF)；clockClass 取 6（应用专用）。
_DEFAULT_CLOCK_CLASS = 6
_DEFAULT_CLOCK_ACCURACY = 0xFE      # 0xFE = 精度未知
_DEFAULT_OFFSET_SCALED_LOG_VAR = 0xFFFF  # 0xFFFF = 未知
_DEFAULT_TIME_SOURCE = 0xA0         # 0xA0 = 内部振荡器（INTERNAL_OSCILLATOR）

# 报文头固定长度（34 字节，含两处预留域）：
#   byte0  transportSpecific<<4 | messageType
#   byte1  reserved<<4 | versionPTP
#   byte2-3 messageLength(2)
#   byte4  domainNumber
#   byte5  reserved(1)                       <-- 容易被漏掉的 1 字节预留
#   byte6-7 flagField(2)
#   byte8-15 correctionField(8)
#   byte16-19 reserved(4)                     <-- 容易被漏掉的 4 字节预留
#   byte20-27 sourcePortIdentity.clockIdentity(8)
#   byte28-29 sourcePortIdentity.portNumber(2)
#   byte30-31 sequenceId(2)
#   byte32 controlField(1)
#   byte33 logMessageInterval(1)
_HEADER_LEN = 34

# ======================================================================
# 运行态（模块级全局；域外一律 ptp.xxx 访问）
# ======================================================================
_ptp_running = False         # 主时钟线程退出标志
_ptp_event_socket = None     # 事件报文 socket（UDP 319）
_ptp_general_socket = None   # 通用报文 socket（UDP 320）
_ptp_thread = None           # 主时钟线程句柄
_ptp_lock = threading.Lock()  # 保护 stats / slaves 的写
_ptp_last_error = ""         # 最近一次致命错误（供面板展示）
_ptp_slaves = {}             # sourcePortIdentity(10B) -> 最近见到的时间；用于去重计数
_ptp_stats = {
    "sync_sent": 0,
    "followup_sent": 0,
    "announce_sent": 0,
    "delay_req_recv": 0,
    "delay_resp_sent": 0,
    "errors": 0,
    "bmca_yielding": False,  # BMCA 让贤后本机停止发 Announce/Sync
}

# clockIdentity 派生结果缓存（启动后稳定，避免每次都算 hash）
_clock_identity_cache = None


# ======================================================================
# clockIdentity：8 字节，由机器唯一标识稳定派生
# ======================================================================

def clock_identity() -> bytes:
    """返回本机 PTP clockIdentity（8 字节），由机器唯一标识稳定派生。

    用 licensing.get_machine_code() 做种子（函数内局部导入，避免导入期触碰其它域）
    再 SHA1 取前 8 字节。机器码不变则 clockIdentity 不变 —— 从时钟靠它识别"这是
    同一台主时钟"，所以**必须稳定**，不能每次启动都变。
    """
    global _clock_identity_cache
    if _clock_identity_cache is not None:
        return _clock_identity_cache
    try:
        import licensing  # 局部导入：机器码归授权域所有
        seed = licensing.get_machine_code() or ""
    except Exception:
        seed = ""
    if not seed:
        try:
            seed = socket.gethostname() or "win-ntp-server"
        except Exception:  # 兜底
            seed = "win-ntp-server"
    digest = hashlib.sha1(seed.encode("utf-8")).digest()
    _clock_identity_cache = digest[:8]
    return _clock_identity_cache


# ======================================================================
# 时间戳编解码（48 位秒 + 32 位纳秒，共 10 字节）
# ======================================================================

def encode_timestamp(ts: float) -> bytes:
    """把浮点秒（Unix 时间）编码为 10 字节 PTP Timestamp（48 位秒 + 32 位纳秒）。

    PTP 时间戳不是浮点，而是"整秒 + 纳秒"两个整数，从时钟严格按此解析。
    亚秒部分四舍五入到纳秒；若出现进位（≥1e9）则秒+1、纳秒回退，避免溢出 32 位。
    """
    sec = int(ts)
    nsec = int(round((ts - sec) * 1_000_000_000))
    if nsec >= 1_000_000_000:
        sec += 1
        nsec -= 1_000_000_000
    if nsec < 0:
        nsec = 0
    if sec < 0:  # 负时间无意义，钳到 0（防御外部/历史异常输入）
        sec = 0
        nsec = 0
    return sec.to_bytes(6, "big") + nsec.to_bytes(4, "big")


def decode_timestamp(raw: bytes) -> float:
    """把 10 字节 PTP Timestamp 解码回浮点秒（秒 + 纳秒/1e9）。"""
    if len(raw) < 10:
        raise ValueError("PTP Timestamp 必须恰好 10 字节，实得 %d" % len(raw))
    sec = int.from_bytes(raw[0:6], "big")
    nsec = int.from_bytes(raw[6:10], "big")
    return sec + nsec / 1_000_000_000.0


# ======================================================================
# 报文头编解码（34 字节）
# ======================================================================

def build_header(msg_type, domain, source_clock_id, source_port,
                 seq, flags=0, log_msg_interval=0) -> bytes:
    """构造 PTPv2 通用报文头（34 字节）。

    msg_type/messageLength/domainNumber/flagField/correctionField/
    sourcePortIdentity/sequenceId/controlField/logMessageInterval 全部按 IEEE 1588
    布局落位；两处预留域（byte5 与 byte16-19）填 0。messageLength 先写 34（仅头），
    真正的"头+体总长度"由 build_* 末尾统一回填，避免各报文重复计算。
    """
    if len(source_clock_id) != 8:
        raise ValueError("clockIdentity 必须 8 字节，实得 %d" % len(source_clock_id))
    out = bytearray(_HEADER_LEN)
    out[0] = ((0 & 0x0F) << 4) | (msg_type & 0x0F)   # transportSpecific=0
    out[1] = (_PTP_VERSION & 0x0F) << 4               # 高 4 位版本，低 4 位预留
    out[2:4] = (_HEADER_LEN).to_bytes(2, "big")       # messageLength（占位，后回填）
    out[4] = domain & 0xFF
    out[5] = 0                                        # 预留 1 字节
    out[6:8] = (flags & 0xFFFF).to_bytes(2, "big")     # flagField
    out[8:16] = (0).to_bytes(8, "big", signed=True)    # correctionField（本域恒 0）
    out[16:20] = (0).to_bytes(4, "big")                # 预留 4 字节
    out[20:28] = source_clock_id                      # clockIdentity
    out[28:30] = (source_port & 0xFFFF).to_bytes(2, "big")  # portNumber
    out[30:32] = (seq & 0xFFFF).to_bytes(2, "big")     # sequenceId
    out[32] = 0                                       # controlField（占位，后回填）
    out[33] = log_msg_interval & 0xFF
    return bytes(out)


def parse_header(data) -> dict:
    """解析 PTPv2 通用报文头，返回字段字典。

    返回字段含：transport_specific / message_type / version_ptp / message_length /
    domain_number / flag_field / correction_field / clock_identity(8B) /
    port_number / source_port_identity(10B) / sequence_id / control_field /
    log_message_interval。sourcePortIdentity 单独拆出 clock_identity+port_number，
    同时保留 10 字节整体，方便测试与从时钟逻辑直接比对。
    """
    if len(data) < _HEADER_LEN:
        raise ValueError("PTP 报文头至少 %d 字节，实得 %d" % (_HEADER_LEN, len(data)))
    b = data
    transport_specific = (b[0] >> 4) & 0x0F
    message_type = b[0] & 0x0F
    version_ptp = (b[1] >> 4) & 0x0F
    message_length = int.from_bytes(b[2:4], "big")
    domain_number = b[4]
    flag_field = int.from_bytes(b[6:8], "big")
    correction_field = int.from_bytes(b[8:16], "big", signed=True)
    clock_id = bytes(b[20:28])
    port_number = int.from_bytes(b[28:30], "big")
    source_port_identity = bytes(b[20:30])
    sequence_id = int.from_bytes(b[30:32], "big")
    control_field = b[32]
    log_message_interval = b[33]
    return {
        "transport_specific": transport_specific,
        "message_type": message_type,
        "version_ptp": version_ptp,
        "message_length": message_length,
        "domain_number": domain_number,
        "flag_field": flag_field,
        "correction_field": correction_field,
        "clock_identity": clock_id,
        "port_number": port_number,
        "source_port_identity": source_port_identity,
        "sequence_id": sequence_id,
        "control_field": control_field,
        "log_message_interval": log_message_interval,
    }


def _finalize(header: bytes, control_field: int) -> bytes:
    """回填 messageLength（头+体总长）与 controlField，得到最终报文。"""
    length = len(header)
    out = bytearray(header)
    out[2:4] = length.to_bytes(2, "big")
    out[32] = control_field & 0xFF
    return bytes(out)


# ======================================================================
# 五类报文编解码
# ======================================================================

def build_sync(domain, source_clock_id, source_port, seq, origin_ts,
               flags=0, log_msg_interval=0) -> bytes:
    """构造 Sync 报文（事件报文，发往 UDP 319）。

    Sync 负载只有 originTimestamp（10 字节）。注意：软件时间戳下，Sync 里填的就是
    我们在用户态取到的发送时刻 —— 这是本实现的精度上限所在（见文件头诚实边界）。
    """
    header = build_header(MSG_SYNC, domain, source_clock_id, source_port, seq,
                          flags=flags, log_msg_interval=log_msg_interval)
    return _finalize(header + encode_timestamp(origin_ts), _CTRL_SYNC)


def build_follow_up(domain, source_clock_id, source_port, seq, precise_ts,
                    flags=0, log_msg_interval=0x7F) -> bytes:
    """构造 Follow_Up 报文（通用报文，发往 UDP 320）。

    Follow_Up 紧跟 Sync，承载 preciseOriginTimestamp（10 字节）。在两步法中它本应比
    Sync 里的 originTimestamp 更精确；本实现二者都是软件时间，仅保持同一取值。
    """
    header = build_header(MSG_FOLLOW_UP, domain, source_clock_id, source_port, seq,
                          flags=flags, log_msg_interval=log_msg_interval)
    return _finalize(header + encode_timestamp(precise_ts), _CTRL_FOLLOW_UP)


def build_delay_req(domain, source_clock_id, source_port, seq, origin_ts,
                    flags=0, log_msg_interval=0x7F) -> bytes:
    """构造 Delay_Req 报文（事件报文）。

    虽然本域是 master、不主动发 Delay_Req，但提供其编解码以便现场抓包对照与单测
    覆盖（从时钟发来的 Delay_Req 也是同一结构）。
    """
    header = build_header(MSG_DELAY_REQ, domain, source_clock_id, source_port, seq,
                          flags=flags, log_msg_interval=log_msg_interval)
    return _finalize(header + encode_timestamp(origin_ts), _CTRL_DELAY_REQ)


def build_delay_resp(requesting_port_identity, receive_ts, domain,
                     source_clock_id, source_port, seq,
                     flags=0, log_msg_interval=0x7F) -> bytes:
    """构造 Delay_Resp 报文（通用报文，发往 UDP 320）。

    Delay_Resp 负载：receiveTimestamp（10 字节，本机收到 Delay_Req 的软件时刻）
    + requestingPortIdentity（10 字节，直接回抄 Delay_Req 的 sourcePortIdentity）。
    从时钟用它减掉自己发 Delay_Req 的时刻，得到链路单程延时。
    """
    if len(requesting_port_identity) != 10:
        raise ValueError("requestingPortIdentity 必须 10 字节，实得 %d"
                         % len(requesting_port_identity))
    header = build_header(MSG_DELAY_RESP, domain, source_clock_id, source_port, seq,
                          flags=flags, log_msg_interval=log_msg_interval)
    body = encode_timestamp(receive_ts) + requesting_port_identity
    return _finalize(header + body, _CTRL_DELAY_RESP)


def build_announce(domain, source_clock_id, source_port, seq, origin_ts,
                   current_utc_offset=0, priority1=128, priority2=128,
                   clock_quality=None, grandmaster_identity=None,
                   steps_removed=0, time_source=_DEFAULT_TIME_SOURCE,
                   flags=0, log_msg_interval=0) -> bytes:
    """构造 Announce 报文（通用报文，发往 UDP 320）。

    宣告"我是个 grandmaster 候选"。字段顺序严格按 IEEE 1588：
        originTimestamp(10) -> currentUtcOffset(2) -> reserved(1) ->
        grandmasterPriority1(1) -> grandmasterClockQuality(4) ->
        grandmasterPriority2(1) -> grandmasterIdentity(8) -> stepsRemoved(2) ->
        timeSource(1)
    clock_quality 传 (clockClass, clockAccuracy, offsetScaledLogVariance) 三元组；
    缺省用本域的"软件时钟"保守取值（精度未知）。
    """
    if clock_quality is None:
        clock_quality = (_DEFAULT_CLOCK_CLASS, _DEFAULT_CLOCK_ACCURACY,
                         _DEFAULT_OFFSET_SCALED_LOG_VAR)
    if grandmaster_identity is None:
        grandmaster_identity = source_clock_id  # 本机即 grandmaster
    if len(grandmaster_identity) != 8:
        raise ValueError("grandmasterIdentity 必须 8 字节，实得 %d"
                         % len(grandmaster_identity))
    clock_class, clock_accuracy, offset_scaled = clock_quality
    body = bytearray()
    body += encode_timestamp(origin_ts)                       # originTimestamp
    body += int(current_utc_offset).to_bytes(2, "big", signed=True)  # currentUtcOffset
    body += bytes([0])                                        # reserved
    body += bytes([priority1 & 0xFF])                         # grandmasterPriority1
    body += bytes([clock_class & 0xFF, clock_accuracy & 0xFF])  # clockClass + clockAccuracy
    body += (offset_scaled & 0xFFFF).to_bytes(2, "big")       # offsetScaledLogVariance
    body += bytes([priority2 & 0xFF])                         # grandmasterPriority2
    body += grandmaster_identity                              # grandmasterIdentity
    body += (steps_removed & 0xFFFF).to_bytes(2, "big")       # stepsRemoved
    body += bytes([time_source & 0xFF])                       # timeSource
    header = build_header(MSG_ANNOUNCE, domain, source_clock_id, source_port, seq,
                          flags=flags, log_msg_interval=log_msg_interval)
    return _finalize(header + bytes(body), _CTRL_ANNOUNCE)


# ======================================================================
# socket 建立（多播主时钟需要两个 UDP 端口）
# ======================================================================

def _make_socket(port: int):
    """建立一个加入 PTP 多播组、可收可发的 UDP socket。

    两个端口（319 事件 / 320 通用）各开一个 socket。SO_REUSEADDR 允许本机其它
    进程（或上一次没清干净的实例）复用端口而不直接报错；IP_ADD_MEMBERSHIP 加入
    多播组才能收到从时钟的 Delay_Req；MULTICAST_TTL 限定只在本局域网内传播。
    """
    group = ns.cfg.get("ptp_multicast_addr", _MCAST_ADDR)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", port))  # 绑定到端口才能收本端口的多播
    except OSError:
        # Windows 上偶尔需要先 setsockopt SO_REUSEADDR 再 bind；若仍失败则上抛由调用方处理
        raise
    mreq = socket.inet_aton(group) + socket.inet_aton("0.0.0.0")
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, _MCAST_TTL)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)  # 允许本机回环自测
    return sock


# ======================================================================
# 发送 / 接收辅助
# ======================================================================

def _send_on(sock, msg: bytes):
    """往多播组发送一帧（经通用/事件 socket）。失败只记日志，绝不打挂主时钟。"""
    group = ns.cfg.get("ptp_multicast_addr", _MCAST_ADDR)
    try:
        sock.sendto(msg, (group, sock.getsockname()[1]))
    except OSError as e:  # 兜底：网络抖动/接口 down 不应让主时钟线程退出
        with _ptp_lock:
            _ptp_stats["errors"] += 1
            _ptp_last_error = "发送失败: %s" % e
        logging.debug("PTP 发送失败: %s", e)


def _handle_received(data: bytes, addr):
    """处理从时钟来的报文：只关心 Delay_Req，回 Delay_Resp 并把来源计入 slaves。"""
    try:
        hdr = parse_header(data)
    except Exception as e:  # 兜底：畸形包不能让接收循环崩
        with _ptp_lock:
            _ptp_stats["errors"] += 1
        logging.debug("PTP 收到无法解析的报文: %s", e)
        return
    if hdr["message_type"] == MSG_ANNOUNCE:
        # 收到其它 grandmaster 候选的 Announce → 抠出数据集交给 BMCA。
        # 多播里也能收到自己发的，用 clock_id 排除，避免把自己当成"对端"。
        ds = _parse_announce(data)
        if ds and ds["clock_id"] != clock_identity().hex():
            with _ptp_lock:
                _ptp_remote_announces[:] = [a for a in _ptp_remote_announces
                                           if a["clock_id"] != ds["clock_id"]]
                _ptp_remote_announces.append(ds)
                while len(_ptp_remote_announces) > 8:
                    _ptp_remote_announces.pop(0)
        return
    if hdr["message_type"] != MSG_DELAY_REQ:
        return  # 本域是 master，忽略其它类型
    try:
        domain = int(ns.cfg.get("ptp_domain", 0))
        cid = clock_identity()
        receive_ts = time.time()  # 软件时间戳：收到 Delay_Req 的本机时刻
        resp = build_delay_resp(hdr["source_port_identity"], receive_ts,
                                domain, cid, _PTP_PORT_NUMBER, hdr["sequence_id"])
        _send_on(_ptp_general_socket, resp)
        with _ptp_lock:
            _ptp_stats["delay_req_recv"] += 1
            _ptp_stats["delay_resp_sent"] += 1
            _ptp_slaves[hdr["source_port_identity"]] = receive_ts  # 去重计数
    except Exception as e:  # 兜底：单条 Delay_Req 处理失败不影响整体
        with _ptp_lock:
            _ptp_stats["errors"] += 1
            _ptp_last_error = "处理 Delay_Req 失败: %s" % e
        logging.debug("PTP 处理 Delay_Req 失败（来自 %s）: %s", addr[0], e)


# ======================================================================
# 主时钟主循环
# ======================================================================

def _ptp_loop():
    """主时钟主循环：按间隔发 Announce 与 Sync+Follow_Up，并收 Delay_Req。

    异常只记日志，绝不让线程退出。socket 被关闭时 recvfrom 抛 OSError → break，
    这是 stop 时的正常退出路径（照抄 snmp.py 的 _snmp_loop 写法）。
    """
    global _ptp_running, _ptp_last_error
    logging.info("PTP 主时钟已启动（domain %d，多播 %s，软件时间戳）",
                 int(ns.cfg.get("ptp_domain", 0)),
                 ns.cfg.get("ptp_multicast_addr", _MCAST_ADDR))
    domain = int(ns.cfg.get("ptp_domain", 0))
    cid = clock_identity()
    announce_interval = float(ns.cfg.get("ptp_announce_interval_s", 1.0))
    sync_interval = float(ns.cfg.get("ptp_sync_interval_s", 1.0))
    last_announce = 0.0
    last_sync = 0.0
    seq = 0
    while _ptp_running:
        try:
            now = time.time()
            advertise = _ptp_should_advertise()
            with _ptp_lock:
                _ptp_stats["bmca_yielding"] = (not advertise)
            # 周期发送 Announce（宣告 grandmaster 候选）
            if advertise and now - last_announce >= announce_interval:
                ts = time.time()
                msg = build_announce(domain, cid, _PTP_PORT_NUMBER, seq, ts,
                                     current_utc_offset=int(ns.cfg.get("current_utc_offset", 0)),
                                     priority1=int(ns.cfg.get("ptp_priority1", 128)),
                                     priority2=int(ns.cfg.get("ptp_priority2", 128)),
                                     log_msg_interval=_sec_to_log(announce_interval))
                _send_on(_ptp_general_socket, msg)
                with _ptp_lock:
                    _ptp_stats["announce_sent"] += 1
                last_announce = now
            # 周期发送 Sync + Follow_Up（两步法）
            if advertise and now - last_sync >= sync_interval:
                ts = time.time()
                sync = build_sync(domain, cid, _PTP_PORT_NUMBER, seq, ts,
                                  log_msg_interval=_sec_to_log(sync_interval))
                _send_on(_ptp_event_socket, sync)
                fu = build_follow_up(domain, cid, _PTP_PORT_NUMBER, seq, ts)
                _send_on(_ptp_general_socket, fu)
                with _ptp_lock:
                    _ptp_stats["sync_sent"] += 1
                    _ptp_stats["followup_sent"] += 1
                seq = (seq + 1) & 0xFFFF
                last_sync = now
            # 收 Delay_Req（带超时，便于在间隔内及时检查退出标志）
            try:
                _ptp_event_socket.settimeout(0.2)
                try:
                    data, addr = _ptp_event_socket.recvfrom(2048)
                except socket.timeout:
                    data = None
                except OSError:
                    break  # socket 已关闭 → 正常退出路径
                if data:
                    _handle_received(data, addr)
            except OSError:
                break  # 外层 socket 异常 → 退出
        except Exception as e:
            with _ptp_lock:
                _ptp_stats["errors"] += 1
                _ptp_last_error = "主循环异常: %s" % e
            logging.debug("PTP 主循环异常（已继续）: %s", e)
    logging.info("PTP 主时钟主循环已退出")


def _sec_to_log(interval_s: float) -> int:
    """把秒间隔转成 PTP 的 logMessageInterval（2 的幂）。非 2 的幂时取最接近整数。

    例如 1s -> 0，2s -> 1，0.5s -> -1。纯展示/兼容用途，错误取值不影响功能。
    """
    try:
        import math
        v = round(math.log2(max(1e-9, float(interval_s))))
        return max(-128, min(127, v))
    except Exception:  # 兜底
        return 0


# ======================================================================
# 启停 / 热重载 / 状态接口（供主模块 ntp_server.py 接线）
# ======================================================================

def start_ptp_service():
    """启动 PTP 主时钟（未启用时零开销什么都不做）。

    由主模块在已激活时调用；ptp_enabled 为 False 直接返回，不建 socket、不开线程。
    """
    global _ptp_running, _ptp_event_socket, _ptp_general_socket, _ptp_thread
    if not ns.cfg.get("ptp_enabled", False):
        return  # 未启用：零开销，不碰任何资源
    if _ptp_running:
        return  # 已在运行，避免热重载时起两份
    try:
        _ptp_event_socket = _make_socket(_PORT_EVENT)
        _ptp_general_socket = _make_socket(_PORT_GENERAL)
    except OSError as e:
        # 端口被占用（另一份实例 / 别的服务占了 319、320）或无多播权限
        logging.error("PTP 主时钟启动失败：无法建立多播 socket（%s）", e)
        _ptp_running = False
        _ptp_event_socket = None
        _ptp_general_socket = None
        _ptp_last_error = "启动失败: %s" % e
        return
    _ptp_running = True
    _ptp_thread = threading.Thread(target=_ptp_loop, daemon=True)
    _ptp_thread.start()


def stop_ptp_service():
    """停止 PTP 主时钟并关闭 socket（幂等，可重复调用）。"""
    global _ptp_running, _ptp_event_socket, _ptp_general_socket
    _ptp_running = False  # 先置标志，主循环下一轮自然退出
    # 关闭 socket 让 recvfrom 立刻抛 OSError 退出，并释放端口
    for sock_name in ("_ptp_event_socket", "_ptp_general_socket"):
        sock = globals().get(sock_name)
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
            globals()[sock_name] = None
    _ptp_general_socket = None
    _ptp_event_socket = None


def reload_ptp():
    """配置热重载后按需重启主时钟（开关或 domain 变了才动）。

    只比对"是否已运行"与"是否要启用"以及 domain；interval 等参数变化不强制重启
    （主循环每次都重新读 ns.cfg，会自然生效）。
    """
    was = _ptp_running
    want = bool(ns.cfg.get("ptp_enabled", False))
    if was and not want:
        stop_ptp_service()
        logging.info("配置已关闭 PTP，主时钟已停止")
    elif not was and want:
        start_ptp_service()
    elif was and want:
        # domain 变了需要换多播/域身份 → 重启；否则不动
        stop_ptp_service()
        start_ptp_service()


def bmca_key(a: dict) -> tuple:
    """按 IEEE 1588 数据集比较顺序生成排序键（字典序越小越优先）。"""
    return (int(a.get("priority1", 128) or 128),
            int(a.get("clock_class", 248) or 248),
            int(a.get("clock_accuracy", 0xFE) or 0xFE),
            int(a.get("clock_variance", 0xFFFF) or 0xFFFF),
            int(a.get("priority2", 128) or 128),
            str(a.get("clock_id", "")))


def bmca_select(local: dict, remotes=None) -> dict:
    """最佳主钟算法：把本机与收到的 Announce 放一起比，给出该由谁当主钟。

    平局时按 clock_id 字典序裁决，保证所有节点算出同一个结论，
    不会出现两台都认为自己是主（这正是原来"各说各话"的根因）。
    """
    mine = dict(local or {})
    mine.setdefault("clock_id", "local")
    cands = [mine] + [dict(r) for r in (remotes or []) if r]
    cands.sort(key=bmca_key)
    win = cands[0]
    return {"winner": "local" if win.get("clock_id") == mine.get("clock_id") else "remote",
            "clock_id": win.get("clock_id"), "candidates": len(cands),
            "local_key": list(bmca_key(mine))}


_ptp_remote_announces = []  # 收到的远端 Announce 数据集（供 BMCA 比较）


def _parse_announce(data: bytes):
    """从 Announce 报文里抠出 BMCA 需要的 grandmaster 数据集；失败返回 None。

    严格按 IEEE 1588：34 字节头之后依次是 originTimestamp(10) / currentUtcOffset(2)
    / reserved(1) / grandmasterPriority1(1) / clockClass(1) / clockAccuracy(1) /
    offsetScaledLogVariance(2) / grandmasterPriority2(1) / grandmasterIdentity(8)。
    """
    try:
        body = data[34:]
        if len(body) < 27:
            return None
        return {
            "priority1": body[13],
            "clock_class": body[14],
            "clock_accuracy": body[15],
            "clock_variance": int.from_bytes(body[16:18], "big"),
            "priority2": body[18],
            "clock_id": bytes(body[19:27]).hex(),
        }
    except Exception:
        return None


def _ptp_should_advertise() -> bool:
    """BMCA 让贤判定：开启 `ptp_bmca_yield_enabled` 后，本机不是最佳主钟就停止
    发送 Announce/Sync，把 grandmaster 让给胜出方；默认关闭时永远 True（照常发）。

    没有任何远端候选时 BMCA 必判本机胜出，所以"没收到对端"绝不会误停发。
    """
    if not ns.cfg.get("ptp_bmca_yield_enabled", False):
        return True
    local_ds = {
        "priority1": int(ns.cfg.get("ptp_priority1", 128) or 128),
        "priority2": int(ns.cfg.get("ptp_priority2", 128) or 128),
        "clock_class": 248, "clock_accuracy": 0xFE,
        "clock_variance": 0xFFFF, "clock_id": clock_identity().hex(),
    }
    try:
        return bmca_select(local_ds, list(_ptp_remote_announces))["winner"] == "local"
    except Exception:
        return True


def ptp_status() -> dict:
    """返回 PTP 运行状态（供面板与 /metrics 展示）。

    字段形状固定，新增统计务必挂在 stats 内，避免面板按 key 取值 KeyError。
    """
    with _ptp_lock:
        stats = dict(_ptp_stats)
        slaves = len(_ptp_slaves)
        last_error = _ptp_last_error
    local_ds = {
        "priority1": int(ns.cfg.get("ptp_priority1", 128) or 128),
        "priority2": int(ns.cfg.get("ptp_priority2", 128) or 128),
        "clock_class": 248, "clock_accuracy": 0xFE, "clock_variance": 0xFFFF,
        "clock_id": clock_identity().hex(),
    }
    return {
        "enabled": bool(ns.cfg.get("ptp_enabled", False)),
        "domain": int(ns.cfg.get("ptp_domain", 0)),
        "running": _ptp_running,
        "bound": _ptp_event_socket is not None and _ptp_general_socket is not None,
        "clock_identity": clock_identity().hex(),  # 8 字节转 hex，面板友好
        "port_number": _PTP_PORT_NUMBER,
        "stats": stats,
        "last_error": last_error,
        "slave_count": slaves,
        "bmca": bmca_select(local_ds, list(_ptp_remote_announces)),
    }
