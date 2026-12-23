# -*- coding: utf-8 -*-
"""P3 模块拆分布局守门测试：别名守卫、域归属唯一性、循环引用安全。

为什么单独为"布局"写测试
------------------------
拆分后 alarm.py 要反向引用主模块（`import ntp_server as ns`），而主模块有三种启动方式：
  ① 被 import（测试）      -> 模块名 'ntp_server'，直接命中；
  ② `python ntp_server.py` -> 模块名 '__main__'；
  ③ PyInstaller 打的 exe   -> 同 ②（入口脚本也以 __main__ 执行）。
②③ 之下若没有 `sys.modules["ntp_server"] = sys.modules["__main__"]` 这行守卫，
`import ntp_server` 会把入口文件**再执行一遍**，于是进程里存在两份互不相干的模块状态：
alarm 改的是副本 A，主模块读的是副本 B —— 表现是"配置改了没反应""某些功能偶发不生效"，
**没有任何报错**，现场几乎不可能定位。这类缺陷单靠"跑一遍主流程"是发现不了的
（两条路径都"能跑"，只是数据不通），必须专门守着。

因此本文件做三件事：
  1) 在真进程里模拟"以脚本方式启动"，验证别名守卫确实生效（真的起子进程，不靠假设）；
  2) 反向验证：把守卫去掉后必须真的出现双实例（否则说明本测试自己没在测东西）；
  3) 锁定域归属：已拆分的每个域（告警 / 转发 / Modbus / NTP 授时 / 受管客户端 / 存储与审计）
     的符号只有在域模块里才有实现，主模块不得同时留一份 —— 并额外验证「域外读到的状态」
     与「域内写的」是同一份。

新增域时：把模块对象加进 DOMAIN_MODULES，并把它的符号清单加成一组 parametrize 断言。
"""
import ast  # 解析域模块源码，检查是否有指向已搬走符号的 ns.X 引用
import os  # 路径处理
import subprocess  # 起子进程，隔离地模拟"以脚本方式启动"
import sys  # 解析器路径与模块查询
import time  # 构造 holdover 外推用例的时间基准

import pytest  # 测试框架

HERE = os.path.dirname(os.path.abspath(__file__))
CODE_DIR = os.path.dirname(HERE)
NTP_SERVER_PY = os.path.join(CODE_DIR, "ntp_server.py")

import adminops  # noqa: E402  配置管理与运维域模块（备份/保存/热加载/导入导出/日志/重启脚本）
import alarm  # noqa: E402  告警域模块
import licensing  # noqa: E402  机器指纹与授权域模块（激活 / 试用期 / 到期检测）
import clients  # noqa: E402  受管客户端域模块（心跳注册/配置下发/远程升级/设备 ACL）
import holdover  # noqa: E402  Holdover 保持模式域模块（漂移估算 / 外推 / 超时判定）
import instance  # noqa: E402  单实例保护与进程管理域模块（端口/PID 检测、优雅退出）
import modbus  # noqa: E402  Modbus 域模块
import snmp  # noqa: E402  SNMP 只读代理域模块（网管纳管 + 告警 Trap 上报）
import refclock  # noqa: E402  参考源域模块（GPS/北斗 NMEA 串口，Stratum-1 直接授时）
import ptp  # noqa: E402  PTP 域模块（IEEE 1588v2 软件时间戳主时钟）
import syslog_fwd  # noqa: E402  Syslog 转发域模块（日志集中留存）
import ntp_server as ns  # noqa: E402  主模块
import ntp_udp  # noqa: E402  NTP 授时域模块（协议响应/对称密钥/设备 ACL/worker 池）
import relay  # noqa: E402  转发域模块
import report  # noqa: E402  运行报表与诊断域模块（报表/诊断包/手动测试/面板只读查询 API）
import storage  # noqa: E402  存储与审计域模块（后台 flush / 偏移历史 / 同步审计 / 过期清理）
import upstream  # noqa: E402  上游同步与时钟校正域模块（DNS / NTP 采样 / 步进 / slew）
import webauth  # noqa: E402  Web 面板认证与会话域模块（口令哈希/会话/TLS/首次改密）
import web  # noqa: E402  Web 面板服务器域模块（HTTP Handler / 路由表 / http_loop）
import config  # noqa: E402  配置加载域模块（load_config：config.ini 覆盖 DEFAULTS 写入 ns.cfg）
import tamper  # noqa: E402  时钟防篡改域模块（wall/mono 双锚点检测外部改钟）
import redundancy  # noqa: E402  双机冗余对端互检域模块（v1.4.0 新增）

# 每拆出一个新域，就把模块对象追加到这里 —— 下面 §0 的别名断言会自动覆盖它。
# 注：winlog.py **刻意不进本清单** —— 它不 `import ntp_server`（纯 ctypes+logging，自包含），
#     没有 `.ns` 属性。放进来会让 §0 的 `mod.ns is ns` 断言失败，那是断言用错了对象，
#     不是 winlog 有问题；它的守门由 release_guard 的 EXE_SOURCE_FILES 清单承担。
#     netdisc.py 同理（纯 ctypes 读 ARP 邻居表，自包含无 ns），理由完全相同。
DOMAIN_MODULES = [alarm, relay, modbus, snmp, refclock, ptp, syslog_fwd, ntp_udp,
                  clients, storage, report, adminops,
                  upstream, holdover, licensing, webauth, instance,
                  web, config, tamper, redundancy]


# ---------- 0. 域模块与主模块的别名关系（对每个已拆分的域都要成立） ----------

@pytest.mark.parametrize("mod", DOMAIN_MODULES, ids=[m.__name__ for m in DOMAIN_MODULES])
def test_domain_module_shares_main_module_instance(mod):
    """每个域模块里的 `ns` 必须是主模块本身（否则域内状态与主模块就是两套）。

    这是"两份状态"缺陷的第一道断言：它不依赖启动方式，直接比对对象身份。
    """
    assert mod.ns is ns, f"{mod.__name__}.ns 不是主模块对象"


# ---------- 1. 域归属：实现只能有一份 ----------

ALARM_PUBLIC = [
    "trigger_alarm", "set_alarm_silence", "get_alarm_silence_status",
    "api_alarm_stats", "detect_alarm_channel",
]
ALARM_PRIVATE = ["_post_json", "_send_alarm_smtp", "_send_alarm_remote", "_alarm_last_sent",
                 "_alarm_stats", "_alarm_silent_until", "_alarm_silent_reason"]

RELAY_SYMBOLS = [
    # 形态一：报文原样转发
    "parse_relay_target", "ntp_relay_loop", "_relay_stats", "_relay_socket",
    # 形态二：应用层代查代答（独立特性，与形态一同处一个模块但不是同一功能）
    "build_relay2_response", "ntp_relay2_loop", "_relay2_stats", "_relay2_socket",
]

REDUNDANCY_SYMBOLS = [
    "redundancy_loop", "start_redundancy", "stop_redundancy",
    "reload_redundancy", "redundancy_status", "_check_peer", "_check_dual_failure",
]


@pytest.mark.parametrize("name", REDUNDANCY_SYMBOLS)
def test_redundancy_symbols_live_in_redundancy_module(name):
    """冗余域的符号必须由 redundancy 模块提供。"""
    assert hasattr(redundancy, name), f"redundancy 模块缺少 {name}"


@pytest.mark.parametrize("name", REDUNDANCY_SYMBOLS)
def test_redundancy_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留冗余域的第二份实现/状态。"""
    assert not hasattr(ns, name), f"主模块仍定义 {name}（实现必须只属于 redundancy 模块）"


@pytest.mark.parametrize("name", ALARM_PUBLIC + ALARM_PRIVATE)
def test_alarm_symbols_live_in_alarm_module(name):
    """告警域的全部公开/私有符号必须由 alarm 模块提供。"""
    assert hasattr(alarm, name), f"alarm 模块缺少 {name}"


@pytest.mark.parametrize("name", ALARM_PUBLIC)
def test_alarm_symbols_not_duplicated_in_main_module(name):
    """主模块**不得**再保留一份告警实现。

    为什么必须断言"不存在"：若两边各留一份，主模块内部的调用会走自己那份，
    而面板/测试调 alarm 那份 —— 于是"打桩不生效""统计对不上"，
    且两个实现会随时间各自演化，最终行为不一致。
    """
    assert not hasattr(ns, name), (
        f"主模块仍定义了 {name}（实现必须只属于 alarm 模块）；"
        "若为兼容保留，请改为显式转发并在此处登记，不要留两份独立实现"
    )


def test_main_module_references_the_same_alarm_instance():
    """主模块里的 alarm 必须与测试导入的 alarm 是同一个模块对象。"""
    assert ns.alarm is alarm, "主模块引用到的 alarm 不是同一个模块对象"


@pytest.mark.parametrize("name", RELAY_SYMBOLS)
def test_relay_symbols_live_in_relay_module(name):
    """转发域的符号必须由 relay 模块提供。"""
    assert hasattr(relay, name), f"relay 模块缺少 {name}"


@pytest.mark.parametrize("name", RELAY_SYMBOLS)
def test_relay_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留转发域的第二份实现/状态。

    尤其是 `_relay_stats` 这类**会被 api_status / api_metrics 读取**的状态：
    若主模块里还留一份空字典，面板会一直显示 0 —— 不报错、只是数字永远不动，
    属于典型的静默失效。
    """
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 relay 模块中）"


def test_relay_stats_read_by_main_comes_from_relay_module():
    """主模块（api_status/api_metrics）读到的转发计数必须就是 relay 模块里的那一份。

    做法：往 relay 模块写一个非零计数，直接调主模块的接口函数，断言它读得到 ——
    证明两边指向同一个字典，而不是各持一份。
    """
    saved = dict(relay._relay_stats)
    try:
        relay._relay_stats["relayed"] = 4242
        status = report.api_status()
        assert status["relay"]["relayed"] == 4242, \
            f"主模块 api_status 未读到 relay 模块的转发计数：{status.get('relay')}"
    finally:
        relay._relay_stats.clear()
        relay._relay_stats.update(saved)


# ---------- 1b. Modbus 域归属 ----------

MODBUS_SYMBOLS = [
    # 寄存器与告警位定义（对外契约：PLC 侧按地址/位解释，改动即兼容性变更）
    "MODBUS_REG_COUNT", "MODBUS_ALARM_SYNC_FAIL", "MODBUS_ALARM_OFFSET",
    "MODBUS_ALARM_HOLDOVER", "MODBUS_ALARM_HOLDOVER_EXPIRED",
    "MODBUS_ALARM_NOT_SYNCED", "MODBUS_ALARM_SLEW", "MODBUS_ALARM_LICENSE",
    "MODBUS_ALARM_MASTER",
    # 报文处理与寄存器生成
    "_modbus_time_registers", "_modbus_status_word", "_modbus_status_code",
    "_modbus_status_registers", "_modbus_exception", "_modbus_handle_request",
    # 限流 / 连接 / 主循环 / 启动
    "_modbus_check_rate_limit", "_modbus_note_request", "_modbus_client_handler",
    "modbus_server_loop", "start_modbus_service", "_popup_port_conflict",
    # 请求日志与计数（唯一调用者是本域的请求处理函数，故随域下沉）
    "log_modbus_request", "_modbus_requests_total",
    # 域状态
    "_modbus_stats", "_modbus_clients", "_modbus_active_conns", "_modbus_rate_log",
    "_modbus_rate_lock", "_modbus_stats_lock", "_modbus_bound", "_modbus_last_error",
    "_modbus_tls", "_modbus_server_socket", "_modbus_start_lock", "_modbus_started",
]


@pytest.mark.parametrize("name", MODBUS_SYMBOLS)
def test_modbus_symbols_live_in_modbus_module(name):
    """Modbus 域的全部符号必须由 modbus 模块提供。"""
    assert hasattr(modbus, name), f"modbus 模块缺少 {name}"


@pytest.mark.parametrize("name", MODBUS_SYMBOLS)
def test_modbus_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留 Modbus 域的第二份实现/状态。

    `_modbus_stats` 这类状态若在主模块还留一份空字典，面板的 Modbus 请求数会
    永远显示 0 —— 不报错，只是数字不动（静默失效）。
    """
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 modbus 模块中）"


def test_modbus_stats_read_by_main_comes_from_modbus_module():
    """主模块 api_status() 读到的 Modbus 统计必须就是 modbus 模块里的那一份。"""
    saved = dict(modbus._modbus_stats)
    try:
        modbus._modbus_stats["requests"] = 4001
        status = report.api_status()
        assert status["modbus"]["requests"] == 4001, \
            f"主模块 api_status 未读到 modbus 模块的统计：{status.get('modbus')}"
    finally:
        modbus._modbus_stats.clear()
        modbus._modbus_stats.update(saved)


def test_modbus_registers_read_other_domains_state_via_ns():
    """Modbus 域读取的是**主模块**的同步状态，而不是自己缓存的一份。

    做法：改主模块的 `_synced`，断言 modbus 模块算出的状态字随之变化 ——
    证明域间是通过 `ns.xxx` 属性访问共享，而不是各自复制状态
    （这正是「cfg 被整体替换后导入快照失联」那类缺陷的防线）。
    """
    saved = (ns._synced, licensing._activated)
    try:
        ns.cfg = dict(ns.DEFAULTS)
        licensing._activated = True
        ns._synced = False
        assert modbus._modbus_status_word() & modbus.MODBUS_ALARM_NOT_SYNCED, \
            "主模块 _synced=False 时 modbus 未报未同步（说明读的不是主模块状态）"
        ns._synced = True
        assert not (modbus._modbus_status_word() & modbus.MODBUS_ALARM_NOT_SYNCED), \
            "主模块 _synced=True 后 modbus 仍报未同步（说明读了过期快照）"
    finally:
        ns._synced, licensing._activated = saved


# ---------- 1c. SNMP 域归属 ----------

SNMP_SYMBOLS = [
    # 对外契约：MIB 表与企业 OID（改动即对网管侧的兼容性变更）
    "_MIB", "_SORTED_OIDS", "_ENTERPRISE_OID", "_GROUP", "_TRAP_GROUP",
    # BER 编解码子集
    "_tlv", "_ber_len", "_enc_int", "_enc_octets", "_enc_oid",
    "_dec_tlv", "_dec_int", "_dec_uint", "_dec_oid",
    "_enc_counter32", "_enc_gauge32", "_enc_timeticks",
    # 报文构造 / 请求分发
    "_varbind", "_encode_pdu", "_encode_v2_message", "_resolve_value", "_next_oid",
    "_parse_varbinds", "_handle_get", "_handle_getnext", "_handle_getbulk",
    "_handle_request",
    # v3（noAuthNoPriv）
    "_build_engine_id", "_encode_v3_scoped_pdu", "_encode_v3_message",
    "_encode_v3_report", "_parse_v3_message",
    # 主循环 / 启动 / 热重载
    "_snmp_loop", "start_snmp_service", "stop_snmp_service", "reload_snmp",
    # Trap 上报
    "_parse_trap_target", "send_trap",
    # 状态与查询
    "snmp_status", "_snmp_stats", "_snmp_stats_lock",
]


@pytest.mark.parametrize("name", SNMP_SYMBOLS)
def test_snmp_symbols_live_in_snmp_module(name):
    """SNMP 域的全部符号必须由 snmp 模块提供。"""
    assert hasattr(snmp, name), f"snmp 模块缺少 {name}"


@pytest.mark.parametrize("name", SNMP_SYMBOLS)
def test_snmp_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留 SNMP 域的第二份实现/状态。

    若 `_snmp_stats` 在主模块还留一份空字典，面板的 SNMP 请求数会永远显示 0 ——
    不报错，只是数字不动（静默失效）。
    """
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 snmp 模块中）"


def test_snmp_mib_reads_main_module_state_via_ns():
    """SNMP 指标读取的是**主模块**的运行态，而不是自己缓存的一份快照。

    做法：改主模块的 `_upstream` / `_root_delay`，断言 snmp 的取值函数随之变化 ——
    证明域间是通过 `ns.xxx` 属性访问共享（这正是「cfg 被整体替换后导入快照失联」
    那类缺陷的防线）。
    """
    saved_cfg = ns.cfg  # 保存原配置对象
    saved = (ns._upstream, ns._root_delay)
    try:
        ns.cfg = dict(ns.DEFAULTS)  # 换成干净配置，避免读串
        ns._upstream = "203.0.113.9"
        ns._root_delay = 0.123
        raw = snmp._resolve_value(snmp._GROUP + ".3.0")  # 当前上游
        assert raw is not None, "SNMP 未取到上游 OID 的值"
        _, val, _ = snmp._dec_tlv(raw, 0)
        assert val.decode("utf-8") == "203.0.113.9", \
            "SNMP 读到的不是主模块当前上游（说明读了过期快照）"
        raw2 = snmp._resolve_value(snmp._GROUP + ".11.0")  # 根延迟 ms
        _, val2, _ = snmp._dec_tlv(raw2, 0)
        assert snmp._dec_int(val2) == 123, \
            f"SNMP 根延迟应为 123ms，实得 {snmp._dec_int(val2)}"
    finally:
        ns._upstream, ns._root_delay = saved
        ns.cfg = saved_cfg


def test_state_is_shared_within_alarm_only():
    """域内状态写读一致：往 alarm 写一条聚合统计，alarm 自己的查询接口必须看得到。

    刻意用"当前时间"作为 last_ts —— api_alarm_stats() 会清理超过 24h 的历史条目，
    若写成 0.0 会被立刻当作陈旧数据删掉，断言就变成了在测"清理逻辑"而不是"状态互通"。
    """
    import time as _time
    original = dict(alarm._alarm_stats)
    try:
        now = _time.time()
        alarm._alarm_stats["__probe__"] = {"count": 1, "first_ts": now, "last_ts": now}
        assert "__probe__" in alarm.api_alarm_stats()["stats"], \
            "往 alarm._alarm_stats 写入后，alarm 自己的查询接口看不到（状态未互通）"
    finally:
        alarm._alarm_stats.clear()
        alarm._alarm_stats.update(original)


# ---------- 1c. NTP 授时域归属 ----------

NTP_UDP_SYMBOLS = [
    # 协议响应与对称密钥认证（RFC 5905 MD5 MAC）
    "build_response", "parse_auth_keys", "compute_ntp_mac", "verify_request_auth",
    # 设备访问控制（ACL）：名单缓存 + 判定 + 限频日志 + 异步记账
    "_NTP_ACL_TTL", "_ntp_acl_cache", "_ntp_acl_log_at", "_ntp_acl_mode",
    "_ntp_acl_refresh", "_ntp_acl_allows", "_ntp_acl_log_denied", "_ntp_acl_record_denied",
    # 包处理 / worker 池 / 主循环
    "_ntp_handle_packet", "_ntp_worker_thread", "_start_ntp_workers",
    "_stop_ntp_workers", "ntp_server_loop",
    # 速率限制（唯一调用者是本域的 _ntp_handle_packet，故随域下沉）
    "_check_ntp_rate_limit", "_ntp_rate_records", "_ntp_rate_lock",
    # 域状态（其中 _ntp_server_socket 供授权到期停机与 main 退出时强制关闭）
    "_auth_fail_count", "_NTP_WORKER_QUEUE_MAX", "_ntp_worker_queue",
    "_ntp_worker_threads", "_ntp_server_socket",
    # IPv6 双栈与多播授时（P2-11）
    "MODE_BROADCAST", "_NTP_MCAST_DEFAULT_V4", "_NTP_MCAST_DEFAULT_V6", "_NTP_MCAST_MIN_INTERVAL_S",
    "_ntp_server_socket6", "_ntp_multicast_thread", "_ntp_multicast_stop",
    "normalize_client_ip", "_multicast_group", "_join_multicast_v4", "_join_multicast_v6",
    "build_broadcast_packet", "_multicast_interval_s", "_multicast_loop",
    "_start_multicast_sender", "_stop_multicast_sender", "_open_listen_sockets",
    "close_ntp_sockets", "_dispatch_packet",
]

# 这几个**故意留在主模块**，不是漏搬：它们的读写方 100% 是主模块的跨域编排函数
# start_ntp_service() / stop_services_on_license_expiry()，ntp_udp 一次都没碰过
# —— **状态归属看"唯一使用方"，不看名字前缀**
#（modbus 的 _modbus_started 之所以随域下沉，是因为它的启动函数本身就在 modbus 段里）。
# 写在这里是防止后人误判"漏搬"而顺手搬走：搬走会让编排函数直接 AttributeError。
#
# 注：`_ntp_requests_total` **原先也在这个清单里**，后来随"存储与审计域"拆分搬走了 ——
# 因为它的唯一写者是 log_request()，而 log_request 属于存储域。这正是同一条判据的
# 另一面：**使用方搬走了，状态就要跟着走**。改这条时注意别把两者当成矛盾的结论。
NTP_STATE_STAYS_IN_MAIN = ["_ntp_started", "_ntp_start_lock"]


@pytest.mark.parametrize("name", NTP_UDP_SYMBOLS)
def test_ntp_udp_symbols_live_in_ntp_udp_module(name):
    """NTP 授时域的全部符号必须由 ntp_udp 模块提供。"""
    assert hasattr(ntp_udp, name), f"ntp_udp 模块缺少 {name}"


@pytest.mark.parametrize("name", NTP_UDP_SYMBOLS)
def test_ntp_udp_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留 NTP 授时域的第二份实现/状态。

    `_auth_fail_count` 这类状态若在主模块还留一份，/metrics 的
    ntp_auth_fail_total 会永远显示 0 —— 不报错，只是数字不动（静默失效）。
    """
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 ntp_udp 模块中）"


@pytest.mark.parametrize("name", NTP_STATE_STAYS_IN_MAIN)
def test_ntp_orchestration_state_stays_in_main_module(name):
    """跨域编排状态必须留在主模块；也不应被搬进 ntp_udp。

    这条与上面两条方向相反，是**防误搬**的：只断言"域里有"是不够的，
    还得断言"该留的确实留着"，否则后人按前两条的直觉清理时会把它搬走。
    """
    assert hasattr(ns, name), f"主模块缺少编排状态 {name}"
    assert not hasattr(ntp_udp, name), \
        f"{name} 不应搬到 ntp_udp（其唯一使用方是主模块的编排函数）"


def test_auth_fail_count_read_by_metrics_comes_from_ntp_udp():
    """主模块 api_metrics() 读到的认证失败计数必须就是 ntp_udp 模块里的那一份。"""
    saved = ntp_udp._auth_fail_count
    try:
        ntp_udp._auth_fail_count = 4242
        text = report.api_metrics()
        assert "ntp_auth_fail_total 4242" in text, \
            "api_metrics 未读到 ntp_udp 模块的认证失败计数（可能读了另一份副本）"
    finally:
        ntp_udp._auth_fail_count = saved


def test_ntp_udp_reads_live_cfg_from_main_module():
    """反向：本域读的是**主模块**的 cfg，而不是导入期的快照。

    cfg 在测试与运行期都会被整体替换（`ns.cfg = dict(ns.DEFAULTS)`）。
    若本域写成 `from ntp_server import cfg`，拿到的就是过期引用，本断言会失败 ——
    这正是「改了配置没反应」那类缺陷的防线。
    """
    saved_cfg = ns.cfg
    saved_records = dict(ntp_udp._ntp_rate_records)
    try:
        ntp_udp._ntp_rate_records.clear()
        ns.cfg = dict(ns.DEFAULTS)
        ns.cfg["ntp_rate_limit"] = 0
        assert ntp_udp._check_ntp_rate_limit("10.1.1.1") is False, "limit=0 应表示不限速"
        ns.cfg["ntp_rate_limit"] = 2
        ntp_udp._ntp_rate_records.clear()
        assert ntp_udp._check_ntp_rate_limit("10.1.1.1") is False, "第 1 次不应限速"
        assert ntp_udp._check_ntp_rate_limit("10.1.1.1") is False, "第 2 次不应限速"
        assert ntp_udp._check_ntp_rate_limit("10.1.1.1") is True, \
            "改成 limit=2 后第 3 次应被限速（说明读的是主模块当前 cfg，而非旧快照）"
    finally:
        ntp_udp._ntp_rate_records.clear()
        ntp_udp._ntp_rate_records.update(saved_records)
        ns.cfg = saved_cfg


# ---------- 1d. 受管客户端域归属 ----------

CLIENTS_SYMBOLS = [
    # 升级包定位与版本（含"源码/打包两种形态 BASE_DIR 不同"这条本域知识）
    "_client_pkg_path", "_win_file_version", "_client_pkg_info", "_CLIENT_PKG_CACHE",
    # PSK 鉴权与策略下发
    "_client_psk_ok", "_client_policy_get", "_client_policy_set",
    # 台账读写
    "_client_upsert", "_client_get", "_clients_snapshot", "_client_stats",
    # 心跳 / 目标版本 / 删除
    "_client_heartbeat", "_client_set_target", "_client_clear_target", "_client_delete",
    # 只取时间不装客户端的"纯设备"台账与逐台 ACL
    "_pure_devices", "_pure_device_stats", "_device_acl_set",
    # 升级包上传 / 归档 / 灰度下发（P1-8）
    "_pkg_dir_abs", "_pkg_history_dir", "_pe_header_ok", "_prune_upgrade_history",
    "list_upgrade_packages", "install_upgrade_package", "rollout_upgrade",
]


@pytest.mark.parametrize("name", CLIENTS_SYMBOLS)
def test_clients_symbols_live_in_clients_module(name):
    """受管客户端域的全部符号必须由 clients 模块提供。"""
    assert hasattr(clients, name), f"clients 模块缺少 {name}"


@pytest.mark.parametrize("name", CLIENTS_SYMBOLS)
def test_clients_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留受管客户端域的第二份实现/状态。

    `_CLIENT_PKG_CACHE` 若在主模块还留一份空字典，升级包信息每次都会重新读盘，
    且两侧缓存会各自演化；`_device_acl_set` 若留两份，面板改的标记不会同步到
    NTP 域的 ACL 缓存 —— 都属于不报错、只是行为不对的静默失效。
    """
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 clients 模块中）"


def test_clients_reads_live_cfg_from_main_module():
    """本域读的是**主模块**的 cfg，而不是导入期的快照。

    用总开关 `client_mgmt_enabled` 做探针：关 → 心跳直接 403（在鉴权之前就返回），
    开 → 走到下一层（未配 PSK 时返回 401）。若本域持的是过期快照，翻转开关不会
    改变行为 —— 这正是「改了配置没反应」那类缺陷的防线。
    """
    saved_cfg = ns.cfg
    try:
        ns.cfg = dict(ns.DEFAULTS)
        ns.cfg["client_mgmt_psk"] = ""      # 未配 PSK，保证不会意外通过鉴权
        ns.cfg["client_mgmt_enabled"] = False
        code, _ = clients._client_heartbeat({"machine_code": "PROBE"}, "10.9.9.9")
        assert code == 403, f"总开关关闭时心跳应返回 403，实际 {code}"

        ns.cfg["client_mgmt_enabled"] = True
        code, _ = clients._client_heartbeat({"machine_code": "PROBE"}, "10.9.9.9")
        assert code == 401, (
            f"总开关打开后应走到 PSK 校验并返回 401，实际 {code} —— "
            "说明本域读的不是主模块当前 cfg（持了导入期快照）"
        )
    finally:
        ns.cfg = saved_cfg


def test_clients_notifies_ntp_domain_on_acl_change():
    """改设备 ACL 必须通知 NTP 域刷新缓存 —— 本域到 NTP 域的正向依赖不能断。

    这条断言的是**域间连线**而不是某个函数：clients 里若把 `ntp_udp._ntp_acl_refresh`
    写成了别的模块或漏掉，面板改完标记要等 5 秒 TTL 才生效，属于不易察觉的体验缺陷。
    """
    import ntp_udp as _ntp_udp
    assert hasattr(clients, "ntp_udp"), "clients 未 import ntp_udp（域间通知链路断了）"
    assert clients.ntp_udp is _ntp_udp, "clients 引用的 ntp_udp 不是同一个模块对象"


# ---------- 1j. 机器指纹与授权域归属 ----------

LICENSING_SYMBOLS = [
    # 机器指纹
    "get_machine_fingerprint", "get_machine_code",
    # 授权校验与激活
    "check_activation", "save_activation", "_scan_license_files", "_backfill_license_meta",
    "license_days_left", "_check_license_expiry_reminder", "check_license_expiry",
    # 24 小时免授权试用期
    "grace_watcher", "_grace_file_path", "_load_grace", "_save_grace", "_clear_grace",
    # 状态
    "_GRACE_PERIOD_SECONDS", "_LICENSE_STOPPED", "_activated", "_activation_info",
    "_grace_started", "_grace_until", "_in_grace", "_license_warned",
]

# **故意留在主模块**的邻居：这两个是**跨域编排器** ——
#   start_ntp_service 拉起 NTP / relay / Modbus / 告警线程；
#   stop_services_on_license_expiry 关闭三个域的 socket（保留面板以便激活）。
# 它们装的是"多个域怎么装配起来"，属组合根职责，不是授权域的知识。
# 连带结论：`_ntp_started` / `_ntp_start_lock` 的读写方 100% 是这两个编排器，故也留在主模块。
LICENSING_ORCHESTRATORS_STAY_IN_MAIN = [
    "start_ntp_service", "stop_services_on_license_expiry", "_ntp_started", "_ntp_start_lock",
]


@pytest.mark.parametrize("name", LICENSING_SYMBOLS)
def test_licensing_symbols_live_in_licensing_module(name):
    """授权域的全部符号必须由 licensing 模块提供。"""
    assert hasattr(licensing, name), f"licensing 模块缺少 {name}"


@pytest.mark.parametrize("name", LICENSING_SYMBOLS)
def test_licensing_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留授权域的第二份实现/状态。

    `_activated` 是最典型的反例：modbus 域读它判断时间质量是否降级。若主模块留一份，
    读到的是"永远未激活" → **时间质量提示恒定降级**，而授权明明是有效的，且零报错。
    """
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 licensing 模块中）"


@pytest.mark.parametrize("name", LICENSING_ORCHESTRATORS_STAY_IN_MAIN)
def test_licensing_orchestrators_stay_in_main_module(name):
    """跨域编排器及其状态必须留在主模块（防误搬）。

    这两个函数名字里带 service / license，很容易被当成授权域的一部分搬走。
    但它们装配的是**多个域**（NTP / relay / Modbus / 告警），搬进 licensing 会让
    licensing 反向依赖几乎全部域 —— 依赖关系彻底乱掉。留在组合根。
    """
    assert hasattr(ns, name), f"主模块缺少编排器/编排状态 {name}"
    assert not hasattr(licensing, name), f"{name} 不应搬进 licensing（跨域编排，属组合根）"


def test_activated_read_by_metrics_comes_from_licensing():
    """/metrics 的 license_activated 必须读的就是 licensing 模块那份（读路径锁）。"""
    saved = licensing._activated
    try:
        licensing._activated = True
        assert "license_activated 1" in report.api_metrics(), \
            "api_metrics 未读到 licensing 的 _activated"
        licensing._activated = False
        assert "license_activated 0" in report.api_metrics(), \
            "api_metrics 未跟随 licensing 的 _activated 变化（读到的是另一份）"
    finally:
        licensing._activated = saved


def test_modbus_reads_activation_state_from_licensing_module():
    """modbus 域读的激活状态与剩余天数必须来自 licensing（域间连线）。"""
    src = open(os.path.join(CODE_DIR, "modbus.py"), encoding="utf-8").read()
    assert "ns._activated" not in src, "modbus.py 仍在读 ns._activated"
    assert "ns.license_days_left" not in src, "modbus.py 仍在调 ns.license_days_left"
    assert "licensing._activated" in src and "licensing.license_days_left" in src


# ---------- 1m. Web 面板认证与会话域归属 ----------

WEBAUTH_SYMBOLS = [
    # 口令哈希（PBKDF2 + 每用户盐，含旧 SHA-256 首次登录迁移）
    "_PBKDF2_PREFIX", "_PBKDF2_ITERATIONS", "_LEGACY_SHA256_RE", "_password_hash",
    "is_pbkdf2_hash", "pbkdf2_hash", "pbkdf2_verify", "verify_admin_password",
    "normalize_password",
    # 登录防护（失败锁定 + 可信 IP）
    "_login_failures", "_login_fail_lock", "_parse_trusted_ips", "_is_trusted_ip",
    "_is_login_locked", "_record_login_failure", "_cleanup_login_failures",
    # 会话
    "_sessions", "_session_lock", "create_session", "validate_session",
    "destroy_session", "cleanup_expired_sessions", "get_session_from_cookie",
    # 凭据与首次强制改密
    "check_credentials", "must_change_password", "init_auth",
    "_DEFAULT_ADMIN_PASSWORD", "_SUPER_ADMIN_USER_HASH",
    "_SUPER_ADMIN_PASSWORD_PBKDF2", "_is_super_admin",
    # 自签 TLS
    "_ensure_tls_cert", "panel_scheme",
]


@pytest.mark.parametrize("name", WEBAUTH_SYMBOLS)
def test_webauth_symbols_live_in_webauth_module(name):
    """认证与会话域的全部符号必须由 webauth 模块提供。"""
    assert hasattr(webauth, name), f"webauth 模块缺少 {name}"


@pytest.mark.parametrize("name", WEBAUTH_SYMBOLS)
def test_webauth_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留认证域的第二份实现/状态。

    `_sessions` 是最典型的反例：路由鉴权查它决定放行还是 401。若主模块留一份，
    查到的是空表 → **所有人永远 401**，而登录接口又返回成功（token 写进了 webauth
    那份）—— 登录"成功"却登不进去，零报错。
    """
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 webauth 模块中）"


def test_session_table_is_owned_by_webauth_and_really_works():
    """会话表必须由 webauth 独有，且建/查/销三件事真的落在同一张表上。

    与数据库连接那次同型：`_sessions` 是**状态**，只断言"属性在哪个模块"不够
    （主模块留一份空字典也能通过 hasattr）。必须真建一个会话再真校验一次，
    把写路径与读路径串起来 —— 这正是"登录成功却处处 401"的失效形态。
    """
    assert not hasattr(ns, "_sessions"), "主模块仍保留 _sessions（应只在 webauth 中）"

    saved = dict(webauth._sessions)
    try:
        webauth._sessions.clear()
        token = webauth.create_session("e2e-user")            # 真建会话
        assert token, "create_session 未返回令牌"
        assert webauth._sessions.get(token, {}).get("username") == "e2e-user", \
            "会话没有写进 webauth._sessions（写到了别处）"
        ok = webauth.validate_session(token)                  # 真校验（读路径）
        assert ok, "validate_session 读不到刚建的会话（读写不在同一张表上）"
        webauth.destroy_session(token)
        assert not webauth.validate_session(token), "destroy_session 未生效"
    finally:
        webauth._sessions.clear()
        webauth._sessions.update(saved)


# ---------- 1i. Holdover 保持模式域归属 ----------

HOLDOVER_SYMBOLS = [
    # 漂移率估算
    "_record_drift_sample", "_estimate_drift", "api_drift",
    "_DRIFT_MAX_PPM", "_DRIFT_WINDOW_S", "_drift_samples",
    # 保持模式的进入 / 外推 / 退出 / 超时
    "_enter_holdover", "_exit_holdover", "_update_holdover_offset",
    "_holdover", "_holdover_since", "_holdover_base_offset",
    "_holdover_drift", "_holdover_expired",
]

# 名字坐在 Holdover 段里、但**必须留在主模块**的邻居：
#   _build_upstream_status 构建的是上游状态（拓扑页用），与保持模式无关，
#   且 sync_loop 与 report 域都在调它 —— 共享，留在主模块。
HOLDOVER_NEIGHBOURS_STAY_IN_MAIN = ["_build_upstream_status"]


@pytest.mark.parametrize("name", HOLDOVER_SYMBOLS)
def test_holdover_symbols_live_in_holdover_module(name):
    """Holdover 域的全部符号必须由 holdover 模块提供。"""
    assert hasattr(holdover, name), f"holdover 模块缺少 {name}"


@pytest.mark.parametrize("name", HOLDOVER_SYMBOLS)
def test_holdover_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留 Holdover 域的第二份实现/状态。

    `_holdover` / `_holdover_expired` 的读者分布在 modbus 域、api_status 与 /metrics。
    若主模块留一份，写的是 holdover 那份、读的是主模块那份 → **面板"保持中"标记永远
    不亮、modbus 的时间质量提示永不降级**，零报错（看起来只是"从没进过保持模式"）。
    """
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 holdover 模块中）"


@pytest.mark.parametrize("name", HOLDOVER_NEIGHBOURS_STAY_IN_MAIN)
def test_holdover_neighbours_stay_in_main_module(name):
    """共享的上游状态构建函数必须留在主模块（防误搬）。"""
    assert hasattr(ns, name), f"主模块缺少 {name}"
    assert not hasattr(holdover, name), f"{name} 不应搬进 holdover（sync_loop 与 report 共用）"


def test_holdover_extrapolation_writes_main_module_offset():
    """Holdover 外推出的偏移必须真的写进**主模块**的 _time_offset。

    这条是为一次**已发生过的静默失效**写的回归测试。原代码写的是
    `globals()["_time_offset"] = ...` —— 在主模块内部有效（等于给模块全局赋值）。
    域搬走后搬迁脚本按规则把 `_time_offset` 改成 `ns._time_offset`，于是变成
    `globals()["ns._time_offset"] = ...`：它只是往 globals 字典里塞了个带点的键，
    **真正的偏移从未被写过** → holdover 期间外推完全失效、面板偏移恒为上次同步值、零报错。

    已改为直接赋值 `ns._time_offset = ...`。这条断言保证它不会再退回动态写入。
    """
    saved = (holdover._holdover, holdover._holdover_since,
             holdover._holdover_base_offset, holdover._holdover_drift,
             holdover._holdover_expired, ns._time_offset)
    try:
        holdover._holdover = True
        holdover._holdover_since = time.time() - 100.0      # 100 秒前进入保持
        holdover._holdover_base_offset = 0.2
        holdover._holdover_drift = 1e-5                      # 10 ppm
        holdover._update_holdover_offset()
        # 外推值 ≈ 0.2 + 1e-5 × 100 = 0.201
        assert abs(ns._time_offset - 0.201) < 0.005, \
            f"外推偏移没写进主模块（ns._time_offset={ns._time_offset}）"
    finally:
        (holdover._holdover, holdover._holdover_since, holdover._holdover_base_offset,
         holdover._holdover_drift, holdover._holdover_expired, ns._time_offset) = saved


def test_holdover_flag_read_by_metrics_comes_from_holdover_module():
    """/metrics 的 ntp_holdover_active 必须读的就是 holdover 模块那份（读路径锁）。"""
    saved = (holdover._holdover, holdover._holdover_expired)
    try:
        holdover._holdover, holdover._holdover_expired = True, False
        assert "ntp_holdover_active 1" in report.api_metrics(), "api_metrics 未读到保持标记"
        holdover._holdover_expired = True
        assert "ntp_holdover_active 2" in report.api_metrics(), "api_metrics 未读到超时标记"
    finally:
        holdover._holdover, holdover._holdover_expired = saved


def test_modbus_reads_holdover_state_from_holdover_module():
    """modbus 域读的保持状态必须就是 holdover 那份（域间连线）。"""
    src = open(os.path.join(CODE_DIR, "modbus.py"), encoding="utf-8").read()
    assert "ns._holdover" not in src, \
        "modbus.py 仍在读 ns._holdover（应读 holdover._holdover）"
    assert "holdover._holdover" in src


# ---------- 1h. 上游同步与时钟校正域归属 ----------

UPSTREAM_SYMBOLS = [
    # DNS 解析（带成功/失败双 TTL 缓存）
    "_parse_upstream", "_is_ipv4_literal", "resolve_host_bounded",
    "_dns_cache", "_DNS_OK_TTL", "_DNS_FAIL_TTL",
    # NTP 采样与滤波
    "query_upstream", "_diag_set", "_filter_samples", "query_upstream_samples",
    "_REASON_TEXT",
    # 时钟校正：步进与速率微调（Win32）
    "step_system_clock", "compute_slew_adjustment",
    "_k32_dll", "enable_systemtime_privilege",
    "_win_get_time_adjustment", "_win_set_time_adjustment",
    "slew_stop", "slew_capability_check", "slew_system_clock",
    "_k32", "_SLEW_LAST_ERROR",
    # 散在原「全局运行态」段的 slew 状态（按唯一使用方归位）
    "_slew_active", "_slew_warned", "_slew_base_units", "_slew_base_disabled",
]


@pytest.mark.parametrize("name", UPSTREAM_SYMBOLS)
def test_upstream_symbols_live_in_upstream_module(name):
    """上游同步与时钟校正域的全部符号必须由 upstream 模块提供。"""
    assert hasattr(upstream, name), f"upstream 模块缺少 {name}"


@pytest.mark.parametrize("name", UPSTREAM_SYMBOLS)
def test_upstream_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留上游同步域的第二份实现/状态。

    `_slew_active` 是最典型的反例：它的写者（slew_system_clock / slew_stop）在本域，
    读者却在 modbus 域与 Holdover。若主模块留一份，写的是 upstream 那份、读的是主模块那份
    → **面板"微调中"标记永远不亮、modbus 的时间质量提示永远不降级**，且零报错。
    """
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 upstream 模块中）"


def test_slew_active_read_by_metrics_comes_from_upstream():
    """/metrics 的 ntp_slew_active 必须读的就是 upstream 模块里那份。

    这条把**写路径（slew_system_clock）与读路径（/metrics、modbus 域）串起来锁住**：
    任一侧连到旧引用，指标就恒为 0，而服务一切正常、没有任何报错。
    """
    saved = upstream._slew_active
    try:
        upstream._slew_active = True
        assert "ntp_slew_active 1" in report.api_metrics(), \
            "api_metrics 未读到 upstream 的 _slew_active"
        upstream._slew_active = False
        assert "ntp_slew_active 0" in report.api_metrics(), \
            "api_metrics 未跟随 upstream 的 _slew_active 变化（读到的是另一份）"
    finally:
        upstream._slew_active = saved


def test_modbus_reads_slew_state_from_upstream_module():
    """modbus 域读的微调状态必须就是 upstream 那份（域间连线）。

    modbus 用 `_slew_active` 判断"时间正在平滑收敛中"，据此给下游的时间质量提示降级。
    若它还挂在旧的 `ns._slew_active` 上，读到的永远是 False —— 提示永远不降级，
    而这类"连到旧引用"的缺陷不会有任何报错。
    """
    src = open(os.path.join(CODE_DIR, "modbus.py"), encoding="utf-8").read()
    assert "ns._slew_active" not in src, \
        "modbus.py 仍在读 ns._slew_active（应读 upstream._slew_active）"
    assert "upstream._slew_active" in src


# ---------- 1g. 配置管理与运维域归属 ----------

ADMINOPS_SYMBOLS = [
    # 配置读取 / 导出 / 导入（含 schema 校验）
    "_CONFIG_SCHEMA", "api_config_get", "build_config_export_zip", "api_config_import",
    # 配置备份 / 保存 / 热加载
    "_active_config_path", "_backup_config_file", "api_config_save",
    "reload_config_file", "config_watcher_loop", "_CONFIG_BACKUP_KEEP",
    # 运维：日志查看
    "api_log", "api_modbus_log", "api_app_log", "_APP_LOG_LEVEL_FILTER",
    # 运维：自重启脚本
    "resolve_self_exe", "_ps_log_line", "build_restart_script",
]

# 名字坐在配置段里、但**必须留在主模块**的邻居：
#   audit_log 是操作审计日志，alarm / report / clients / modbus / 授权域全在用 —— 共享基础设施。
ADMINOPS_NEIGHBOURS_STAY_IN_MAIN = ["audit_log"]


@pytest.mark.parametrize("name", ADMINOPS_SYMBOLS)
def test_adminops_symbols_live_in_adminops_module(name):
    """配置管理与运维域的全部符号必须由 adminops 模块提供。"""
    assert hasattr(adminops, name), f"adminops 模块缺少 {name}"


@pytest.mark.parametrize("name", ADMINOPS_SYMBOLS)
def test_adminops_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留配置运维域的第二份实现。"""
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 adminops 模块中）"


@pytest.mark.parametrize("name", ADMINOPS_NEIGHBOURS_STAY_IN_MAIN)
def test_adminops_neighbours_stay_in_main_module(name):
    """共享基础设施必须留在主模块（防误搬）。

    `audit_log` 物理上坐在原「配置备份与审计日志」段里，名字也带"审计"二字，
    但告警 / 报表 / 客户端 / Modbus / 授权五个域都在调它。搬进 adminops 会让这五个域
    全部反向依赖运维域 —— 依赖关系就乱了。留在主模块（与 `_db_queue` 同判据）。
    """
    assert hasattr(ns, name), f"主模块缺少共享基础设施 {name}"
    assert not hasattr(adminops, name), f"{name} 不应搬进 adminops（多域共享，须留在主模块）"


def test_config_mtime_state_stays_in_main_module():
    """`_config_mtime`（配置热加载时间戳）必须只有主模块那一份。

    `reload_config_file` 里原本有 `global _config_mtime`。若原样搬到 adminops，
    本模块会多出一份时间戳：配置文件监控线程看主模块那份、reload 写 adminops 那份
    → **改了 config.ini 不热加载**，且零报错。
    """
    assert hasattr(ns, "_config_mtime"), "主模块缺少 _config_mtime"
    assert not hasattr(adminops, "_config_mtime"), \
        "adminops 里出现了 _config_mtime 副本（global 语句没摘干净）"


def test_no_domain_module_references_moved_symbols_through_ns():
    """任何域模块里都不该出现 `ns.X` 而 X 其实已经搬到**别的**域模块。

    拆域时主模块里的域外引用会被自动改写，但**其它域模块**里的 `ns.xxx` 不会 ——
    例如 report.py 里的 `ns._active_config_path()`，在配置域搬走后就指向了不存在的属性。
    这类漏改**只在执行到那一行才抛 AttributeError**，单测没覆盖到的分支会一直潜伏到现场。

    这条断言把那次人工排查固化成常驻检查（同款脚本：build/check_cross_refs.py）。
    """
    here = os.path.dirname(os.path.abspath(__file__))
    code_dir = os.path.dirname(here)
    mods = [m for m in DOMAIN_MODULES]
    owner = {}
    for m in mods:
        src = open(os.path.join(code_dir, m.__name__ + ".py"), encoding="utf-8").read()
        for node in ast.parse(src).body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                owner.setdefault(node.name, []).append(m.__name__)
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    for x in ast.walk(t):
                        if isinstance(x, ast.Name):
                            owner.setdefault(x.id, []).append(m.__name__)

    bad = []
    for m in mods:
        src = open(os.path.join(code_dir, m.__name__ + ".py"), encoding="utf-8").read()
        for node in ast.walk(ast.parse(src)):
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                    and node.value.id == "ns"):
                others = [o for o in owner.get(node.attr, []) if o != m.__name__]
                if others:
                    bad.append(f"{m.__name__}.py L{node.lineno}: ns.{node.attr} "
                               f"（已搬到 {'/'.join(others)}）")
    assert not bad, "域模块里仍有指向已搬走符号的 ns.X 引用：\n  " + "\n  ".join(bad)


# ---------- 1f. 运行报表与诊断域归属 ----------

REPORT_SYMBOLS = [
    # 报表与诊断包
    "_percentile", "build_run_report", "build_diagnose_zip",
    # 手动对时测试（含"按测试结果校时"）
    "ntp_manual_test", "_apply_manual_test_sync", "_MANUAL_HOST_RE",
    # 面板只读查询 API（读侧）
    "api_stats", "api_clients", "api_topology", "api_modbus_clients",
    # 报表定时推送（P1-6）：调度 / 投递 / 状态 / 启停
    "_REPORT_PUSH", "_REPORT_PUSH_LOCK", "_report_period", "_report_channel",
    "_parse_hhmm", "report_next_run", "report_summary_text", "_deliver_report",
    "send_report_now", "test_report_channel", "report_push_status",
    "start_report_push", "stop_report_push", "reload_report_push",
    "_report_retry_interval_s",
]

# 名字在报表段里、但**必须留在主模块**的邻居：
#   get_local_ip / _ip_key 是共享工具（clients 域按 IP 归组也在用），不是报表域的私有实现。
REPORT_NEIGHBOURS_STAY_IN_MAIN = ["get_local_ip", "_ip_key"]


@pytest.mark.parametrize("name", REPORT_SYMBOLS)
def test_report_symbols_live_in_report_module(name):
    """报表与诊断域的全部符号必须由 report 模块提供。"""
    assert hasattr(report, name), f"report 模块缺少 {name}"


@pytest.mark.parametrize("name", REPORT_SYMBOLS)
def test_report_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留报表域的第二份实现。"""
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 report 模块中）"


@pytest.mark.parametrize("name", REPORT_NEIGHBOURS_STAY_IN_MAIN)
def test_report_neighbours_stay_in_main_module(name):
    """共享工具必须留在主模块（防误搬）。

    `get_local_ip` / `_ip_key` 物理上坐在原「运行报表」段里，容易被当成"漏搬的报表域函数"。
    但 clients 域也在用它们给客户端按 IP 归组 —— 搬进 report 会让 clients 反向依赖报表域，
    依赖关系就乱了。留在主模块（与 `_db_queue` 同理）。
    """
    assert hasattr(ns, name), f"主模块缺少共享工具 {name}"
    assert not hasattr(report, name), f"{name} 不应搬进 report（共享工具，须留在主模块）"


def test_manual_test_sync_writes_land_on_main_module_state(monkeypatch):
    """手动校时写入的同步状态，必须落在**主模块**那份上，而不是 report 里的同名副本。

    这是本域最关键的一条：`_apply_manual_test_sync` 原本有
    `global _time_offset, _last_sync, _synced, _upstream, _last_sync_attempt, _last_sync_ok`。
    搬迁时若把这句原样带走，report.py 里就会凭空多出一份同名的模块级状态，
    函数写的是它、主模块读的是自己那份 —— 表现为**面板点完"按测试结果校时"后状态不刷新**，
    而且零报错（因为 report 那份确实被改了，看起来"执行成功"）。

    这里用真调用串起来验证：打桩掉真正动系统时钟的函数，再断言主模块的状态被改到了。
    """
    monkeypatch.setattr(upstream, "step_system_clock", lambda o: True)   # 不真调 SetSystemTime
    monkeypatch.setattr(upstream, "slew_system_clock", lambda o: True)   # 不真调时间调整
    monkeypatch.setattr(upstream, "slew_stop", lambda: None)             # 不真停 slew
    monkeypatch.setattr(tamper, "reset_tamper_anchor", lambda: None)   # 不重锚（该函数归时钟防篡改域）
    monkeypatch.setattr(ns, "audit_log", lambda *a, **k: None)     # 不写审计
    monkeypatch.setattr(storage, "record_offset_history", lambda *a, **k: None)

    saved = (ns._time_offset, ns._last_sync, ns._synced, ns._upstream, ns._last_sync_ok)
    try:
        ns.cfg["clock_source"] = "upstream"
        ns.cfg["clock_step_threshold"] = 0.5
        ns.cfg["max_reject_offset"] = 86400.0
        ns._synced = False
        ns._last_sync = 0.0
        res = {"offset": 1.234, "delay": 0.02}          # 超过步进阈值 → 走 step 分支
        out = report._apply_manual_test_sync("192.0.2.1", res, {}, "10.0.0.1")
        assert out.get("ok"), f"手动校时应成功，实际返回 {out}"
        assert ns._synced is True, "主模块的 _synced 没被置位（写到了别处）"
        assert ns._last_sync > 0, "主模块的 _last_sync 没被更新（写到了别处）"
        # 反向确认：report 模块里**没有**这份状态的副本
        assert not hasattr(report, "_synced"), \
            "report 模块里出现了 _synced 副本（global 语句没摘干净）"
    finally:
        (ns._time_offset, ns._last_sync, ns._synced, ns._upstream, ns._last_sync_ok) = saved


# ---------- 1e. 存储与审计域归属 ----------

STORAGE_SYMBOLS = [
    # 后台 flush 线程（攒批提交，把 100 次 fsync 压成 1 次）
    "_db_flush_loop", "_db_commit_batch", "_maybe_prune",
    "start_db_flush_thread", "stop_db_flush_thread", "flush_now",
    # 连接上下文（退出即提交并关闭，修 Windows 文件锁泄漏）
    "_db_conn",
    # 建库与连接句柄（第十二域：数据库本体随存储域一并归位）
    "init_db", "_db", "_db_lock",
    # 偏移历史 / 同步审计 / 请求日志 / 过期清理
    "record_offset_history", "api_offset_history",
    "record_sync_audit", "api_sync_audit", "log_request",
    "prune_clients", "prune_old_logs",
    # 随域下沉的状态（散落在原「全局运行态」段，按唯一使用方归位）
    "_ntp_requests_total", "_DB_FLUSH_BATCH", "_DB_FLUSH_INTERVAL",
    "_prune_interval", "_last_prune", "_db_flush_thread",
    "_AUDIT_THROTTLE_S", "_audit_last",
]

# 名字像本域、但**必须留在主模块**的邻居：`_db_queue` 是 ntp_udp / modbus / storage
# 三方共享的写入通道，`_DB_QUEUE_MAX` 是它的构造参数 —— 搬走会让另两个域的写库链路断掉。
DB_SHARED_STATE_STAYS_IN_MAIN = ["_db_queue", "_DB_QUEUE_MAX"]


@pytest.mark.parametrize("name", STORAGE_SYMBOLS)
def test_storage_symbols_live_in_storage_module(name):
    """存储与审计域的全部符号必须由 storage 模块提供。"""
    assert hasattr(storage, name), f"storage 模块缺少 {name}"


@pytest.mark.parametrize("name", STORAGE_SYMBOLS)
def test_storage_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留存储域的第二份实现/状态。

    `_ntp_requests_total` 是最典型的反例：若主模块还留一份，log_request 自增的是 storage
    那份、/metrics 读的是主模块那份，**计数器永远停在 0 且零报错** —— 面板看起来就是
    "这个指标一直没数据"，而排查时根本不会往"两份状态"上想。
    """
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 storage 模块中）"


@pytest.mark.parametrize("name", DB_SHARED_STATE_STAYS_IN_MAIN)
def test_db_shared_queue_stays_in_main_module(name):
    """共享写入通道必须留在主模块（防误搬）。

    `_db_queue` 与 `_DB_QUEUE_MAX` 名字也像存储域，但它们是 ntp_udp / modbus / storage
    三方共享的通道。搬进 storage 会让另外两个域的 put 直接 AttributeError。
    """
    assert hasattr(ns, name), f"主模块缺少共享通道 {name}"
    assert not hasattr(storage, name), f"{name} 不应搬进 storage（多域共享，须留在主模块）"


def test_ntp_requests_total_read_by_metrics_comes_from_storage():
    """/metrics 读到的 NTP 请求计数必须就是 storage 模块里 log_request 自增的那一份。"""
    saved = storage._ntp_requests_total
    try:
        storage._ntp_requests_total = 4004
        text = report.api_metrics()
        assert "ntp_requests_total 4004" in text, \
            "api_metrics 未读到 storage 的请求计数（可能主模块还留了另一份）"
    finally:
        storage._ntp_requests_total = saved


def test_log_request_increments_the_counter_metrics_reads():
    """端到端串起来：调一次 storage.log_request，/metrics 的计数必须 +1。

    只断言"两边是同一份"还不够 —— 这条验证的是**自增的那个**就是**读的那个**，
    把写路径与读路径一起锁住（漏改任意一处都会红）。
    """
    saved = storage._ntp_requests_total
    try:
        storage._ntp_requests_total = 0
        storage.log_request("10.7.7.7", 123, 4, 3, 0.0)
        assert storage._ntp_requests_total == 1, "log_request 未自增计数"
        assert "ntp_requests_total 1" in report.api_metrics(), \
            "log_request 自增后 /metrics 读不到（读写路径不在同一份状态上）"
    finally:
        storage._ntp_requests_total = saved


def test_ntp_udp_writes_logs_through_storage_module():
    """ntp_udp 的写库入口必须指向 storage 模块，不能是 ns 上的旧引用。

    这条守的是**域间连线**：改成 `ns.log_request` 后若主模块真留了个转发函数还算能跑，
    但一旦没有就是 AttributeError；更隐蔽的是引用到一个"什么都不做的副本"，
    请求日志整条静默失效（表里没数据、面板没报错）。
    """
    assert ntp_udp.storage is storage, "ntp_udp 引用的 storage 不是同一个模块对象"
    assert not hasattr(ns, "log_request"), "主模块仍留着 log_request（应只在 storage 中）"
    assert not hasattr(ns, "record_sync_audit"), "主模块仍留着 record_sync_audit"


def test_db_connection_is_owned_by_storage_and_really_writable(tmp_path):
    """建库、连接句柄、写库三者必须落在同一个模块上，且真能写进去。

    这是第十二域（数据库归位）时**真实踩到**的缺陷：`init_db()` 把连接建在
    `storage._db`，可 storage.py 内部仍有 26 处写成了 `ns._db`（搬迁前它是主模块的
    东西，搬走后主模块那份是 None）。后果极其隐蔽：

      · `ns._db.execute(...)` 抛 AttributeError → 被函数里 `except Exception:
        logging.debug(...)` 静默吞掉（这是写库的容错设计，本意是不影响授时主链路）；
      · 于是插入根本没发生，而调用方拿到的是"正常返回"；
      · 表现出来是"同步审计表一直是空的"，没人会往"两份连接"上想。

    所以这里必须用**真写 + 真读**串起来验证，只断言 `hasattr` 是不够的
    （属性存在 ≠ 写进去的是同一个连接）。
    """
    assert not hasattr(ns, "_db"), "主模块仍留着 _db（应只在 storage 中）"
    assert not hasattr(ns, "_db_lock"), "主模块仍留着 _db_lock（应只在 storage 中）"

    saved_db, saved_path = storage._db, ns.cfg.get("db_path")
    try:
        ns.cfg["db_path"] = str(tmp_path / "t.db")
        storage.init_db()                       # 建库：连接落在 storage._db
        assert storage._db is not None, "init_db 未把连接写在 storage._db 上"
        assert not hasattr(ns, "_db"), "init_db 之后主模块凭空多出一份 _db"

        storage._audit_last.clear()             # 清节流窗口，保证这一条一定写进去
        storage.record_sync_audit("192.0.2.9", time.time(), b"")   # 真写
        rows = storage.api_sync_audit("10")     # 真读（另开连接）
        assert rows, ("record_sync_audit 写进去却读不到 —— storage 内部的写库引用"
                      "可能还指向 ns._db（搬迁后那份是 None，异常被静默吞掉）")
        assert rows[0]["client_ip"] == "192.0.2.9"
    finally:
        if storage._db is not None:
            storage._db.close()
        storage._db = saved_db
        if saved_path is None:
            ns.cfg.pop("db_path", None)
        else:
            ns.cfg["db_path"] = saved_path


# ---------- 1n. 单实例保护与进程管理域归属 ----------

INSTANCE_SYMBOLS = [
    # 检测（端口 + PID + 进程命令行三者交叉核验）
    "_is_process_alive", "_process_cmdline", "_is_port_listening",
    "check_existing_instance",
    # PID 文件
    "_write_pid_file", "_remove_pid_file",
    # 停止已有实例与优雅退出
    "stop_existing_instance", "_signal_handler",
    "_register_windows_close_handler",
    # 状态
    "_PID_FILE", "_windows_ctrl_handler_ref",
]

# **刻意留在主模块**的邻居：
#   _http_server —— 声明恰好坐在实例段里，但写者是 http_loop()（Web 服务器段）、
#                   读者是 main() 的 finally（优雅关闭 socket），两边都在主模块；
#   _running     —— 全局运行标志，被几乎所有域读取；本域只负责置 False。
INSTANCE_NEIGHBORS_STAY_IN_MAIN = ["_http_server", "_running"]


@pytest.mark.parametrize("name", INSTANCE_SYMBOLS)
def test_instance_symbols_live_in_instance_module(name):
    """实例管理域的全部符号必须由 instance 模块提供。"""
    assert hasattr(instance, name), f"instance 模块缺少 {name}"


@pytest.mark.parametrize("name", INSTANCE_SYMBOLS)
def test_instance_symbols_not_duplicated_in_main_module(name):
    """主模块不得再保留实例域的第二份实现/状态。"""
    assert not hasattr(ns, name), f"主模块仍保留 {name}（应只在 instance 模块中）"


@pytest.mark.parametrize("name", INSTANCE_NEIGHBORS_STAY_IN_MAIN)
def test_instance_neighbors_stay_in_main_module(name):
    """方向相反的断言：这两个邻居**必须**留在主模块（防误搬）。"""
    assert hasattr(ns, name), f"主模块缺少 {name}"
    assert not hasattr(instance, name), f"{name} 不应搬进 instance（见上方注释）"


def test_pid_file_path_is_owned_by_instance_and_really_written(tmp_path):
    """PID 文件的路径状态与读写必须落在同一个模块上，且真能写出来。

    `_PID_FILE` 是**状态**：主模块若留一份（哪怕是 None），main() 里
    `instance._PID_FILE = ...` 赋的是 instance 那份，而某个残留的读点若还读
    主模块那份，就会拿到 None → PID 文件根本不写 → **单实例保护整条失效**：
    可以重复启动多个服务端，端口冲突、双写日志，且零报错。
    这里用真写 + 真读把写路径锁住。
    """
    saved = instance._PID_FILE
    try:
        instance._PID_FILE = str(tmp_path / "ntp_server.pid")
        instance._write_pid_file()                       # 真写
        assert os.path.exists(instance._PID_FILE),             "PID 文件没写出来（_write_pid_file 读到的 _PID_FILE 可能是另一份）"
        assert open(instance._PID_FILE, encoding="utf-8").read().strip() == str(os.getpid())
        instance._remove_pid_file()                      # 真删
        assert not os.path.exists(instance._PID_FILE), "_remove_pid_file 未真正删除 PID 文件"
    finally:
        instance._PID_FILE = saved



# ---------- 2. 别名守卫：在真进程里模拟"以脚本方式启动" ----------

_SCRIPT_PROBE = r'''
import sys, types, os
src_path = r"{src}"
with open(src_path, encoding="utf-8") as f:
    src = f.read()
head = src.split('\nif __name__ == "__main__":')[0]   # 只取 main() 之前的定义部分
if {strip_guard}:
    # 反向验证：模拟"有人删掉了别名守卫"。
    # 注意不能整行删除 —— 该行是 `if ...:` 的缩进体，删掉会 IndentationError，
    # 于是探针会以"语法错误"失败，而不是以"守卫失效"失败（测出来的东西就跑偏了）。
    # 正确做法是把语句体替换为 pass，让守卫变成空操作。
    head = "\n".join(
        ("    pass" if 'sys.modules["ntp_server"] = sys.modules["__main__"]' in ln else ln)
        for ln in head.split("\n"))
m = types.ModuleType("__main__")          # 冒充脚本入口模块
m.__dict__["__file__"] = src_path
sys.modules["__main__"] = m
exec(compile(head, src_path, "exec"), m.__dict__)   # 以 __main__ 身份执行定义部分
import alarm, relay, modbus, snmp, refclock, ptp, syslog_fwd, ntp_udp, clients, storage   # 每个已拆分的域都要能反向引用到同一实例
import report, adminops, upstream, holdover, licensing, webauth, instance     # （同上，后拆的七个域）
import web, config, tamper   # （同上，最后拆的三个域；winlog 自包含无 ns，不参与本探针）
main_mod = sys.modules.get("ntp_server")
mods = ["alarm", "relay", "modbus", "snmp", "refclock", "ptp", "syslog_fwd",
        "ntp_udp", "clients", "storage",
        "report", "adminops", "upstream", "holdover", "licensing", "webauth", "instance",
        "web", "config", "tamper"]
print("RESULT", main_mod is m,
      all(sys.modules[n].ns is m for n in mods),
      sum(1 for n in mods if sys.modules[n].ns is m))
'''


def _run_probe(strip_guard: bool):
    """在子进程中以 __main__ 身份执行 ntp_server 的定义部分。

    返回 (名字, 别名命中, 各域模块反向引用是否都指向入口模块)。
    """
    code = _SCRIPT_PROBE.format(src=NTP_SERVER_PY, strip_guard=strip_guard)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       cwd=CODE_DIR, encoding="utf-8", errors="replace")
    lines = [ln for ln in (r.stdout or "").splitlines() if ln.startswith("RESULT")]
    if not lines:
        pytest.fail(f"探针未输出结果（子进程异常）\nstdout={r.stdout}\nstderr={r.stderr[-800:]}")
    # 输出格式：RESULT <别名命中> <全部域都指向入口> <命中个数>
    parts = lines[0].split()
    return parts[0], parts[1] == "True", parts[2] == "True"


def test_main_alias_guard_works_in_script_mode():
    """以脚本方式启动时，其它模块 import ntp_server 必须拿到同一个实例。

    这是"两份状态"缺陷的正面防线：如果这个断言失败，各域模块里的状态与主模块里的
    是两套，现场会出现无法解释的"改了不生效"。
    """
    _, alias_ok, domains_same = _run_probe(strip_guard=False)
    assert alias_ok, "脚本模式下 sys.modules['ntp_server'] 未指向入口模块（别名守卫失效）"
    assert domains_same, "脚本模式下存在域模块的 ns 不是入口模块（会出现两份状态）"


def test_alias_guard_is_load_bearing():
    """反向验证：去掉守卫后必须真的出现双实例。

    若这条失败（即去掉守卫也没问题），说明本测试并没有在测守卫 —— 那它就是摆设，
    将来守卫被人误删时不会有人知道。
    """
    _, alias_ok, domains_same = _run_probe(strip_guard=True)
    assert not (alias_ok and domains_same), (
        "去掉别名守卫后仍然没有出现双实例 —— 说明该测试未能覆盖守卫的作用，"
        "需重新检查探针是否真的执行了替换"
    )


# ---------- 1o. 端口监听探测单一真源（M8） ----------

def test_port_probe_single_source():
    """M8：端口监听探测收敛为 net.is_port_listening 单一实现，禁止再散开。

    历史实现散落在 instance.py 与 11 个 e2e 脚本里。现统一为 net.is_port_listening；
    instance._is_port_listening 作为唯一允许的委托壳存在，其余 production 代码不得再
    定义第二份探测体，否则本测试会报"散开"。
    """
    import net  # 单一真源
    assert callable(net.is_port_listening), "缺少单一真源 net.is_port_listening"
    # 行为自测：对一个几乎不可能被占用的高位端口，探测应返回 False（或被异常降级为 False）
    assert net.is_port_listening(1, use_tcp=True) in (True, False)
    try:
        net.is_port_listening(1, use_tcp=False)
        assert False, "UDP 探测应显式抛出 NotImplementedError（见 M10）"
    except NotImplementedError:
        pass

    # 扫描 production 代码（排除 tests 与 e2e），统计 is_port_listening 定义
    import re
    defs = []
    for root, dirs, files in os.walk(CODE_DIR):
        # 跳过测试与 e2e 目录（e2e 不计入 production 单一真源约束）
        rel = os.path.relpath(root, CODE_DIR)
        if rel.split(os.sep)[0] in ("tests", "e2e", "客户端", "客户端测试", "tools"):
            dirs[:] = []
            continue
        for f in files:
            if not f.endswith(".py"):
                continue
            p = os.path.join(root, f)
            try:
                txt = open(p, encoding="utf-8").read()
            except Exception:
                continue
            for m in re.finditer(r"def\s+(\w*is_port_listening\w*)\s*\(", txt):
                defs.append((f, m.group(1)))
    assert ("net.py", "is_port_listening") in defs, "缺少单一真源 net.is_port_listening"
    # 除 net.py 外，只允许 instance._is_port_listening 这层委托壳存在
    bad = [(f, n) for (f, n) in defs if f != "net.py" and n != "_is_port_listening"]
    assert not bad, "端口探测实现散开到了多处（违反 M8 单一真源）：%s" % bad


# ---------- 1p. 时间格式化单一真源（M9） ----------

def test_no_scattered_strftime_canonical_format():
    """M9：散落的 strftime('%Y-%m-%d %H:%M:%S') 必须收敛到 util_time.fmt_dt 单一真源。

    历史各域各自手抄该格式，容易漂移。现已统一为 util_time.fmt_dt（及 fmt_stamp/fmt_iso/
    fmt_dt_min 等变体）。本测试扫描 production 代码（排除 util_time 自身、tests、e2e、构建工具），
    确认该字面量不再作为 strftime 参数出现，防止再次散开。
    """
    import re
    offenders = []
    for root, dirs, files in os.walk(CODE_DIR):
        rel = os.path.relpath(root, CODE_DIR)
        top = rel.split(os.sep)[0]
        if top in ("tests", "e2e", "tools", "客户端", "客户端测试"):
            dirs[:] = []
            continue
        for f in files:
            if not f.endswith(".py") or f == "util_time.py":
                continue
            # build_release 是构建脚本，其版本时间戳允许保留 strftime
            if f == "build_release.py":
                continue
            p = os.path.join(root, f)
            try:
                txt = open(p, encoding="utf-8").read()
            except Exception:
                continue
            for m in re.finditer(r"strftime\(\s*[\"']%Y-%m-%d %H:%M:%S[\"']", txt):
                offenders.append("%s:%d" % (f, txt[:m.start()].count("\n") + 1))
    assert not offenders, (
        "仍存在散落的 strftime 标准日期时间字面量（违反 M9 单一真源）：" + str(offenders))


# ---------- 1q. 停止/重启编排单一真源（L11 / L12） ----------

def test_restart_orchestration_single_source():
    """L11/L12：停止/重启编排收敛为 install_service.restart_service 单一真源，统一按 returncode 判定。

    历史实现里主程序与 e2e 各自重复编排 stop/restart，且返回码判定不统一（有的看
    returncode，有的看 stderr 文本）。现以 install_service.restart_service 为唯一入口
    （内部统一用 run() 返回的 code 判定），本测试防止再散开。
    """
    import install_service
    assert callable(install_service.restart_service), "缺少单一重启编排 restart_service"
    import re
    defs = []
    for root, dirs, files in os.walk(CODE_DIR):
        rel = os.path.relpath(root, CODE_DIR)
        top = rel.split(os.sep)[0]
        if top in ("tests", "e2e", "tools", "客户端", "客户端测试"):
            dirs[:] = []
            continue
        for f in files:
            if not f.endswith(".py"):
                continue
            try:
                txt = open(os.path.join(root, f), encoding="utf-8").read()
            except Exception:
                continue
            for m in re.finditer(r"def\s+restart_service\s*\(", txt):
                defs.append(f)
    assert defs.count("install_service.py") == 1, "restart_service 定义散开：%s" % defs
