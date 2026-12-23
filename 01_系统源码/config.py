# -*- coding: utf-8 -*-
# 配置加载域（P3 单体拆域：从 ntp_server.py 抽出）
# ---------------------------------------------------------------------------
# 职责：从 config.ini 加载配置，覆盖主模块 DEFAULTS 默认值，写入主模块运行态 ns.cfg。
# 依赖：仅标准库（os / configparser）+ 主模块运行态（ns.cfg / ns.BASE_DIR /
#       ns._config_path / ns._config_mtime）。本域不持有任何状态，状态全部落在 ns，
#       符合「共享状态一律 ns.cfg 属性访问，域模块不得 from ntp_server import cfg」铁律。
# 设计要点：load_config 原地修改 ns.cfg（与拆域前一致，不重建字典），因此热重载时
#       未被新配置覆盖的键会保留上一次的值 —— 这是既有行为，保持不变。
# ---------------------------------------------------------------------------
# 配置字段单一数据源（P3 收口，消除「漏登记即失效」历史缺陷）
# ---------------------------------------------------------------------------
# 历史上配置 schema 被定义了两遍：
#   · 加载方向：config.py 的 section_map + 7 个 *key_map + 三套内联类型元组；
#   · 保存方向：adminops._CONFIG_SCHEMA。
# 两者分散在不同文件，新增/改名一个配置键必须同步改两处，漏改即「写了不生效」。
# 现收口为同一文件的两张表：
#   · CONFIG_FIELDS —— 加载字段表（完整，覆盖所有 (段, ini键)→cfg键 映射，含历史兼容别名
#     与只读键）。load_config 直接遍历它，不再有 section_map / key_map / 类型元组三套散落结构。
#   · CONFIG_SCHEMA —— 保存 schema（adminops 导出的面板可编辑项，含类型与重启标记）。
#     仅从 CONFIG_FIELDS 里「面板可持久化」的子集派生语义，但为兼容既有测试与导入导出
#     manifest 的 schema_hash，这里保留为独立字典（与历史结构逐字段一致）。
# 守门测试 test_config_schema_invariant / test_config.py 锁死「CONFIG_SCHEMA 的每个
# (段, ini键) 必须能在 CONFIG_FIELDS 中找到对应条目」，结构性杜绝两边脱节。

# ======================================================================
# 【给新手的白话说明】这个文件只干一件事：把设置搬进程序里
# ======================================================================
# 程序的所有开关（端口、多久对一次表、告警发给谁……）都写在 config.ini 里。
# 但程序跑起来后用的是内存里的一张大表 cfg（在 ntp_server.py 里）。
# 本文件就是"搬运工"：开机时由 main 调用 load_config，把 config.ini 的内容
# 读出来盖到 cfg 上；以后有人改了 config.ini，后台线程会再调它一次，
# 不用重启程序也能生效。
#
# 文件里两样东西最关键：
#   · CONFIG_FIELDS（下面那张长长的列表）：一张"对照表"，写着
#     "config.ini 里这一项，对应程序里的哪个名字、该当成数字还是文字"。
#     读设置时照着这张表一条条搬，不用在代码里到处手写判断。
#   · CONFIG_SCHEMA（后面那张字典）：网页后台能改哪些项、改完要不要重启，
#     都记在这里。面板上的"保存"按钮就靠它决定写哪些内容。
#
# 搬运时的几条规矩（对应 load_config 里的判断）：
#   ① 找不到 config.ini → 什么都不做，全用出厂默认值（DEFAULTS）。
#   ② 表里没登记的项不搬；写了但格式不对的数字也跳过，保留原来的默认值，
#      不让一个填错的值把程序搞崩。
#   ③ 同一个设置允许从 ini 的好几个位置读（为了兼容老版本配置），
#      对照表里排在后面的会盖掉前面的。
# ======================================================================
import base64  # M4/L2：DPAPI 密文编码
import ctypes  # M4/L2：调用 Windows DPAPI（Crypt32）
import os
import re  # 校验活跃 ip 过滤表达式（备用）
import subprocess  # M4/L2：收紧 config.ini ACL（icacls 列表式调用）
import sys  # 平台判断（非 Windows 跳过 DPAPI/ACL）
from configparser import ConfigParser
import ntp_server as ns  # 反向引用主模块：运行态配置与路径均经 ns 访问（主模块顶部守卫保证同一实例）
import ini_util  # 纯工具：config.ini 读取（UTF-8 BOM / 插值语义单一真源，install_service 也复用，且不反向依赖 ntp_server）
import logging  # 配置加载期（如 mtime 读取失败）的告警日志


# ======================================================================
# M4 / L2：磁盘机密静态加密 + ACL 加固（纵深防御）
# ======================================================================
# 凭据（口令/团体字/PSK/密钥）原本明文落盘 config.ini。这里在"落盘前加密、
# 加载后解密"，且对 config.ini / TLS 私钥文件收紧 DACL 为仅 SYSTEM/管理员可读。
# 设计要点：
#   · 用 Windows DPAPI（CryptProtectData）做用户/机器绑定的透明加密，无需自管密钥；
#   · 不可用时（非 Windows / 调用失败）退回明文并打 `clr::` 标记，绝不阻断启动；
#   · 已加密值打 `enc::` 标记，旧版明文无标记则原样透传 —— 完全向后兼容。
# 注意：加解密只在磁盘读写时发生，内存中的 ns.cfg 始终是明文（与既有代码契约一致）。
_SECRET_KEYS = {
    "admin_password", "alarm_smtp_password", "report_smtp_password",
    "client_mgmt_psk", "ntp_auth_keys", "redundancy_replica_key",
    "snmp_community", "snmp_trap_community", "snmp_v3_user", "report_push_webhook",
    "sso_client_secret",
}


class _DATA_BLOB(ctypes.Structure):
    """Windows DATA_BLOB（CryptProtect/UnprotectData 的数据载体）。"""
    _fields_ = [("cbData", ctypes.c_uint), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _protect_secret(plain: str) -> str:
    """M4/L2：机密落盘前加密（DPAPI）；不可用则退回 `clr::` + 明文。"""
    try:
        if sys.platform != "win32":
            raise OSError("非 Windows 环境，跳过 DPAPI")
        data = plain.encode("utf-16-le")
        blob_in = _DATA_BLOB(ctypes.c_uint(len(data)),
                             ctypes.cast(ctypes.create_string_buffer(data, len(data)),
                                         ctypes.POINTER(ctypes.c_byte)))
        blob_out = _DATA_BLOB()
        if ctypes.windll.crypt32.CryptProtectData(
                ctypes.byref(blob_in), None, None, None, None, 0,
                ctypes.byref(blob_out)):
            raw = ctypes.string_at(blob_out.pbData, int(blob_out.cbData))
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
            return "enc::" + base64.b64encode(raw).decode("ascii")
        raise OSError("CryptProtectData 返回失败")
    except Exception as e:
        logging.debug("DPAPI 加密不可用，机密以明文（clr::）落盘: %s", e)
        return "clr::" + plain


def _unprotect_secret(value) -> str:
    """M4/L2：对应解密。`enc::` 解密；`clr::` 去标记；无标记按旧明文处理。失败返空串。"""
    if not isinstance(value, str):
        return value
    if value.startswith("enc::"):
        try:
            raw = base64.b64decode(value[5:])
            blob_in = _DATA_BLOB(ctypes.c_uint(len(raw)),
                                 ctypes.cast(ctypes.create_string_buffer(raw, len(raw)),
                                             ctypes.POINTER(ctypes.c_byte)))
            blob_out = _DATA_BLOB()
            if ctypes.windll.crypt32.CryptUnprotectData(
                    ctypes.byref(blob_in), None, None, None, None, 0,
                    ctypes.byref(blob_out)):
                buf = ctypes.string_at(blob_out.pbData, int(blob_out.cbData))
                ctypes.windll.kernel32.LocalFree(blob_out.pbData)
                return buf.decode("utf-16-le")
            raise OSError("CryptUnprotectData 返回失败")
        except Exception as e:
            logging.warning("机密解密失败（按空值处理，避免泄露）: %s", e)
            return ""
    if value.startswith("clr::"):
        return value[5:]
    return value


def _harden_config_acl(path: str):
    """M4/L2：config.ini 落盘后收紧权限：Windows 收紧 ACL；Linux 改为仅属主可读写(600)。失败仅告警不阻断。"""
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o600)  # Linux：config.ini 可能含 clr:: 明文机密，收紧为仅属主可读写
            logging.info("已收紧 config.ini 权限为 600: %s", path)
        except Exception as e:
            logging.warning("收紧 config.ini 权限失败（不阻断）: %s", e)
        return
    try:
        subprocess.run(
            ["icacls", path, "/inheritance:r",
             "/grant:r", "*S-1-5-18:(F)", "/grant:r", "*S-1-5-32-544:(F)"],
            capture_output=True, timeout=10, shell=False,
        )
    except Exception as e:
        logging.debug("收紧 config.ini ACL 失败（不阻断）: %s", e)


# ======================================================================
# 配置字段单一数据源
# ======================================================================
# 每条记录：(cfg_key, section, ini_key, typ)
#   · cfg_key   —— ns.cfg 里的键（运行态统一命名）；
#   · section   —— 该键在 config.ini 中所在的段；
#   · ini_key   —— 该段下实际的 ini 键名（多数等于 cfg_key，少数段会加前缀/别名）；
#   · typ       —— "int" / "float" / "bool" / "str"，加载时按此强制转换。
# 历史兼容：同一 cfg_key 可从多个 (段, ini_key) 读入（例如 [server] 与 [sync] 都读
# upstream_servers），这些兼容别名作为独立条目存在，加载时一并扫描；后出现的段覆盖先
# 出现的段（与拆域前 section_map 遍历顺序一致：server → sync → ntp → ...）。
# 顺序很重要：必须保持与各段在配置里"语义落点"一致，且 server 段的兼容别名排在对应
# 标准段（sync/ntp）之前，使标准段的值最终生效。
CONFIG_FIELDS = [
    # ---- [server] 段（监听 / HTTPS / 显示；含同步键的历史兼容别名）----
    ("ntp_port", "server", "ntp_port", "int"),
    ("http_port", "server", "http_port", "int"),
    ("bind_addr", "server", "bind_addr", "str"),
    # 以下同步键历史上也放在 [server]，保留兼容读入（标准落点在 [sync]）
    ("clock_source", "server", "clock_source", "str"),
    ("upstream_servers", "server", "upstream_servers", "str"),
    ("sync_interval", "server", "sync_interval", "int"),
    ("sync_samples", "server", "sync_samples", "int"),
    ("sync_timeout", "server", "sync_timeout", "float"),
    ("max_accept_offset", "server", "max_accept_offset", "float"),
    ("max_reject_offset", "server", "max_reject_offset", "float"),
    ("clock_step_threshold", "server", "clock_step_threshold", "float"),
    # 以下 NTP 键历史上也放在 [server]，保留兼容读入（标准落点在 [ntp]）
    ("stratum", "server", "stratum", "int"),
    ("client_timeout", "server", "client_timeout", "int"),
    # HTTPS 相关键带 http_ 前缀避免与其它段冲突
    ("http_tls_enabled", "server", "tls_enabled", "bool"),
    ("http_tls_cert", "server", "tls_cert", "str"),
    ("http_tls_key", "server", "tls_key", "str"),
    ("metrics_enabled", "server", "metrics_enabled", "bool"),
    ("display_tz_offset", "server", "display_tz_offset", "float"),
    ("display_dst", "server", "display_dst", "bool"),

    # ---- [sync] 段（上游同步相关，标准落点）----
    ("clock_source", "sync", "clock_source", "str"),
    ("upstream_servers", "sync", "upstream_servers", "str"),
    ("sync_interval", "sync", "sync_interval", "int"),
    ("sync_samples", "sync", "sync_samples", "int"),
    ("sync_timeout", "sync", "sync_timeout", "float"),
    ("max_accept_offset", "sync", "max_accept_offset", "float"),
    ("max_reject_offset", "sync", "max_reject_offset", "float"),
    ("clock_step_threshold", "sync", "clock_step_threshold", "float"),
    ("clock_slew_enabled", "sync", "clock_slew_enabled", "bool"),
    ("clock_slew_max_ppm", "sync", "clock_slew_max_ppm", "int"),
    ("holdover_enabled", "sync", "holdover_enabled", "bool"),
    ("holdover_max_hours", "sync", "holdover_max_hours", "int"),
    ("tamper_check_enabled", "sync", "tamper_check_enabled", "bool"),
    ("tamper_threshold_s", "sync", "tamper_threshold_s", "float"),

    # ---- [ntp] 段（NTP 协议 / 客户端相关，标准落点）----
    ("stratum", "ntp", "stratum", "int"),
    ("client_timeout", "ntp", "client_timeout", "int"),
    ("ntp_rate_limit", "ntp", "rate_limit", "int"),
    ("ntp_rate_window", "ntp", "rate_window", "float"),
    ("ntp_auth_enabled", "ntp", "auth_enabled", "bool"),
    ("ntp_auth_mode", "ntp", "auth_mode", "str"),
    ("ntp_auth_keys", "ntp", "auth_keys", "str"),
    ("ntp_acl_mode", "ntp", "acl_mode", "str"),
    # NTP 处理 worker 线程数（v1.2.7 新增）：两种写法都接受
    #   workers     —— 短名，与本节其余键风格一致（推荐）
    #   ntp_workers —— 扁平名，与源码 DEFAULTS 的键名一致
    ("ntp_workers", "ntp", "workers", "int"),
    ("ntp_workers", "ntp", "ntp_workers", "int"),

    # ---- [rate_limit] 段（历史兼容：旧版独立段）----
    ("ntp_rate_limit", "rate_limit", "ntp_rate_limit", "int"),
    ("ntp_rate_window", "rate_limit", "ntp_rate_window", "float"),

    # ---- [storage] / [logging] 段（日志 / 数据库）----
    ("log_dir", "storage", "log_dir", "str"),
    ("db_path", "storage", "db_path", "str"),
    ("max_log_rows", "storage", "max_log_rows", "int"),
    ("log_retention_days", "storage", "log_retention_days", "int"),
    ("log_level", "logging", "log_level", "str"),
    ("log_max_size_mb", "logging", "log_max_size_mb", "int"),
    ("log_max_files", "logging", "log_max_files", "int"),
    ("log_eventlog", "logging", "log_eventlog", "bool"),

    # ---- [alarm] 段（监控告警相关）----
    # 映射元组 = (ns.cfg 键, INI 段, INI 键, 类型)。注意方向：**ns.cfg 键带
    # alarm_ 前缀，INI 键不带**（INI 里写 file / webhook / sync_fail_threshold）。
    # 历史上本段注释误写成"ini 键统一加 alarm_ 前缀"，导致 e2e 配置模板照抄
    # alarm_file 却被静默忽略、回退到默认 logs/alarm.log，把测试告警写进生产日志。
    ("alarm_sync_fail_threshold", "alarm", "sync_fail_threshold", "int"),
    ("alarm_offset_threshold_ms", "alarm", "offset_threshold_ms", "int"),
    ("alarm_webhook", "alarm", "webhook", "str"),
    ("alarm_file", "alarm", "file", "str"),
    ("alarm_offset_step_after", "alarm", "offset_step_after", "int"),
    ("alarm_channel", "alarm", "channel", "str"),
    ("alarm_dedup_minutes", "alarm", "dedup_minutes", "int"),
    ("alarm_smtp_host", "alarm", "smtp_host", "str"),
    ("alarm_smtp_port", "alarm", "smtp_port", "int"),
    ("alarm_smtp_user", "alarm", "smtp_user", "str"),
    ("alarm_smtp_password", "alarm", "smtp_password", "str"),
    ("alarm_smtp_to", "alarm", "smtp_to", "str"),
    ("alarm_smtp_tls", "alarm", "smtp_tls", "bool"),
    # 本地时钟漂移率告警阈值（ppm）：int 元组优先于 float 元组，与历史加载行为一致
    ("alarm_drift_ppm", "alarm", "drift_ppm", "int"),
    ("alarm_drift_ppm", "alarm", "alarm_drift_ppm", "int"),

    # ---- [auth] 段（面板登录相关）----
    ("admin_user", "auth", "admin_user", "str"),
    ("admin_password", "auth", "admin_password", "str"),
    ("admin_pw_force_change", "auth", "admin_pw_force_change", "bool"),
    ("session_timeout", "auth", "session_timeout", "int"),
    ("trusted_ips", "auth", "trusted_ips", "str"),
    ("login_max_fail", "auth", "login_max_fail", "int"),
    ("login_lockout_seconds", "auth", "login_lockout_seconds", "int"),
    # 单点登录（OIDC/OAuth2，Web 管理面板）
    ("sso_enabled", "auth", "sso_enabled", "bool"),
    ("sso_display_name", "auth", "sso_display_name", "str"),
    ("sso_issuer", "auth", "sso_issuer", "str"),
    ("sso_client_id", "auth", "sso_client_id", "str"),
    ("sso_client_secret", "auth", "sso_client_secret", "str"),
    ("sso_scopes", "auth", "sso_scopes", "str"),
    ("sso_username_claim", "auth", "sso_username_claim", "str"),
    ("sso_auto_create", "auth", "sso_auto_create", "bool"),
    ("sso_default_role", "auth", "sso_default_role", "str"),
    ("sso_redirect_uri", "auth", "sso_redirect_uri", "str"),
    ("sso_authorization_endpoint", "auth", "sso_authorization_endpoint", "str"),
    ("sso_token_endpoint", "auth", "sso_token_endpoint", "str"),
    ("sso_jwks_uri", "auth", "sso_jwks_uri", "str"),

    # ---- [license] / [activation] 段（授权文件路径，历史兼容）----
    ("activation_file", "license", "activation_file", "str"),
    ("activation_file", "activation", "activation_file", "str"),

    # ---- [relay] / [relay2] 段（NTP 转发代理两种形态）----
    ("relay_enabled", "relay", "enabled", "bool"),
    ("relay_listen_port", "relay", "listen_port", "int"),
    ("relay_target", "relay", "target", "str"),
    ("relay_timeout", "relay", "timeout", "float"),
    ("relay2_enabled", "relay2", "enabled", "bool"),
    ("relay2_listen_port", "relay2", "listen_port", "int"),
    ("relay2_target", "relay2", "target", "str"),
    ("relay2_timeout", "relay2", "timeout", "float"),

    # ---- [modbus] 段（Modbus TCP 相关，ini 键统一加 modbus_ 前缀）----
    ("modbus_enabled", "modbus", "enabled", "bool"),
    ("modbus_port", "modbus", "port", "int"),
    ("modbus_unit_id", "modbus", "unit_id", "int"),
    ("modbus_base_addr", "modbus", "base_addr", "int"),
    ("modbus_max_connections", "modbus", "max_connections", "int"),
    ("modbus_max_conn_per_ip", "modbus", "max_conn_per_ip", "int"),
    ("modbus_rate_limit", "modbus", "rate_limit", "int"),
    ("modbus_rate_window", "modbus", "rate_window", "float"),

    # ---- [client_mgmt] 段（受管客户端集中管理，v1.2.12 新增；load-only）----
    # 总开关两种键名等价：短名 enabled / 扁平名 client_mgmt_enabled。
    # 注意：面板保存接口（adminops._CONFIG_SCHEMA）当前未暴露这些键，仅从 config.ini 读入。
    ("client_mgmt_enabled", "client_mgmt", "enabled", "bool"),
    ("client_mgmt_enabled", "client_mgmt", "client_mgmt_enabled", "bool"),
    ("client_mgmt_psk", "client_mgmt", "psk", "str"),
    ("client_offline_seconds", "client_mgmt", "offline_seconds", "int"),
    ("client_upgrade_dir", "client_mgmt", "upgrade_dir", "str"),
    ("client_heartbeat_interval", "client_mgmt", "heartbeat_interval", "int"),
    ("topology_refresh_seconds", "client_mgmt", "topology_refresh_seconds", "int"),
    ("client_center_address", "client_mgmt", "center_address", "str"),

    # ---- [snmp] 段：SNMP 只读代理 + 告警 Trap 上报（v1.2.15 新增）----
    ("snmp_enabled", "snmp", "enabled", "bool"),
    ("snmp_port", "snmp", "port", "int"),
    ("snmp_community", "snmp", "community", "str"),
    ("snmp_sysname", "snmp", "sysname", "str"),
    ("snmp_v3_user", "snmp", "v3_user", "str"),
    ("snmp_trap_enabled", "snmp", "trap_enabled", "bool"),
    ("snmp_trap_target", "snmp", "trap_target", "str"),
    ("snmp_trap_community", "snmp", "trap_community", "str"),
    ("snmp_v1v2c_enabled", "snmp", "v1v2c_enabled", "bool"),

    # ---- [refclock] 段：Stratum-1 参考源（GPS/北斗 NMEA 串口，v1.2.15 新增）----
    # 现场若接了 GNSS 授时模块（或带 PPS 的板卡），可直接把本机做成 Stratum-1，
    # 不再依赖外部网络 NTP 上游 —— 这是"断网也能授时"的正解。
    ("refclock_enabled", "refclock", "enabled", "bool"),
    ("refclock_type", "refclock", "type", "str"),
    ("refclock_port", "refclock", "port", "str"),
    ("refclock_baud", "refclock", "baud", "int"),
    ("refclock_pps", "refclock", "pps", "bool"),
    ("refclock_max_age_s", "refclock", "max_age_s", "float"),
    ("refclock_min_sats", "refclock", "min_sats", "int"),

    # ---- [ptp] 段：IEEE 1588v2 软件时间戳主时钟（v1.2.15 新增）----
    # 注意：Windows + 纯 Python 只能做软件时间戳（亚毫秒~毫秒级），达不到硬件方案的
    # 纳秒级；本项用于"让支持 PTP 的从时钟能发现并跟随本机"，不承诺硬件级精度。
    ("ptp_enabled", "ptp", "enabled", "bool"),
    ("ptp_domain", "ptp", "domain", "int"),
    ("ptp_priority1", "ptp", "priority1", "int"),
    ("ptp_priority2", "ptp", "priority2", "int"),
    ("ptp_announce_interval_s", "ptp", "announce_interval_s", "float"),
    ("ptp_sync_interval_s", "ptp", "sync_interval_s", "float"),
    ("ptp_multicast_addr", "ptp", "multicast_addr", "str"),

    # ---- [syslog] 段：集中日志转发（SIEM / 日志服务器，v1.2.15 新增）----
    # 等保/审计通常要求"设备日志集中留存"，只写被审计主机本地文件是明确的扣分项。
    ("syslog_enabled", "syslog", "enabled", "bool"),
    ("syslog_server", "syslog", "server", "str"),
    ("syslog_proto", "syslog", "proto", "str"),
    ("syslog_format", "syslog", "format", "str"),
    ("syslog_facility", "syslog", "facility", "int"),
    ("syslog_min_level", "syslog", "min_level", "str"),
    ("syslog_appname", "syslog", "appname", "str"),

    # ---- [ntp] 段补充：IPv6 与多播授时（P2-11，v1.2.15 新增）----
    ("ntp_ipv6_enabled", "ntp", "ipv6_enabled", "bool"),
    ("ntp_ipv6_addr", "ntp", "ipv6_addr", "str"),
    ("ntp_ipv6_only", "ntp", "ipv6_only", "bool"),
    ("ntp_multicast_enabled", "ntp", "multicast_enabled", "bool"),
    ("ntp_multicast_addr", "ntp", "multicast_addr", "str"),
    ("ntp_multicast_iface", "ntp", "multicast_iface", "str"),
    ("ntp_multicast_send_enabled", "ntp", "multicast_send_enabled", "bool"),
    ("ntp_multicast_interval_s", "ntp", "multicast_interval_s", "float"),

    # ---- [report] 段：运行报表定时推送（v1.2.15 新增）----
    # 现场运维不会天天登录面板看报表，"到期自动发一封到邮箱/群里"才是真正被用起来的形式。
    # 通道默认 inherit（沿用告警那套），避免把 SMTP 口令在两处各配一遍（漏一处就静默不工作）。
    ("report_push_enabled", "report", "push_enabled", "bool"),
    ("report_push_channel", "report", "channel", "str"),
    ("report_push_period", "report", "period", "str"),
    ("report_push_time", "report", "time", "str"),
    ("report_push_weekday", "report", "weekday", "int"),
    ("report_push_interval_min", "report", "interval_min", "int"),
    ("report_push_webhook", "report", "webhook", "str"),
    ("report_retry_min", "report", "retry_min", "int"),
    ("report_smtp_host", "report", "smtp_host", "str"),
    ("report_smtp_port", "report", "smtp_port", "int"),
    ("report_smtp_user", "report", "smtp_user", "str"),
    ("report_smtp_password", "report", "smtp_password", "str"),
    ("report_smtp_to", "report", "smtp_to", "str"),
    ("report_smtp_tls", "report", "smtp_tls", "bool"),

    # ---- [redundancy] 段：双机冗余对端健康互检（v1.4.0 新增；v1.4.1 加运行模式与主备角色）----
    ("redundancy_mode", "redundancy", "mode", "str"),
    ("redundancy_role", "redundancy", "role", "str"),
    ("redundancy_enabled", "redundancy", "enabled", "bool"),
    ("redundancy_peers", "redundancy", "peers", "str"),
    ("redundancy_check_interval", "redundancy", "check_interval", "int"),
    ("redundancy_fail_threshold", "redundancy", "fail_threshold", "int"),
    ("redundancy_alarm_on_fail", "redundancy", "alarm_on_fail", "bool"),
    ("redundancy_offset_threshold", "redundancy", "offset_threshold", "float"),
    ("redundancy_witness_max_age", "redundancy", "witness_max_age", "float"),
    ("redundancy_rto_target_ms", "redundancy", "rto_target_ms", "float"),
    ("alarm_infra_repeat_seconds", "alarm", "infra_repeat_seconds", "float"),
    ("redundancy_reject_new_clients", "redundancy", "reject_new_clients", "bool"),
    ("redundancy_quorum_witnesses", "redundancy", "quorum_witnesses", "str"),
    ("redundancy_vip_enabled", "redundancy", "vip_enabled", "bool"),
    ("redundancy_vip_address", "redundancy", "vip_address", "str"),
    ("redundancy_vip_interface", "redundancy", "vip_interface", "str"),
    ("redundancy_fencing_enabled", "redundancy", "fencing_enabled", "bool"),
    ("redundancy_replica_enabled", "redundancy", "replica_enabled", "bool"),
    ("redundancy_replica_key", "redundancy", "replica_key", "str"),
    ("redundancy_availability_target", "redundancy", "availability_target", "float"),
    ("redundancy_replica_peer_url", "redundancy", "replica_peer_url", "str"),
    ("redundancy_replica_auto", "redundancy", "replica_auto", "bool"),
    ("ptp_bmca_yield_enabled", "ptp", "bmca_yield_enabled", "bool"),
]


def _coerce(typ, raw):
    """按 typ 把 ini 原始字符串转换为目标类型；失败保持默认值（不改写 cfg）。"""
    if typ == "int":
        try:
            return int(raw)
        except (ValueError, TypeError):
            return None
    if typ == "float":
        try:
            return float(raw)
        except (ValueError, TypeError):
            return None
    if typ == "bool":
        return raw.strip().lower() in ("true", "1", "yes", "on")
    return raw  # str


# ----------------------------------------------------------------------
# 给新手：这个函数就是上面说的"搬运工"本体。开机时被调用一次，之后
# 配置文件被改动时还会被调用（也就是不用重启就生效）。执行顺序：
#   1. 拿到主程序里那张大表 cfg，把配置文件的位置补全成完整路径。
#   2. 文件不存在就直接返回 —— 全用出厂默认值，不算出错。
#   3. 记下文件的修改时间（后台线程靠它判断"文件是不是被人改过"）。
#   4. 按 CONFIG_FIELDS 对照表逐条查：ini 里有没有这一段、有没有这一项；
#      有就把文字转成数字或真假值，再写进 cfg。
#   5. 转不成功（例如该填数字却填了字母）就跳过这一项、保留原默认值，
#      这样填错一个值不会让整个程序启动失败。
# 注意它改的是 cfg 本身，不是另造一张表：别的模块一读就能拿到新值。
# ----------------------------------------------------------------------
def load_config(path="config.ini"):
    """从 config.ini 加载配置，覆盖 DEFAULTS 默认值。

    配置优先级：DEFAULTS < config.ini < 命令行参数。
    加载映射完全由 CONFIG_FIELDS 单一数据源驱动（见文件头说明）。
    """
    cfg = ns.cfg  # 引用主模块运行态配置字典（同一对象，原地修改，符合「共享状态一律 ns.cfg 访问」铁律）
    if not os.path.isabs(path):
        path = os.path.join(ns.BASE_DIR, path)             # 相对路径转为基于程序目录的绝对路径
    ns._config_path = path  # 记录配置文件路径供热重载使用
    if not os.path.exists(path):
        ns._config_mtime = 0  # 文件不存在时设为 0
        return                                           # 配置文件不存在则直接使用 DEFAULTS 默认值
    try:
        ns._config_mtime = os.path.getmtime(path)  # 记录配置文件修改时间
    except OSError as e:
        ns._config_mtime = 0
        logging.warning("读取配置文件修改时间失败，将按默认值热重载: %s", e)
    # 统一走 ini_util.read_ini：UTF-8 BOM 剥离与插值关闭两处语义集中一处（见该模块说明）
    cp = ini_util.read_ini(path)                          # 读取 UTF-8 编码的配置文件（-sig 自动去除 BOM，interpolation=None）
    for cfg_key, section, ini_key, typ in CONFIG_FIELDS:
        if not cp.has_section(section):
            continue
        if not cp.has_option(section, ini_key):
            continue
        val = cp.get(section, ini_key)                   # 读取原始字符串值
        coerced = _coerce(typ, val)                       # 按字段类型强制转换
        if coerced is None and typ in ("int", "float"):
            # 转换失败（非法值）：保持 DEFAULTS 中的原值不变（与拆域前一致）
            continue
        if cfg_key in _SECRET_KEYS:                      # M4/L2：机密落盘前已加密，这里还原为明文
            cfg[cfg_key] = _unprotect_secret(coerced)
        else:
            cfg[cfg_key] = coerced


import threading  # M2：配置写锁
_config_write_lock = threading.Lock()  # M2：防止 persist_value 与 api_config_save 并发写互相覆盖


def persist_value(cfg_key, value):
    """把单个配置项回写到 config.ini（依据 CONFIG_FIELDS 定位段/键）。成功返回 True。"""
    target = None
    for k, section, ini_key, typ in CONFIG_FIELDS:
        if k == cfg_key:
            target = (section, ini_key, typ)
            break
    if target is None:
        return False
    section, ini_key, typ = target
    path = ns._config_path or os.path.join(ns.BASE_DIR, "config.ini")
    with _config_write_lock:  # M2：与 api_config_save 共用写锁，防并发互相覆盖
        try:
            cp = ini_util.read_ini(path)
        except Exception:
            cp = ConfigParser()
        if not cp.has_section(section):
            cp.add_section(section)
        to_write = str(value)
        if cfg_key in _SECRET_KEYS:                      # M4/L2：机密落盘前加密（DPAPI）
            to_write = _protect_secret(to_write)
        cp.set(section, ini_key, to_write)
        try:
            with open(path, "w", encoding="utf-8") as f:
                cp.write(f)
            if cfg_key in _SECRET_KEYS:                 # M4/L2：机密落盘后收紧 config.ini ACL
                _harden_config_acl(path)
            return True
        except OSError as e:
            logging.warning("持久化配置项 %s 失败: %s", cfg_key, e)
            return False


def ensure_secret_persisted(cfg_key, gen):
    """若 cfg_key 当前为空，则生成随机值写入 ns.cfg 并持久化到 config.ini（首次运行治理）。

    用于消除"出厂硬编码已知凭据"（如 SNMP 团体字 public）：首次启动随机生成、
    落盘固化，之后读到的就是随机值，不再有通用默认口令。
    """
    if ns.cfg.get(cfg_key):
        return
    val = gen()
    ns.cfg[cfg_key] = val
    persist_value(cfg_key, val)
    logging.info("配置项 %s 未配置，已自动生成随机值并持久化（请勿泄露）", cfg_key)


# ======================================================================
# 保存 schema（面板可编辑项的单一数据源，adminops 导出使用）
# ======================================================================
# 键为 cfg_key；值为 (cfg_key, ini段, ini键, 类型, 是否需重启)。
# 与历史 adminops._CONFIG_SCHEMA 逐字段一致；新增可编辑键时，只需在 CONFIG_FIELDS
# 登记后在此补一条（守门测试 test_config_schema_invariant 确保二者 (段, ini键) 一致）。
CONFIG_SCHEMA = {
    "clock_source": ("clock_source", "sync", "clock_source", "str", False),
    "upstream_servers": ("upstream_servers", "sync", "upstream_servers", "str", False),
    "sync_interval": ("sync_interval", "sync", "sync_interval", "int", False),
    "sync_samples": ("sync_samples", "sync", "sync_samples", "int", False),
    "sync_timeout": ("sync_timeout", "sync", "sync_timeout", "float", False),
    "max_accept_offset": ("max_accept_offset", "sync", "max_accept_offset", "float", False),
    "max_reject_offset": ("max_reject_offset", "sync", "max_reject_offset", "float", False),
    "clock_step_threshold": ("clock_step_threshold", "sync", "clock_step_threshold", "float", False),
    "clock_slew_enabled": ("clock_slew_enabled", "sync", "clock_slew_enabled", "bool", False),
    "clock_slew_max_ppm": ("clock_slew_max_ppm", "sync", "clock_slew_max_ppm", "int", False),
    "holdover_enabled": ("holdover_enabled", "sync", "holdover_enabled", "bool", False),
    "holdover_max_hours": ("holdover_max_hours", "sync", "holdover_max_hours", "int", False),
    "alarm_offset_step_after": ("alarm_offset_step_after", "alarm", "offset_step_after", "int", False),
    "alarm_channel": ("alarm_channel", "alarm", "channel", "str", False),
    "alarm_dedup_minutes": ("alarm_dedup_minutes", "alarm", "dedup_minutes", "int", False),
    "alarm_smtp_host": ("alarm_smtp_host", "alarm", "smtp_host", "str", False),
    "alarm_smtp_port": ("alarm_smtp_port", "alarm", "smtp_port", "int", False),
    "alarm_smtp_user": ("alarm_smtp_user", "alarm", "smtp_user", "str", False),
    "alarm_smtp_password": ("alarm_smtp_password", "alarm", "smtp_password", "str", False),
    "alarm_smtp_to": ("alarm_smtp_to", "alarm", "smtp_to", "str", False),
    "alarm_smtp_tls": ("alarm_smtp_tls", "alarm", "smtp_tls", "bool", False),
    "metrics_enabled": ("metrics_enabled", "server", "metrics_enabled", "bool", False),
    "http_tls_enabled": ("http_tls_enabled", "server", "tls_enabled", "bool", True),
    "http_tls_cert": ("http_tls_cert", "server", "tls_cert", "str", True),
    "http_tls_key": ("http_tls_key", "server", "tls_key", "str", True),
    "stratum": ("stratum", "ntp", "stratum", "int", False),
    "client_timeout": ("client_timeout", "ntp", "client_timeout", "int", False),
    "log_retention_days": ("log_retention_days", "storage", "log_retention_days", "int", False),
    "max_log_rows": ("max_log_rows", "storage", "max_log_rows", "int", False),
    "log_level": ("log_level", "logging", "log_level", "str", False),
    "log_max_size_mb": ("log_max_size_mb", "logging", "log_max_size_mb", "int", False),
    "log_max_files": ("log_max_files", "logging", "log_max_files", "int", False),
    "log_eventlog": ("log_eventlog", "logging", "log_eventlog", "bool", False),
    "alarm_sync_fail_threshold": ("alarm_sync_fail_threshold", "alarm", "sync_fail_threshold", "int", False),
    "alarm_offset_threshold_ms": ("alarm_offset_threshold_ms", "alarm", "offset_threshold_ms", "int", False),
    "alarm_webhook": ("alarm_webhook", "alarm", "webhook", "str", False),
    "alarm_file": ("alarm_file", "alarm", "file", "str", False),
    "admin_user": ("admin_user", "auth", "admin_user", "str", False),
    "admin_password": ("admin_password", "auth", "admin_password", "str", False),
    "session_timeout": ("session_timeout", "auth", "session_timeout", "int", False),
    "trusted_ips": ("trusted_ips", "auth", "trusted_ips", "str", False),
    "login_max_fail": ("login_max_fail", "auth", "login_max_fail", "int", False),
    "login_lockout_seconds": ("login_lockout_seconds", "auth", "login_lockout_seconds", "int", False),
    "sso_enabled": ("sso_enabled", "auth", "sso_enabled", "bool", False),
    "sso_display_name": ("sso_display_name", "auth", "sso_display_name", "str", False),
    "sso_issuer": ("sso_issuer", "auth", "sso_issuer", "str", False),
    "sso_client_id": ("sso_client_id", "auth", "sso_client_id", "str", False),
    "sso_client_secret": ("sso_client_secret", "auth", "sso_client_secret", "str", False),
    "sso_scopes": ("sso_scopes", "auth", "sso_scopes", "str", False),
    "sso_username_claim": ("sso_username_claim", "auth", "sso_username_claim", "str", False),
    "sso_auto_create": ("sso_auto_create", "auth", "sso_auto_create", "bool", False),
    "sso_default_role": ("sso_default_role", "auth", "sso_default_role", "str", False),
    "sso_redirect_uri": ("sso_redirect_uri", "auth", "sso_redirect_uri", "str", False),
    "sso_authorization_endpoint": ("sso_authorization_endpoint", "auth", "sso_authorization_endpoint", "str", False),
    "sso_token_endpoint": ("sso_token_endpoint", "auth", "sso_token_endpoint", "str", False),
    "sso_jwks_uri": ("sso_jwks_uri", "auth", "sso_jwks_uri", "str", False),
    "ntp_rate_limit": ("ntp_rate_limit", "ntp", "rate_limit", "int", False),
    "ntp_rate_window": ("ntp_rate_window", "ntp", "rate_window", "float", False),
    "ntp_auth_enabled": ("ntp_auth_enabled", "ntp", "auth_enabled", "bool", False),
    "ntp_auth_mode": ("ntp_auth_mode", "ntp", "auth_mode", "str", False),
    "ntp_auth_keys": ("ntp_auth_keys", "ntp", "auth_keys", "str", False),
    "relay_enabled": ("relay_enabled", "relay", "enabled", "bool", True),
    "relay_listen_port": ("relay_listen_port", "relay", "listen_port", "int", True),
    "relay_target": ("relay_target", "relay", "target", "str", True),
    "relay_timeout": ("relay_timeout", "relay", "timeout", "float", False),
    "relay2_enabled": ("relay2_enabled", "relay2", "enabled", "bool", True),
    "relay2_listen_port": ("relay2_listen_port", "relay2", "listen_port", "int", True),
    "relay2_target": ("relay2_target", "relay2", "target", "str", True),
    "relay2_timeout": ("relay2_timeout", "relay2", "timeout", "float", False),
    "display_tz_offset": ("display_tz_offset", "server", "display_tz_offset", "float", False),
    "display_dst": ("display_dst", "server", "display_dst", "bool", False),
    "tamper_check_enabled": ("tamper_check_enabled", "sync", "tamper_check_enabled", "bool", False),
    "tamper_threshold_s": ("tamper_threshold_s", "sync", "tamper_threshold_s", "float", False),
    # modbus_enabled 的 restart 位必须是 True：监听 socket 只在 start_modbus_service()
    # 启动时创建，改开关后不重启并不会开始监听。此前这里是 False，而
    # adminops.reload_config_file 的 restart_keys 里又含 modbus_enabled ——
    # 同一个开关两条保存路径给出"一个说要重启、一个说热更新"的矛盾提示，
    # 现场表现是"面板显示保存成功，Modbus 一直没起来"。
    "modbus_enabled": ("modbus_enabled", "modbus", "enabled", "bool", True),
    "modbus_port": ("modbus_port", "modbus", "port", "int", True),
    "modbus_unit_id": ("modbus_unit_id", "modbus", "unit_id", "int", False),
    "modbus_base_addr": ("modbus_base_addr", "modbus", "base_addr", "int", False),
    "modbus_max_connections": ("modbus_max_connections", "modbus", "max_connections", "int", False),
    "modbus_max_conn_per_ip": ("modbus_max_conn_per_ip", "modbus", "max_conn_per_ip", "int", False),
    "modbus_rate_limit": ("modbus_rate_limit", "modbus", "rate_limit", "int", False),
    "modbus_rate_window": ("modbus_rate_window", "modbus", "rate_window", "float", False),
    # NTP 服务设备访问控制模式（v1.2.12）：热更新即可生效（ACL 缓存 5 秒内自动刷新）
    "ntp_acl_mode": ("ntp_acl_mode", "ntp", "acl_mode", "str", False),
    # ---- SNMP 只读代理 + 告警 Trap（v1.2.15）：端口变更需重启才生效 ----
    "snmp_enabled": ("snmp_enabled", "snmp", "enabled", "bool", True),
    "snmp_port": ("snmp_port", "snmp", "port", "int", True),
    "snmp_community": ("snmp_community", "snmp", "community", "str", False),
    "snmp_sysname": ("snmp_sysname", "snmp", "sysname", "str", False),
    "snmp_v3_user": ("snmp_v3_user", "snmp", "v3_user", "str", False),
    "snmp_trap_enabled": ("snmp_trap_enabled", "snmp", "trap_enabled", "bool", False),
    "snmp_trap_target": ("snmp_trap_target", "snmp", "trap_target", "str", False),
    "snmp_trap_community": ("snmp_trap_community", "snmp", "trap_community", "str", False),
    # v1/v2c 明文团体字协议开关：默认开启以兼容既有部署；合规场景设为 false 仅保留 SNMPv3
    "snmp_v1v2c_enabled": ("snmp_v1v2c_enabled", "snmp", "v1v2c_enabled", "bool", False),
    # ---- Stratum-1 参考源 / PTP / Syslog（v1.2.15）----
    # restart 一律 False：三者都有 reload 钩子（adminops.reload_config_file 里按需重启），
    # 不强迫现场为了改一个日志服务器地址而重启授时服务。
    "refclock_enabled": ("refclock_enabled", "refclock", "enabled", "bool", False),
    "refclock_type": ("refclock_type", "refclock", "type", "str", False),
    "refclock_port": ("refclock_port", "refclock", "port", "str", False),
    "refclock_baud": ("refclock_baud", "refclock", "baud", "int", False),
    "refclock_pps": ("refclock_pps", "refclock", "pps", "bool", False),
    "refclock_max_age_s": ("refclock_max_age_s", "refclock", "max_age_s", "float", False),
    "refclock_min_sats": ("refclock_min_sats", "refclock", "min_sats", "int", False),
    "ptp_enabled": ("ptp_enabled", "ptp", "enabled", "bool", False),
    "ptp_domain": ("ptp_domain", "ptp", "domain", "int", False),
    "ptp_priority1": ("ptp_priority1", "ptp", "priority1", "int", False),
    "ptp_priority2": ("ptp_priority2", "ptp", "priority2", "int", False),
    "ptp_announce_interval_s": ("ptp_announce_interval_s", "ptp", "announce_interval_s", "float", False),
    "ptp_sync_interval_s": ("ptp_sync_interval_s", "ptp", "sync_interval_s", "float", False),
    "ptp_multicast_addr": ("ptp_multicast_addr", "ptp", "multicast_addr", "str", False),
    "syslog_enabled": ("syslog_enabled", "syslog", "enabled", "bool", False),
    "syslog_server": ("syslog_server", "syslog", "server", "str", False),
    "syslog_proto": ("syslog_proto", "syslog", "proto", "str", False),
    "syslog_format": ("syslog_format", "syslog", "format", "str", False),
    "syslog_facility": ("syslog_facility", "syslog", "facility", "int", False),
    "syslog_min_level": ("syslog_min_level", "syslog", "min_level", "str", False),
    "syslog_appname": ("syslog_appname", "syslog", "appname", "str", False),

    # ---- [report] 段：运行报表定时推送（v1.2.15 新增）----
    "report_push_enabled": ("report_push_enabled", "report", "push_enabled", "bool", False),
    "report_push_channel": ("report_push_channel", "report", "channel", "str", False),
    "report_push_period": ("report_push_period", "report", "period", "str", False),
    "report_push_time": ("report_push_time", "report", "time", "str", False),
    "report_push_weekday": ("report_push_weekday", "report", "weekday", "int", False),
    "report_push_interval_min": ("report_push_interval_min", "report", "interval_min", "int", False),
    "report_push_webhook": ("report_push_webhook", "report", "webhook", "str", False),
    "report_retry_min": ("report_retry_min", "report", "retry_min", "int", False),
    "report_smtp_host": ("report_smtp_host", "report", "smtp_host", "str", False),
    "report_smtp_port": ("report_smtp_port", "report", "smtp_port", "int", False),
    "report_smtp_user": ("report_smtp_user", "report", "smtp_user", "str", False),
    "report_smtp_password": ("report_smtp_password", "report", "smtp_password", "str", False),
    "report_smtp_to": ("report_smtp_to", "report", "smtp_to", "str", False),
    "report_smtp_tls": ("report_smtp_tls", "report", "smtp_tls", "bool", False),

    # ---- [redundancy] 段：双机冗余对端健康互检（v1.4.0 新增，互检线程每轮重读，无需重启）----
    # mode 默认留空：空 = 旧配置未设过，运行时按 redundancy_enabled 推导（1.4.0 升级兼容）
    "redundancy_mode": ("redundancy_mode", "redundancy", "mode", "str", False),
    "redundancy_role": ("redundancy_role", "redundancy", "role", "str", False),
    "redundancy_enabled": ("redundancy_enabled", "redundancy", "enabled", "bool", False),
    "redundancy_peers": ("redundancy_peers", "redundancy", "peers", "str", False),
    "redundancy_check_interval": ("redundancy_check_interval", "redundancy", "check_interval", "int", False),
    "redundancy_fail_threshold": ("redundancy_fail_threshold", "redundancy", "fail_threshold", "int", False),
    "redundancy_alarm_on_fail": ("redundancy_alarm_on_fail", "redundancy", "alarm_on_fail", "bool", False),
    "redundancy_offset_threshold": ("redundancy_offset_threshold", "redundancy", "offset_threshold", "float", False),
    "redundancy_witness_max_age": ("redundancy_witness_max_age", "redundancy", "witness_max_age", "float", False),
    "redundancy_rto_target_ms": ("redundancy_rto_target_ms", "redundancy", "rto_target_ms", "float", False),
    "alarm_infra_repeat_seconds": ("alarm_infra_repeat_seconds", "alarm", "infra_repeat_seconds", "float", False),
    "redundancy_reject_new_clients": ("redundancy_reject_new_clients", "redundancy", "reject_new_clients", "bool", False),
    "redundancy_quorum_witnesses": ("redundancy_quorum_witnesses", "redundancy", "quorum_witnesses", "str", False),
    "redundancy_vip_enabled": ("redundancy_vip_enabled", "redundancy", "vip_enabled", "bool", False),
    "redundancy_vip_address": ("redundancy_vip_address", "redundancy", "vip_address", "str", False),
    "redundancy_vip_interface": ("redundancy_vip_interface", "redundancy", "vip_interface", "str", False),
    "redundancy_fencing_enabled": ("redundancy_fencing_enabled", "redundancy", "fencing_enabled", "bool", False),
    "redundancy_replica_enabled": ("redundancy_replica_enabled", "redundancy", "replica_enabled", "bool", False),
    "redundancy_replica_key": ("redundancy_replica_key", "redundancy", "replica_key", "str", False),
    "redundancy_availability_target": ("redundancy_availability_target", "redundancy", "availability_target", "float", False),
    "redundancy_replica_peer_url": ("redundancy_replica_peer_url", "redundancy", "replica_peer_url", "str", False),
    "redundancy_replica_auto": ("redundancy_replica_auto", "redundancy", "replica_auto", "bool", False),
    "ptp_bmca_yield_enabled": ("ptp_bmca_yield_enabled", "ptp", "bmca_yield_enabled", "bool", False),

    # ---- IPv6 与多播授时（P2-11）：监听 socket 只在启动时创建，故标 restart=True ----
    "ntp_ipv6_enabled": ("ntp_ipv6_enabled", "ntp", "ipv6_enabled", "bool", True),
    "ntp_ipv6_addr": ("ntp_ipv6_addr", "ntp", "ipv6_addr", "str", True),
    "ntp_ipv6_only": ("ntp_ipv6_only", "ntp", "ipv6_only", "bool", True),
    "ntp_multicast_enabled": ("ntp_multicast_enabled", "ntp", "multicast_enabled", "bool", True),
    "ntp_multicast_addr": ("ntp_multicast_addr", "ntp", "multicast_addr", "str", True),
    "ntp_multicast_iface": ("ntp_multicast_iface", "ntp", "multicast_iface", "str", True),
    "ntp_multicast_send_enabled": ("ntp_multicast_send_enabled", "ntp", "multicast_send_enabled",
                                   "bool", True),
    "ntp_multicast_interval_s": ("ntp_multicast_interval_s", "ntp", "multicast_interval_s",
                                 "float", True),
}


def _schema_invariant_ok():
    """校验保存 schema 的每个 (段, ini键) 都能在加载字段表里找到对应条目。

    这是「单一数据源」的结构性护栏：一旦有人只改了 CONFIG_SCHEMA 忘了 CONFIG_FIELDS
    （或反之），这里立即返回 False，调用方/测试据此判失败，杜绝「漏登记即失效」。
    """
    load_index = {(section, ini_key) for _ck, section, ini_key, _t in CONFIG_FIELDS}
    for cfg_key, section, ini_key, _typ, _restart in CONFIG_SCHEMA.values():
        if (section, ini_key) not in load_index:
            return False
    return True
