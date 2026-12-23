# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】面板上"设置 / 备份 / 重启"这些按钮背后的代码
# ======================================================================
# 授时本身不在这里；这里管的是管理员在网页上做的日常操作。
# 什么时候用到：有人在面板点"保存配置""导入 / 导出配置包""看日志"
# "重启服务"，请求最后都会转到本文件的函数来处理。另外它还有个后台
# 线程一直盯着 config.ini，文件一被改动就自动重新读一遍（不用重启）。
# 主要流程（以"保存设置"为例）：
#   1. 先给旧的 config.ini 留一份备份，改坏了能退回去。
#   2. 把网页传来的新值写进 config.ini。
#   3. 记一笔"谁在什么时候改了什么"，方便以后追查。
#   4. 有些设置（比如换端口、开 HTTPS）必须重启才生效，会提示或自动重启。
# 看代码时留意：config_watcher_loop 是那个"盯文件"的循环；
# 带 save / export / import / restart 字样的函数对应面板上的各个按钮。
# ======================================================================
"""配置管理与运维域（P3 拆分）：配置备份/保存/热加载/导入导出、日志查看、自重启脚本。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

■ 本域负责什么
  管理员在面板上做的运维操作，与"授时"本身无关：
    · 配置 —— 保存（含备份与审计）、热加载（文件变了自动 reload）、导出包 / 导入包；
    · 日志 —— 运行日志 / Modbus 日志 / 应用日志的查看接口；
    · 自重启 —— 生成 PowerShell 重启脚本（区分服务形态、SYSTEM 与普通用户身份）。

■ 与其它域的关系
  · 读主模块的 cfg / _config_path / BASE_DIR / VERSION / init_auth /
    check_activation / audit_log，全部按 `ns.xxx` 属性访问（原因见 alarm.py 文件头）。
  · 配置热加载走 config.load_config（配置域已独立成 config.py，不在主模块）。
  · `_config_mtime`（配置热加载时间戳）**留在主模块**，故 `reload_config_file` 里的
    `global _config_mtime` 已摘除，改为按 `ns._config_mtime` 写 —— 若在本模块里留一份，
    主模块的配置文件监控线程与本模块会各记各的时间戳（改动漏加载、零报错）。

■ 与主模块的约定（详见 alarm.py 文件头的完整说明）
  1) 本域状态（_CONFIG_BACKUP_KEEP / _APP_LOG_LEVEL_FILTER / _CONFIG_SCHEMA）在本文件内
     是普通模块级全局；**域外一律以 `adminops.xxx` 访问**；
  2) 仍留在主模块的东西一律按属性写 `ns.xxx`；
  3) `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
     **不得在导入期访问 ns 的任何属性**（导入期 cfg 还没加载，会直接 AttributeError）。
"""
import util_time  # 共享时间格式化工具（fmt_dt/fmt_stamp/parse_ts_arg），替代散落 strftime
import getpass  # 重启脚本判定当前身份（SYSTEM / 普通用户）
import hashlib  # 配置包 manifest 的 schema hash
import json  # 配置包 manifest 与接口返回
import logging
import csv_export  # CSV 字节流生成（单一数据源，与告警/报表导出共用，BOM 约定只有一份真源）
import os  # 配置文件与日志文件的路径处理
import re  # 审计日志行的解析
import shutil  # 配置文件备份
import subprocess  # 自重启脚本里拉起新实例
import sys  # 运行环境判定（frozen / 脚本）
import tempfile  # 自重启脚本落地目录
import time  # 配置热加载的时间戳记录
import zipfile  # 配置包导出与导入
from configparser import ConfigParser  # 解析待导入的 config.ini
from datetime import datetime, timezone, timedelta  # 备份文件名与日志时间过滤

import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）
import webauth  # 该域的状态/函数已搬到域模块
import licensing  # 该域的状态/函数已搬到域模块
import storage  # 审计日志查询（面板「审计日志」页）
import config  # 配置加载域：reload_config_file 调 config.load_config 热重载
import ini_util  # INI 读取唯一实现（utf-8-sig 剥 BOM + 关插值）：api_config_save 写回前读入
from ziputil import _writestr  # 写入 zip 条目的公共实现（与 report 共用，单一数据源）
# 配置字段单一数据源收口：CONFIG_SCHEMA 已在 config.py 定义（与 CONFIG_FIELDS 同处一文件），
# 本处仅别名引用，消除「加载 / 保存 schema 两处定义、漏改即失效」的历史缺陷。
_CONFIG_SCHEMA = config.CONFIG_SCHEMA

# 机密配置项（单一数据源）：这些字段在面板读取时**不回显**、保存时**留空即不修改**。
# 必须集中成一份清单：历史上这条规则在"读取"和"保存"两处各写了一遍，新增一类密码时
# 只补一处就会造成"面板能看到明文密码"或"存一次配置就把密码清空"这类静默事故。
_SECRET_CFG_KEYS = ("admin_password", "alarm_smtp_password", "report_smtp_password",
                    "ntp_auth_keys", "redundancy_replica_key", "client_mgmt_psk",
                    "snmp_community", "snmp_trap_community", "snmp_v3_user",
                    "report_push_webhook", "sso_client_secret")


def api_config_get():
    """返回当前运行配置（供面板配置编辑）；密码类字段不返回明文。"""
    result = {}
    for k, v in _CONFIG_SCHEMA.items():
        if k in _SECRET_CFG_KEYS:
            result[k] = ""  # 密码/密钥类字段不回显，留空表示不修改
        else:
            result[k] = ns.cfg.get(v[0])  # 设置字典键值
    return result


# ======================================================================
# 扩展配置（面板动态渲染，v1.2.15 新增）
# ======================================================================
# 为什么要有这份"动态渲染清单"而不是继续手写表单：
#   面板配置页是「HTML 输入框 + loadConfig 回填 + saveConfig 收集」**三处硬编码**，
#   加一个配置项要改三处、漏一处就会出现"看着能配、其实存不下去"的静默失效。
#   v1.2.15 一口气新增了 51 个配置项（SNMP / 参考源 / PTP / Syslog / 报表推送 / IPv6 多播），
#   继续手写等于给自己埋 100+ 个漏改点。故这批字段改为由后端 schema 驱动动态渲染。
# 覆盖性由 tests/test_config_ui_coverage.py 机械保证：
#   「动态清单 ∪ dashboard.html 里手写的键」必须等于 CONFIG_SCHEMA 全集 ——
#   以后任何人新增配置项却忘了给 UI，测试直接红。
_EXTENDED_CONFIG_GROUPS = (
    ("alarm", "告警通道高级", (
        ("alarm_infra_repeat_seconds", "同类故障重复提醒间隔（秒）",
         "默认 60；改小会更吵，改大可能漏掉持续故障"),
    )),
    ("snmp", "SNMP 网管纳管", (
        ("snmp_enabled", "启用 SNMP 只读代理", ""),
        ("snmp_port", "SNMP 监听端口", "标准 161"),
        ("snmp_community", "v1/v2c 只读团体字", "现场务必改为非默认值"),
        ("snmp_v1v2c_enabled", "启用 SNMPv1/v2c 明文团体字", "合规场景建议关闭，仅保留 SNMPv3（noAuthNoPriv）"),
        ("snmp_sysname", "sysName", "留空=取本机主机名"),
        ("snmp_v3_user", "SNMPv3 只读用户名", "留空=不启用 v3（noAuthNoPriv）"),
        ("snmp_trap_enabled", "告警以 Trap 上报网管", ""),
        ("snmp_trap_target", "Trap 接收方", "主机 或 主机:端口（缺省 162）"),
        ("snmp_trap_community", "Trap 团体字", ""),
    )),
    ("refclock", "Stratum-1 参考源（GNSS 串口）", (
        ("refclock_enabled", "启用参考源直接授时", "启用后本机对外表现为 Stratum-1"),
        ("refclock_type", "参考源类型", "nmea = 串口 NMEA 语句"),
        ("refclock_port", "串口", "如 COM3；留空=不启动"),
        ("refclock_baud", "波特率", "GNSS 模块常见 9600 / 38400 / 115200"),
        ("refclock_pps", "启用 PPS 秒脉冲", "Windows 无内核 PPS，仅软件时间戳"),
        ("refclock_max_age_s", "参考时间最大年龄（秒）", "超龄视为无参考（秒）"),
        ("refclock_min_sats", "最少卫星数", "0=不检查（依据 GGA 语句）"),
    )),
    ("ptp", "PTP（IEEE 1588v2 主时钟）", (
        ("ptp_enabled", "启用 PTP 主时钟", "监听 UDP 319/320"),
        ("ptp_domain", "PTP 域号", "0=默认域"),
        ("ptp_priority1", "优先级 1", "越小越优先（BMCA）"),
        ("ptp_priority2", "优先级 2", "越小越优先（BMCA）"),
        ("ptp_announce_interval_s", "Announce 间隔（秒）", ""),
        ("ptp_sync_interval_s", "Sync 间隔（秒）", ""),
        ("ptp_multicast_addr", "PTP 多播组地址", "缺省 224.0.1.129"),
        ("ptp_bmca_yield_enabled", "BMCA 自动让贤", "默认关；开启后本机经 BMCA 判非最佳主钟时自动停发让贤"),
    )),
    ("syslog", "Syslog 集中日志转发", (
        ("syslog_enabled", "启用 Syslog 转发", ""),
        ("syslog_server", "日志服务器", "主机 或 主机:端口（缺省 514）"),
        ("syslog_proto", "传输协议", "udp / tcp（TCP 走 RFC 6587 八位组计数）"),
        ("syslog_format", "报文格式", "rfc5424 / rfc3164"),
        ("syslog_facility", "Facility 号", "23 = local7（工业设备常用）"),
        ("syslog_min_level", "最低转发级别", "DEBUG / INFO / WARNING / ERROR / CRITICAL"),
        ("syslog_appname", "APP-NAME", ""),
    )),
    ("report", "运行报表定时推送", (
        ("report_push_enabled", "启用定时推送", ""),
        ("report_push_channel", "推送通道", "inherit=沿用告警通道；也可 smtp / webhook / wecom / dingtalk"),
        ("report_push_period", "报表周期", "daily=日报，weekly=周报，monthly=月报"),
        ("report_push_time", "推送时刻", "HH:MM（本地时间）"),
        ("report_push_weekday", "周报的星期", "1=周一 … 7=周日（仅 weekly 生效）"),
        ("report_push_interval_min", "按分钟间隔推送", ">0 时优先于周期+时刻；0=不用"),
        ("report_push_webhook", "报表专用 Webhook", "留空=沿用告警 Webhook"),
        ("report_retry_min", "推送失败重试间隔（分钟）", ""),
        ("report_smtp_host", "报表专用 SMTP 服务器", "留空=整组沿用告警 SMTP"),
        ("report_smtp_port", "报表 SMTP 端口", "465=SSL，587=STARTTLS，25=明文"),
        ("report_smtp_user", "报表 SMTP 用户名", ""),
        ("report_smtp_password", "报表 SMTP 密码/授权码", "留空表示不修改"),
        ("report_smtp_to", "报表收件人", "多个用逗号分隔"),
        ("report_smtp_tls", "报表 SMTP 使用 SSL", "465 用 true；587/25 用 false"),
    )),
    ("redundancy", "双机冗余（运行模式与对端互检）", (
        ("redundancy_mode", "运行模式", "standalone=单机运行 / active_active=双活互检 / hot_standby=热备（主备角色）"),
        ("redundancy_role", "本机角色", "primary=主 / secondary=备；仅 hot_standby 生效，两台必须一主一备"),
        ("redundancy_enabled", "启用对端健康互检（旧开关）", "已由『运行模式』取代：仅当运行模式未配置时按此开关推导"),
        ("redundancy_peers", "对端服务器地址", "多个用逗号分隔，如 192.168.1.11 或 192.168.1.11:123"),
        ("redundancy_check_interval", "互检周期（秒）", "默认 30"),
        ("redundancy_fail_threshold", "连续失败告警阈值", "连续 N 次不可达触发告警，默认 3"),
        ("redundancy_alarm_on_fail", "对端故障触发告警", ""),
        ("redundancy_offset_threshold", "对端时钟偏差告警阈值（秒）", "默认 0.5；两台对时差超过就告警"),
        ("redundancy_witness_max_age", "上游见证有效期（秒）", "默认 900；多久内对过标准钟才允许提升为优选源"),
        ("redundancy_rto_target_ms", "切换耗时目标（毫秒）", "默认 120000；超过即告警，用于验收 RTO"),
        ("redundancy_reject_new_clients", "时间不可信时拒绝新客户端", "默认关；开启后已接过的老客户端仍可授时"),
        ("redundancy_quorum_witnesses", "第三方见证地址（逗号分隔）", "参与仲裁投票；留空=只看本机上游"),
        ("redundancy_vip_enabled", "启用对外 VIP 漂移", "默认关；需管理员权限，仅提升为优选源时挂上"),
        ("redundancy_vip_address", "VIP 地址", "如 192.168.1.100"),
        ("redundancy_vip_interface", "VIP 绑定的网卡名", "netsh 里的接口名，如 以太网"),
        ("redundancy_fencing_enabled", "疑似双主时备机自我隔离", "默认关；开启后备机主动退出优选源"),
        ("redundancy_replica_enabled", "允许跨机数据与配置同步", "默认关；需两边填同一个共享密钥"),
        ("redundancy_replica_key", "跨机同步共享密钥", "两边必须一致；不会明文回显"),
        ("redundancy_replica_peer_url", "对端导出地址", "如 http://192.168.1.2:8080/api/replica/export"),
        ("redundancy_replica_auto", "后台周期比对对端配置", "默认关；开启后每 30 秒拉一次并告警差异（不改本机）"),
        ("redundancy_availability_target", "可用性验收目标（%）", "默认 99.9；低于目标会告警"),
    )),
    ("ntp", "IPv6 与多播授时", (
        ("ntp_ipv6_enabled", "启用 IPv6 监听", "改动需重启服务生效"),
        ("ntp_ipv6_addr", "IPv6 绑定地址", ":: = 全部地址"),
        ("ntp_ipv6_only", "仅接收 IPv6", "false 时同时接收 IPv4（来源地址会自动归一）"),
        ("ntp_multicast_enabled", "加入 NTP 多播组", "改动需重启服务生效"),
        ("ntp_multicast_addr", "多播组地址", "留空=按 IPv6 开关取 224.0.1.1 或 ff15::101"),
        ("ntp_multicast_iface", "多播网卡", "IPv4 填网卡 IP；IPv6 填网卡索引；留空=系统选路"),
        ("ntp_multicast_send_enabled", "周期性播发 mode=5 报文", "供无法配置单播服务器的设备直接跟随"),
        ("ntp_multicast_interval_s", "播发间隔（秒）", "下限 8 秒"),
    )),
    # ---- 以下三组是"补漏"：这些键一直都在 CONFIG_SCHEMA 里，但面板从来没有对应控件，
    #      等于只能改 config.ini 才能调（含"设备访问控制模式"这种很常用的开关）。
    #      由 tests/test_config_ui_coverage.py 机械比对发现的，属真实缺陷而非测试假设。
    ("ntp", "NTP 设备访问控制与限速", (
        ("ntp_acl_mode", "设备访问控制模式", "off=不限制，deny=黑名单，allow=白名单（只放行名单内设备）"),
        ("ntp_rate_limit", "单客户端每秒最大请求数", "0=不限"),
        ("ntp_rate_window", "速率计算窗口（秒）", "默认 1.0"),
    )),
    ("relay", "NTP 转发（中继）超时", (
        ("relay_timeout", "中继 1 等待目标响应超时（秒）", ""),
        ("relay2_timeout", "中继 2 等待目标响应超时（秒）", ""),
    )),
    ("server", "HTTPS 面板证书", (
        ("http_tls_key", "私钥文件路径", "与「证书文件路径」成对；也可在运维页直接上传证书"),
    )),
    ("auth", "单点登录（OIDC / OAuth2）", (
        ("sso_enabled", "启用单点登录", "开启后登录页显示单点登录入口；本地账号密码登录始终保留"),
        ("sso_display_name", "登录按钮显示名称", "例如 企业统一认证"),
        ("sso_issuer", "身份提供方 Issuer", "如 https://id.example.com/realms/corp；用于自动发现端点并校验令牌签发者"),
        ("sso_client_id", "客户端 ID", "在统一认证平台登记的 Client ID"),
        ("sso_client_secret", "客户端密钥", "留空表示不修改；公开客户端/纯 PKCE 可留空"),
        ("sso_scopes", "请求范围（scope）", "必须包含 openid，默认 openid profile email"),
        ("sso_username_claim", "用户名声明字段", "从 ID Token 取面板用户名的字段，默认 preferred_username"),
        ("sso_auto_create", "首次登录自动建号", "开启后自动建号并使用「默认角色」；关闭则需管理员预先建好同名账号"),
        ("sso_default_role", "自动建号默认角色", "viewer=只读 / operator=运维 / admin=管理员"),
        ("sso_redirect_uri", "回调地址（Redirect URI）", "留空=自动取 当前访问地址 + /auth/sso/callback；反向代理场景可显式填写"),
        ("sso_authorization_endpoint", "授权端点（可选覆盖）", "留空=从 Issuer 自动发现"),
        ("sso_token_endpoint", "令牌端点（可选覆盖）", "留空=从 Issuer 自动发现"),
        ("sso_jwks_uri", "公钥集地址（可选覆盖）", "留空=从 Issuer 自动发现"),
    )),
)

# 枚举型字段的下拉选项（有则渲染成下拉框，避免手打拼错导致"配了却不生效"）。
# 单独一张表而不是塞进分组元组：分组保持 (键, 标签, 说明) 三元组，扩展选项不影响既有解析。
_EXTENDED_CONFIG_OPTIONS = {
    "ntp_acl_mode": ["off", "deny", "allow"],
    "syslog_proto": ["udp", "tcp"],
    "syslog_format": ["rfc5424", "rfc3164"],
    "syslog_min_level": ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
    "report_push_period": ["daily", "weekly", "monthly"],
    "report_push_channel": ["inherit", "smtp", "webhook", "wecom", "dingtalk"],
    "redundancy_mode": ["standalone", "active_active", "hot_standby"],
    "redundancy_role": ["primary", "secondary"],
    "sso_default_role": ["viewer", "operator", "admin"],
}


def api_config_schema():
    """返回"扩展配置"页的动态渲染清单（含当前值）。

    结构：{"ok": True, "groups": [{"section","title","fields":[{key,label,hint,type,restart,value}]}]}
    type 决定控件：bool→下拉 true/false；int/float→数字框；其余→文本框（secret 用密码框）。
    枚举型字段额外带 options（前端渲染成下拉框）。
    """
    groups = []
    for section, title, fields in _EXTENDED_CONFIG_GROUPS:
        out = []
        for key, label, hint in fields:
            meta = _CONFIG_SCHEMA.get(key)
            if not meta:  # schema 里没有的键（拼写错误/已被移除）：跳过而不是抛异常
                continue
            cfg_key, _sec, _ini, typ, restart = meta
            secret = key in _SECRET_CFG_KEYS
            value = "" if secret else ns.cfg.get(cfg_key)
            if key == "redundancy_mode":
                # 出厂默认留空（空 = 旧配置没这个键，运行时按 redundancy_enabled 推导），
                # 直接把空值发给前端会让下拉框停在空白项上，故回填"当前实际生效"的模式。
                # 局部导入：与文件头其他后加域保持一致，避免 import 期耦合。
                import redundancy
                value = redundancy.effective_mode()
            item = {
                "key": key, "label": label, "hint": hint, "type": typ,
                "restart": bool(restart), "secret": secret,
                "value": value,
            }
            opts = _EXTENDED_CONFIG_OPTIONS.get(key)
            if opts:
                item["options"] = list(opts)
            out.append(item)
        groups.append({"section": section, "title": title, "fields": out})
    return {"ok": True, "groups": groups}

def build_config_export_zip() -> tuple:
    """构建配置导出包 zip（内存生成，不落盘）。

    打包内容：
    - config.ini：**完整**配置（含敏感字段，因为是合法管理员主动导出的备份；
      与 report.build_diagnose_zip 的脱敏 config.ini 区别就在这里）
    - activation.dat：授权文件（若存在）
    - manifest.json：版本号 + 导出时间 + 字段 schema hash（用于导入时校验版本兼容）

    :return: (zip_bytes, filename)  调用方直接 Content-Disposition attachment 返回浏览器
    """
    import io as _io
    buf = _io.BytesIO()

    cfg_path = _active_config_path()  # 当前生效的配置文件
    filename = f"ntp_config_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip"

    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # 1. config.ini 原文（管理员主动导出 = 信任场景，不脱敏）
        if os.path.exists(cfg_path):
            with open(cfg_path, "rb") as f:
                _writestr(zf, "config.ini", f.read())
        # 2. activation.dat 授权文件（若存在）
        act_path = os.path.join(ns.BASE_DIR, "activation.dat")
        if os.path.exists(act_path):
            with open(act_path, "rb") as f:
                _writestr(zf, "activation.dat", f.read())
        # 3. manifest.json：版本 + 时间 + schema hash（导入时用来校验版本兼容）
        schema_hash_src = "|".join(sorted(_CONFIG_SCHEMA.keys()))  # 把 schema 字段名拼起来做 hash
        manifest = {
            "type": "ntp_config_export",
            "version": ns.VERSION,
            "export_time": datetime.now().isoformat(),
            "schema_hash": hashlib.sha256(schema_hash_src.encode()).hexdigest()[:16],
        }
        _writestr(zf, "manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"))
    return buf.getvalue(), filename

def api_config_import(raw_bytes: bytes, client_ip: str = "-") -> dict:
    """从 zip bytes 里恢复 config.ini（可选带 activation.dat）。

    流程：校验 manifest → 读取 config.ini → 写盘 + 备份 → reload_config_file → 写 activation.dat → ns.audit_log。
    导入失败时**不修改**现有 config.ini（先备份再写，失败就回滚）。

    :param raw_bytes: 上传的 zip 文件原始字节
    :param client_ip: 发起方 IP（审计留痕用；配置导入是**整体覆盖**操作，
                      审计里没有"谁做的"就无从追责）
    :return: {"ok": True, "message": "...", "reloaded": True/False} 或 {"ok": False, "error": "..."}
    """
    import io as _io
    try:
        zf = zipfile.ZipFile(_io.BytesIO(raw_bytes))
    except zipfile.BadZipFile:  # 预期：上传文件不是有效 zip
        return {"ok": False, "error": "上传的文件不是有效的 zip 包"}

    names = set(zf.namelist())
    # ---- 1. 校验 manifest ----
    if "manifest.json" not in names:
        return {"ok": False, "error": "zip 缺少 manifest.json，无法确认版本兼容"}
    try:
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
    except Exception:
        return {"ok": False, "error": "manifest.json 损坏"}
    # 校验 schema hash（防止跨大版本导入）
    schema_hash_src = "|".join(sorted(_CONFIG_SCHEMA.keys()))
    expected_hash = hashlib.sha256(schema_hash_src.encode()).hexdigest()[:16]
    if manifest.get("schema_hash") != expected_hash:
        return {
            "ok": False,
            "error": "配置包 schema 不兼容（导出版本：%s，当前版本：%s），"
                     "字段结构差异大，无法安全导入" % (manifest.get("version", "?"), ns.VERSION),
        }

    # ---- 2. 读 config.ini ----
    if "config.ini" not in names:
        return {"ok": False, "error": "zip 里没有 config.ini"}
    new_cfg_bytes = zf.read("config.ini")

    # ---- 3. 安全写入：先备份 → 写临时文件 → 原子替换 ----
    cfg_path = _active_config_path()  # 当前生效的配置文件
    try:
        _backup_config_file(cfg_path)  # 备份当前配置
        tmp_path = cfg_path + ".importing"
        with open(tmp_path, "wb") as f:
            f.write(new_cfg_bytes)
        os.replace(tmp_path, cfg_path)  # 原子替换（Windows NTFS 上 os.replace 等同 MoveFileEx ATOMIC）
    except Exception as e:
        # 写失败 → 清理临时文件，配置不变
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except Exception:
            pass
        return {"ok": False, "error": "写入 config.ini 失败：%s" % e}

    # ---- 4. 可选：恢复 activation.dat ----
    act_restored = False
    if "activation.dat" in names:
        try:
            act_path = os.path.join(ns.BASE_DIR, "activation.dat")
            with open(act_path, "wb") as f:
                f.write(zf.read("activation.dat"))
            act_restored = True
        except Exception as e:
            logging.warning("activation.dat 恢复失败（不阻塞配置导入）：%s", e)

    # ---- 5. 热重载 + 返回 ----
    reloaded = reload_config_file()  # 返回 True 表示热重载成功
    # 授权文件恢复后重新检查激活状态
    if act_restored:
        try:
            licensing.check_activation()
        except Exception:
            pass

    ns.audit_log("配置导入",
                 "导入自 %s（导出版本 %s，含 activation.dat=%s）" % (
                     manifest.get("export_time", "?"), manifest.get("version", "?"), act_restored),
                 client_ip)
    return {
        "ok": True,
        "message": "配置导入成功" + ("（含授权文件）" if act_restored else ""),
        "reloaded": reloaded,
        "activation_restored": act_restored,
    }

def _active_config_path() -> str:
    """返回**当前真正生效的**配置文件绝对路径（读、写、备份必须都用它）。

    优先级：`--config/-c` 指定的 `ns._config_path`（且文件确实存在）→ 回退 `ns.BASE_DIR/config.ini`。
    与 `ns.load_config()` 的记录方式保持同一套优先级。

    【为什么必须收成一个函数，而不是各处各写一遍】
    本函数原本不存在，路径表达式在 3 处被复制粘贴（诊断包 / 配置导出 / 配置导入），
    而**写回**那一处（api_config_save）漏掉了 `ns._config_path` 分支，写成了固定
    `ns.BASE_DIR/config.ini`。后果：用 `--config <路径>` 启动时变成"读 A 文件、写 B 文件"
    —— 面板保存的改动落进了另一个文件，重启后按 A 加载，改动凭空消失
    （现场表现是"面板保存了但一重启就还原"），而且**全程零报错**，极难定位。
    收成一个函数后，这类"某处漏改"的结构性风险就不存在了。
    """
    if ns._config_path and os.path.exists(ns._config_path):  # 优先用命令行指定的那份
        return ns._config_path
    return os.path.join(ns.BASE_DIR, "config.ini")  # 回退：程序目录下的默认配置

def _backup_config_file(config_path: str):
    """配置写入前自动备份当前 config.ini 到 logs/config_backups/。

    用途：面板误操作改坏配置时可手动回滚；保留最近 5 份，超出自动清理。
    备份失败不阻断配置保存（仅记日志）。
    """
    try:
        if not os.path.exists(config_path):
            return  # 首次保存，无旧配置可备份
        log_dir = ns.cfg.get("log_dir", "logs")
        if not os.path.isabs(log_dir):
            log_dir = os.path.join(ns.BASE_DIR, log_dir)
        backup_dir = os.path.join(log_dir, "config_backups")
        os.makedirs(backup_dir, exist_ok=True)
        stamp = util_time.fmt_stamp()
        dst = os.path.join(backup_dir, f"config_{stamp}.ini")
        shutil.copy2(config_path, dst)  # 备份当前配置
        # 保留最近 N 份，删除更旧的
        backups = sorted(
            [f for f in os.listdir(backup_dir) if f.startswith("config_") and f.endswith(".ini")])
        while len(backups) > _CONFIG_BACKUP_KEEP:
            os.remove(os.path.join(backup_dir, backups.pop(0)))  # 删除最旧备份
        logging.info("配置已自动备份: %s", dst)
    except Exception as e:
        logging.warning("配置自动备份失败（不影响保存）: %s", e)

def api_config_save(params: dict, client_ip: str = "-"):
    """保存配置到 config.ini 并热更新内存配置。
    :param params: 表单参数（parse_qs 格式）
    :param client_ip: 操作来源 IP（审计日志用）
    :return: (ok, error_msg, need_restart)
    """
    need_restart = False
    updates = {}
    auth_changed = False  # 标记认证相关配置是否变更
    for key, (cfg_key, section, ini_key, typ, restart) in _CONFIG_SCHEMA.items():
        raw = params.get(key, [None])[0]
        if raw is None:
            continue
        raw = raw.strip()
        # 密码/密钥类字段留空表示不修改，避免前端暴露当前密码
        if key in _SECRET_CFG_KEYS and not raw:
            continue
        try:
            if typ == "int":
                val = int(raw)
            elif typ == "float":
                val = float(raw)
            elif typ == "bool":
                val = raw.lower() in ("true", "1", "yes", "on")
            else:
                val = raw
        except ValueError:
            return False, f"配置项 {key} 值格式错误: {raw}", False
        updates[key] = (cfg_key, section, ini_key, val, restart)
        if restart and ns.cfg.get(cfg_key) != val:
            need_restart = True
        if cfg_key in ("admin_user", "admin_password", "session_timeout",
                       "trusted_ips", "login_max_fail", "login_lockout_seconds") and ns.cfg.get(cfg_key) != val:
            auth_changed = True

    if not updates:
        return False, "无有效配置项", False

    # 热更新内存配置
    for key, (cfg_key, section, ini_key, val, restart) in updates.items():
        ns.cfg[cfg_key] = val

    # 修改管理员口令即解除首次强制改密（H5）
    if "admin_password" in updates:
        ns.cfg["admin_pw_force_change"] = False

    # 认证配置变更后重新计算密码哈希
    if auth_changed:
        webauth.init_auth()  # 修正：原调用不存在的 init_password_hash()，会导致 NameError

    # 写回 config.ini（写入前自动备份旧配置，便于误操作回滚）
    config_path = _active_config_path()  # 必须与加载时是同一份文件（详见 _active_config_path 注释）
    _backup_config_file(config_path)
    # 同样关闭插值：写回前要先读入现有配置，若其中任何值含 % 字符，
    # 默认插值会让读取抛异常，表现为「面板保存配置失败」且原因难以定位。
    # 读取统一走 ini_util.read_ini（utf-8-sig 剥 BOM + 关插值）——历史缺陷：
    # 此处曾手抄 cp.read(encoding="utf-8")，config.ini 一旦带 UTF-8 BOM
    # （记事本保存的默认形态），启动读法（ini_util）能过、保存读法必炸
    # MissingSectionHeaderError('\ufeff[server]')，且 do_POST 当年无顶层兜底，
    # 浏览器端表现为「保存配置 → Failed to fetch」，服务端日志才有真因。
    with config._config_write_lock:  # M2：与 persist_value 共用写锁，防并发互相覆盖
        try:  # 读 + 写一起设防：config.ini 被改坏时回显明确错误，而不是掐断连接
            cp = ini_util.read_ini(config_path)  # 剥 BOM / 关插值的唯一实现
            for key, (cfg_key, section, ini_key, val, restart) in updates.items():
                if not cp.has_section(section):
                    cp.add_section(section)
                # 布尔转字面量：必须按 val 真假取值。历史上写成
                # `"true" if isinstance(val, bool) else str(val)`，False 也落成 "true"，
                # 导致面板上任何开关"关掉"保存后都会被写成开启（且当场热更新又被
                # 文件监听读回 true，表现为开关关不掉）。
                to_write = ("true" if val else "false") if isinstance(val, bool) else str(val)
                if cfg_key in config._SECRET_KEYS:  # M4/L2：机密落盘前 DPAPI 加密（与 persist_value 一致）
                    to_write = config._protect_secret(to_write)
                cp.set(section, ini_key, to_write)  # 将配置写入字典
            if "admin_password" in updates:  # 改密同步清掉强制改密标志（H5）
                if not cp.has_section("auth"):
                    cp.add_section("auth")
                cp.set("auth", "admin_pw_force_change", "false")
            with open(config_path, "w", encoding="utf-8") as f:
                cp.write(f)
            config._harden_config_acl(config_path)  # M4/L2：写后收紧 config.ini ACL（与 persist_value 一致）
        except Exception as e:
            return False, f"写入 config.ini 失败: {e}", False

    logging.info("配置已更新: %s%s",
                 ", ".join(f"{k}={v[3]}" for k, v in updates.items()),
                 "（需重启）" if need_restart else "（热更新）")
    # 审计日志：记录变更键（密码值脱敏）与来源 IP
    changed_keys = ",".join(updates.keys())
    ns.audit_log("修改配置", f"变更项 [{changed_keys}]，{'需重启' if need_restart else '热更新'}", client_ip)
    return True, "", need_restart

def reload_config_file():
    """重新加载 config.ini 并热更新内存配置（供 /api/reload 或文件监听调用）。
    返回: (ok, changed_keys, need_restart, error_msg)
    """
    # 原 global _config_mtime —— 这些状态留在主模块，本函数按 ns.xxx 属性访问（详见本文件头约定）
    if not ns._config_path or not os.path.exists(ns._config_path):
        return False, [], False, "配置文件不存在"
    try:
        new_mtime = os.path.getmtime(ns._config_path)
    except Exception as e:
        return False, [], False, f"无法读取配置文件: {e}"

    old_cfg = dict(ns.cfg)
    try:
        config.load_config(ns._config_path)  # load_config 已随配置域搬到 config.py
    except Exception as e:
        return False, [], False, f"加载配置失败: {e}"

    ns._config_mtime = new_mtime

    changed = []
    need_restart = False
    auth_changed = False
    restart_keys = {"ntp_port", "http_port", "bind_addr", "modbus_enabled", "modbus_port"}
    auth_keys = {"admin_user", "admin_password", "session_timeout"}
    for key, val in ns.cfg.items():
        if old_cfg.get(key) != val:
            changed.append(key)
            if key in restart_keys:
                need_restart = True
            if key in auth_keys:
                auth_changed = True

    if auth_changed:
        webauth.init_auth()  # 修正：原调用不存在的 init_password_hash()，会导致 NameError

    # 日志级别热更新
    if "log_level" in changed:
        try:
            level = getattr(logging, ns.cfg.get("log_level", "INFO").upper(), logging.INFO)
            logging.getLogger().setLevel(level)
            logging.info("日志级别已热更新为: %s", ns.cfg.get("log_level", "INFO"))
        except Exception as e:
            logging.warning("热更新日志级别失败: %s", e)

    # ---- 依赖配置的常驻服务：按需热重载 ----
    # 三个服务（参考源 / PTP / Syslog 转发）各自的 reload_* 内部会判断"开关/目标是否
    # 真的变了"，所以这里只需在**相关键确实变更**时调用即可，避免每次热重载都无谓重启。
    # 用局部导入而非文件头导入：这几个域是后加的，局部导入可避免 import 期耦合。
    for _keys, _mod_name, _fn_name in (
        (("refclock_enabled", "refclock_type", "refclock_port", "refclock_baud"),
         "refclock", "reload_refclock"),
        (("ptp_enabled", "ptp_domain"), "ptp", "reload_ptp"),
        (("syslog_enabled", "syslog_server", "syslog_proto",
          "syslog_format", "syslog_min_level", "syslog_facility"),
         "syslog_fwd", "reload_syslog"),
        # 报表定时推送：开关、周期/时刻/星期、间隔、通道、收件人任一变化都要重算下次时间
        # （reload_report_push 内部会按需启停线程并重算 next_ts）
        (("report_push_enabled", "report_push_channel", "report_push_period",
          "report_push_time", "report_push_weekday", "report_push_interval_min",
          "report_push_webhook", "report_smtp_host", "report_smtp_to"),
         "report", "reload_report_push"),
        # 双机冗余互检：开关/对端列表/周期/阈值任一变化都要重读（线程每轮也会重读，双保险）
        (("redundancy_enabled", "redundancy_mode", "redundancy_role", "redundancy_peers",
          "redundancy_check_interval", "redundancy_fail_threshold", "redundancy_alarm_on_fail",
          "redundancy_offset_threshold", "redundancy_witness_max_age",
          "redundancy_rto_target_ms"),
         "redundancy", "reload_redundancy"),
    ):
        if not any(k in changed for k in _keys):
            continue
        try:
            import importlib
            getattr(importlib.import_module(_mod_name), _fn_name)()
        except Exception as e:
            logging.warning("热重载 %s 失败: %s", _mod_name, e)

    logging.info("配置文件已热重载，变更项: %s%s", ", ".join(changed),
                 "（需重启）" if need_restart else "")
    return True, changed, need_restart, ""

def config_watcher_loop():
    """后台线程：每隔几秒检查 config.ini 是否被外部修改，若修改则自动热重载。"""
    while ns._running:
        time.sleep(5)
        if not ns._config_path or not os.path.exists(ns._config_path):
            continue
        try:
            mtime = os.path.getmtime(ns._config_path)
        except Exception:
            continue
        if mtime != ns._config_mtime:
            ok, changed, need_restart, err = reload_config_file()
            if not ok:
                logging.warning("配置文件自动热重载失败: %s", err)

_CONFIG_BACKUP_KEEP = 5  # 配置文件自动备份保留份数（超出删除最旧）

def api_log(limit=100, ip=None):
    """返回请求日志（支持按客户端 IP 筛选，最多返回 500 条）"""
    with storage._db_conn() as c:  # 使用自定义连接上下文管理器（退出时提交并关闭，修复 Windows 文件锁泄漏）
        if ip:
            rows = c.execute(
                "SELECT ts, client_ip, client_port, version, mode, offset FROM requests "
                "WHERE client_ip = ? ORDER BY ts DESC LIMIT ?",
                (ip, min(int(limit), 500)),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT ts, client_ip, client_port, version, mode, offset FROM requests "
                "ORDER BY ts DESC LIMIT ?",
                (min(int(limit), 500),),
            ).fetchall()
    return [
        {
            "ts": r[0], "client_ip": r[1], "client_port": r[2],
            "version": r[3], "mode": r[4], "offset": r[5],
        }
        for r in rows
    ]

def api_modbus_log(limit=100, ip=None, start=None, end=None):
    """返回 Modbus TCP 请求日志（支持按 IP / 时间范围筛选，最多返回 500 条）"""
    limit = min(int(limit), 500)
    where = ["1=1"]
    params = []
    if ip:
        where.append("client_ip = ?")
        params.append(ip)
    if start is not None:
        where.append("ts >= ?")
        params.append(float(start))
    if end is not None:
        where.append("ts <= ?")
        params.append(float(end))
    sql = "SELECT ts, client_ip, client_port, unit_id, func_code, start_addr, quantity, exception FROM modbus_requests WHERE " + " AND ".join(where) + " ORDER BY ts DESC LIMIT ?"
    params.append(limit)
    with storage._db_conn() as c:  # 使用自定义连接上下文管理器（退出时提交并关闭，修复 Windows 文件锁泄漏）
        rows = c.execute(sql, tuple(params)).fetchall()
    return [
        {
            "ts": r[0], "client_ip": r[1], "client_port": r[2],
            "unit_id": r[3], "func_code": r[4], "start_addr": r[5],
            "quantity": r[6], "exception": r[7],
        }
        for r in rows
    ]

def api_app_log(limit=100, level="ALL"):
    """返回应用日志（ntp_server.log*）文本行，支持按级别过滤，最多返回 1000 行。"""
    limit = min(int(limit), 1000)
    min_level = _APP_LOG_LEVEL_FILTER.get(level.upper(), logging.NOTSET)
    lines = []
    log_dir = ns.cfg.get("log_dir", "logs")
    # 优先读当前日志，再读轮转备份
    files = [os.path.join(log_dir, "ntp_server.log")]
    try:
        backups = sorted(
            [os.path.join(log_dir, f) for f in os.listdir(log_dir)
             if f.startswith("ntp_server.log.")],
            key=os.path.getmtime,
            reverse=True,
        )
        files.extend(backups)
    except Exception:
        pass
    for path in files:
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                file_lines = list(f)
        except Exception:
            continue
        if level.upper() != "ALL":
            file_lines = [ln for ln in file_lines if f"[{level.upper()}]" in ln]
        lines.extend(file_lines)
        if len(lines) >= limit:
            break
    lines = lines[-limit:]
    return {"level": level.upper(), "limit": limit, "lines": "".join(lines)}

# 日志级别过滤：ALL/DEBUG/INFO/WARNING/ERROR/CRITICAL
_APP_LOG_LEVEL_FILTER = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}

def resolve_self_exe() -> str:
    """解析「当前可执行文件」的真实路径，供面板重启时拉起新实例使用。

    历史坑：PyInstaller onefile 下存在两个候选路径——
      - sys.executable：打包后指向原始 exe（bootloader 本身），正常情况下正确；
      - sys.argv[0]：随启动方式变化，可能是相对路径甚至短名称。
    但若 sys.executable 恰好落在 sys._MEIPASS（临时解包目录）内，则不可用于重启，
    必须退回 sys.argv[0]。两者都不可用时退回 sys.executable 的绝对路径。
    """
    if getattr(sys, "frozen", False):  # 仅打包运行态需要特殊处理
        meipass = getattr(sys, "_MEIPASS", None)  # onefile 解包临时目录
        cand = sys.executable or ""  # 首选候选
        # 判定候选是否落在临时解包目录内（落在里面的路径随进程退出即失效，不能用于重启）
        in_temp = bool(meipass) and bool(cand) and os.path.abspath(cand).lower().startswith(
            os.path.abspath(meipass).lower())
        if cand.lower().endswith(".exe") and os.path.isfile(cand) and not in_temp:  # 有效且非临时
            return os.path.abspath(cand)
        a0 = sys.argv[0] if sys.argv else ""  # 次选候选
        if a0 and os.path.isfile(a0):  # 次选存在则采用
            return os.path.abspath(a0)
    return os.path.abspath(sys.executable)  # 兜底：解释器自身路径

def _ps_log_line(log_path_ps: str, msg: str, append: bool = True) -> str:
    """生成一行「把进度写入 helper 日志」的 PowerShell 代码。

    用途：面板重启链路一旦失败，现场可直接查看该日志定位卡在哪一步（旧版本无任何
    现场痕迹，只能靠猜）。首行以非追加方式写入，起到截断旧日志、限制文件增长的作用。
    """
    flag = " -Append" if append else ""  # 首行不加 -Append 即覆盖旧内容
    return (f"'[{msg}] ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | "
            f"Out-File -FilePath '{log_path_ps}'{flag} -Encoding utf8\n")

def _swap_ps_lines(swap: dict, log_path: str) -> str:
    """生成「程序文件替换」的 PowerShell 片段；未启用 OTA 时返回空串。

    为什么替换要插在"旧进程已退出"之后：Windows 下正在运行的 exe 被独占，
    提前拷贝会失败（表现为 OTA"点了没反应"，且 logs 里只有一句 Copy-Item 报错）。
    见 build_restart_script 的 swap 参数说明。
    """
    if not swap:
        return ""
    lp_ps = (log_path or "").replace("'", "''")
    staged = str(swap.get("staged", "")).replace("'", "''")
    target = str(swap.get("target", "")).replace("'", "''")
    backup = str(swap.get("backup", "")).replace("'", "''")
    if not (staged and target):
        return ""
    out = _ps_log_line(lp_ps, "OTA 开始替换程序文件")
    if backup:
        # 先把当前 exe 备一份：新版本若起不来，现场可用同一机制一键回滚
        out += ("Copy-Item -Path '%s' -Destination '%s' -Force "
                "-ErrorAction SilentlyContinue\n" % (target, backup))
    out += "Copy-Item -Path '%s' -Destination '%s' -Force\n" % (staged, target)
    out += ("'[OTA] 替换后 size=' + (Get-Item -LiteralPath '%s').Length | "
            "Out-File -FilePath '%s' -Append -Encoding utf8\n" % (target, lp_ps))
    return out


def _ps_bat_launch_lines(bat_ps: str, wd_ps: str, bat_run: str) -> list:
    """生成「常驻批处理」写入 PowerShell 的行列表（由 build_restart_script 调用）。

    必须经由批处理启动、而非直接 `cmd /c start "<exe>"`：PyInstaller onefile 启动器
    有「父进程存活安全校验」，父进程一旦已退出就报
    [PYI-xxxx:ERROR] Security validation failure: failed to obtain executable path for
    parent process 并拒绝启动。批处理里的 cmd.exe 会一直存活到新实例退出，正好满足
    该校验；直接 start 则其父进程 cmd 立刻退出，导致重启失败（历史根因，勿改）。
    """
    bat_items = ["'@echo off'"]
    # 双保险：即使 helper 链路仍带 PyInstaller 状态，也在批处理内再次清空这两个变量，
    # 否则新实例会被误判为 onefile「子进程」而拒绝启动（详见 _delayed_restart 内注释）。
    bat_items.append("'set _PYI_PARENT_PROCESS_LEVEL='")
    bat_items.append("'set _PYI_APPLICATION_HOME_DIR='")
    if wd_ps:  # 切换工作目录，保证新实例能找到同目录 config.ini
        bat_items.append(f"'cd /d \"{wd_ps}\"'")
    bat_items.append(f"'{bat_run}'")
    bat_items.append("'del \"%~f0\" >nul 2>&1'")  # 批处理自删（待新实例退出后执行）
    return [
        f"$batLines = @({', '.join(bat_items)})\n",
        f"Set-Content -Path '{bat_ps}' -Value $batLines -Encoding Default"
        " -ErrorAction SilentlyContinue\n",  # ANSI 编码，cmd 才能正确读取中文路径
    ]


def _ps_relaunch_lines(proc_name: str, bat_ps: str, lp_ps: str, sp_ps: str) -> list:
    """生成「拉起 + 校验 + 最多重试 3 次 + 自删」的行列表。

    单次拉起可能偶发失败，故每次停留 4 秒并校验新进程是否真的在运行，
    校验通过才走到自删退出；日志一并追加到 helper 日志，便于事后判定拉起成败。
    """
    return [
        f"$procName = '{proc_name}'\n",
        "$ok = [bool](Get-Process -Name $procName -ErrorAction SilentlyContinue)\n",
        "for ($i = 1; $i -le 3 -and -not $ok; $i++) {\n",
        f"    cmd /c start \"\" /B \"{bat_ps}\"\n",
        "    Start-Sleep -Seconds 4\n",
        "    $ok = [bool](Get-Process -Name $procName -ErrorAction SilentlyContinue)\n",
        "    '[拉起第 ' + $i + ' 次] ok=' + $ok + ' at ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        f" | Out-File -FilePath '{lp_ps}' -Append -Encoding utf8\n",
        "}\n",
        "'[拉起结果] ok=' + $ok + ' at ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        f" | Out-File -FilePath '{lp_ps}' -Append -Encoding utf8\n",
        f"Remove-Item -Path '{sp_ps}' -Force -ErrorAction SilentlyContinue\n",
    ]


def build_restart_script(pid: int, exe: str, args: list, script_path: str,
                         service_mode: bool, task_mode: bool,
                         work_dir: str = "", log_path: str = "",
                         swap: dict = None) -> str:
    """生成面板重启用的 PowerShell 辅助脚本内容（纯函数，便于单测）。

    三种运行模式：
    - service_mode（ntp_service.exe 注册为 SCM 服务）：经 Stop-Service/Start-Service
      重启，新实例由服务管理器拉起；
    - task_mode（SYSTEM 账户且存在 LAN_NTP_Server 计划任务）：先用 schtasks /run 由任务
      计划程序拉起（保持监管链一致）；若 3 秒内未见到进程，回退为直接拉起；
    - 默认（独立运行）：直接拉起新实例。

    Args:
        swap: 服务端自身 OTA（P2-16）用。传入
            {"staged": 新文件, "target": 当前 exe, "backup": 备份落点, "version": 版本号}
            时，脚本会在**旧进程退出之后、新实例拉起之前**完成文件替换。
            为什么必须插在这个位置：程序文件在旧进程存活时被占用（Windows 独占），
            提前拷贝会失败；而替换太晚会变成"新实例已经在跑旧文件"。
            默认 None 时输出与历史版本**逐字节一致**（既有重启测试据此守着）。

    关键经验（v1.2.1 修复，均经隔离复现验证）：
      1) helper 自身必须经 `cmd /c start "" /B` 间接启动：直接 Popen(powershell, DETACHED)
         拉起的 helper 在本进程 os._exit 后连第一行都来不及执行（"点了重启再也打不开"根因）；
      2) 新实例**必须经常驻批处理**（cmd.exe 存活到其退出）拉起：PyInstaller onefile
         启动器有父进程存活安全校验，父进程已退出会报
         `[PYI-xxxx:ERROR] Security validation failure: failed to obtain executable path
         for parent process` 并拒绝启动；直接 `cmd /c start "<exe>"` 的父进程 cmd 会立刻退出；
         同时不可给 start 加 /D（引号路径组合会让 cmd 卡死、helper 走不到自删）；
      3) 新实例 stdout/stderr 必须重定向到**真实文件**：无控制台上下文中句柄失效会导致启动即崩，
         且 PS 的 `> NUL` 句柄不可被继承（已二分验证：NUL 失败 / 文件成功）；
      4) 单次拉起可能偶发失败，故最多重试 3 次、每次停留 4 秒并校验进程是否在运行；
      5) 无命令行参数时禁止输出空参数串（PS 解析错误导致重启失败的历史 bug）；
      6) 脚本自带进度日志，现场排障可直接查看。
    """
    swap_lines = _swap_ps_lines(swap, log_path or (script_path + ".log"))
    exe_ps = exe.replace("'", "''")  # 转义 PS 字符串中的单引号
    sp_ps = script_path.replace("'", "''")  # 脚本自身路径转义
    wd_ps = work_dir.replace("'", "''")  # 新实例工作目录转义
    lp_raw = log_path or (script_path + ".log")  # 日志路径（原始）
    lp_ps = lp_raw.replace("'", "''")  # 日志路径转义
    # 新实例控制台输出落盘文件：必须重定向到「真实文件」。
    # 关键经验：PS 的 `> NUL` 走的是 PS 自身重定向，产生的句柄无法被 start /B 的子进程继承，
    # 新实例会因 std 句柄失效而启动即崩（已二分验证：NUL 失败 / 文件成功）。
    con_ps = os.path.join(os.path.dirname(lp_raw), "restart_console.log").replace("'", "''")
    # 常驻批处理路径（与 helper 脚本同目录同名不同后缀）：见下文「父进程存活」说明
    bat_ps = (os.path.splitext(script_path)[0] + ".bat").replace("'", "''")
    head = _ps_log_line(lp_ps, "helper 启动", append=False)  # 首行截断旧日志
    if service_mode:
        return (
            head
            + "Stop-Service -Name 'WinNTPServer' -Force -ErrorAction SilentlyContinue\n"
            "Start-Sleep -Seconds 2\n"
            + swap_lines   # 服务已停 → 文件已解锁，此刻替换才可能成功
            + "Start-Service -Name 'WinNTPServer' -ErrorAction SilentlyContinue\n"
            + _ps_log_line(lp_ps, "已请求重启系统服务")
            + f"Remove-Item -Path '{sp_ps}' -Force -ErrorAction SilentlyContinue\n"
        )
    # 进程名（用于拉起后校验新实例是否真在运行；从 exe 文件名推导，兼容改名）
    proc_name = os.path.splitext(os.path.basename(exe))[0].replace("'", "''")
    # cmd /c start 的命令行：参数各自加双引号（剔除参数内不可能出现的双引号）。
    # 注意：绝不可加 start 的 /D 开关——实测 /D 与引号路径组合会让 cmd 卡死、
    # helper 永远走不到自删（用 Set-Location 设工作目录更安全，见下）。
    args_part = (" " + " ".join(
        f'"{a.replace(chr(34), "").replace(chr(39), chr(39) * 2)}"' for a in args)) if args else ""  # 启动参数
    # 批处理内层启动行（cmd 语法，路径用双引号；单引号已在 PS 层转义）
    bat_run = f'"{exe_ps}"{args_part} > "{con_ps}" 2>&1'  # 拉起命令 + 输出落盘
    lines = [
        head,
        f"$pidToWait = {pid}\n",
        f"while (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue) {{ Start-Sleep -Seconds 1 }}\n",
        "Start-Sleep -Seconds 2\n",  # 等待端口释放
        _ps_log_line(lp_ps, "旧进程已退出，准备拉起新实例"),
        swap_lines,   # OTA：在拉起新实例之前完成 exe 替换（无 OTA 时为空串）
        f"Set-Content -Path '{con_ps}' -Value '' -ErrorAction SilentlyContinue\n",  # 清空上次的控制台输出
    ]
    if task_mode:  # 计划任务模式：优先交给任务计划程序（其父进程为服务宿主，始终存活）
        lines.append('schtasks /run /tn "LAN_NTP_Server" > $null 2>&1\n')
        lines.append("Start-Sleep -Seconds 4\n")
    # —— 生成「常驻批处理」并由 start /B 启动（为何必须经批处理见 _ps_bat_launch_lines）——
    lines.extend(_ps_bat_launch_lines(bat_ps, wd_ps, bat_run))
    # 统一「拉起 + 校验 + 重试」（实现细节与为何重试 3 次见 _ps_relaunch_lines）
    lines.extend(_ps_relaunch_lines(proc_name, bat_ps, lp_ps, sp_ps))
    return "".join(lines)


# ======================================================================
# 管理操作审计日志：查询与导出（P1-9，v1.2.15 新增）
#
# ■ 为什么要有这一段
#     `ns.audit_log` 一直在写 logs/audit.log（谁、什么时候、从哪个 IP、做了什么），
#     但**只有一个写入口，没有任何读出口** —— 现场要查"上周是谁改了上游地址"，
#     只能让运维把日志文件拷出来用记事本搜。等保测评里"审计记录可查询"是硬指标，
#     而可导出（留存/取证）同样是硬指标。
#
# ■ 数据来源与格式
#     logs/audit.log，每行形如： [2026-09-22 00:31:07] [10.0.0.5] 修改配置: 变更项 [upstream_servers]
#     本段只做「解析 + 过滤 + 导出」，不改变写入格式（改格式会让历史记录解析不了）。
# ======================================================================

_AUDIT_LOG_NAME = "audit.log"

# 解析审计行。刻意宽松：action 里可能带冒号，故用非贪婪 + 首个冒号切分。
_AUDIT_LINE_RE = re.compile(r"^\[(?P<ts>[^\]]*)\]\s*\[(?P<ip>[^\]]*)\]\s*(?P<action>.*?)：?\s*[:：]\s?(?P<detail>.*)$")


def _audit_log_path() -> str:
    """审计日志文件的绝对路径：直接复用主模块的单一真源，不再重复计算一遍。"""
    return ns._audit_log_path()


def _parse_audit_line(line: str) -> dict | None:
    """解析一行审计日志为 dict；解析不了返回 None（不抛异常，坏行跳过）。"""
    line = (line or "").rstrip("\r\n")
    if not line.strip():
        return None
    m = _AUDIT_LINE_RE.match(line)
    if m:
        return {"ts": m.group("ts").strip(), "ip": m.group("ip").strip(),
                "action": m.group("action").strip(), "detail": m.group("detail").strip(),
                "raw": line}
    # 兜底：格式对不上（例如历史版本写的老格式）也不能丢记录，整行塞进 detail
    return {"ts": "", "ip": "", "action": "", "detail": line, "raw": line}


def _read_audit_rows() -> list:
    """读出全部审计行（已解析），并为每行附上完整性链值。文件不存在返回空列表。

    链值来源：ns._audit_chain_read()。链只覆盖"启用链之后"的记录，链文件头部
    记着起始锚点 offset，因此第 idx 条（0-based）记录对应链里的第 (idx-offset) 个值。
    **绝不能把 offset 当 0** —— 那会让面板在现网升级后的机器上把每一条老记录
    都标成"未上链"，看起来像"保护全线失效"（v1.5.0 修掉的假警报成因之一）。
    行号对齐口径必须与 ns.audit_verify() 完全一致：两处都只认"非空行"，
    否则会出现"面板说这行有链值、校验接口说没链值"的自相矛盾。
    链文件缺失/更短时，超出部分 chain 为 ""（面板按"未受保护"呈现，不伪造）。
    """
    path = _audit_log_path()
    if not os.path.exists(path):
        return []
    rows = []
    try:
        info = ns._audit_chain_read()
        chains, offset = info["items"], info["offset"]
    except Exception:  # 兜底：链读取异常不能连累审计查询本身
        chains, offset = [], None
    idx = 0  # 非空行计数（0-based，与链头部 offset 同一坐标系）
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                r = _parse_audit_line(line)
                if r is not None:
                    r["seq"] = idx + 1
                    # idx 是 0-based 行号；offset 是链第一条对应的 0-based 行号，
                    # 故链下标 j = idx - offset。
                    j = (idx - offset) if offset is not None else -1
                    r["chain"] = chains[j][1] if 0 <= j < len(chains) else ""
                    rows.append(r)
                    idx += 1
    except Exception as e:
        logging.warning("读取审计日志失败: %s", e)
    return rows


def _filter_audit_rows(rows, actor=None, action=None, start=None, end=None, keyword=None) -> list:
    """按审计筛选条件过滤（**单一实现源**：查询与导出共用，保证"看到的"与"导出的"一致）。

    过滤语义（与面板上的控件一一对应）：
      actor   来源 IP 子串匹配（现场常只记得网段）
      action  操作类型精确匹配（下拉框选的就是完整名字）
      start/end 时间字符串比较 —— 日志时间戳是 "YYYY-MM-DD HH:MM:SS"，
              字典序即时间序，不需要解析成 datetime（也就不会因时区/格式解析失败而静默返回全部）
      keyword 在 action/detail/ip 三者中做子串搜索（大小写不敏感）

    刻意不做成"查询里有、导出里没有"两份：历史上正是这种双实现导致
    "面板筛完 3 条、导出 200 条"，而现场会认为导出是对的、面板是坏的。
    """
    def _keep(r):
        if actor and actor.strip() and actor.strip() not in (r["ip"] or ""):
            return False
        if action and action.strip() and r["action"] != action.strip():
            return False
        if start and (r["ts"] or "") < str(start).strip():
            return False
        if end and (r["ts"] or "") > str(end).strip():
            return False
        if keyword:
            kw = str(keyword).strip().lower()
            if kw and kw not in ("%s %s %s" % (r["action"], r["detail"], r["ip"])).lower():
                return False
        return True

    return [r for r in rows if _keep(r)]


def api_audit_query(limit=200, offset=0, actor=None, action=None, start=None, end=None,
                    keyword=None) -> dict:
    """查询管理操作审计日志，返回 {"rows": [...], "total": n, "offset": k, "file": str}。

    Args:
        limit:   最多返回条数（默认 200，上限 5000）
        offset:  跳过前 N 条（分页用；0 = 第 1 页）
        actor:   按来源 IP 过滤（子串匹配）
        action:  按操作类型过滤（精确匹配）
        start/end: 时间范围过滤，格式 "YYYY-MM-DD HH:MM:SS" 或 "YYYY-MM-DD"（按**字符串**比较；
                   日志时间戳就是这个格式，字典序即时间序，无需解析成 datetime）
        keyword: 在 detail/action/ip 里做子串搜索

    Returns:
        {"rows": 倒序（最新在前）的当前页, "total": 过滤后总数, "offset": 当前偏移,
         "limit": 生效的每页条数, "file": 日志路径}

    为什么 total 是"过滤后总数"而不是"当前页条数"：面板靠它算总页数；
    给成页内条数会让分页永远只有一页，且不报错。
    """
    rows = _filter_audit_rows(_read_audit_rows(), actor=actor, action=action,
                              start=start, end=end, keyword=keyword)
    try:
        lim = max(1, min(int(limit), 5000))
    except (TypeError, ValueError):
        lim = 200
    try:
        off = max(0, int(offset or 0))
    except (TypeError, ValueError):
        off = 0
    rows.reverse()  # 文件是时间正序，面板要看最新在前
    return {"rows": rows[off:off + lim], "total": len(rows), "offset": off,
            "limit": lim, "file": _audit_log_path()}


def api_audit_actions() -> list:
    """返回出现过的操作类型清单（供面板筛选下拉框）。"""
    return sorted({r["action"] for r in _read_audit_rows() if r["action"]})


def api_audit_verify() -> dict:
    """审计日志完整性校验（防篡改自证）。

    实现体在 ns.audit_verify()，因为完整性链的写入与读取同源（都在 audit_log 那一段），
    这里只做转发 —— 校验函数**不能**在这里重写一遍链算法，否则读写两侧算法一旦
    不同步就会全表误报"被篡改"。

    顺带补上两个面板需要的上下文：链文件是否被单独设为只读（Windows 只读属性），
    以及审计日志与链文件的字节数 —— 出故障时现场第一时间要看这两个数。
    """
    res = ns.audit_verify()
    try:
        res["signature"] = ns.audit_signature_verify()
    except Exception:
        res["signature"] = {"status": "missing"}
    # 校验结果要进告警流：以前只有人工点"校验"才看得见，运维不会天天点。
    # status=missing 表示还没产生过管理操作，属新装正常态，不算故障。
    try:
        import alarm
        _status = str(res.get("status", ""))
        _sig = str(res["signature"].get("status", "missing"))
        if _status in ("broken", "truncated", "partial", "unprotected") or _sig == "broken":
            alarm.infra_failure("审计链完整性",
                                "链=%s 签名=%s：%s"
                                % (_status, _sig, res.get("message", "")))
        elif _status in ("ok", "missing"):
            alarm.infra_recovered("审计链完整性", "校验结论 %s" % _status)
    except Exception:
        pass
    for key in ("file", "chain_file"):
        p = res.get(key) or ""
        try:
            st = os.stat(p)
            res[key + "_size"] = st.st_size
            res[key + "_mtime"] = util_time.fmt_dt(st.st_mtime)
        except OSError:
            res[key + "_size"] = 0
            res[key + "_mtime"] = ""
    return res


def api_audit_export_csv(actor=None, action=None, start=None, end=None, keyword=None) -> bytes:
    """把（过滤后的）审计日志导出为 CSV 字节流，供面板下载留存/取证。

    为什么带「链值」列：导出的 CSV 是拿去**存档/送审**的，如果只有内容没有链值，
    这份导出的"证据"出了这个现场就同样无法自证未被改动 —— 带链值后，
    审计方可用链种子重算，独立验证每一行是否与原始落盘内容一致。
    未上链的行该列留空（不伪造），并可在末尾看到覆盖到第几条。

    BOM / 序列化统一走 csv_export.to_csv（Excel 中文不乱码的约定只有一份真源）。
    """
    # 导出**不设条数上限**：审计导出的用途是归档/送审，只导前 5000 条会让
    # 审计方拿到的是一份"看起来完整其实被截断"的证据，且文件里没有任何提示。
    # 走查询共用的过滤函数（_filter_audit_rows），保证与面板所见完全一致。
    rows = _filter_audit_rows(_read_audit_rows(), actor=actor, action=action,
                              start=start, end=end, keyword=keyword)
    rows.reverse()  # 与查询一致：最新在前
    out = [["序号", "时间", "来源IP", "操作", "详情", "链值(SHA256)"]]
    chained = 0
    for r in rows:
        cv = r.get("chain") or ""
        if cv:
            chained += 1
        out.append([r.get("seq", ""), r["ts"], r["ip"], r["action"], r["detail"], cv])
    out.append([])
    out.append(["", "导出说明", "", "",
                "共 %d 条，其中 %d 条带链值（未带链值的为启用完整性链之前的历史记录）" % (len(rows), chained), ""])
    return csv_export.to_csv(out)


# ======================================================================
# 数据库备份 / 恢复 / 压缩：面板 API 包装（P1-7）
#   实现体在 storage 域（数据库本体与 _db 连接归它所有），这里只做
#   「写审计日志 + 统一返回形状」两件事 —— 保持域边界干净。
# ======================================================================

def api_db_info() -> dict:
    """数据库概况（含各表行数、最近备份）。"""
    return storage.db_info()


def api_db_backups() -> list:
    """已有备份列表（时间倒序）。"""
    return storage.db_backup_list()


def api_db_backup() -> dict:
    """立即备份一次数据库。"""
    res = storage.db_backup()
    ns.audit_log("数据库备份", res.get("message", ""), "-")
    return res


def api_db_vacuum() -> dict:
    """压缩数据库（回收删除留下的空洞）。"""
    res = storage.db_vacuum()
    ns.audit_log("数据库压缩", "回收 %d 字节" % res.get("saved", 0), "-")
    return res


def api_db_restore(path: str, client_ip: str = "-") -> dict:
    """从备份恢复数据库（**破坏性**，路由侧已限定管理员，面板侧还需二次确认）。"""
    res = storage.db_restore(path)
    ns.audit_log("数据库恢复", "%s -> %s" % (path, res.get("message", "")), client_ip)
    return res


def api_db_maintenance(action: str, client_ip: str = "-") -> dict:
    """存储治理页的一键维护入口（v1.5.0）：vacuum / checkpoint / prune / backup。

    放在 adminops 而不是 storage 的原因：storage 只做"对数据库本身的动作"，
    而"谁在什么时候点了哪个动作"属于运维审计，是 adminops 的职责。
    这样 storage 保持为纯存储域，审计线索集中在运维域 —— 与 api_db_backup
    等既有包装保持一致，不制造第二种风格。
    """
    res = storage.db_maintenance(action)
    a = (action or "").strip().lower()
    label = {"vacuum": "数据库压缩", "checkpoint": "WAL 合并",
             "prune": "数据清理", "clear": "清空表格内容",
             "backup": "数据库备份"}.get(a, "存储维护(%s)" % a)
    detail = res.get("message", "")
    if a == "vacuum" and res.get("ok"):
        detail = "回收 %d 字节（%d -> %d）" % (res.get("saved", 0),
                                          res.get("before", 0), res.get("after", 0))
    elif a == "checkpoint" and res.get("ok"):
        detail = "WAL 缩小 %d 字节（%d -> %d）" % (res.get("saved", 0),
                                             res.get("before", 0), res.get("after", 0))
    elif a == "prune" and res.get("ok"):
        detail = "清理 %s" % (res.get("removed") or {})
    elif a == "clear" and res.get("ok"):
        detail = "清空 %s" % (res.get("removed") or {})
    ns.audit_log(label, detail, client_ip)
    return res


def api_alarm_export_csv(level=None, kind=None, state=None, keyword=None,
                         start=None, end=None) -> bytes:
    """把（筛选后的）告警事件导出为 CSV（v1.5.0：运维可见性）。

    为什么最多导 5000 行：与审计导出同理，避免一次拉爆内存 / 让浏览器卡死。
    需要全量时按时间范围分批导出，而不是把上限调大。

    BOM / 序列化统一走 csv_export.to_csv（与审计导出同一约定真源）。
    """
    data = storage.api_alarm_query(level=level, kind=kind, state=state,
                                   keyword=keyword, start=start, end=end, limit=5000)
    out = [["时间", "级别", "类型", "告警标题", "内容", "持续时长"]]
    kind_cn = {"trigger": "触发", "recovery": "恢复"}
    for r in data.get("events", []):
        out.append([r["iso"], r["level"], kind_cn.get(r["kind"], r["kind"]),
                    r["title"], r["message"], r.get("duration_text", "")])
    return csv_export.to_csv(out)


# ======================================================================
# 服务端自身 OTA：上传新版本 → 校验暂存 → 随下次重启替换（P2-16）
#
# ■ 为什么做成"暂存 + 随重启替换"而不是"上传即替换"
#     正在运行的 exe 在 Windows 上被独占，直接覆盖必然失败；而"先杀掉自己再拷贝"
#     会留下"拷了一半又没起来"的空窗（现场表现为设备彻底失联，只能到机房里插U盘）。
#     因此复用经过验证的自重启 helper（build_restart_script）：把替换动作插在
#     "旧进程已退出、新实例拉起之前"，失败时还有上一版备份可回滚。
#
# ■ 安全边界
#     只接受 PE（MZ）文件、有大小上限、记录 sha256；恢复/替换都是管理员动作；
#     每次切换前强制备份当前 exe，保证"任何一次升级都能回滚"。
# ======================================================================

_OTA_MAX_BYTES = 300 * 1024 * 1024  # 300MB：远大于正常 exe（约 20~60MB），防误传大文件打满磁盘


def ota_dir() -> str:
    """OTA 工作目录（logs/ota），含 staged/ 与 backup/ 两个子目录。"""
    log_dir = ns.cfg.get("log_dir", "logs") or "logs"
    if not os.path.isabs(log_dir):
        log_dir = os.path.join(ns.BASE_DIR, log_dir)
    d = os.path.join(log_dir, "ota")
    os.makedirs(os.path.join(d, "staged"), exist_ok=True)
    os.makedirs(os.path.join(d, "backup"), exist_ok=True)
    return d


def _ota_meta_path() -> str:
    return os.path.join(ota_dir(), "pending.json")


def _sha256_file(path: str) -> str:
    """算文件 SHA-256（分块读，避免把几十 MB 的 exe 一次读进内存）。"""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def _looks_like_pe(data: bytes) -> bool:
    """粗判是否 Windows PE 可执行文件（MZ 头 + e_lfanew 处有 PE\\0\\0 签名）。

    为什么只粗判：本程序会把上传文件原样放到自己位置，若上传的是个文本文件，
    重启后服务直接起不来（且现场很难想到是"升级包传错了"）。宁可在这里拒掉。
    """
    if len(data) < 64 or not data.startswith(b"MZ"):
        return False
    try:
        import struct as _struct
        offset = _struct.unpack_from("<I", data, 0x3C)[0]
    except Exception:
        return False
    if offset <= 0 or offset + 4 > len(data):
        return False
    return data[offset:offset + 4] == b"PE\x00\x00"


def _safe_filename(name: str) -> str:
    """把上传文件名收敛成安全的纯文件名（防目录穿越 ../ 与非法字符）。"""
    base = os.path.basename((name or "").replace("\\", "/"))
    keep = "".join(ch for ch in base if ch.isalnum() or ch in "._-")
    return keep or "ntp_server_ota.exe"


def ota_status() -> dict:
    """OTA 状态：当前版本/路径、待切换包、可用回滚备份。"""
    exe = resolve_self_exe()
    pending = None
    meta_path = _ota_meta_path()
    if os.path.exists(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                pending = json.load(f)
            pending["staged_exists"] = os.path.exists(pending.get("staged", ""))
            pending["target_sha256"] = _sha256_file(pending.get("target", ""))
            pending["applied"] = bool(pending.get("staged_sha256") and
                                     pending["target_sha256"] == pending.get("staged_sha256"))
            pending["confirmed"] = bool(pending.get("confirmed"))
        except Exception as e:
            logging.warning("读取 OTA 待切换信息失败: %s", e)
            pending = None
    backups = []
    try:
        bdir = os.path.join(ota_dir(), "backup")
        for name in sorted(os.listdir(bdir), reverse=True):
            if name.lower().endswith(".exe"):
                p = os.path.join(bdir, name)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                backups.append({"name": name, "path": p, "size": st.st_size,
                                "time": util_time.fmt_dt(st.st_mtime)})
    except Exception as e:
        logging.debug("列出 OTA 备份失败: %s", e)
    return {"current_exe": exe, "current_version": ns.VERSION, "dir": ota_dir(),
            "pending": pending, "backups": backups[:10]}


def api_ota_upload(raw: bytes, filename: str = "", version: str = "",
                   client_ip: str = "-") -> dict:
    """接收上传的新版本 exe：校验 → 落盘到 staged/ → 写 pending.json。

    **不会**立即替换正在运行的程序 —— 真正替换发生在下次重启（见本段文件头说明）。
    """
    if not raw:
        return {"ok": False, "message": "上传内容为空"}
    if len(raw) > _OTA_MAX_BYTES:
        return {"ok": False, "message": "文件过大（上限 %d MB）" % (_OTA_MAX_BYTES // 1024 // 1024)}
    if not _looks_like_pe(raw):
        return {"ok": False, "message": "不是有效的 Windows 可执行文件（PE 头校验失败）"}
    staged = os.path.join(ota_dir(), "staged", _safe_filename(filename))
    # 同名旧包先删掉：Windows 下覆盖写可能因残留句柄失败
    try:
        if os.path.exists(staged):
            os.remove(staged)
    except OSError:
        staged = staged + ".%d" % int(time.time())
    try:
        with open(staged, "wb") as f:
            f.write(raw)
    except Exception as e:
        return {"ok": False, "message": "写入暂存文件失败: %s" % e}
    target = resolve_self_exe()
    stamp = util_time.fmt_stamp()
    backup = os.path.join(ota_dir(), "backup",
                          "ntp_server_%s_%s.exe" % (ns.VERSION, stamp))
    meta = {"staged": staged, "target": target, "backup": backup,
            "staged_sha256": _sha256_file(staged),
            "size": len(raw), "version": (version or "").strip(),
            "uploaded_at": util_time.fmt_dt(),
            "uploaded_by": client_ip,
            # 两步走：仅"上传"不武装替换，必须再显式调 /api/ota/apply 确认，
            # 防止误传一个包就把生产程序在下次重启时换掉（现场无法远程挽回的那种）。
            "confirmed": False}
    try:
        with open(_ota_meta_path(), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
    except Exception as e:
        return {"ok": False, "message": "写入待切换信息失败: %s" % e}
    ns.audit_log("OTA 上传升级包",
                 "%s（%d 字节，版本 %s）" % (os.path.basename(staged), len(raw),
                                          meta["version"] or "未标注"), client_ip)
    return {"ok": True, "message": "升级包已就绪，点击「立即重启」后生效",
            "staged": staged, "size": len(raw), "sha256": meta["staged_sha256"]}


def ota_pending_swap() -> dict:
    """返回下一次重启要执行的替换动作；没有待切换项时返回 None。

    自愈逻辑：若目标文件的 sha256 已等于暂存包（说明上次重启已完成替换），
    自动清掉 pending.json 并返回 None —— 否则每次重启都会重复替换、白白多一次
    文件拷贝（更糟的是回滚场景会把刚升上去的版本又换回去）。
    """
    meta_path = _ota_meta_path()
    if not os.path.exists(meta_path):
        return None
    try:
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
    except Exception as e:
        logging.warning("读取 OTA 待切换信息失败（忽略）: %s", e)
        return None
    staged, target = meta.get("staged", ""), meta.get("target", "")
    if not staged or not os.path.exists(staged):
        logging.warning("OTA 暂存包不存在，跳过替换: %s", staged)
        return None
    if not target or not os.path.exists(target):
        return None
    if not meta.get("confirmed"):
        logging.info("OTA 升级包已上传但尚未确认应用，本次重启不替换")
        return None
    if meta.get("staged_sha256") and _sha256_file(target) == meta["staged_sha256"]:
        try:
            os.remove(meta_path)  # 已生效：清标记，避免重复替换
        except OSError:
            pass
        logging.info("OTA 升级包已生效（目标文件校验一致），已清除待切换标记")
        return None
    return {"staged": staged, "target": target,
            "backup": meta.get("backup", ""), "version": meta.get("version", "")}


def api_ota_apply(client_ip: str = "-") -> dict:
    """确认应用已上传的升级包（第二步），使其在下次重启时生效。

    为什么要有这一步：上传是"把文件放进来"，应用是"把生产程序换掉"。
    两者之间必须有一次人工确认 —— 否则误传一个包，下次例行重启就把服务换掉了。
    """
    meta_path = _ota_meta_path()
    if not os.path.exists(meta_path):
        return {"ok": False, "message": "没有待应用的升级包，请先上传"}
    try:
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
    except Exception as e:
        return {"ok": False, "message": "读取待应用信息失败: %s" % e}
    staged = meta.get("staged", "")
    if not staged or not os.path.exists(staged):
        return {"ok": False, "message": "暂存文件已丢失，请重新上传"}
    try:
        with open(staged, "rb") as f:
            head = f.read(1024)
    except Exception as e:
        return {"ok": False, "message": "读取暂存文件失败: %s" % e}
    if not _looks_like_pe(head):
        return {"ok": False, "message": "暂存文件不是有效的 Windows 可执行文件"}
    meta["confirmed"] = True
    meta["confirmed_at"] = util_time.fmt_dt()
    try:
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
    except Exception as e:
        return {"ok": False, "message": "写入确认信息失败: %s" % e}
    ns.audit_log("OTA 确认应用", "版本 %s，将在下次重启时替换"
                 % (meta.get("version") or "未标注"), client_ip)
    return {"ok": True, "message": "已确认，点击「立即重启」完成替换",
            "staged": staged, "version": meta.get("version", "")}


def api_ota_clear(client_ip: str = "-") -> dict:
    """放弃待切换的升级包（不替换，仅清标记）。"""
    meta_path = _ota_meta_path()
    if not os.path.exists(meta_path):
        return {"ok": False, "message": "没有待切换的升级包"}
    try:
        os.remove(meta_path)
    except Exception as e:
        return {"ok": False, "message": "清除失败: %s" % e}
    ns.audit_log("OTA 放弃升级包", "已清除待切换标记", client_ip)
    return {"ok": True, "message": "已放弃待切换的升级包"}


def api_ota_rollback(client_ip: str = "-") -> dict:
    """回滚到最近一次备份的 exe（同样在下次重启时生效）。"""
    st = ota_status()
    backups = st.get("backups") or []
    if not backups:
        return {"ok": False, "message": "没有可回滚的备份"}
    latest = backups[0]
    target = resolve_self_exe()
    stamp = util_time.fmt_stamp()
    backup = os.path.join(ota_dir(), "backup",
                          "ntp_server_%s_rollback_pre_%s.exe" % (ns.VERSION, stamp))
    meta = {"staged": latest["path"], "target": target, "backup": backup,
            "staged_sha256": _sha256_file(latest["path"]),
            "size": latest.get("size", 0), "version": "回滚-" + latest["name"],
            "uploaded_at": util_time.fmt_dt(),
            "uploaded_by": client_ip}
    try:
        with open(_ota_meta_path(), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
    except Exception as e:
        return {"ok": False, "message": "写入回滚信息失败: %s" % e}
    ns.audit_log("OTA 回滚", "目标备份 %s" % latest["name"], client_ip)
    return {"ok": True, "message": "回滚已就绪（%s），点击「立即重启」后生效" % latest["name"],
            "staged": latest["path"]}
