# -*- coding: utf-8 -*-
"""从 snmp.py 的实现派生 SNMP MIB 文件，供网管导入解析 OID。

为什么必须有这个文件
--------------------
只用 `snmpwalk` 能取到值，但网管界面里显示的是一串数字 OID
（`1.3.6.1.4.1.99999.1.1.0`），运维看不懂、也没法做阈值告警（因为不知道该
监听的"名字"叫什么）。MIB 文件是网管把 OID 翻译成人可读名字的唯一依据 ——
**没有 MIB，SNMP 集成就只完成了一半**。

为什么用脚本生成而不是手写一份
------------------------------
MIB 与实现必须严格同构：OID 少一个 → 网管里那个指标永远查不到；
OID 多一个 → 网管轮询时报 noSuchObject，现场会以为设备故障。
手写的 MIB 迟早与代码漂移（改代码忘了改 MIB，或反过来）。
因此这里把 MIB 定义为**从 `snmp._MIB` 派生 + 名称/描述表**，
并在生成时强断言两侧 OID 集合完全一致；`--check` 模式则比对磁盘文件，
把它做成构建/测试门禁（见 tests/test_snmp_mib.py）。

用法
----
    python 01_系统源码/tools/gen_snmp_mib.py           # 生成/更新 MIB 文件
    python 01_系统源码/tools/gen_snmp_mib.py --check    # 只校验是否同步（门禁用）

退出码：0 = 成功或已同步；1 = 失败或不同步。
"""
import os  # 导入 os 模块供路径处理使用
import sys  # 导入 sys 模块供命令行参数与退出码使用

HERE = os.path.dirname(os.path.abspath(__file__))          # 01_系统源码/tools
CODE_DIR = os.path.dirname(HERE)                           # 代码
PROJECT_ROOT = os.path.dirname(CODE_DIR)                   # 仓库根
# 交付落点：与 config.ini、使用手册同级的 客户端文件/，
# 已被 build_release.py 的 client_copy 清单收进正式交付包。
OUT_PATH = os.path.join(PROJECT_ROOT, "02_win系统程序", "服务端", "WIN-NTP-SERVER-MIB.mib")

# ----------------------------------------------------------------------
# 模块级元信息
#   M11：企业号抽为构建期可配置常量（默认占位号 99999）。与 snmp.py 共用同一来源：
#   由环境变量 NTP_SNMP_PEN 注入厂商真实 IANA PEN，build_release.py 出包时设置。
#   占位号 99999 仅开发期使用；出包前必须注入真实 PEN，否则 MIB 与实现会对不上。
# ----------------------------------------------------------------------
_ENTERPRISE_PEN = os.environ.get("NTP_SNMP_PEN", "99999")
ENTERPRISE_OID = "1.3.6.1.4.1." + _ENTERPRISE_PEN
_PLACEHOLDER_PREFIX = "1.3.6.1.4.1.99999"


def _fix_oid(o: str) -> str:
    """M11：将占位号前缀统一替换为当前注入的 PEN（PEN=99999 时为无操作，保持开发期行为）。"""
    return o.replace(_PLACEHOLDER_PREFIX, ENTERPRISE_OID)


MODULE_NAME = "WIN-NTP-SERVER-MIB"
LAST_UPDATED = "202609300000Z"

# ----------------------------------------------------------------------
# 节点表：(OID, 节点名, 语法, 取值说明)
#   OID 必须逐条出现在 snmp._MIB 中（脚本会强断言），次序即 MIB 输出次序。
#   sysName 只在 Trap 的 OBJECTS 里被引用（不是自定义节点），故不在此表。
# ----------------------------------------------------------------------
SCALAR_NODES = [
    ("1.3.6.1.4.1.99999.1.1.0", "winNtpClockOffset",
     "Integer32", "本机时钟相对上游的偏移，单位毫秒。正值=本机慢，负值=本机快（带符号）"),
    ("1.3.6.1.4.1.99999.1.2.0", "winNtpRequestsTotal",
     "Counter32", "累计应答的 NTP 客户端请求数"),
    ("1.3.6.1.4.1.99999.1.3.0", "winNtpUpstreamServer",
     "DisplayString", "当前选中的上游 NTP 服务器（空=尚未同步成功）"),
    ("1.3.6.1.4.1.99999.1.4.0", "winNtpStratum",
     "Integer32", "当前层级（1=直接接参考源，2=同步上级，以此类推）"),
    ("1.3.6.1.4.1.99999.1.5.0", "winNtpLastSyncOk",
     "Integer32", "上次同步是否成功：1=成功，0=失败"),
    ("1.3.6.1.4.1.99999.1.6.0", "winNtpSyncFailCount",
     "Integer32", "连续同步失败轮数（持续增长说明上游不可用）"),
    ("1.3.6.1.4.1.99999.1.7.0", "winNtpHoldoverActive",
     "Integer32", "是否处于 holdover 保持模式：1=是（上游全断，靠本地晶振守时）"),
    ("1.3.6.1.4.1.99999.1.8.0", "winNtpLicenseDaysLeft",
     "Integer32", "授权剩余天数。特殊值：-1=永久授权，-2=未知"),
    ("1.3.6.1.4.1.99999.1.9.0", "winNtpClientsOnline",
     "Integer32", "在线授时设备数（近 client_offline_seconds 内有请求）"),
    ("1.3.6.1.4.1.99999.1.10.0", "winNtpActiveAlarms",
     "Integer32", "当前未恢复的告警条数（网管据此直接开故障单）"),
    ("1.3.6.1.4.1.99999.1.11.0", "winNtpRootDelay",
     "Integer32", "到参考源的单程延迟，单位毫秒"),
    ("1.3.6.1.4.1.99999.1.12.0", "winNtpRootDispersion",
     "Integer32", "到参考源的离散度，单位毫秒"),
    ("1.3.6.1.4.1.99999.1.13.0", "winNtpModbusEnabled",
     "Integer32", "Modbus TCP 转发是否启用：1=启用"),
    ("1.3.6.1.4.1.99999.1.14.0", "winNtpReferenceId",
     "DisplayString", "参考源标识（如 GPS / PPS / LOCL）"),
    ("1.3.6.1.4.1.99999.1.15.0", "winNtpTimeQuality",
     "Integer32", "时间质量等级：0=正常，1=降级（保持模式），2=不可同步（保持超时）"),
    ("1.3.6.1.4.1.99999.1.16.0", "winNtpHoldoverExpired",
     "Integer32", "保持模式是否已超时：1=已超时，NTP 应答已标记不可同步"),
]

# Trap 载荷 varbind（snmp.py 的 _TRAP_VB_* 常量）
TRAP_NODES = [
    ("1.3.6.1.4.1.99999.2.1.0", "winNtpTrapLevel",
     "DisplayString", "告警级别：WARNING / ERROR / RECOVERY"),
    ("1.3.6.1.4.1.99999.2.2.0", "winNtpTrapTitle",
     "DisplayString", "告警标题（同一标题的 trigger/recovery 成对出现）"),
    ("1.3.6.1.4.1.99999.2.3.0", "winNtpTrapMessage",
     "DisplayString", "告警详情"),
]

# Trap 本体 OID（snmp.py 的 _TRAP_VB_OID 常量）
TRAP_OID = "1.3.6.1.4.1.99999.2.0.1"
TRAP_NAME = "winNtpAlarmTrap"

# M11：占位号前缀统一替换为当前注入的 PEN（PEN=99999 时为无操作，保持开发期行为）
SCALAR_NODES = [(_fix_oid(o), n, s, d) for (o, n, s, d) in SCALAR_NODES]
TRAP_NODES = [(_fix_oid(o), n, s, d) for (o, n, s, d) in TRAP_NODES]
TRAP_OID = _fix_oid(TRAP_OID)

# sysName 被 Trap 携带，MIB 里要能在 OBJECTS 中引用 SNMPv2-MIB 的标准节点
SYS_NAME_OID = "1.3.6.1.2.1.1.5.0"

HEADER = """{mod} DEFINITIONS ::= BEGIN

-- ======================================================================
--  NTP_Server 局域网 NTP 授时服务器 —— 网管（NMS）集成 MIB
-- ======================================================================
--  导入方式（以 iReasoning / Paessler PRTG / Zabbix / 华为 eSight 为例）：
--    把本文件放入网管软件的 MIB 目录后重新编译 MIB 库即可。
--    Zabbix 需在 snmptrap 模板里替换企业 OID：
--      1.3.6.1.4.1.99999.2.0.1
--
--  重要：企业号 99999 是**占位号**。厂商取得 IANA 正式 PEN 后，
--  必须同步修改（两处必须一致，否则本文件与设备对不上）：
--    ① 服务端 01_系统源码/snmp.py 的 _ENTERPRISE_OID
--    ② 本文件 01_系统源码/tools/gen_snmp_mib.py 的 ENTERPRISE_OID
--  改完重新执行：python 01_系统源码/tools/gen_snmp_mib.py
--
--  本文件由脚本自动生成，**请勿手工编辑** —— 手工改动会在
--  tests/test_snmp_mib.py 与嵌入门禁中立刻报不一致。
-- ======================================================================

IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, NOTIFICATION-TYPE, enterprises,
    Integer32, Counter32, TimeTicks
        FROM SNMPv2-SMI
    DisplayString
        FROM SNMPv2-TC
    sysName
        FROM SNMPv2-MIB;

{var} MODULE-IDENTITY
    LAST-UPDATED "{updated}"
    ORGANIZATION "NTP_Server"
    CONTACT-INFO "现场运维请参阅交付包内《使用手册.md》第 8 章 SNMP 小节"
    DESCRIPTION
        "局域网 NTP 授时服务器的只读监控指标与告警 Trap 定义。"
    ::= {{ enterprises {pen} }}

{metrics} OBJECT IDENTIFIER ::= {{ {var} 1 }}
{trapgrp} OBJECT IDENTIFIER ::= {{ {var} 2 }}
"""


def _build_text() -> str:
    """生成 MIB 全文。"""
    var = "winNtpServer"
    metrics_prefix = ENTERPRISE_OID + ".1."
    trap_prefix = ENTERPRISE_OID + ".2."
    body = [HEADER.format(mod=MODULE_NAME, var=var, pen=ENTERPRISE_OID.split(".")[-1],
                          updated=LAST_UPDATED,
                          metrics="winNtpMetrics", trapgrp="winNtpTrapNodes")]
    # ---- 标量指标 ----
    body.append("\n-- ----------------------------------------------------------------------\n"
                "-- 授时指标（只读标量）\n"
                "-- ----------------------------------------------------------------------\n")
    for oid, name, syntax, desc in SCALAR_NODES:
        sub = oid[len(metrics_prefix):]                  # 形如 "1.0"
        body.append(
            "%s OBJECT-TYPE\n"
            "    SYNTAX      %s%s\n"
            "    MAX-ACCESS  read-only\n"
            "    STATUS      current\n"
            "    DESCRIPTION\n"
            "        \"%s\"\n"
            "    ::= { winNtpMetrics %s }\n\n"
            % (name, syntax, " (SIZE (0..255))" if syntax == "DisplayString" else "",
               desc, sub.replace(".", " ")))
    # ---- Trap 载荷 ----
    body.append("-- ----------------------------------------------------------------------\n"
                "-- 告警 Trap 载荷\n"
                "-- ----------------------------------------------------------------------\n")
    for oid, name, syntax, desc in TRAP_NODES:
        sub = oid[len(trap_prefix):]                     # 形如 "1.0"
        body.append(
            "%s OBJECT-TYPE\n"
            "    SYNTAX      %s%s\n"
            "    MAX-ACCESS  accessible-for-notify\n"
            "    STATUS      current\n"
            "    DESCRIPTION\n"
            "        \"%s\"\n"
            "    ::= { winNtpTrapNodes %s }\n\n"
            % (name, syntax, " (SIZE (0..255))" if syntax == "DisplayString" else "",
               desc, sub.replace(".", " ")))
    # ---- Trap 本体 ----
    trap_sub = TRAP_OID[len(trap_prefix):]               # "0.1"
    body.append(
        "-- ----------------------------------------------------------------------\n"
        "-- 告警 Trap 本体（snmpTrapOID.0 = %s）\n"
        "--   trigger 与 recovery 走**同一个** Trap OID，靠 winNtpTrapLevel 区分；\n"
        "--   这样网管侧只需维护一条 Trap 规则即可实现故障自动闭环。\n"
        "-- ----------------------------------------------------------------------\n"
        % TRAP_OID)
    body.append(
        "%s NOTIFICATION-TYPE\n"
        "    OBJECTS     { winNtpTrapLevel, winNtpTrapTitle, winNtpTrapMessage, sysName }\n"
        "    STATUS      current\n"
        "    DESCRIPTION\n"
        "        \"授时服务器告警触发或恢复通知。winNtpTrapLevel 为 RECOVERY 表示已恢复。\"\n"
        "    ::= { winNtpTrapNodes %s }\n\n"
        % (TRAP_NAME, trap_sub.replace(".", " ")))
    body.append("END\n")
    return "".join(body)


def _impl_oids():
    """从 snmp.py 取实现侧的 OID 口径，返回 (自定义可轮询 OID 集, 标准系统组 OID 集,
    Trap 载荷 OID 集, Trap 本体 OID)。导入失败直接抛（由调用方捕获取而报错）。"""
    sys.path.insert(0, CODE_DIR)
    import snmp  # noqa: E402 —— 需要先把 CODE_DIR 放进 sys.path
    std = {snmp._SYSDESCR_OID, snmp._SYSUPTIME_OID, snmp._SYSNAME_OID,
           snmp._SYSLOCATION_OID, snmp._SYSCONTACT_OID}
    custom = set(snmp._MIB.keys()) - std
    trap_vb = {snmp._TRAP_VB_LEVEL, snmp._TRAP_VB_TITLE, snmp._TRAP_VB_MESSAGE}
    return custom, std, trap_vb, snmp._TRAP_VB_OID


def _table_oids():
    return {n[0] for n in SCALAR_NODES}, {n[0] for n in TRAP_NODES}


def main() -> int:
    check = "--check" in sys.argv
    text = _build_text()

    # ---- 强断言：MIB 节点必须与 snmp.py 的实现**完全一致** ----
    # 刻意不使用写死的 OID 清单做对照 —— 那样只是把"手写 MIB"换成
    # "手写两份清单"，漂移照旧。这里直接读实现侧的常量，改代码不改 MIB 必报错。
    try:
        impl_custom, impl_std, impl_trap_vb, impl_trap_oid = _impl_oids()
    except Exception as e:
        print("[FAIL] 无法导入 snmp.py 取实现侧 OID（%s）" % e)
        return 1
    mib_scalar, mib_trap = _table_oids()

    problems = []
    if impl_custom != mib_scalar:
        problems.append(("可轮询指标", sorted(impl_custom - mib_scalar),
                         sorted(mib_scalar - impl_custom)))
    if impl_trap_vb != mib_trap:
        problems.append(("Trap 载荷", sorted(impl_trap_vb - mib_trap),
                         sorted(mib_trap - impl_trap_vb)))
    if impl_trap_oid != TRAP_OID:
        problems.append(("Trap 本体", [impl_trap_oid], [TRAP_OID]))
    if problems:
        print("[FAIL] MIB 与 snmp.py 实现不一致 —— 这就是「改了代码没改 MIB」的漂移：")
        for label, only_impl, only_mib in problems:
            print("   · %s：" % label)
            if only_impl:
                print("       实现有、MIB 缺（网管查不到）: %s" % (only_impl,))
            if only_mib:
                print("       MIB 有、实现无（网管轮询报 noSuchObject）: %s" % (only_mib,))
        return 1
    # 标准系统组（sysDescr/sysUpTime/sysName/sysLocation/sysContact）由 SNMPv2-MIB
    # 定义，本文件**不得**重复定义（重复定义会让网管加载时报"节点冲突"），
    # 但要确认实现里确实暴露了它们，否则网管看设备基本信息会一片空。
    if not impl_std:
        print("[FAIL] snmp.py 未暴露标准系统组 OID，网管无法读取设备基本信息。")
        return 1

    if check:
        try:
            with open(OUT_PATH, "r", encoding="utf-8") as f:
                on_disk = f.read()
        except FileNotFoundError:
            print("[FAIL] MIB 文件不存在：%s" % OUT_PATH)
            return 1
        if on_disk != text:
            print("[FAIL] MIB 文件与生成结果不一致：%s" % OUT_PATH)
            print("       执行 python 01_系统源码/tools/gen_snmp_mib.py 重新生成。")
            return 1
        print("[OK] MIB 已同步（%d 个自定义节点 + 1 个 Trap，%d 字节）。"
              % (len(mib_scalar) + len(mib_trap), len(text)))
        return 0

    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    # newline="\n" 是硬要求：默认 newline=None 会在 Windows 上把 \n 写成 \r\n，
    # 部分网管软件的 MIB 编译器对 CRLF 容忍度不一，且会造成假 diff。
    with open(OUT_PATH, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("[OK] 已生成 %s（%d 个自定义节点 + 1 个 Trap，%d 字节）。"
          % (OUT_PATH, len(mib_scalar) + len(mib_trap), len(text)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
