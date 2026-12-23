# -*- coding: utf-8 -*-
"""SNMP MIB 交付物与实现的同构性校验（防漂移门禁）。

为什么需要本文件
----------------
SNMP 集成有两半：**代理**（snmp.py，网管问什么答什么）与 **MIB**（网管用来把
OID 翻译成人可读名字、配置阈值告警的"字典"）。两半必须严格同构：
  · MIB 少一个 OID  → 网管里那个指标永远查不到，且不报错（静默缺项）；
  · MIB 多一个 OID  → 网管轮询时收到 noSuchObject，现场会以为设备故障；
  · 类型写错（如有符号写成无符号）→ 负值被截成 0，告警永不触发。
    （v1.5.0 真实缺陷：winNtpClockOffset 曾用 Gauge32 编码，
      "本机快"这一半状态在网管侧完全不可见。）
这类漂移靠人工比对几百行文本是防不住的 —— 所以 MIB 由脚本从 snmp.py 派生，
并把「两侧 OID 集合完全一致」固化成下面这些用例。
"""
import os  # 导入 os 模块供路径处理使用
import subprocess  # 导入 subprocess 模块供调用生成器校验模式使用
import sys  # 导入 sys 模块供解释器路径使用

CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # 01_系统源码/
PROJECT_ROOT = os.path.dirname(CODE_DIR)  # 仓库根
TOOL = os.path.join(CODE_DIR, "tools", "gen_snmp_mib.py")  # 生成/校验工具
MIB_PATH = os.path.join(PROJECT_ROOT, "02_win系统程序", "服务端", "WIN-NTP-SERVER-MIB.mib")  # 交付物

sys.path.insert(0, CODE_DIR)


def _tool_module():
    """以模块方式加载 gen_snmp_mib，便于直接复用它的派生表。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location("_gen_snmp_mib", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_mib_file_is_in_sync():
    """MIB 交付物必须与 snmp.py 的当前实现一致（改代码忘改 MIB 会在这里失败）。"""
    r = subprocess.run([sys.executable, TOOL, "--check"], capture_output=True, text=True)
    assert r.returncode == 0, (
        "SNMP MIB 与实现不同步：\n%s%s\n修复命令：python 01_系统源码/tools/gen_snmp_mib.py"
        % (r.stdout, r.stderr)
    )


def test_mib_exists_in_delivery_dir():
    """MIB 必须落在 客户端文件/ 下 —— 那里才会被打进正式交付包。"""
    assert os.path.isfile(MIB_PATH), "缺少 MIB 交付物：%s" % MIB_PATH
    assert os.path.getsize(MIB_PATH) > 2000, "MIB 文件过小，疑被清空：%s" % MIB_PATH


def test_mib_oid_set_matches_implementation():
    """MIB 声明的自定义 OID 必须与 snmp._MIB 的（去掉标准系统组后的）集合完全相等。

    刻意不用写死的清单对照 —— 那样只是把手写 MIB 换成手写两份清单，漂移照旧。
    """
    import snmp  # 导入被测域模块
    gen = _tool_module()
    std = {snmp._SYSDESCR_OID, snmp._SYSUPTIME_OID, snmp._SYSNAME_OID,
           snmp._SYSLOCATION_OID, snmp._SYSCONTACT_OID}
    impl = set(snmp._MIB.keys()) - std
    declared = {n[0] for n in gen.SCALAR_NODES}
    assert declared == impl, (
        "MIB 缺（网管查不到）: %s\nMIB 多（网管报 noSuchObject）: %s"
        % (sorted(impl - declared), sorted(declared - impl))
    )


def test_mib_trap_declaration_matches_implementation():
    """Trap 本体与三个载荷 OID 必须与 snmp.py 的常量逐一对应。"""
    import snmp  # 导入被测域模块
    gen = _tool_module()
    declared = {n[0] for n in gen.TRAP_NODES}
    impl = {snmp._TRAP_VB_LEVEL, snmp._TRAP_VB_TITLE, snmp._TRAP_VB_MESSAGE}
    assert declared == impl, "Trap 载荷 OID 与实现不一致"
    assert gen.TRAP_OID == snmp._TRAP_VB_OID, "Trap 本体 OID 与实现不一致"


def test_enterprise_oid_consistent():
    """企业号在 snmp.py 与 MIB 生成器里必须是同一个值（占位号替换时最易漏改一处）。"""
    import snmp  # 导入被测域模块
    gen = _tool_module()
    assert gen.ENTERPRISE_OID == snmp._ENTERPRISE_OID, (
        "企业 OID 不一致：snmp.py=%s，gen_snmp_mib.py=%s —— "
        "厂商取得正式 PEN 后两处必须同时改" % (snmp._ENTERPRISE_OID, gen.ENTERPRISE_OID)
    )
    with open(MIB_PATH, encoding="utf-8") as f:
        text = f.read()
    pen = snmp._ENTERPRISE_OID.split(".")[-1]
    assert "::= { enterprises %s }" % pen in text, "MIB 里的企业号与实现不一致"


def test_clock_offset_is_signed_integer():
    """回归防线：时钟偏移必须用**有符号** INTEGER 编码。

    v1.5.0 修正的真实缺陷：该 OID 原用 _enc_gauge32，而 _enc_gauge32 内部是
    `max(0, int(v))` —— offset<0（本机快）被静默截成 0，网管侧永远看不到
    "本机快"，基于它的阈值告警在该方向永远不可能触发。
    """
    import snmp  # 导入被测域模块
    enc, _fn = snmp._MIB[snmp._GROUP + ".1.0"]
    assert enc is snmp._enc_int, "时钟偏移 OID 又退回了无符号编码（负值会被截成 0）"
    # 直接用负值走一遍编码，确认输出的是两补码负数而不是 0
    payload = enc(-1234)
    assert payload != snmp._enc_gauge32(-1234), "负值编码结果与无符号编码相同，修正失效"
    with open(MIB_PATH, encoding="utf-8") as f:
        text = f.read()
    assert "winNtpClockOffset OBJECT-TYPE\n    SYNTAX      Integer32" in text, \
        "MIB 里 winNtpClockOffset 的类型不是 Integer32"


def test_mib_referenced_in_release_manifest():
    """MIB 必须被登记进 build_release.py 的交付清单，否则出了开发机能装不了网管。"""
    with open(os.path.join(CODE_DIR, "build_release.py"), encoding="utf-8") as f:
        src = f.read()
    assert "WIN-NTP-SERVER-MIB.mib" in src, \
        "build_release.py 的 client_copy 未登记 MIB，正式交付包里不会有这个文件"


def test_mib_has_no_crlf():
    """MIB 必须是 LF 行尾：部分网管软件的 MIB 编译器对 CRLF 容忍度不一。"""
    with open(MIB_PATH, "rb") as f:
        raw = f.read()
    assert b"\r\n" not in raw, "MIB 含 CRLF 行尾（生成时漏了 newline='\\n'）"
