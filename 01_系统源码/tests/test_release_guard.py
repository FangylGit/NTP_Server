# -*- coding: utf-8 -*-
"""发版守门（release guard）回归测试。

本文件锁死三类「代码看不出来、测试测不出、只有交付到现场才暴露」的缺陷，
它们在本项目历史上都真实发生过：

1. 交付 config.ini 的关键功能开关被静默改成与源码默认值相反
   （v1.2.9：clock_slew_enabled / holdover_enabled / tamper_check_enabled /
   metrics_enabled 四项由 true 变 false，现场表现为时钟不再平滑校正、
   /metrics 端点整条不可用，而版本说明只声明了 Modbus 一项）。

2. 新增配置项没有登记进 section_map，导致 config.ini 里"写了也不生效"
   （ntp_workers / alarm_drift_ppm 都曾如此 —— 前者使 v1.2.7 的多 worker
   并发能力实际上配置不出来，永远只能用默认值）。

3. 交付 exe 架构漂移（构建解释器跟着命令行走，四个 exe 从 x86-64 变成 i386，
   体积骤降 37% 被误当成"构建优化"）。

4. "两处不同步"型盲区：客户端 exe / zip 由 build_client.py 单独打包，前端由
   embed_frontend.py 从 frontend/*.html 生成 —— 二者都不在 build_release.py 的
   产物链上。改了源码却忘跑生成脚本，交付包里就还是旧东西，而总关卡原先只比对
   ntp_server.py 的新旧，**一路绿灯放行**（v1.2.12 的托盘退出修复即如此被漏掉）。

因此本测试既校验静态配置，也校验 build_release.py 的守门函数真的能拦住问题。
"""
import os
import re
import shutil
import struct
import sys
import tempfile
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 项目根目录
sys.path.insert(0, os.path.join(ROOT, "01_系统源码"))  # 代码目录（ntp_server / build_release 所在）
import ntp_server as ns                   # 导入被测服务模块
import config  # 配置加载域：load_config 的真正所有者（P3 拆分后）
import build_release as br                # 导入被测构建脚本

CLIENT_INI = os.path.join(ROOT, "02_win系统程序", "服务端", "config.ini")  # 交付配置源文件

SNMP_PY = os.path.join(ROOT, "01_系统源码", "snmp.py")
GEN_MIB_PY = os.path.join(ROOT, "01_系统源码", "tools", "gen_snmp_mib.py")


# ======================================================================
# M11：SNMP 企业号（PEN）单一来源，禁止占位号 99999 被发版
# ======================================================================

def test_snmp_pen_is_build_time_single_source():
    """M11：snmp.py 的企业号必须由构建期单一来源派生（环境变量 NTP_SNMP_PEN），
    不得再硬编码 '1.3.6.1.4.1.99999' 字面量（否则与 gen_snmp_mib.py 漂移）。"""
    import snmp as snmp_mod
    pen = os.environ.get("NTP_SNMP_PEN", "99999")
    assert snmp_mod._ENTERPRISE_PEN == pen
    assert snmp_mod._ENTERPRISE_OID == "1.3.6.1.4.1." + pen
    # snmp.py 不得残留完成态字面量占位号（OID 必须由 _ENTERPRISE_PEN 拼接得到）
    src = open(SNMP_PY, encoding="utf-8").read()
    assert '"1.3.6.1.4.1.99999"' not in src, \
        "snmp.py 仍存在硬编码企业号，违反 M11 单一来源要求"


def test_snmp_pen_not_placeholder_in_release():
    """M11：发布构建必须注入真实 PEN，禁止把占位号 99999 发版。

    日常开发（NTP_RELEASE_BUILD 未置位）跳过；出包前 CI 置 NTP_RELEASE_BUILD=1 时，
    build_release / gen_snmp_mib 必须已用真实 IANA PEN 替换占位号。
    """
    if not os.environ.get("NTP_RELEASE_BUILD"):
        pytest.skip("非发布构建：仅当 NTP_RELEASE_BUILD 置位时强制校验真实 PEN")
    import snmp as snmp_mod
    assert snmp_mod._ENTERPRISE_PEN != "99999", \
        "出包前必须通过 NTP_SNMP_PEN 注入厂商真实 IANA PEN（占位号 99999 禁止发版）"

# 与 build_release.CRITICAL_SWITCHES 保持一致的关键开关（这里显式再列一遍，
# 避免两边同时被改错而"自洽地通过"）。
CRITICAL = ["clock_slew_enabled", "holdover_enabled",
            "tamper_check_enabled", "metrics_enabled",
            # v1.2.12 新增：客户端集中管理总开关。纳入的理由与上面四项完全相同 ——
            # 交付包若把它置为 false，现场"心跳全被拒、升级包下不了"，
            # 而面板只会显示"集中管理已停用"，排查方向会完全跑偏。
            "client_mgmt_enabled"]


# ======================================================================
# 1. 交付 config.ini 的关键开关必须与源码 DEFAULTS 一致
# ======================================================================

def test_delivered_config_matches_source_defaults():
    """交付 config.ini 的四个关键开关必须与源码 DEFAULTS 完全一致。

    现场看到的是"交付配置"，源码看到的是"默认值"；两者一旦脱节，
    就会出现"开关明明是开的，行为却是关的"这类最难排查的问题。
    """
    assert os.path.exists(CLIENT_INI), f"交付配置不存在：{CLIENT_INI}"
    problems = br.verify_config_switches(CLIENT_INI)  # 复用构建脚本的同一套校验逻辑
    assert problems == [], "交付 config.ini 与源码 DEFAULTS 不一致：\n  " + "\n  ".join(problems)


def test_critical_switches_are_true_by_default():
    """四个关键开关在源码里都应为 True（交付值也必须为 true）。"""
    for key in CRITICAL:
        default = br.read_default_bool(key)  # 从源码 DEFAULTS 文本读取
        assert default is True, f"{key} 源码默认值应为 True，实际为 {default!r}"
        ini_val = br.read_ini_value(CLIENT_INI, key)  # 从交付配置读取
        assert ini_val is not None, f"交付 config.ini 缺少 {key}"
        assert ini_val.strip().lower() == "true", f"{key} 交付值应为 true，实际为 {ini_val!r}"


def test_verify_config_switches_catches_tampering():
    """反向验证：把开关改成 false 时，守门函数必须报出问题（否则守门形同虚设）。

    这里按 CRITICAL 列表逐个写入 false，断言"有多少个关键开关就报出多少项"——
    写死项数（原为 4）会在新增关键开关时假失败，且掩盖"新增的开关其实没被校验"这一真问题。
    """
    tmp = os.path.join(tempfile.gettempdir(), "_guard_bad.ini")
    lines = ["[sync]"] + [f"{k} = false" for k in CRITICAL]  # 全部关键开关置为 false
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    problems = br.verify_config_switches(tmp)
    assert len(problems) == len(CRITICAL), \
        f"应报出 {len(CRITICAL)} 项不一致，实际 {len(problems)}：{problems}"
    for key in CRITICAL:  # 每个关键开关都必须被点到名
        assert any(p.startswith(key + ":") for p in problems), f"{key} 未被守门函数校验：{problems}"
    os.remove(tmp)


# ======================================================================
# 2. 新增配置项必须真的能被 config.ini 读到（登记进 section_map）
# ======================================================================

def _load_ini(text):
    """把给定 ini 文本写入临时文件并加载，返回加载后的 cfg 副本。

    加载完立即恢复原配置：load_config 会改写模块级全局 cfg，
    不恢复会污染同一进程内后续测试（pytest 各文件共享进程）。
    """
    tmp = os.path.join(tempfile.gettempdir(), "_guard_load.ini")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    snapshot = dict(ns.cfg)  # 保存当前配置快照
    try:
        config.load_config(tmp)  # 真实走一遍配置加载流程
        return dict(ns.cfg)
    finally:
        ns.cfg = snapshot     # 恢复现场
        os.remove(tmp)


def test_ntp_workers_is_configurable():
    """ntp_workers 必须能从 config.ini 读到（短名 workers 与新式扁平名都支持）。

    历史缺陷：该键未登记进 section_map，config.ini 里写了也不生效，
    多 worker 并发能力实际上"配置不出来"。
    """
    cfg = _load_ini("[ntp]\nworkers = 4\n")
    assert cfg.get("ntp_workers") == 4, f"workers 短名未生效：{cfg.get('ntp_workers')!r}"
    assert isinstance(cfg["ntp_workers"], int), "ntp_workers 应为整数类型"

    cfg2 = _load_ini("[ntp]\nntp_workers = 6\n")
    assert cfg2.get("ntp_workers") == 6, f"ntp_workers 扁平名未生效：{cfg2.get('ntp_workers')!r}"


def test_alarm_drift_ppm_is_configurable():
    """alarm_drift_ppm 必须能从 [alarm] drift_ppm 读到（此前同样未登记）。"""
    cfg = _load_ini("[alarm]\ndrift_ppm = 35\n")
    assert cfg.get("alarm_drift_ppm") == 35, f"drift_ppm 未生效：{cfg.get('alarm_drift_ppm')!r}"
    assert isinstance(cfg["alarm_drift_ppm"], int), "alarm_drift_ppm 应为整数类型"


def test_new_keys_reject_non_numeric_without_crash():
    """填非数字时应保持默认值而不是抛异常（使用处是 int()/float() 强转）。"""
    cfg = _load_ini("[ntp]\nworkers = auto\n[alarm]\ndrift_ppm = 很快\n")
    assert cfg.get("ntp_workers") == ns.DEFAULTS["ntp_workers"], "非法值应保持源码默认"
    assert cfg.get("alarm_drift_ppm") == ns.DEFAULTS["alarm_drift_ppm"], "非法值应保持源码默认"


# ======================================================================
# 3. exe 架构守门：PE 头读取与构建解释器挑选
# ======================================================================

def _make_fake_pe(machine, path):
    """构造一个最小可解析的 PE 文件头（只填 e_lfanew + PE 签名 + Machine）。"""
    buf = bytearray(1024)                      # 1KB 足够容纳 DOS 头 + PE 头
    pe_off = 0x80                              # PE 头偏移（任意合法值即可）
    struct.pack_into("<I", buf, 0x3C, pe_off)  # e_lfanew
    buf[pe_off:pe_off + 4] = b"PE\x00\x00"     # PE 签名
    struct.pack_into("<H", buf, pe_off + 4, machine)  # Machine 字段
    with open(path, "wb") as f:
        f.write(bytes(buf))


def test_read_pe_machine_recognizes_architectures():
    """read_pe_machine 必须能区分 32 位与 64 位 PE（架构守门的基础）。"""
    tmp32 = os.path.join(tempfile.gettempdir(), "_guard32.exe")
    tmp64 = os.path.join(tempfile.gettempdir(), "_guard64.exe")
    _make_fake_pe(0x014C, tmp32)  # i386
    _make_fake_pe(0x8664, tmp64)  # x86-64
    assert br.read_pe_machine(tmp32) == 0x014C
    assert br.read_pe_machine(tmp64) == 0x8664
    os.remove(tmp32)
    os.remove(tmp64)


def test_read_pe_machine_returns_none_on_garbage():
    """非 PE 文件应返回 None 而不是抛异常（构建脚本不能被畸形文件搞崩）。"""
    tmp = os.path.join(tempfile.gettempdir(), "_guard_notpe.bin")
    with open(tmp, "wb") as f:
        f.write(b"not a PE file at all" * 40)
    assert br.read_pe_machine(tmp) is None
    os.remove(tmp)


def test_build_python_is_32bit():
    """构建脚本挑选出的解释器必须是 32 位；找不到 32 位解释器则跳过本测试。

    这条测试的意义：一旦有人把构建解释器换成 64 位，本测试会失败，
    从而在发版前就拦住架构漂移（而不是等到复核 PE 头才发现）。
    """
    try:
        py = br.resolve_build_python()
    except SystemExit:
        pytest.skip("本机未安装 32 位 Python，跳过构建解释器校验")
    assert br.probe_interpreter_bits(py) == 32, f"构建解释器不是 32 位：{py}"


def test_expected_arch_constants_are_32bit():
    """守门常量本身应为 32 位（防止有人把期望值改成 64 位来"绕过"校验）。"""
    assert br.EXPECTED_ARCH_BITS == 32
    assert br.EXPECTED_PE_MACHINE == 0x014C


# ======================================================================
# 4. exe 版本资源守门（v1.2.12 新增）
# ======================================================================
# 背景（真实缺陷，不是假想）：v1.2.11 的配套客户端 exe 打包时**没有**写入版本资源，
# 而服务端判定"有没有可下发的升级包"的唯一依据就是读升级包 exe 的版本资源
# （ntp_server.py 的 _client_pkg_info → _win_file_version）。后果是三处同时静默失效：
#   ① 面板「客户端管理」页永远显示"升级包：未部署"；
#   ② /api/client/upgrade 恒返回 404；
#   ③ 客户端永远不会被升级。
# 全程没有任何一处报错，只有现场"点了升级没反应"。故新增下列守门测试锁死该缺陷。

CLIENT_SRC = os.path.join(ROOT, "01_系统源码", "客户端", "ntp_client.py")   # 客户端源码
CLIENT_ZIP = os.path.join(ROOT, "02_win系统程序", "客户端", "NTPClient.zip")           # 客户端下载包
UPGRADE_EXE = os.path.join(ROOT, "02_win系统程序", "服务端", "升级包", "NTPClient.exe")  # 交付包内升级包


def _read_client_version():
    """从客户端源码文本里读出 CLIENT_VERSION（正则，不 import）。

    刻意不 import ntp_client：该模块顶层 import tkinter，而无头环境（CI / 精简解释器）
    常常没装 tkinter，一 import 就报 No module named 'tkinter'，会让整份测试文件无法运行。
    正则读源码也与 build_release.read_default_bool 的既有做法一致。
    """
    with open(CLIENT_SRC, "r", encoding="utf-8") as f:
        for line in f:
            m = re.match(r'^CLIENT_VERSION\s*=\s*"([^"]+)"', line)
            if m:
                return m.group(1)
    raise AssertionError(f"未能在 {CLIENT_SRC} 中找到 CLIENT_VERSION 常量")


def test_parse_version_quad_pads_and_validates():
    """版本号解析：不足四段补 0，非数字直接终止（宁可构建失败也不产出 0.0.0.0）。"""
    assert br.parse_version_quad("1.2.12") == (1, 2, 12, 0)
    assert br.parse_version_quad("2.5") == (2, 5, 0, 0)
    assert br.parse_version_quad("1.2.12.7") == (1, 2, 12, 7)
    with pytest.raises(SystemExit):  # 非数字必须拦下
        br.parse_version_quad("1.2.x")


def test_version_file_is_loadable_by_pyinstaller():
    """生成的版本资源文本必须能被 PyInstaller 官方加载器还原成正确版本号。

    为什么用官方加载器而不是自己解析文本：PyInstaller 内部就是用它读 --version-file 的，
    用它验证才等价于"打包时真的能读进去"。此处同时锁住一个真实踩过的坑 ——
    PyInstaller 6.x 的 repr(VSVersionInfo) 会输出带 "versioninfo." 前缀的形式，
    而它内部是裸 eval() 读取，前缀名不存在会直接抛 NameError；必须写 str(info)
    （官方 pyi-grab_version 的做法）。若有人改回 repr()，本测试立刻失败。
    """
    pytest.importorskip("PyInstaller.utils.win32.versioninfo")
    from PyInstaller.utils.win32.versioninfo import load_version_info_from_text_file
    path = br.write_exe_version_file("9.8.7", "guard_test.exe")
    assert os.path.exists(path)
    info = load_version_info_from_text_file(path)  # 官方加载器解析
    ms, ls = info.ffi.fileVersionMS, info.ffi.fileVersionLS
    quad = (ms >> 16) & 0xFFFF, ms & 0xFFFF, (ls >> 16) & 0xFFFF, ls & 0xFFFF
    assert quad == (9, 8, 7, 0), f"版本资源解析结果不正确：{quad}"


def test_verify_upgrade_pkg_catches_problems():
    """反向验证：升级包缺失 / 无版本资源两种情况都必须被守门函数拦住。"""
    # 情形一：包不存在
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "客户端文件", "升级包"))
        problems = br.verify_upgrade_pkg(d)
        assert any("缺少客户端升级包" in p for p in problems), f"未拦住缺失的升级包：{problems}"

    # 情形二：包存在但是个没有版本资源的 PE（正是 v1.2.11 的真实缺陷形态）
    with tempfile.TemporaryDirectory() as d:
        pkg_dir = os.path.join(d, "客户端文件", "升级包")
        os.makedirs(pkg_dir)
        _make_fake_pe(0x014C, os.path.join(pkg_dir, "NTPClient.exe"))  # 合法 32 位 PE，但无版本资源
        problems = br.verify_upgrade_pkg(d)
        assert any("缺少版本资源" in p for p in problems), f"未拦住无版本资源的升级包：{problems}"


def test_verify_exe_versions_catches_mismatch():
    """反向验证：exe 版本资源与本次版本号不符时必须报出问题。"""
    with tempfile.TemporaryDirectory() as d:
        fake = os.path.join(d, "ntp_server.exe")
        _make_fake_pe(0x014C, fake)  # 无版本资源
        problems = br.verify_exe_versions({"ntp_server.exe": fake}, "1.2.12")
        assert len(problems) == 1 and "缺少版本资源" in problems[0], problems


def test_delivered_client_version_consistent():
    """客户端三处版本号必须一致：源码 CLIENT_VERSION = zip 内 exe = 升级包 exe。

    这是服务端 OTA 能正确工作的前提（中心把升级包版本与客户端上报版本比对，
    决定是否下发升级）。三处一旦不一致，会出现"永远提示要升级、升级完还是老版本"
    这类死循环。客户端尚未打包时（第一次拉取代码）跳过并给出明确提示。
    """
    if not (os.path.exists(CLIENT_ZIP) and os.path.exists(UPGRADE_EXE)):
        pytest.skip("客户端尚未打包，请先运行 01_系统源码/客户端/build_client.py 生成 zip 与升级包")
    want = br.parse_version_quad(_read_client_version())
    got_pkg = br.read_exe_version_quad(UPGRADE_EXE)  # 升级包 exe 的版本资源
    assert got_pkg is not None, "升级包 exe 没有版本资源：服务端会认为「未部署升级包」"
    assert got_pkg == want, f"升级包版本 {got_pkg} 与源码 CLIENT_VERSION {want} 不一致"
    with zipfile.ZipFile(CLIENT_ZIP) as zf:  # 从 zip 里取出 exe 校验（交付给现场的才是它）
        member = next((n for n in zf.namelist() if n.endswith("NTPClient.exe")), None)
        assert member, "客户端下载包内没有 NTPClient.exe"
        with tempfile.TemporaryDirectory() as d:
            tmp_exe = os.path.join(d, "NTPClient.exe")
            with open(tmp_exe, "wb") as f:
                f.write(zf.read(member))
            got_zip = br.read_exe_version_quad(tmp_exe)
    assert got_zip == want, f"客户端下载包内 exe 版本 {got_zip} 与源码 CLIENT_VERSION {want} 不一致"


# ======================================================================
# 5. 客户端交付物纳管（v1.2.13 新增）
# ======================================================================
# 背景（真实事故，v1.2.12）：客户端 exe 与 NTPClient.zip 由 01_系统源码/客户端/build_client.py
# 单独打包，**不在 build_release.py 的产物里**。于是"改了 ntp_client.py 却忘记重跑
# build_client.py"成了一个完全静默的盲区 —— 交付包里还是旧客户端，而构建关卡原先
# 只比对 ntp_server.py 的新旧，一路绿灯放行。
#
# v1.2.12 的托盘退出修复（TrackPopupMenu 缺 TPM_RETURNCMD，导致点"退出"等于点
# "显示主界面"）正是这样被漏在交付包外的：源码改了、单测绿了、E2E 过了，
# **发出去的包还是坏的**。这也是"测试通过 ≠ 交付物正确"的又一例证。
# 下列测试锁死三类客户端交付物问题，并确认它们真的接进了发版总关卡。


def test_read_client_version_from_source():
    """必须能从客户端源码读到 CLIENT_VERSION —— 它是整组客户端校验的基准值。

    刻意用正则读文本而非 import：ntp_client.py 顶层 import tkinter，
    无头/精简解释器一 import 就崩，会让整份测试文件失去意义。
    """
    ver = br.read_client_version()
    assert ver, "未能从 01_系统源码/客户端/ntp_client.py 读取 CLIENT_VERSION"
    assert re.fullmatch(r"\d+(\.\d+){1,3}", ver), f"CLIENT_VERSION 格式异常：{ver!r}"


def test_client_freshness_catches_stale_binary():
    """反向验证：客户端二进制早于客户端源码时必须被拦住（本次事故的防线）。

    两个方向都测：造"旧"必须报出，造"新"必须放行 —— 只测报错会有"永远报错"的假绿。
    """
    if not os.path.exists(CLIENT_SRC):
        pytest.skip("客户端源码不存在")
    with tempfile.TemporaryDirectory() as d:  # 隔离的假交付目录
        pkg_dir = os.path.join(d, "客户端文件", "升级包")
        os.makedirs(pkg_dir)
        pkg = os.path.join(pkg_dir, "NTPClient.exe")
        _make_fake_pe(0x014C, pkg)  # 本项只比时间，不读内容，故假 PE 足够
        src_mtime = os.path.getmtime(CLIENT_SRC)

        os.utime(pkg, (src_mtime - 60, src_mtime - 60))  # 造"二进制比源码旧"
        problems = br.verify_client_freshness(d)
        assert any("早于客户端源码" in p for p in problems), \
            f"未拦住比源码旧的客户端升级包：{problems}"

        os.utime(pkg, (src_mtime + 60, src_mtime + 60))  # 造"二进制比源码新"
        assert br.verify_client_freshness(d) == [], "正常的新旧顺序被误判为问题"


def test_client_pkg_version_mismatch_is_caught():
    """反向验证：客户端升级包版本资源与源码 CLIENT_VERSION 不符时必须被拦住。

    为什么这条重要：中心按版本号决定是否下发升级 —— 升级包写着旧版本号，
    现场表现是"客户端永远收不到更新"，且同样没有任何报错。
    """
    if not os.path.exists(UPGRADE_EXE):
        pytest.skip("客户端尚未打包，请先运行 01_系统源码/客户端/build_client.py")
    want = br.read_client_version()
    with tempfile.TemporaryDirectory() as d:  # 隔离的假交付目录
        pkg_dir = os.path.join(d, "客户端文件", "升级包")
        os.makedirs(pkg_dir)
        shutil.copy2(UPGRADE_EXE, os.path.join(pkg_dir, "NTPClient.exe"))
        assert br.verify_upgrade_pkg(d, want) == [], "正确版本被误判为问题（会造成假报警）"
        problems = br.verify_upgrade_pkg(d, "9.9.9")  # 故意给一个不符的版本号
        assert any("版本资源不符" in p for p in problems), f"未拦住版本不符的升级包：{problems}"


def test_verify_delivery_includes_client_checks():
    """确认发版总关卡真的把客户端交付物纳管了（防止将来被人"简化"掉）。

    单测各自通过不等于"接进了总关卡"—— 曾经出现过关卡函数写好了却没在
    verify_delivery 里调用的情况，那等于没做。故此处直接调总入口断言。
    """
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "客户端文件"))  # 空交付目录：客户端两包都不存在
        os.makedirs(os.path.join(d, "授权工具"))
        problems = br.verify_delivery(d, {})  # 空 exe 集合，只观察客户端那一组
        joined = "\n".join(problems)
        assert "缺少客户端安装包" in joined, f"安装包缺失未被总关卡报出：{problems}"
        assert "缺少客户端升级包" in joined, f"升级包缺失未被总关卡报出：{problems}"


# ======================================================================
# 6. 前端源文件与生成物同步（v1.2.13 起纳入发版关卡）
# ======================================================================
# 背景：面板前端原先以 r"""...""" 内嵌在 ntp_server.py 里，"改了前端"必然等于
# "改了 ntp_server.py"，于是会被第 ⑦ 项（二进制不早于源码）兜住。抽离为
# frontend/*.html + 生成物 _frontend_gen.py 之后，**多出一个新的静默盲区**：
# 只改 .html 而没重新生成，exe 里就是旧面板，可 ntp_server.py 一个字节没动，
# 架构/版本资源/配置开关/二进制新旧四项校验会全部放行。
# 下列测试锁死这一点，并确认它真的接进了发版总关卡。

FRONTEND_DIR = os.path.join(br.CODE_DIR, "frontend")       # 面板 HTML 源目录
GEN_PY = os.path.join(br.CODE_DIR, "_frontend_gen.py")     # 前端生成物


def test_frontend_sync_gate_passes_on_current_tree():
    """当前工作区必须处于同步状态 —— 不同步就应当直接判定构建失败。"""
    if not os.path.isdir(FRONTEND_DIR):
        pytest.skip("01_系统源码/frontend/ 不存在（尚未抽离前端）")
    problems = br.verify_frontend_sync()
    assert problems == [], (
        "工作区前端与生成物不同步，交付包会带旧面板；"
        f"修复：python 01_系统源码/tools/embed_frontend.py；当前问题：{problems}")


def test_frontend_sync_gate_catches_unsynced_generated_file():
    """反向验证：生成物被改脏（等价于"改了 .html 没重新生成"）必须被拦住。

    做法：临时往 _frontend_gen.py 尾部追加内容，断言被报出；随后在 finally 中
    **无条件还原原始字节与 mtime** —— 本文件参与发版关卡，若被污染会让后续构建
    莫名失败，故还原动作不能依赖断言结果（见文件末尾的最终断言，还原失败会立刻暴露）。

    【为什么必须连 mtime 一起还原（v1.4.2 收尾体检发现）】
    _frontend_gen.py 登记在 build_release.EXE_SOURCE_FILES["ntp_server"] 清单里，而
    发版门禁第⑦项「二进制不早于源码」是按 **mtime** 判定的。本用例为造"不同步"状态
    必须写这个文件；若只还原字节、不还原时间戳，则**每跑一次测试都会把它推新**，
    后果是紧接着的构建 / 交付校验会误报：

        ntp_server.exe 早于源码 _frontend_gen.py，交付二进制可能不含最新代码

    即"跑过测试就构建不了"这类假阳性阻断——内容其实逐字节一致，报错文案还会把矛头
    指向"改了前端没重新生成"，与真实原因无关，现场极难定位。
    """
    if not os.path.exists(GEN_PY):
        pytest.skip("01_系统源码/_frontend_gen.py 不存在")
    st = os.stat(GEN_PY)  # 记下原始时间戳（ns 精度），还原时一并恢复
    with open(GEN_PY, encoding="utf-8", newline="") as f:
        original = f.read()
    try:
        with open(GEN_PY, "a", encoding="utf-8", newline="") as f:
            f.write("\n# tampered by test_release_guard\n")  # 造"不同步"
        problems = br.verify_frontend_sync()
        assert any("不同步" in p for p in problems), \
            f"未拦住与源文件不同步的生成物：{problems}"
    finally:
        with open(GEN_PY, "w", encoding="utf-8", newline="") as f:
            f.write(original)  # 无条件还原内容
        os.utime(GEN_PY, ns=(st.st_atime_ns, st.st_mtime_ns))  # 连 mtime 一并还原
    assert br.verify_frontend_sync() == [], "还原失败：生成物未恢复为同步状态"


def test_unsynced_gate_case_does_not_bump_generated_mtime():
    """锁死上面的反向验证用例不得把 _frontend_gen.py 的 mtime 推新（防回归）。

    _frontend_gen.py 在 EXE_SOURCE_FILES["ntp_server"] 清单内，发版门禁靠 mtime 判定
    「二进制不早于源码」。一旦被测试推新，下一次构建就会误报
    「ntp_server.exe 早于源码 _frontend_gen.py」，把一个完全正确的交付判定为失败。
    """
    if not os.path.exists(GEN_PY):
        pytest.skip("01_系统源码/_frontend_gen.py 不存在")
    before = os.stat(GEN_PY).st_mtime_ns  # 实验前时间戳
    test_frontend_sync_gate_catches_unsynced_generated_file()  # 内部造脏后自行还原
    after = os.stat(GEN_PY).st_mtime_ns  # 实验后时间戳
    assert after == before, (
        "该用例改变了 _frontend_gen.py 的 mtime（%d -> %d ns），"
        "会让后续发版门禁误报「ntp_server.exe 早于源码」" % (before, after))


def test_verify_delivery_includes_frontend_check(monkeypatch):
    """确认前端同步校验真的接进了总关卡（防"函数写了却没在入口调用"）。

    历史上出现过守门函数写好了却没人调用的情况 —— 那等于没做。故此处用哨兵
    替换该函数，直接调总入口断言哨兵能浮出来。
    """
    sentinel = "前端同步校验哨兵：该项未被 verify_delivery 调用"
    monkeypatch.setattr(br, "verify_frontend_sync", lambda: [sentinel])
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "客户端文件"))
        os.makedirs(os.path.join(d, "授权工具"))
        problems = br.verify_delivery(d, {})
    assert sentinel in problems, f"前端同步校验未接入 verify_delivery：{problems}"


# ======================================================================
# 7. 静态未定义名检查（v1.2.13 交付包缺 import zipfile 事故）
# ======================================================================
# 背景：交付包里三个面板功能（导出配置 / 导入配置 / 下载诊断包）共 8 处引用
# `zipfile` 却从未 import，现场点按钮就是 500。它躲过了 py_compile（语法合法）、
# 模块导入（不执行到那一行就不报）与全部单测（这三个功能当时无任何覆盖）。
# 既有发版关卡全是"校验产物属性"（架构/版本/开关/新旧），没有一项能发现
# "代码里引用了根本不存在的东西"。

def test_verify_delivery_includes_static_undefined_check(monkeypatch):
    """确认静态未定义名检查真的接进了总关卡。"""
    sentinel = "静态未定义名哨兵：该项未被 verify_delivery 调用"
    monkeypatch.setattr(br, "verify_static_undefined", lambda: [sentinel])
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "客户端文件"))
        os.makedirs(os.path.join(d, "授权工具"))
        problems = br.verify_delivery(d, {})
    assert sentinel in problems, f"静态未定义名检查未接入 verify_delivery：{problems}"


def test_static_check_reports_repository_is_clean():
    """当前代码库必须零未定义名（本项的"正向"断言）。"""
    assert br.verify_static_undefined() == [], "代码库存在未定义名，交付包会带病"


def test_static_check_detects_missing_import(tmp_path, monkeypatch):
    """反向验证：缺 import 的文件必须被静态检查判为问题。

    用临时目录造一个"引用了 zipfile 但没 import"的文件，替换扫描根目录后断言报出 ——
    这保证该检查不是"永远返回空列表"的摆设。
    """
    import importlib.util as _ilu
    spec = _ilu.spec_from_file_location(
        "_cu_probe", os.path.join(br.CODE_DIR, "tools", "check_undefined.py"))
    cu = _ilu.module_from_spec(spec)
    spec.loader.exec_module(cu)

    bad = tmp_path / "bad.py"
    bad.write_text("def f():\n    return zipfile.ZipFile('x')\n", encoding="utf-8")
    problems = cu.check_file(str(bad))
    assert any("zipfile" in p for p in problems), f"缺 import 未被静态检查发现：{problems}"


# ---------- 4c. 交付 exe 不早于其全部源码（P3 拆分后加固） ----------

def test_exe_source_files_registers_every_delivered_exe():
    """四个交付 exe 必须都在源码清单里登记（未登记=该项校验静默失效）。

    这条同时也是 fail-closed 设计的守门：verify_exe_freshness 对未登记的标签是
    **判定失败**而不是跳过，所以只要有人在 verify_targets 里加了个新 exe 却忘了登记，
    这里就会红。
    """
    for label in ("ntp_server", "ntp_service", "install_service", "license_tool"):
        assert label in br.EXE_SOURCE_FILES, f"EXE_SOURCE_FILES 未登记 {label}"


def test_exe_source_files_lists_every_server_domain_module():
    """ntp_server.exe 的源码清单必须覆盖所有域模块，且路径真实存在。

    漏掉某个域模块的后果：只改那个模块、不重新构建时，"二进制不早于源码"这一关
    仍然全绿，交付出去的 exe 里跑的是旧模块 —— 与 1.2.9 那次事故同型。
    """
    srcs = br.EXE_SOURCE_FILES["ntp_server"]
    names = {os.path.basename(s) for s in srcs}
    for mod in ("ntp_server.py", "alarm.py", "relay.py", "modbus.py", "snmp.py", "ntp_udp.py",
                "refclock.py", "ptp.py", "syslog_fwd.py",
                "license_crypto.py", "ziputil.py", "_frontend_gen.py"):
        assert mod in names, f"ntp_server.exe 的源码清单缺少 {mod}"
    missing = [s for s in srcs if not os.path.exists(s)]
    assert not missing, f"源码清单里的路径不存在（拼错路径会让校验静默变松）：{missing}"


def test_exe_freshness_catches_stale_binary(tmp_path, monkeypatch):
    """反向验证：exe 早于**任一**域模块时必须被拦住；全晚于时必须放行。

    造两个源码文件（一新一旧），把假 exe 的时间放在两者之间 —— 只有真正
    "取清单里最新那份源码"的实现才会报错；只比对第一个/某一个文件的实现会漏掉。
    """
    old_src = tmp_path / "old_module.py"
    new_src = tmp_path / "new_module.py"
    old_src.write_text("# old\n", encoding="utf-8")
    new_src.write_text("# new\n", encoding="utf-8")
    exe = tmp_path / "ntp_server.exe"
    _make_fake_pe(0x014C, exe)  # 本项只比时间，不读内容，故假 PE 足够

    base = os.path.getmtime(new_src)
    os.utime(old_src, (base - 120, base - 120))   # 旧源码
    os.utime(exe, (base - 60, base - 60))         # exe 落在两者之间
    monkeypatch.setitem(br.EXE_SOURCE_FILES, "ntp_server", [str(old_src), str(new_src)])

    problems = br.verify_exe_freshness({"ntp_server.exe": str(exe)})
    assert any("new_module.py" in p for p in problems), \
        f"未拦住早于域模块的 exe（可能只比对了清单里的某一个文件）：{problems}"

    os.utime(exe, (base + 60, base + 60))         # exe 晚于全部源码
    assert br.verify_exe_freshness({"ntp_server.exe": str(exe)}) == [], \
        "正常的新旧顺序被误判为问题（会造成假报警，逼人关掉这道校验）"


def test_exe_freshness_is_fail_closed_for_unregistered_exe(tmp_path):
    """反向验证：未登记源码清单的 exe 必须被判为问题，而不是静默跳过。"""
    exe = tmp_path / "brand_new.exe"
    _make_fake_pe(0x014C, exe)
    problems = br.verify_exe_freshness({"brand_new.exe": str(exe)})
    assert any("未在 EXE_SOURCE_FILES 中登记" in p for p in problems), \
        f"未登记的 exe 被静默放过，等于整道校验对它失效：{problems}"


def test_verify_delivery_includes_exe_freshness_check(monkeypatch):
    """确认"exe 不早于源码"这一项真的接进了总关卡（不是只写了个函数没人调）。"""
    sentinel = "exe 新旧哨兵：该项未被 verify_delivery 调用"
    monkeypatch.setattr(br, "verify_exe_freshness", lambda exes: [sentinel])
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "客户端文件"))
        os.makedirs(os.path.join(d, "授权工具"))
        problems = br.verify_delivery(d, {})
    assert sentinel in problems, f"exe 新旧校验未接入 verify_delivery：{problems}"


def test_exe_source_files_covers_every_domain_module():
    """源码清单必须覆盖 ntp_server.py 导入的**每一个同目录模块**。

    这条防的是"清单本身过期"。EXE_SOURCE_FILES 是手写的，每拆出一个新域就要
    手动补一行 —— 而漏补的后果是第 ⑦ 项（exe 不早于源码）对那个新模块完全失效：
    改了 licensing.py 却没重新构建，交付 exe 里跑的是旧授权逻辑，而这一关全绿。

    这与"未登记判失败"是互补的两道：那道保证"没登记的 exe 不放过"，
    这道保证"已登记的 exe 不会漏掉构成它的源码"。
    """
    import ast

    src = open(os.path.join(ROOT, "01_系统源码", "ntp_server.py"), encoding="utf-8").read()
    imported = set()
    for node in ast.parse(src).body:
        if isinstance(node, ast.Import):
            for a in node.names:
                root = (a.asname or a.name).split(".")[0]
                # 只关心同目录的域模块（标准库与 site-packages 不在 01_系统源码/ 下）
                if os.path.exists(os.path.join(ROOT, "01_系统源码", root + ".py")):
                    imported.add(root)
    assert imported, "未能从 ntp_server.py 解析出任何同目录模块（解析器失效？）"

    registered = {os.path.basename(s) for s in br.EXE_SOURCE_FILES["ntp_server"]}
    missing = {m + ".py" for m in imported} - registered
    assert not missing, (
        f"EXE_SOURCE_FILES['ntp_server'] 漏登记了主模块实际导入的模块：{sorted(missing)}；"
        "漏登记的模块不会被「exe 不早于源码」校验覆盖 —— 改了它不重新构建照样放行"
    )
    # 内嵌前端生成物也是 exe 的构成部分（改了面板必须重新构建）
    assert "_frontend_gen.py" in registered,         "EXE_SOURCE_FILES 漏了 _frontend_gen.py（改了前端不重新构建会静默放行）"

