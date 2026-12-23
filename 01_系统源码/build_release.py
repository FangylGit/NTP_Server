# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】给开发者用的"打包发货"脚本
# ======================================================================
# 平时运行服务器用不到它；要出新版本、做交付包时才运行一次。
# 大致流程：把版本号加一 → 把源码打包成几个 exe → 检查架构、版本号、
# 配置文件开关、客户端升级包是否都对得上 → 全部合格才生成 zip 交付包。
# 为什么检查这么多：曾经出现过"面板显示的设置和真实默认值不一样"
# "exe 里不是最新源码""升级包版本没跟上"这类问题，所以宁可检查不通过
# 直接判失败，也不发一个看着能跑、到现场却出问题的包。
# 用法：python 01_系统源码/build_release.py patch（patch 表示修订号加一）。
# 关键判断：任何一项校验不通过就不产出 zip，避免把半成品交付出去。
# ======================================================================
"""构建与发布脚本：自动打包 ntp_server.exe + license_tool.exe 为可交付 zip。

用法：
    python build_release.py [major|minor|patch]

    默认 patch（修订号 +1），例如 1.0.0 -> 1.0.1。
产物输出到 02_win系统程序/发布包/ 目录，zip 文件同时放到 02_win系统程序/发布包/。

用法：
    python 01_系统源码/build_release.py [major|minor|patch]
"""
import os
import re
import sys
import shutil
import struct  # 导入 struct 模块供读取 PE 头判定 exe 架构（32/64 位）使用
import subprocess
import tempfile  # 导入 tempfile：校验 zip 内 exe 的版本资源需先落临时文件（Win32 无内存接口）
import zipfile
from datetime import datetime  # 从 datetime 模块导入指定对象

import win_version  # 共享：读 exe 版本资源（与服务端/客户端打包回读同源）

# 项目目录（build_release.py 位于 01_系统源码/ 目录下，项目根目录需再向上退一级）
CODE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CODE_DIR)
# 工作区结构：02_win系统程序/服务端=交付运行目录源、02_win系统程序/客户端=客户端成品、
# 02_win系统程序/发布包=构建输出；04_授权工具=授权工具源码与签发数据。
CLIENT_DIR = os.path.join(PROJECT_ROOT, "02_win系统程序", "服务端")
LICENSE_DIR = os.path.join(PROJECT_ROOT, "04_授权工具")
# 配套 NTP 授时客户端（v1.2.11 新增）：源码在 01_系统源码/客户端/、成品在 02_win系统程序/客户端/，
# 交付时需把压缩包放进交付目录的 客户端工具/（见下面的 client_tool_copy）。
CLIENT_TOOL_DIR = os.path.join(PROJECT_ROOT, "02_win系统程序", "客户端")
CLIENT_PKG_NAME = "NTPClient.zip"   # 面板下载接口对外提供的安装包名（勿随意改名，路由按此查找）
CLIENT_APP_NAME = "NTPClient.exe"   # 压缩包内的客户端主程序名
# 客户端源码（v1.2.13 起纳入发版校验）。为什么必须纳入：客户端 exe 与 NTPClient.zip
# **不由本脚本打包**，而是由 01_系统源码/客户端/build_client.py 单独生成 —— 于是存在一个
# 静默盲区：改了 ntp_client.py（甚至改了 CLIENT_VERSION）却忘记重跑 build_client.py，
# 交付包里就还是旧客户端，而本脚本原先只比对 ntp_server.py 的新旧，**一声不响地放行**。
# v1.2.12 的托盘退出缺陷修复（TPM_RETURNCMD）正是这样被漏在交付包外的。
CLIENT_SRC_PY = os.path.join(CODE_DIR, "客户端", "ntp_client.py")
RELEASE_DIR = os.path.join(PROJECT_ROOT, "02_win系统程序", "发布包")
BUILD_DIR = os.path.join(PROJECT_ROOT, "build")
SPECPATH = os.path.join(BUILD_DIR, "specs")
VERSION_FILE = os.path.join(PROJECT_ROOT, "version.txt")

NTP_SERVER_PY = os.path.join(CODE_DIR, "ntp_server.py")
NTP_SERVICE_PY = os.path.join(CODE_DIR, "ntp_service.py")  # Windows Service 封装（方案 B）
LICENSE_TOOL_PY = os.path.join(LICENSE_DIR, "license_tool.py")
LICENSE_KEY_FILE = os.path.join(LICENSE_DIR, "license_signing_key.pem")  # 签发私钥（外部文件，不入库）
INSTALL_SERVICE_PY = os.path.join(CODE_DIR, "install_service.py")
SIGN_CONFIG = os.path.join(CODE_DIR, "sign_config.json")  # 代码签名配置（不入库，含证书路径与密码）

# 每个交付 exe 由哪些源码文件构成 —— 「二进制不早于源码」这一关的**唯一依据**。
#
# 【为什么需要这张表】P3 把服务端的业务代码从单文件拆成了多模块（alarm / relay /
# modbus / ntp_udp ...）。若仍只比对 ntp_server.py 的时间戳，就会出现一个静默盲区：
# 只改了 ntp_udp.py 却没有重新构建时，交付 exe 里是旧模块，而这一关照样全绿
# （本项目历史上 1.2.9 已吃过同类亏：源码比 exe 新，校验却只看了一个文件）。
#
# 【新增域模块时必须登记进来】漏登记的后果是"改了新模块忘记重构建"再也拦不住，
# 因此下面的校验对**未登记**的 exe 标签是 fail-closed（直接判定构建失败）而不是跳过。
EXE_SOURCE_FILES = {
    "ntp_server": [                       # 主程序：主模块 + 各域模块 + 内嵌前端生成物
        NTP_SERVER_PY,
        os.path.join(CODE_DIR, "alarm.py"),        # 告警域
        os.path.join(CODE_DIR, "relay.py"),        # 转发域（relay 报文转发 + relay2 代查代答）
        os.path.join(CODE_DIR, "modbus.py"),       # Modbus TCP 时间转发域
        os.path.join(CODE_DIR, "snmp.py"),         # SNMP 只读代理域（网管纳管 + 告警 Trap 上报）
        os.path.join(CODE_DIR, "refclock.py"),     # 参考源域（GPS/北斗 NMEA 串口，Stratum-1 直接授时）
        os.path.join(CODE_DIR, "ptp.py"),          # PTP 域（IEEE 1588v2 软件时间戳主时钟）
        os.path.join(CODE_DIR, "syslog_fwd.py"),   # Syslog 转发域（日志集中留存）
        os.path.join(CODE_DIR, "ntp_udp.py"),      # NTP 授时域（协议/对称密钥/设备 ACL/worker 池）
        os.path.join(CODE_DIR, "clients.py"),      # 受管客户端域
        os.path.join(CODE_DIR, "storage.py"),      # 存储与审计域（含数据库本体）
        os.path.join(CODE_DIR, "report.py"),       # 运行报表与诊断域
        os.path.join(CODE_DIR, "adminops.py"),     # 配置管理与运维域
        os.path.join(CODE_DIR, "upstream.py"),     # 上游同步与时钟校正域
        os.path.join(CODE_DIR, "holdover.py"),     # Holdover 保持模式域
        os.path.join(CODE_DIR, "licensing.py"),    # 机器指纹与授权域
        os.path.join(CODE_DIR, "webauth.py"),      # Web 面板认证与会话域
        os.path.join(CODE_DIR, "web.py"),          # Web 面板服务器域（HTTP 路由/Handler/http_loop）
        os.path.join(CODE_DIR, "winlog.py"),       # Windows 事件日志处理器域（_WindowsEventLogHandler）
        os.path.join(CODE_DIR, "config.py"),       # 配置加载域（load_config：config.ini 覆盖 DEFAULTS 写入 ns.cfg）
        os.path.join(CODE_DIR, "tamper.py"),       # 时钟防篡改域（wall/mono 双锚点检测外部改钟）
        os.path.join(CODE_DIR, "instance.py"),     # 单实例保护与进程管理域
        os.path.join(CODE_DIR, "license_crypto.py"),  # 授权码签名/加解密（两端共用）
        os.path.join(CODE_DIR, "ziputil.py"),       # 共享 zip 写入工具（adminops/report 共用 _writestr，强制 UTF-8 文件名）
        os.path.join(CODE_DIR, "csv_export.py"),    # 共享 CSV 字节流生成（adminops/report 导出共用，BOM 约定单一真源）
        os.path.join(CODE_DIR, "util_time.py"),     # 共享时间格式化工具（fmt_dt/fmt_stamp/parse_ts_arg，替代散落 strftime）
        os.path.join(CODE_DIR, "ini_util.py"),       # 共享 INI 读取工具（config.py / install_service.py 共用，UTF-8 BOM 语义单一真源）
        os.path.join(CODE_DIR, "win_version.py"),    # 共享 exe 版本资源读取（clients.py / 两个打包脚本同源）
        os.path.join(CODE_DIR, "redundancy.py"),     # 双机冗余对端互检域（v1.4.0 新增）
        os.path.join(CODE_DIR, "netdisc.py"),        # 网络发现域（ARP 邻居表 IP→MAC，v1.6.6 新增）
        os.path.join(CODE_DIR, "_frontend_gen.py"),  # 构建期由 frontend/*.html 生成
    ],
    "ntp_service": [NTP_SERVICE_PY],      # Windows 服务包装（方案 B）
    "install_service": [INSTALL_SERVICE_PY,
                        os.path.join(CODE_DIR, "ini_util.py")],  # 计划任务安装器（方案 A）；ini_util 提供 config.ini 单一读取语义
    "license_tool": [LICENSE_TOOL_PY],    # 授权工具
}


# ======================================================================
# 构建解释器：固定为 32 位（本项目定版要求）
# ======================================================================
# 为什么必须固定：本项目交付的 exe 统一按 32 位构建，以兼容现场仍在使用的
# 32 位 Windows 机器；同时保证 4 个 exe + 授权工具架构一致，避免现场出现
# "有的能跑有的报不是有效 Win32 应用程序"。
#
# 历史事故（务必保留此注释）：早期 run_pyinstaller 直接用 sys.executable 调
# PyInstaller，构建解释器"跟着当时打开的命令行走"。某次构建恰好由 32 位系统
# Python 执行，四个 exe 的架构便从 x86-64 静默降级为 i386，体积骤降约 37%，
# 却被当成"构建优化"写进了版本说明 —— 直到事后复核读 PE 头才发现。
#
# 修复方式有三层，缺一不可：
#   1) 不再信任 sys.executable，改为按架构显式探测并挑选解释器（本函数）；
#   2) 构建完成后逐个读 PE 头复核架构，不符即判定构建失败（verify_delivery）；
#   3) 交付前比对 config.ini 关键开关与源码 DEFAULTS，堵住"配置被静默改掉"。
BUILD_PYTHON_ENV = "WIN_NTP_BUILD_PYTHON"  # 环境变量名：可显式指定构建解释器（便于换机/换路径）
BUILD_PYTHON_CANDIDATES = [                # 候选解释器路径（按优先级从上到下）
    r"C:\Program Files (x86)\Python314-32\python.exe",  # 本项目固定使用的 32 位解释器
    r"C:\Program Files (x86)\Python313-32\python.exe",  # 备选：32 位 Python 3.13
    r"C:\Program Files (x86)\Python312-32\python.exe",  # 备选：32 位 Python 3.12
]
EXPECTED_ARCH_BITS = 32       # 期望的解释器/产物位数
EXPECTED_PE_MACHINE = 0x014C  # PE 头 Machine 字段：IMAGE_FILE_MACHINE_I386（32 位）
ARCH_NAMES = {                # PE Machine 值 → 可读架构名（用于日志与报错）
    0x014C: "i386(32位)",
    0x8664: "x86-64(64位)",
    0xAA64: "ARM64(64位)",
}
CRITICAL_SWITCHES = [         # 交付 config.ini 中必须与源码 DEFAULTS 完全一致的功能开关
    "clock_slew_enabled",     # slew 时钟微调（关闭会导致时钟不再平滑校正，只会突跳）
    "holdover_enabled",       # holdover 保持模式（上游全断时的外推授时）
    "tamper_check_enabled",   # 时钟防篡改监控
    "metrics_enabled",        # Prometheus 指标端点 /metrics
    "client_mgmt_enabled",    # 客户端集中管理总开关（v1.2.12 新增）
                              # 为什么纳入强制校验：这是与上面四项完全相同的失效模式 ——
                              # 若交付包把它静默置为 false，现场"心跳全被拒、升级包下不了"，
                              # 面板上只会显示"集中管理已停用"，排查方向会完全跑偏。
]


def read_version_from_code():
    """从 ntp_server.py 读取 VERSION 常量。"""
    with open(NTP_SERVER_PY, "r", encoding="utf-8") as f:
        for line in f:
            m = re.match(r'^VERSION\s*=\s*"([^"]+)"', line)
            if m:
                return m.group(1)
    return "1.0.0"


def bump_version(version: str, level: str) -> str:
    """按 major/minor/patch 级别递增版本号。"""
    parts = version.split(".")
    parts = [p for p in parts if p.isdigit()]
    while len(parts) < 3:
        parts.append("0")
    major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])
    if level == "major":
        major += 1
        minor = 0
        patch = 0
    elif level == "minor":
        minor += 1
        patch = 0
    else:
        patch += 1
    return f"{major}.{minor}.{patch}"


def update_version_in_code(version: str):
    """将 ntp_server.py 中的 VERSION 常量更新为新版本。

    为什么两处写文件都要显式 newline=""（务必保留）：
      Windows 下文本模式写文件会自动把 LF 翻译成 CRLF。本函数每次构建都会重写
      ntp_server.py 与 version.txt，若用默认文本模式，则每构建一次就把这两个文件
      整体翻成 CRLF；而 .gitattributes 声明的是「文本一律以 LF 入库与检出」，
      结果每次构建后 git 都报这两个文件已修改，git diff 却是空的（内容其实逐字节
      相同，只是行尾不同），既污染 git 状态、也让人误以为源码真的被改动过
      —— 本项目的 ntp_server.py 长期是 CRLF，根因就在这里。
      newline="" 表示不做任何行尾翻译，原样写入读到的内容，行尾策略交给 git 统一管理。
    """
    with open(NTP_SERVER_PY, "r", encoding="utf-8") as f:
        content = f.read()
    new_content = re.sub(r'^VERSION\s*=\s*"[^"]+"', f'VERSION = "{version}"', content, flags=re.M)
    if new_content == content:
        raise RuntimeError("未能在 ntp_server.py 中找到 VERSION 常量")
    with open(NTP_SERVER_PY, "w", encoding="utf-8", newline="") as f:
        f.write(new_content)
    with open(VERSION_FILE, "w", encoding="utf-8", newline="") as f:
        f.write(version)


# ======================================================================
# 构建解释器解析（按架构挑选，杜绝"跟命令行走"的架构漂移）
# ======================================================================

def probe_interpreter_bits(python_exe: str):
    """运行目标解释器探测其位数（32/64）；探测失败返回 None。

    不用 platform.architecture()：该方法在部分环境下要读 PE 头且受 PATH 影响，
    直接让解释器自报 struct.calcsize('P') 最可靠。
    """
    try:  # 开启异常捕获块：解释器路径错误/被杀毒拦截等情况不应让构建脚本崩溃
        r = subprocess.run(  # 调用目标解释器执行一行探测代码
            [python_exe, "-c", "import struct;print(struct.calcsize('P')*8)"],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0:  # 解释器执行失败（路径是坏的或不是 Python）
            return None  # 返回 None 表示探测失败
        return int((r.stdout or "").strip().splitlines()[-1])  # 取最后一行输出的位数
    except Exception:  # 捕获异常，防止探测失败中断整个构建流程
        return None


def resolve_build_python() -> str:
    """挑选并返回构建用解释器的绝对路径（必须是 32 位），找不到则终止构建。

    查找顺序：
      1) 环境变量 WIN_NTP_BUILD_PYTHON 显式指定的解释器（最高优先级，便于换机）；
      2) BUILD_PYTHON_CANDIDATES 中第一个"存在且确实是 32 位"的解释器。
    只要选中的解释器不是 32 位，立即终止构建 —— 宁可构建失败，
    也不要再产出一个架构与其余版本不一致的交付包。
    """
    env_py = os.environ.get(BUILD_PYTHON_ENV, "").strip()  # 读取环境变量指定的解释器
    if env_py:  # 条件判断：环境变量已指定时优先使用
        bits = probe_interpreter_bits(env_py)  # 探测其位数
        if bits == EXPECTED_ARCH_BITS:  # 架构符合要求才接受
            print(f"[build] 构建解释器（来自 {BUILD_PYTHON_ENV}）：{env_py} [{bits} 位]")
            return env_py
        raise SystemExit(  # 架构不符：直接终止，不做静默降级
            f"[build] 致命错误：{BUILD_PYTHON_ENV} 指向的解释器为 {bits} 位，"
            f"本项目要求 {EXPECTED_ARCH_BITS} 位：{env_py}")
    for cand in BUILD_PYTHON_CANDIDATES:  # 逐个候选探测
        if not os.path.exists(cand):  # 路径不存在则跳过
            continue
        bits = probe_interpreter_bits(cand)  # 探测该解释器位数
        if bits == EXPECTED_ARCH_BITS:  # 命中 32 位解释器
            print(f"[build] 构建解释器（自动探测）：{cand} [{bits} 位]")
            return cand
        print(f"[build] 跳过 {cand}：探测到 {bits} 位，本项目需要 {EXPECTED_ARCH_BITS} 位")
    raise SystemExit(  # 所有候选都不满足：给出可操作的提示
        "[build] 致命错误：未找到可用的 32 位 Python 解释器。\n"
        "  解决办法：安装 32 位 Python（并安装 PyInstaller、pywin32），\n"
        f"  或用环境变量显式指定，例如：set {BUILD_PYTHON_ENV}=D:\\Python32\\python.exe")


# ======================================================================
# 代码数字签名（signtool）
# ======================================================================
import json as _json  # 局部导入 json（读取签名配置）


def find_signtool():
    """定位 signtool.exe：优先 Windows Kits 最新版本目录，其次 PATH。"""
    kits_bin = r"C:\Program Files (x86)\Windows Kits\10\bin"  # Windows SDK 目录
    if os.path.isdir(kits_bin):
        # 版本目录按名称降序，取最新一个含 x64/signtool.exe 的
        for ver in sorted(os.listdir(kits_bin), reverse=True):
            candidate = os.path.join(kits_bin, ver, "x64", "signtool.exe")
            if os.path.exists(candidate):
                return candidate
    # 回退到 PATH 查找
    from shutil import which  # 局部导入
    return which("signtool")


def load_sign_config():
    """读取代码签名配置（sign_config.json）。

    配置格式（文件不存在时返回 None，构建照常进行、跳过签名）：
    {
        "pfx_path": "C:/certs/codesign.pfx",      # PFX 证书路径（二选一）
        "password": "证书密码",
        "thumbprint": "证书指纹（用证书存储区时替代 pfx）",
        "timestamp_url": "http://timestamp.digicert.com"
    }
    """
    if not os.path.exists(SIGN_CONFIG):
        return None
    try:
        with open(SIGN_CONFIG, "r", encoding="utf-8") as f:
            cfg = _json.load(f)  # 读取配置
        if not cfg.get("pfx_path") and not cfg.get("thumbprint"):
            print("[sign] sign_config.json 缺少 pfx_path 或 thumbprint，跳过签名")
            return None
        # 相对路径按 01_系统源码/ 解析，避免换工作区路径后签名配置失效
        if cfg.get("pfx_path") and not os.path.isabs(cfg["pfx_path"]):
            cfg["pfx_path"] = os.path.join(CODE_DIR, cfg["pfx_path"])
        return cfg
    except Exception as e:
        print(f"[sign] 读取签名配置失败（跳过签名）: {e}")
        return None


def sign_exe(exe_path: str, sign_cfg: dict, signtool: str) -> bool:
    """用 signtool 对 exe 做 SHA-256 数字签名（带 RFC3161 时间戳）并验证。

    时间戳的意义：证书过期后签名仍然有效（证明签名时证书在有效期内）。
    """
    ts_url = sign_cfg.get("timestamp_url", "http://timestamp.digicert.com")  # 时间戳服务
    base_cmd = [signtool, "sign", "/fd", "sha256"]
    if sign_cfg.get("thumbprint"):
        base_cmd += ["/sha1", sign_cfg["thumbprint"]]  # 从证书存储区按指纹选择
    else:
        base_cmd += ["/f", sign_cfg["pfx_path"], "/p", sign_cfg.get("password", "")]  # PFX 文件 + 密码
    cmd = base_cmd + ["/tr", ts_url, "/td", "sha256", exe_path]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        err = (r.stderr or r.stdout or "").strip()
        # 时间戳服务器不可达（离线/内网/代理）时 signtool 可能报"时间戳失败"或笼统的
        # "unexpected internal error"；统一回退为不带时间戳的签名，先把签名写上，
        # 否则整个 exe 完全无签名；并明确告警告知"签名不含时间戳"。
        print(f"[sign] 带时间戳签名失败，回退无时间戳签名 {os.path.basename(exe_path)}")
        r2 = subprocess.run(base_cmd + [exe_path], capture_output=True, text=True)
        if r2.returncode == 0:
            print(f"[sign] 警告：已签名但未写入时间戳（证书过期后签名将失效）{os.path.basename(exe_path)}")
            return True
        err2 = (r2.stderr or r2.stdout or "").strip()
        print(f"[sign] 签名失败 {os.path.basename(exe_path)}: {err[:200]} / 回退也失败: {err2[:200]}")
        return False
    # 验证签名已嵌入（自签证书会因不受信任而报验证错误，但签名本身应存在）
    v = subprocess.run([signtool, "verify", "/q", exe_path],
                       capture_output=True, text=True)
    vout = ((v.stdout or "") + "\n" + (v.stderr or "")).strip()
    if v.returncode == 0 or "Successfully verified" in vout:
        print(f"[sign] 已签名并验证通过 {os.path.basename(exe_path)}")
        return True
    # 开发用自签证书：签名已写入，只是根证书不在系统信任链中 —— 明确区分于"未签名/签名损坏"
    low = vout.lower()
    if "not trusted" in low or "0x800b0109" in low or "不受信任" in vout:
        print(f"[sign] 已签名（自签证书不受系统信任，符合开发证书预期） {os.path.basename(exe_path)}")
        return True
    print(f"[sign] 签名验证失败 {os.path.basename(exe_path)}: {vout[:200] or '无输出'}")
    return False


def parse_version_quad(version: str):
    """把 "1.2.12" 解析成版本资源要求的四段整数元组 (1, 2, 12, 0)。

    Windows 版本资源不接受三段写法，末段（编译号）固定补 0。
    解析失败即终止构建：宁可打包失败，也不要产出一个版本号为 0.0.0.0 的 exe ——
    那种 exe 的属性页会显示成 0.0.0.0，比"没有版本信息"更容易误导现场。
    """
    parts = []
    for seg in str(version).split("."):
        seg = seg.strip()
        if not seg.isdigit():
            raise SystemExit(f"[错误] 无法解析版本号 {version!r}（应为 1.2.12 这样的数字形式）")
        parts.append(int(seg))
    while len(parts) < 4:  # 不足四段补 0
        parts.append(0)
    return tuple(parts[:4])


def write_exe_version_file(version: str, exe_name: str) -> str:
    """为指定 exe 生成 PyInstaller 版本资源文本文件，返回其路径。

    为什么服务端 exe 也要写版本资源：本项目历史上反复出现"版本号四处打架"
    （version.txt / 源码 VERSION / release 目录名 / release_notes 标题各说各话），
    现场排查时最常被问的一句就是"这台机器上装的到底是哪个版本" —— 此前只能靠翻
    目录名猜。写入版本资源后，右键 exe → 属性 → 详细信息即可看到权威版本号。
    另外，配套客户端升级包也必须带版本资源才能被服务端识别（见 01_系统源码/客户端/
    build_client.py），两处写入逻辑刻意保持一致。
    """
    try:
        from PyInstaller.utils.win32.versioninfo import (  # 延迟导入：仅打包时需要
            VSVersionInfo, FixedFileInfo, StringFileInfo, StringTable, StringStruct,
            VarFileInfo, VarStruct,
        )
    except ImportError as e:
        raise SystemExit(f"[错误] 无法导入 PyInstaller 版本资源模块：{e}")

    quad = parse_version_quad(version)
    dot4 = "%d.%d.%d.%d" % quad
    info = VSVersionInfo(
        ffi=FixedFileInfo(filevers=quad, prodvers=quad,
                          mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
        kids=[
            StringFileInfo([StringTable("080404b0", [  # 简体中文 + UTF-16 代码页
                StringStruct("CompanyName", ""),        # 刻意留空：本项目不对外署名厂商
                StringStruct("FileDescription", "局域网 NTP 授时服务器 - " + exe_name),
                StringStruct("FileVersion", dot4),
                StringStruct("InternalName", exe_name.rsplit(".", 1)[0]),
                StringStruct("LegalCopyright", ""),
                StringStruct("OriginalFilename", exe_name),
                StringStruct("ProductName", "局域网 NTP 授时服务器"),
                StringStruct("ProductVersion", dot4),
            ])]),
            VarFileInfo([VarStruct("Translation", [0x0804, 1200])]),
        ],
    )
    path = os.path.join(BUILD_DIR, "version", f"{exe_name}.txt")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        # 必须用 str(info) 而不是 repr(info)：PyInstaller 6.x 起 repr() 输出带模块名前缀的
        # "versioninfo.VSVersionInfo(...)"，而 PyInstaller 内部是裸 eval() 读该文件的，
        # 前缀名在它的作用域里不存在，会抛 NameError → "Failed to deserialize VSVersionInfo"。
        # 官方 pyi-grab_version 写文件用的正是 str(info)，此处与官方一致（6.22.2 实测验证）。
        f.write(str(info))
    return path


def read_exe_version_quad(exe_path: str):
    """读回 exe 版本（薄封装，真正实现在 win_version.py）。

    构建期校验与服务端运行时共用同一份读取代码，才能证明"这里校验通过"
    等价于"服务端将来也读得到"。保留本函数名是因为发版门禁直接引用它。
    """
    return win_version.read_pe_version_quad(exe_path)


def read_client_version():
    """从 01_系统源码/客户端/ntp_client.py 读取 CLIENT_VERSION 常量；读不到返回 None。

    刻意用正则读文本而不 import 该模块：ntp_client.py 顶层 import tkinter，
    而构建机上的解释器（尤其精简安装的）未必带 tkinter —— 一旦 import 失败，
    整条发版校验会因无关原因崩溃，那时人容易选择"先跳过校验把版本发出去"，
    反而放走了真正的风险。读源码文本与 read_default_bool 的既有做法一致。
    """
    try:  # 文件缺失/编码异常都不应中断构建，统一返回 None 由调用方报明确问题
        with open(CLIENT_SRC_PY, "r", encoding="utf-8") as f:  # UTF-8 源码
            for line in f:  # 逐行匹配常量定义
                m = re.match(r'^CLIENT_VERSION\s*=\s*"([^"]+)"', line)
                if m:  # 命中 CLIENT_VERSION
                    return m.group(1)  # 返回版本字符串（如 "1.2.13"）
    except Exception:
        return None
    return None


def read_exe_version_quad_from_bytes(data: bytes):
    """从内存中的 PE 字节读取版本资源，返回四段元组；读不到返回 None。

    为什么必须先落一次盘：Win32 的 GetFileVersionInfoSizeW 只接受**文件路径**，
    没有"从内存块读版本资源"的公开 API。自行解析 PE 资源节也能做到，但要处理
    资源目录树、语言/代码页枚举与对齐规则，出错概率远高于写一个临时文件；
    而版本资源一旦读错，就会把"能用的包"判成坏包，或把"坏包"放出去。
    读法完全复用 read_exe_version_quad，保证与"服务端/客户端将来读到的"一致。
    """
    tmp = None  # 临时文件路径，finally 中清理
    try:  # 开启异常捕获块：磁盘满/杀软拦截都不应让构建脚本崩溃
        fd, tmp = tempfile.mkstemp(suffix=".exe", prefix="pkgver_")  # 建唯一临时文件
        os.close(fd)  # 关掉句柄，后面按路径写
        with open(tmp, "wb") as f:  # 二进制写入完整 PE 内容
            f.write(data)
        return read_exe_version_quad(tmp)  # 复用同一套读取实现
    except Exception:
        return None
    finally:  # 无论成败都清理临时文件，避免每次构建都在系统盘堆几十 MB 垃圾
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass


def build_module_available(build_python: str, module: str) -> bool:
    """检测**构建解释器**里某模块能否导入 —— 不能用 sys.executable 代替。

    为什么必须开子进程去问 build_python：打包用的是固定挑选的 32 位解释器，
    它与运行本构建脚本的解释器通常不是同一个。用后者 import 成功毫无意义，
    只有前者能真实反映"打包时收集得到这个模块"。
    """
    try:
        r = subprocess.run([build_python, "-c", "import %s" % module],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=120)
        return r.returncode == 0
    except Exception:  # 探测失败按"不可用"处理，不让探测问题阻断构建
        return False


def ensure_embedded_license_key():
    """由外部 license_signing_key.pem 生成打包期私钥模块，返回模块搜索目录。

    为什么这样设计：源码仓库里不能存私钥明文（防泄露），但发布用
    license_tool.exe 又必须能独立签发（不要求签发人随身带 pem）。因此构建时
    把外部 pem 写成 build/license_key/_license_key_embedded.py 仅供 PyInstaller
    打进 exe；该生成物位于 build/（已忽略），不进入源码与交付 zip。
    """
    if not os.path.isfile(LICENSE_KEY_FILE):
        raise SystemExit(
            f"[build] 致命错误：缺少授权签发私钥文件 {LICENSE_KEY_FILE}\n"
            "  该文件不入库，请从离线备份恢复到 04_授权工具/license_signing_key.pem 后重试。")
    with open(LICENSE_KEY_FILE, "r", encoding="utf-8") as f:
        pem = f.read().strip()
    if "BEGIN PRIVATE KEY" not in pem:
        raise SystemExit(f"[build] 致命错误：{LICENSE_KEY_FILE} 不是有效的 PEM 私钥文件")
    key_dir = os.path.join(BUILD_DIR, "license_key")
    os.makedirs(key_dir, exist_ok=True)
    with open(os.path.join(key_dir, "_license_key_embedded.py"), "w", encoding="utf-8") as f:
        f.write("# -*- coding: utf-8 -*-\n# 由 build_release.py 打包期自动生成（勿提交）\n")
        f.write("PRIVATE_KEY_PEM = %r\n" % pem)
    return key_dir


def run_pyinstaller(script: str, name: str, out_dir: str, build_python: str, version_file: str = None):
    """调用 PyInstaller 单文件打包指定 Python 脚本。

    spec 文件固定输出到 build/specs/，work 目录固定输出到 build/work/，
    避免在根目录与 release/ 内散落临时文件。

    build_python 必须显式传入（由 resolve_build_python() 提供），
    绝不可改用 sys.executable —— 那会让产物架构跟着"当时打开的命令行"漂移。

    version_file 非空时通过 --version-file 写入 exe 版本资源（属性页可见版本号）。
    """
    work_dir = os.path.join(BUILD_DIR, "work", name)
    dist_dir = os.path.join(out_dir, "_dist")
    os.makedirs(SPECPATH, exist_ok=True)
    os.makedirs(work_dir, exist_ok=True)
    cmd = [
        build_python,  # 固定的 32 位解释器（禁止替换为 sys.executable）
        "-m", "PyInstaller",
        "--onefile",
        "--name", name,
        "--distpath", dist_dir,
        "--workpath", work_dir,
        "--specpath", SPECPATH,
    ]
    if version_file:  # 写入版本资源（属性页"详细信息"里可见）
        cmd.extend(["--version-file", version_file])
    # license_tool 改为本地 Web GUI，运行时依赖 license_crypto.py。
    # license_crypto.py 位于 01_系统源码/ 目录，需把该目录加入 PyInstaller 模块搜索路径。
    if name == "license_tool":
        key_dir = ensure_embedded_license_key()
        cmd.extend(["--paths", CODE_DIR])
        if key_dir:
            # 发布用 exe 内置私钥（源码仓库不含私钥），运行时可脱离外部 pem 单独使用
            cmd.extend(["--paths", key_dir, "--hidden-import", "_license_key_embedded"])
    # ntp_service 是 pywin32 服务封装：需要收集 servicemanager 等隐藏导入，
    # 并把 01_系统源码/ 加入搜索路径（运行时 import ntp_server）。
    if name == "ntp_service":
        cmd.extend([
            "--paths", CODE_DIR,
            "--hidden-import", "servicemanager",
            "--hidden-import", "win32timezone",
        ])
    # ntp_server：面板 TLS 证书自动生成依赖可选库 cryptography。
    # 它是**函数体内局部导入**（webauth._ensure_tls_cert 内
    # `from cryptography import x509`），PyInstaller 静态分析扫不到局部导入 ——
    # 不显式登记的话产物不含该库，现场点"生成证书"必失败。
    # 必须先探测：构建环境真的没装时，硬加 --hidden-import 会让 PyInstaller 报
    # "Hidden import not found" 而**构建失败**，所以缺库时只告警、不加参数
    # （运行时已会明确告警并回落 HTTP，不再是静默降级）。
    if name == "ntp_server":
        if build_module_available(build_python, "cryptography"):
            cmd.extend(["--hidden-import", "cryptography"])
            print("[build] 已登记 cryptography（面板 TLS 证书自动生成可用）")
        else:
            print("[build] 警告：构建环境无 cryptography —— 面板将无法自动生成 TLS 证书。"
                  "运行时会明确告警并回落 HTTP（不会静默降级）。"
                  "如需该能力，请在 32 位构建解释器中安装 cryptography 后重新打包。")
    cmd.append(script)
    print(f"[build] 正在打包 {name} ...")
    subprocess.run(cmd, check=True)
    return os.path.join(dist_dir, f"{name}.exe")


def copy_client_file(src: str, dst: str):
    """把客户端源文件复制到发布目录，并对 .bat 批处理文件统一归一化为 GBK 编码。

    原因：Windows 中文控制台默认代码页为 936(GBK)，cmd 对 bat 文件中的
    `echo 中文` 按当前控制台代码页解码字节。若 bat 源文件被编辑器另存为
    UTF-8，则其中文会显示为乱码（曾真实发生：stop.bat 为 UTF-8，运行后
    “15 秒后自动关闭…” 显示为一串乱码，而已有的其余 bat 均为 GBK 正常）。
    用途：无论源文件是什么编码，交付包中的 bat 一律以 GBK 落地，彻底消除乱码。
    注意：仅处理 .bat；config.ini 由 Python 显式以 utf-8 读取，保持 UTF-8 不动。
    """
    if src.lower().endswith(".bat"):
        with open(src, "rb") as f:  # 以二进制读取，避免受本机默认编码影响
            raw = f.read()
        try:
            text = raw.decode("utf-8-sig")  # 兼容 UTF-8（含/不含 BOM）
        except UnicodeDecodeError:
            text = raw.decode("gbk")        # 源文件已是 GBK
        with open(dst, "wb") as f:          # 以二进制写出，确保落地为纯 GBK 字节
            f.write(text.encode("gbk"))
        print(f"[build] bat 已归一化为 GBK: {os.path.basename(dst)}")
    else:
        shutil.copy2(src, dst)  # 其余文件按原样复制，保留时间戳等元数据


# ======================================================================
# 发版前机械校验：架构一致 / 配置开关一致 / 二进制新于源码
# ======================================================================
# 这三项都是"看代码看不出、跑测试也测不出、只有交付到现场才暴露"的缺陷类型，
# 因此固化成构建流程的强制关卡：任一项不通过，本次构建即判定失败（退出码 1），
# 避免带着隐患的包被发出去。

def read_pe_machine(exe_path: str):
    """读取 PE 文件头 IMAGE_FILE_HEADER.Machine 字段；读取失败返回 None。

    PE 结构：DOS 头偏移 0x3C 处是 4 字节 e_lfanew（PE 头文件偏移），
    PE 签名 "PE\\0\\0" 之后紧跟 2 字节 Machine 标识目标架构。
    """
    try:  # 开启异常捕获块，畸形文件不应中断构建
        with open(exe_path, "rb") as f:  # 二进制只读打开
            head = f.read(1024)  # PE 头远小于 1KB，读这么多足够
        pe_off = struct.unpack_from("<I", head, 0x3C)[0]  # e_lfanew：PE 头偏移
        if head[pe_off:pe_off + 4] != b"PE\x00\x00":  # 校验 PE 签名
            return None  # 不是合法 PE 文件
        return struct.unpack_from("<H", head, pe_off + 4)[0]  # Machine 字段
    except Exception:  # 捕获异常，防止文件损坏导致构建脚本崩溃
        return None


def read_default_bool(key: str):
    """从 ntp_server.py 的 DEFAULTS 字典文本中读出布尔型默认值；找不到返回 None。

    刻意用正则从源码文本读取，而不是 import ntp_server：
    避免构建脚本引入运行时代码的导入副作用（且服务模块导入可能触发文件/网络操作）。
    """
    with open(NTP_SERVER_PY, "r", encoding="utf-8") as f:  # 读取源码文本
        src = f.read()
    m = re.search(r'"%s"\s*:\s*(True|False)' % re.escape(key), src)  # 匹配 "键": True/False
    return (m.group(1) == "True") if m else None


def read_ini_value(ini_path: str, key: str):
    """在 config.ini 的任意 section 中查找键值；找不到返回 None。

    遍历全部 section：该文件的同步类键历史上在 [server] 与 [sync] 之间搬过家，
    写死 section 名会导致校验漏判。
    """
    import ini_util  # 走单一真源：统一处理 BOM 与插值，避免第二份 cp.read 漂移
    cp = ini_util.read_ini(ini_path)
    for sec in cp.sections():  # 遍历所有分段
        if cp.has_option(sec, key):  # 命中该键
            return cp.get(sec, key).strip()  # 返回原始字符串值
    return None


def verify_config_switches(ini_path: str):
    """比对交付 config.ini 的关键开关与源码 DEFAULTS，返回不一致项列表。

    历史事故：v1.2.9 交付包把四项开关从 true 静默改成 false（DEFAULTS 均为 True，
    v1.2.6 交付为 true），现场表现为"时钟不再平滑校正（偏移单调漂移不回落）、
    /metrics 指标端点整条不可用"，而 release_notes 只声明了 Modbus 一项 ——
    交付包与代码默认值脱节，且无人察觉。此校验用于彻底堵住该漏。
    M3 后端口/开关唯一真相源收敛到 defaults.PORT_DEFAULTS，此处一并比对端口数字，
    防止"以为自定义端口生效、其实按旧默认建防火墙"的不一致。
    """
    from defaults import PORT_DEFAULTS  # 端口/开关出厂默认唯一真相源（不 import ntp_server，避免构建期副作用）
    problems = []  # 收集所有不一致项
    for key in CRITICAL_SWITCHES:  # 逐个关键开关比对
        default = read_default_bool(key)  # 源码默认值
        actual = read_ini_value(ini_path, key)  # 交付配置值
        if default is None or actual is None:  # 任一侧没取到 → 无法自动判定，提示人工确认
            problems.append(f"{key}: 源码默认={default} 交付配置={actual}（取值失败，请人工确认）")
            continue
        want = "true" if default else "false"  # 归一化为小写字符串比较
        if actual.lower() != want:  # 值不一致即记为问题
            problems.append(f"{key}: 源码默认={want}，但交付配置={actual}")
    # M3：端口号同样必须与唯一真相源一致（开关比对只覆盖布尔，漏掉端口）
    for key in ("ntp_port", "http_port", "modbus_port", "modbus_unit_id", "modbus_base_addr"):
        default = PORT_DEFAULTS.get(key)
        actual = read_ini_value(ini_path, key)
        if actual is None:
            continue  # 交付配置未显式设置 → 走源码默认，不报警
        if str(actual).strip() != str(default):
            problems.append(f"{key}: 唯一真相源默认={default}，但交付配置={actual}")
    return problems


def verify_client_pkg(deliver_dir: str, client_version: str = None):
    """校验交付包内配套客户端安装包：存在性 + 包内 exe 架构 + 版本资源。

    为什么要在"包内"校验而不是校验工作区那份 exe：交付给现场的是 zip，
    客户解压得到的才是真正运行的二进制。只有直接读 zip 内成员的 PE 头，
    才能证明"发出去的这份"架构正确 —— 校验工作区文件存在"打包时拿错包"的漏洞。

    版本资源自 v1.2.13 起一并纳入校验：它既是服务端判断"客户端是否需要升级"的依据，
    也是现场确认"这台机器装的到底是哪个版本"的权威答案（右键 exe → 属性 → 详细信息）。
    client_version 为空时退化为只校验架构（保持向后兼容）。
    """
    problems = []
    pkg = os.path.join(deliver_dir, "客户端文件", "客户端工具", CLIENT_PKG_NAME)  # 交付包内安装包路径
    if not os.path.exists(pkg):  # 安装包缺失：客户端下载功能会失效
        problems.append(f"交付包内缺少客户端安装包：客户端文件/客户端工具/{CLIENT_PKG_NAME}")
        return problems  # 无包可查，直接返回
    try:  # 读 zip 内 exe 的 PE 头
        with zipfile.ZipFile(pkg) as zf:  # 打开 zip
            member = next((n for n in zf.namelist() if n.endswith(CLIENT_APP_NAME)), None)  # 定位 exe 成员
            if not member:  # 包内没有客户端主程序
                problems.append(f"客户端安装包内未找到 {CLIENT_APP_NAME}")
                return problems  # 无法继续校验
            blob = zf.read(member)  # 全量读出：读版本资源需要完整 PE 内容（非仅头部）
        head = blob[:1024]  # PE 头远小于 1KB
        pe_off = struct.unpack_from("<I", head, 0x3C)[0]  # e_lfanew：PE 头偏移
        machine = struct.unpack_from("<H", head, pe_off + 4)[0]  # Machine 字段
        name = ARCH_NAMES.get(machine, f"未知({machine!r})")  # 转可读名称
        if machine != EXPECTED_PE_MACHINE:  # 与期望的 32 位不符
            problems.append(
                f"客户端架构不符：{CLIENT_APP_NAME} = {name}，应为 {ARCH_NAMES[EXPECTED_PE_MACHINE]}")
        else:  # 架构正确
            print(f"[verify] 架构 OK：{CLIENT_APP_NAME}（包内）= {name}")
        if client_version:  # 版本资源校验（v1.2.13 新增）
            problems.extend(_verify_client_blob_version(blob, client_version, f"{CLIENT_APP_NAME}（安装包内）"))
    except Exception as e:  # zip 损坏等情况不应让构建脚本崩溃，转为校验问题上报
        problems.append(f"客户端安装包读取失败：{e}")
    return problems


def _verify_client_blob_version(blob: bytes, client_version: str, label: str):
    """比对内存中 PE 字节的版本资源与客户端源码 CLIENT_VERSION，返回问题列表。

    抽成独立函数是为了让"安装包内 exe"与"升级包 exe"共用同一套判定文案，
    避免两处校验对同一个问题给出不同描述，现场看不懂到底是哪个包出的错。
    """
    problems = []
    want = parse_version_quad(client_version)  # 期望值（来自源码 CLIENT_VERSION）
    got = read_exe_version_quad_from_bytes(blob)  # 实际值（从 PE 字节读）
    if got is None:  # 完全没有版本资源
        problems.append(f"{label} 缺少版本资源：服务端无法识别其版本，"
                        f"OTA 升级与「属性→详细信息」查版本都会失效")
    elif got != want:  # 版本号与源码不一致 → 极可能是改了源码没重跑 build_client.py
        problems.append(f"{label} 版本资源不符：实际 {'%d.%d.%d.%d' % got}，"
                        f"应为 {client_version}（请重跑 01_系统源码/客户端/build_client.py）")
    else:  # 完全一致
        print(f"[verify] 版本资源 OK：{label} = {'%d.%d.%d.%d' % got}")
    return problems


def verify_client_freshness(deliver_dir: str):
    """校验客户端交付二进制不早于客户端源码，返回问题列表。

    为什么必须有这条（v1.2.12 真实事故）：客户端 exe 与 NTPClient.zip 由
    `01_系统源码/客户端/build_client.py` 单独打包，**不在 build_release.py 的产物里**。
    于是存在一个完全静默的盲区 —— 修好 ntp_client.py 后忘记重跑 build_client.py，
    交付包里仍是旧客户端，而原先的"二进制新于源码"只比对 ntp_server.py，
    构建一路绿灯。v1.2.12 的托盘退出修复（TrackPopupMenu 缺 TPM_RETURNCMD）
    就是这么被漏在交付包外的：缺陷改了、测试绿了、包还是坏的。

    比对升级包 exe 与客户端源码的修改时间即可稳定识别该情形：
    build_client.py 复制升级包时用 shutil.copy2（保留 mtime），
    故升级包 exe 的 mtime 恒等于"打包那一刻"，必然新于当次源码。
    """
    problems = []
    if not os.path.exists(CLIENT_SRC_PY):  # 源码缺失：无从比对
        return problems  # 不报错（可能是裁剪过的开发环境），交由其它关卡保证
    pkg = os.path.join(deliver_dir, "客户端文件", "升级包", CLIENT_APP_NAME)  # 交付包内升级包
    if not os.path.exists(pkg):  # 升级包缺失已由 verify_upgrade_pkg 报出，此处不重复
        return problems
    src_mtime = os.path.getmtime(CLIENT_SRC_PY)  # 客户端源码修改时间
    pkg_mtime = os.path.getmtime(pkg)  # 升级包（即交付的客户端二进制）修改时间
    if pkg_mtime < src_mtime:  # 二进制早于源码 → 极可能不含最新代码
        problems.append(
            f"客户端升级包早于客户端源码 ntp_client.py，交付的客户端可能不含最新代码"
            f"（源码 {datetime.fromtimestamp(src_mtime):%Y-%m-%d %H:%M:%S} > "
            f"升级包 {datetime.fromtimestamp(pkg_mtime):%Y-%m-%d %H:%M:%S}）"
            f"—— 请重跑 01_系统源码/客户端/build_client.py 后重新构建")
    else:  # 时间顺序正确
        print(f"[verify] 新旧 OK：客户端升级包晚于 ntp_client.py")
    return problems


def verify_upgrade_pkg(deliver_dir: str, client_version: str = None):
    """校验交付包内的客户端 OTA 升级包：存在性 + 32 位架构 + 版本资源可读且数值正确。

    为什么这条校验特别重要：服务端判定"有没有可下发的升级包"的唯一依据，是能否从
    升级包 exe 的 **Windows 版本资源** 里读出四段版本号（见 ntp_server.py 的
    _client_pkg_info → _win_file_version）。若升级包没有版本资源，则面板永远显示
    "升级包：未部署"、升级接口恒返回 404，而**三处都不报错**，现场只会看到"点了升级没反应"。
    历史上配套客户端 exe 恰恰就没有版本资源（v1.2.11 的 NTPClient.exe 实测读不到），
    故把这条固化成发版前的强制关卡：读不到版本资源即判定构建失败。

    v1.2.13 起进一步比对**数值**：仅有版本资源还不够，它必须等于客户端源码的
    CLIENT_VERSION。因为中心是按版本号决定是否下发升级的 —— 若升级包写着 1.2.12
    而源码已是 1.2.13，现场的表现是"客户端永远收不到更新"，且同样没有任何报错。
    """
    problems = []
    pkg = os.path.join(deliver_dir, "客户端文件", "升级包", CLIENT_APP_NAME)  # 交付包内升级包路径
    if not os.path.exists(pkg):  # 缺失：OTA 无包可发
        problems.append(f"交付包内缺少客户端升级包：客户端文件/升级包/{CLIENT_APP_NAME}"
                        "（请先运行 01_系统源码/客户端/build_client.py 生成）")
        return problems
    machine = read_pe_machine(pkg)  # 架构校验
    name = ARCH_NAMES.get(machine, f"未知({machine!r})")
    if machine != EXPECTED_PE_MACHINE:
        problems.append(f"升级包架构不符：{CLIENT_APP_NAME} = {name}，应为 {ARCH_NAMES[EXPECTED_PE_MACHINE]}")
    else:
        print(f"[verify] 架构 OK：升级包 {CLIENT_APP_NAME} = {name}")
    ver = read_exe_version_quad(pkg)  # 版本资源校验（服务端识别的唯一依据）
    if ver is None:
        problems.append(f"升级包缺少版本资源：客户端文件/升级包/{CLIENT_APP_NAME} —— "
                        "服务端将无法识别该升级包（面板会一直显示「升级包：未部署」）")
    elif client_version and ver != parse_version_quad(client_version):  # 数值必须与源码一致
        problems.append(f"升级包版本资源不符：实际 {'%d.%d.%d.%d' % ver}，应为 {client_version}"
                        "（中心按版本号决定是否下发升级，不符会导致客户端永远收不到更新）")
    else:
        print(f"[verify] 版本资源 OK：升级包 {CLIENT_APP_NAME} = {'%d.%d.%d.%d' % ver}")
    return problems


def verify_exe_versions(exes: dict, version: str):
    """校验各 exe 内嵌的版本资源与本次版本号一致，返回问题列表。

    本项目历史上反复出现"版本号四处打架"（version.txt / 源码 VERSION / release 目录名 /
    release_notes 标题各说各话），现场排查时最常问的又是"这台机器装的到底是哪个版本"。
    写入版本资源后这个问题有了权威答案；但"写进去"不等于"写对了"，故在发版前逐个体检：
    读不到版本资源、或读出来与本次版本号不符，都判定构建失败。
    """
    problems = []
    want = parse_version_quad(version)  # 期望的四段版本号
    for label, path in exes.items():  # 逐个 exe 读回比对
        got = read_exe_version_quad(path)
        if got is None:  # 完全没有版本资源
            problems.append(f"{label} 缺少版本资源（属性页将看不到版本号）")
            continue
        if got != want:  # 版本号不符
            problems.append(f"{label} 版本资源不符：exe={'.'.join(map(str, got))}，应为 {version}")
        else:
            print(f"[verify] 版本资源 OK：{label} = {'.'.join(map(str, got))}")
    return problems


# ======================================================================
# 前端同步校验：_frontend_gen.py 必须与 frontend/*.html 逐字节一致
# ======================================================================
def verify_frontend_sync():
    """校验生成的前端模块与 HTML 源文件同步，返回问题列表（空=一致）。

    为什么必须卡在构建关：_frontend_gen.py 是**生成物**，而打包进 exe 的正是它。
    若只改了 01_系统源码/frontend/*.html 而忘了重新生成，交付包里的面板就是旧版本 ——
    但整个构建流程（exe 架构、版本资源、配置开关、二进制新旧）会**一路全绿**，
    因为 ntp_server.py 确实一个字节都没动。本项目历史上"改了前端没生效/面板白屏"
    正属于这一类盲区（旧形态下前端内嵌在 ntp_server.py 的字符串里，改了源码就
    必然会重新打包，抽离成独立 .html 后反而多出这一道"两处不同步"的风险）。
    测试侧由 tests/test_frontend_sync.py 守着，构建侧由本函数守着 —— 缺任何一侧，
    都只能靠人记得"改完前端要跑一次生成脚本"。

    实现上直接复用 tools/embed_frontend.py 的 build() 做逐字节比对，而不是在这里
    另写一套拼接逻辑：两份逻辑一旦漂移，校验就会在"生成结果真的变了"时误判通过。
    """
    problems = []
    gen_path = os.path.join(CODE_DIR, "_frontend_gen.py")  # 生成物
    tool_path = os.path.join(CODE_DIR, "tools", "embed_frontend.py")  # 唯一的生成逻辑
    frontend_dir = os.path.join(CODE_DIR, "frontend")  # HTML 源目录
    if not os.path.isdir(frontend_dir):  # 源目录缺失 → 无法校验，按失败处理
        problems.append("缺少 01_系统源码/frontend/ 目录（面板 HTML 源文件），前端同步性无法校验")
        return problems
    if not os.path.exists(gen_path):  # 生成物缺失 → 打包必然用到旧代码
        problems.append("缺少 01_系统源码/_frontend_gen.py，请先运行：python 01_系统源码/tools/embed_frontend.py")
        return problems
    try:
        import importlib.util  # 仅此处按文件路径加载工具模块（tools/ 不是包）
        spec = importlib.util.spec_from_file_location("_embed_frontend_for_verify", tool_path)
        mod = importlib.util.module_from_spec(spec)  # 构造模块对象
        spec.loader.exec_module(mod)  # 执行模块（含 __main__ 保护，不会触发生成）
        expected = mod.build()  # 由 HTML 源文件拼装出的权威内容
    except Exception as e:  # 工具本身出错也必须判失败，不能静默跳过这道校验
        problems.append(f"前端同步校验执行失败（{tool_path}）：{e}")
        return problems
    with open(gen_path, encoding="utf-8", newline="") as f:  # newline="" 保证逐字节比对
        actual = f.read()  # 现有生成物内容
    if expected != actual:  # 不一致 → 交付包会带旧面板
        problems.append("_frontend_gen.py 与 frontend/*.html 不同步"
                        "（修复：python 01_系统源码/tools/embed_frontend.py）")
    else:  # 一致
        print(f"[verify] 前端同步 OK：_frontend_gen.py 与 frontend/*.html 一致（{len(actual)} 字节）")
    return problems


# ======================================================================
# 静态未定义名检查：交付前把"永远走不到的那一行"也扫一遍
# ======================================================================
def verify_static_undefined():
    """对整个 01_系统源码/ 目录做静态未定义名扫描，返回问题列表（空=通过）。

    为什么必须卡在发版关卡：v1.2.13 交付包缺 `import zipfile`，而三个面板功能
    （导出配置 / 导入配置 / 下载诊断包）共 8 处引用它 —— 现场点按钮就是 500。
    这道缺陷躲过了全部既有防线：py_compile 不报（语法合法）、import 不报
    （导入期不执行到那一行）、单测不报（三个功能当时一条单测都没有）。
    发版关卡原先只校验"架构/版本/开关/新旧"，**没有一项能发现"代码里有根本
    不存在的东西"**。此处补上：纯静态扫描，与测试覆盖率无关。

    实现上复用 01_系统源码/tools/check_undefined.py，避免两套逻辑漂移。
    """
    problems = []
    tool_path = os.path.join(CODE_DIR, "tools", "check_undefined.py")
    if not os.path.exists(tool_path):
        problems.append("缺少 01_系统源码/tools/check_undefined.py，静态未定义名检查无法执行")
        return problems
    try:
        import importlib.util  # 仅此处按文件路径加载工具模块
        spec = importlib.util.spec_from_file_location("_check_undefined_for_verify", tool_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        files = mod.collect_targets(["--all"])  # 01_系统源码/ 下全部 .py
        found = []
        for p in files:
            found.extend(mod.check_file(p))
        if len(files) < 20:  # 扫到的文件太少说明路径逻辑坏了，不能当成"通过"
            problems.append(f"静态未定义名检查只扫到 {len(files)} 个文件，扫描范围异常")
        elif found:
            problems.extend(found)
        else:
            print(f"[verify] 静态未定义名 OK：{len(files)} 个文件，未发现未定义名")
    except Exception as e:  # 工具本身出错也判失败，不能静默跳过
        problems.append(f"静态未定义名检查执行失败（{tool_path}）：{e}")
    return problems


def verify_exe_freshness(exes: dict):
    """校验每个交付 exe 都不早于它自己的全部源码，返回问题列表。

    与 verify_client_freshness() 同源（都是防"改了源码忘了重新构建"），差别在于：
    本函数按 EXE_SOURCE_FILES 的清单**逐个 exe** 比对，并取清单中**最新**的一份源码时间。

    【为什么不能只看 ntp_server.py】P3 把服务端业务代码拆成了多模块，若仍只比对
    ntp_server.py 的时间戳，那么"只改了 ntp_udp.py / modbus.py 却没重新构建"就是
    一个静默盲区：交付出去的 exe 里跑的是旧模块，而这一关照样全绿。

    【为什么未登记要判失败】漏登记的 exe 会被静默跳过 → 那道 exe 完全失去保护。
    与其"悄悄放过"，不如直接判定构建失败逼人补登记（fail-closed）。
    """
    problems = []
    for label, path in exes.items():  # 逐个 exe 比对
        key = os.path.splitext(os.path.basename(label))[0]  # "ntp_server.exe" -> "ntp_server"
        srcs = EXE_SOURCE_FILES.get(key)  # 该 exe 的源码清单
        if not srcs:  # 未登记
            problems.append(f"{label} 未在 EXE_SOURCE_FILES 中登记源码清单，"
                            f"「二进制不早于源码」校验无法执行，请补登记后再构建")
            continue
        existing = [s for s in srcs if os.path.exists(s)]  # 清单中确实存在的源码
        if not existing:  # 一个都不存在 → 路径配置有误，不能当成"没问题"
            problems.append(f"{label} 的源码清单里没有任何文件存在，请检查 EXE_SOURCE_FILES")
            continue
        newest_src = max(existing, key=os.path.getmtime)  # 清单里最新的那份源码
        mtime = os.path.getmtime(newest_src)
        if os.path.getmtime(path) < mtime:  # exe 比源码旧 → 极可能不含最新代码
            problems.append(
                f"{label} 早于源码 {os.path.basename(newest_src)}，交付二进制可能不含最新代码"
                f"（{os.path.basename(newest_src)} "
                f"{datetime.fromtimestamp(mtime):%Y-%m-%d %H:%M:%S}）")
    return problems


def verify_license_roundtrip():
    """授权链路自检：工具能签发 → 服务端能验签 → 两端机器码同值。

    为什么必须卡在发版关卡：授权工具缺签发私钥时，界面只会显示"网络错误"，
    而服务端试用期一到期就停止授时 —— 现场等于拿到一台**永远激活不了**的设备。
    这条校验把"签不了/验不过/机器码不一致"三类致命闭环挡在发版之前。
    """
    problems = []
    # 让工具与服务端共用同一份 license_crypto（工具自身也会把 01_系统源码/ 加进 sys.path）
    if CODE_DIR not in sys.path:
        sys.path.insert(0, CODE_DIR)

    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("_license_tool_probe", LICENSE_TOOL_PY)
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)  # 只加载模块，不会启动 Web GUI（入口在 __main__ 守卫里）
    except Exception as e:
        return [f"授权工具无法加载：{e}"]

    probe_mc = "0123-4567-89AB-CDEF"
    try:
        code = tool.generate_auth_code(probe_mc, "2099-12-31")
    except Exception as e:
        return [f"授权工具无法签发授权码（签发私钥缺失或无效）：{e}"]

    try:
        import license_crypto as _lc
    except Exception as e:
        return [f"服务端授权模块 license_crypto 无法加载：{e}"]

    ok, msg, _ = _lc.verify_auth_code(probe_mc, code)
    if not ok:
        problems.append(f"授权工具签发的授权码服务端验不过：{msg}")
    else:
        if _lc.verify_auth_code("1111-2222-3333-4444", code)[0]:
            problems.append("授权码未绑定机器码（换机器码也能验过），授权校验失效")

    try:
        tool_mc = tool.get_machine_code()
        srv_mc = _lc.get_machine_code()
        if tool_mc != srv_mc:
            problems.append(f"授权工具与服务端机器码不一致（工具={tool_mc}，服务端={srv_mc}），"
                            f"现场在服务器上读码签发会永远激活失败")
    except Exception as e:
        problems.append(f"机器码自检异常：{e}")

    if not problems:
        print("[verify] 授权链路 OK：工具可签发 / 服务端可验签 / 授权码绑定机器码 / 两端机器码一致")
    return problems


def verify_delivery(deliver_dir: str, exes: dict, version: str = None):
    """交付前的机械校验，返回问题列表（空列表=全部通过）。

    exes 形如 {"ntp_server.exe": 路径, ...}，含发布包内的正式产物。
    version 非空时额外校验各 exe 的版本资源。

    校验项（v1.2.13 起共 9 类）：
      ① 各 exe 架构为 32 位；② 各 exe 版本资源与本次版本号一致；
      ③ 交付 config.ini 关键开关与源码 DEFAULTS 一致；
      ④ 客户端安装包（zip）存在、架构正确、版本资源等于 CLIENT_VERSION；
      ⑤ 客户端 OTA 升级包存在、架构正确、版本资源等于 CLIENT_VERSION；
      ⑥ 客户端二进制不早于客户端源码（防"改了客户端忘了重打包"）；
      ⑦ 各 exe（按 EXE_SOURCE_FILES 的源码清单）不早于其全部源码 ——
         P3 拆分后服务端业务代码不再集中于 ntp_server.py，只比对单文件会给新模块开盲区；
      ⑧ 前端 _frontend_gen.py 与 frontend/*.html 同步（防"改了面板没重新生成"）；
      ⑨ 全库静态未定义名扫描（防"引用了根本不存在的名字"这类走到才炸的缺陷）；
      ⑩ 授权链路自检：授权工具可签发、服务端可验签、授权码绑定机器码、两端机器码同值。
    """
    problems = []  # 收集所有问题
    for label, path in exes.items():  # 1) 逐个校验 exe 架构
        machine = read_pe_machine(path)  # 读 PE 头
        name = ARCH_NAMES.get(machine, f"未知({machine!r})")  # 转可读名称
        if machine != EXPECTED_PE_MACHINE:  # 与期望的 32 位不符
            problems.append(f"架构不符：{label} = {name}，应为 {ARCH_NAMES[EXPECTED_PE_MACHINE]}")
        else:  # 架构正确
            print(f"[verify] 架构 OK：{label} = {name}")

    if version:  # 1b) 版本资源与本次版本号一致
        problems.extend(verify_exe_versions(exes, version))

    ini = os.path.join(deliver_dir, "客户端文件", "config.ini")  # 2) 校验交付配置开关
    if os.path.exists(ini):  # 配置文件存在才校验
        for p in verify_config_switches(ini):  # 逐项比对关键开关
            problems.append(f"配置开关不一致：{p}")
    else:  # 配置文件缺失也是问题
        problems.append("交付包内缺少 客户端文件/config.ini")

    # 3) 校验配套客户端交付物（v1.2.13 起把客户端整体纳管）。
    # 三小项统一以**客户端源码的 CLIENT_VERSION** 为基准，而不是本次服务端版本号：
    # 客户端与服务端在本项目虽同步递增，但客户端是独立版本轴 —— 只改服务端而不动
    # 客户端时，不应因为两个版本号不同就误判构建失败（那会逼人把校验关掉）。
    client_version = read_client_version()  # 客户端源码声明的版本
    if client_version is None:  # 读不到就报出来：不能静默跳过整组客户端校验
        problems.append("无法从 01_系统源码/客户端/ntp_client.py 读取 CLIENT_VERSION，"
                        "客户端交付物校验未能执行")
    else:
        problems.extend(verify_client_pkg(deliver_dir, client_version))  # 3a) 安装包（zip）
        problems.extend(verify_upgrade_pkg(deliver_dir, client_version))  # 3b) OTA 升级包
    problems.extend(verify_client_freshness(deliver_dir))  # 3c) 客户端二进制不早于客户端源码

    # ---- 4) 校验二进制不早于源码 ----
    problems.extend(verify_exe_freshness(exes))

    problems.extend(verify_frontend_sync())  # 5) 面板 HTML 源与生成物必须同步
    problems.extend(verify_static_undefined())  # 6) 全库静态未定义名扫描
    problems.extend(verify_license_roundtrip())  # 7) 授权链路自检（签发/验签/机器码一致）
    return problems


# 交付目录里不允许出现的运行期文件名（含试用记录/统计库/安装日志/进程号）
_RUNTIME_ARTIFACT_NAMES = {
    ".grace.json",       # 试用期记录：含开发机机器码，会让客户机试用判定失真
    "activation.dat",    # 授权文件：机器绑定，不能随包外发
    "install_log.txt",   # 安装器日志
    "ntp_server.pid",    # 进程号残留
    "ntp_stats.db",      # 统计数据库
}
_RUNTIME_ARTIFACT_DIRS = {"logs"}  # 运行日志目录


def purge_runtime_artifacts(deliver_dir: str):
    """删除交付目录内的运行期产物（就地运行过 exe 时留下的脏文件）。

    zip 采用整目录打包，交付目录又会跨次构建复用；只要有人在交付目录里直接
    运行过 ntp_server.exe，就会生成 .grace.json（含开发机机器码）等文件。
    不清理就会把开发机运行现场打进客户安装包 —— 本函数是最后一道兜底。
    """
    removed = []
    for root, dirs, files in os.walk(deliver_dir):
        for d in list(dirs):
            if d.lower() in _RUNTIME_ARTIFACT_DIRS:
                shutil.rmtree(os.path.join(root, d), ignore_errors=True)
                dirs.remove(d)  # 已删，不再递归进入
                removed.append(d)
        for fn in files:
            if fn in _RUNTIME_ARTIFACT_NAMES or fn.endswith((".db", ".db-wal", ".db-shm")):
                path = os.path.join(root, fn)
                try:
                    os.remove(path)
                    removed.append(fn)
                except OSError as e:
                    print(f"[build] 警告：清理运行期产物失败 {path}: {e}")
    if removed:
        print(f"[build] 已清理交付目录内的运行期产物：{', '.join(sorted(set(removed)))}")


def main():
    """脚本主入口。"""
    level = sys.argv[1] if len(sys.argv) > 1 else "patch"
    if level not in ("major", "minor", "patch"):
        print("用法: python 01_系统源码/build_release.py [major|minor|patch]")
        sys.exit(1)

    build_python = resolve_build_python()  # 先确定构建解释器（非 32 位直接终止）
    ensure_embedded_license_key()  # 提前校验私钥存在（缺失则 fail-closed，不白跑打包）

    current = read_version_from_code()
    new_version = bump_version(current, level)
    print(f"[build] 版本递增: {current} -> {new_version}")

    # 更新版本号
    update_version_in_code(new_version)

    # 清理并创建发布目录（只清理临时 build/dist 和当前版本目录，保留旧版本 zip）
    os.makedirs(RELEASE_DIR, exist_ok=True)
    for sub in ("_build", "_dist"):
        d = os.path.join(RELEASE_DIR, sub)
        if os.path.exists(d):
            shutil.rmtree(d, ignore_errors=True)

    # 打包 exe（方案 A 计划任务 + 方案 B Windows Service 双模式）
    # 注意：四个 exe 全部由 build_python（固定 32 位解释器）打包，确保架构一致。
    # 同时为每个 exe 写入版本资源：现场排查"装的到底是哪个版本"时，右键 exe →
    # 属性 → 详细信息 即可看到权威版本号，不必再翻目录名或猜（本项目历史上
    # version.txt / 源码 VERSION / 目录名 / notes 标题曾互相打架）。
    ntp_exe = run_pyinstaller(NTP_SERVER_PY, "ntp_server", RELEASE_DIR, build_python,
                              write_exe_version_file(new_version, "ntp_server.exe"))
    license_exe = run_pyinstaller(LICENSE_TOOL_PY, "license_tool", RELEASE_DIR, build_python,
                                  write_exe_version_file(new_version, "license_tool.exe"))
    install_exe = run_pyinstaller(INSTALL_SERVICE_PY, "install_service", RELEASE_DIR, build_python,
                                  write_exe_version_file(new_version, "install_service.exe"))
    service_exe = run_pyinstaller(NTP_SERVICE_PY, "ntp_service", RELEASE_DIR, build_python,
                                  write_exe_version_file(new_version, "ntp_service.exe"))

    # ---- 数字签名（配置 sign_config.json 时自动签名，消除 SmartScreen 警告）----
    sign_cfg = load_sign_config()
    if sign_cfg:
        signtool = find_signtool()
        if signtool:
            signed = sum(sign_exe(p, sign_cfg, signtool)  # 统计签名成功数
                         for p in (ntp_exe, license_exe, install_exe, service_exe))
            print(f"[sign] 签名完成：{signed}/4 个 exe")
        else:
            print("[sign] 未找到 signtool.exe（需安装 Windows SDK），跳过签名")
    else:
        print("[sign] 未配置 sign_config.json，跳过数字签名（配置后自动消除 SmartScreen 警告）")

    # 准备交付目录（按交付规则分类：客户端文件 / 授权工具）
    deliver_dir = os.path.join(RELEASE_DIR, f"NTP_Server_{new_version}")
    os.makedirs(deliver_dir, exist_ok=True)
    deliver_client = os.path.join(deliver_dir, "客户端文件")
    # 授权工具**故意放在版本交付目录之外**（release/授权工具/），不随客户 zip 发出。
    # 原因：license_tool.exe 内嵌授权签发私钥，是厂商签发授权的唯一凭据；
    # 一旦随包交付给客户，等于把私钥公开 —— 任何人都能伪造授权，非对称签名（C1）失效。
    # 客户侧激活走「厂商签发 .lic 文件或授权码 → 面板激活」，不需要也不能持有本工具。
    deliver_license = os.path.join(RELEASE_DIR, "授权工具")
    os.makedirs(deliver_client, exist_ok=True)
    os.makedirs(deliver_license, exist_ok=True)

    # 运行文件与文档放入 客户端文件/（严格不含授权工具）
    client_copy = [
        (ntp_exe, "ntp_server.exe"),
        (install_exe, "install_service.exe"),
        (service_exe, "ntp_service.exe"),
        (os.path.join(CLIENT_DIR, "config.ini"), "config.ini"),
        (os.path.join(CLIENT_DIR, "start.bat"), "start.bat"),
        (os.path.join(CLIENT_DIR, "stop.bat"), "stop.bat"),
        (os.path.join(CLIENT_DIR, "install.bat"), "install.bat"),
        (os.path.join(CLIENT_DIR, "uninstall.bat"), "uninstall.bat"),
        (os.path.join(CLIENT_DIR, "kill_all.bat"), "kill_all.bat"),
        (os.path.join(CLIENT_DIR, "使用手册.md"), "使用手册.md"),
        (os.path.join(CLIENT_DIR, "功能清单.md"), "功能清单.md"),
        # SNMP MIB（v1.5.0 新增）：网管把 OID 翻译成人可读名字的唯一依据。
        # 由 01_系统源码/tools/gen_snmp_mib.py 从 snmp.py 的实现派生生成（防漂移），
        # 门禁见 tests/test_snmp_mib.py。少了它，SNMP 集成就只完成了一半 ——
        # snmpwalk 能看到值，但网管界面上只有一串数字 OID，配不了阈值告警。
        (os.path.join(CLIENT_DIR, "WIN-NTP-SERVER-MIB.mib"), "WIN-NTP-SERVER-MIB.mib"),
    ]
    # 授权工具单独放入 授权工具/（与客户端文件分离存放）
    license_copy = [
        (license_exe, "license_tool.exe"),
    ]
    # 包说明文档放在发布包根目录
    root_doc_copy = [
        (os.path.join(CLIENT_DIR, "README.md"), "README.md"),
    ]
    # 配套客户端安装包（v1.2.11 新增）放入 客户端文件/客户端工具/。
    # 为什么要与 ntp_server.exe 同级：面板下载接口按 BASE_DIR/客户端工具/ 查找安装包，
    # 而 BASE_DIR 就是 exe 所在目录；同级可保证客户把「客户端文件」整体搬到别处后依然能找到。
    client_tool_dst_dir = os.path.join(deliver_client, "客户端工具")
    os.makedirs(client_tool_dst_dir, exist_ok=True)
    client_tool_copy = [
        (os.path.join(CLIENT_TOOL_DIR, CLIENT_PKG_NAME),
         os.path.join(client_tool_dst_dir, CLIENT_PKG_NAME)),
    ]
    # 客户端 OTA 升级包（v1.2.12 新增）放入 客户端文件/升级包/。
    # 服务端从「BASE_DIR / client_upgrade_dir / NTPClient.exe」读取升级包，而 BASE_DIR
    # 就是 exe 所在目录、「升级包」是 config.ini 里的默认相对目录 —— 因此目标路径必须
    # 是 客户端文件/升级包/NTPClient.exe，与 ntp_server.exe 同级，客户整目录搬走也不失效。
    # 该文件由 01_系统源码/客户端/build_client.py 生成（含版本资源，服务端据此识别版本）。
    upgrade_dst_dir = os.path.join(deliver_client, "升级包")
    os.makedirs(upgrade_dst_dir, exist_ok=True)
    upgrade_copy = [
        (os.path.join(CLIENT_DIR, "升级包", CLIENT_APP_NAME),
         os.path.join(upgrade_dst_dir, CLIENT_APP_NAME)),
    ]

    missing = []
    for src, dst in client_copy:
        if os.path.exists(src):
            # 客户端文件统一走 copy_client_file：bat 自动归一化为 GBK，避免控制台乱码
            copy_client_file(src, os.path.join(deliver_client, dst))
        else:
            missing.append(src)
    for src, dst in license_copy:
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(deliver_license, dst))
        else:
            missing.append(src)
    for src, dst in root_doc_copy:
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(deliver_dir, dst))
        else:
            missing.append(src)
    for src, dst in client_tool_copy:  # 配套客户端安装包（目标是子目录，单独处理）
        if os.path.exists(src):
            shutil.copy2(src, dst)
        else:
            missing.append(src)
    for src, dst in upgrade_copy:  # 客户端 OTA 升级包（目标是子目录，单独处理）
        if os.path.exists(src):
            shutil.copy2(src, dst)
        else:
            missing.append(src)
    if missing:
        print("[build] 错误：以下客户端交付文件缺失：")
        for m in missing:
            print(f"  - {m}")
        print("[build] 处理办法：")
        print("  1) 与客户端相关的两个文件（02_win系统程序/客户端/NTPClient.zip、02_win系统程序/服务端/升级包/NTPClient.exe）")
        print("     请先运行客户端打包脚本一键生成（含版本资源与升级包投放）：")
        print('       "C:\\Program Files (x86)\\Python314-32\\python.exe" 01_系统源码/客户端/build_client.py')
        print("  2) 其余文件可从上一个完整发布包复制回 02_win系统程序/服务端/ 目录。")
        sys.exit(1)

    # 生成 release_notes.txt
    # 优先从 release/NTP_Server_{version}/release_notes.txt 读取（手工维护的完整版），
    # 没有才用下面硬编码生成（只含历史版本）。这样每次发布先在 release/ 放好 notes，
    # 构建脚本自动 pickup 并写入最终交付包根目录。
    pre_existing_notes = os.path.join(RELEASE_DIR, f"NTP_Server_{new_version}", "release_notes.txt")
    notes = os.path.join(deliver_dir, "release_notes.txt")
    if os.path.exists(pre_existing_notes):
        # 已有手工维护的 notes 文件：直接复制，更新构建时间和版本号头
        with open(pre_existing_notes, "r", encoding="utf-8") as f:
            content = f.read()
        # 正则替换 "构建时间: XXX" 为当前真实构建时间（只改时间戳，不碰后面的内容）
        content = re.sub(r"构建时间:\s*.*", f"构建时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", content)
        with open(notes, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"[build] release_notes.txt 已从预存文件复制: {pre_existing_notes}")
    else:
        # 没有预存 notes 文件：生成极简兜底，提醒需要手工维护完整版
        print("[build] ⚠️ 未找到 release/NTP_Server_{version}/release_notes.txt，将生成极简 notes")
        with open(notes, "w", encoding="utf-8") as f:
            f.write(f"NTP_Server v{new_version}\n")
            f.write(f"构建时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            f.write("⚠️ 本次构建未找到 release/NTP_Server_{version}/release_notes.txt\n")
            f.write("请手工编写后重新构建，或从历史版本拷贝模板后编辑。\n")

    # ---- 清除交付目录里的运行期产物（否则会被整目录打进 zip）----
    # 为什么必须清：zip 是 os.walk 整目录打包，而交付目录跨次构建复用；
    # 一旦有人在交付目录里就地运行过 exe，就会留下 .grace.json（含开发机机器码，
    # 会让客户机被判成"试用期已过"）、install_log.txt、logs/、统计库等运行期文件。
    # 这些都属于运行现场数据，绝不能随安装包发出去。
    purge_runtime_artifacts(deliver_dir)

    # ---- 发版前机械校验（架构 / 配置开关 / 二进制新旧）----
    # 放在打 zip 之前：校验不通过就不产出 zip，避免"带病包"被误发出去。
    verify_targets = {
        "ntp_server.exe": os.path.join(deliver_client, "ntp_server.exe"),
        "ntp_service.exe": os.path.join(deliver_client, "ntp_service.exe"),
        "install_service.exe": os.path.join(deliver_client, "install_service.exe"),
        "license_tool.exe": os.path.join(deliver_license, "license_tool.exe"),
    }
    problems = verify_delivery(deliver_dir, verify_targets, new_version)
    if problems:  # 存在任一问题即判定构建失败
        print("\n[verify] 发版前校验未通过，本次构建判定失败：")
        for p in problems:
            print(f"  - {p}")
        print("[verify] 请修复后重新构建；本次产物不要交付。")
        sys.exit(1)
    print("[verify] 发版前校验全部通过（exe 架构一致 / exe 版本资源一致 / 配置开关一致 / "
          "客户端安装包与升级包版本一致 / 客户端与服务器二进制均新于各自源码 / "
          "前端 HTML 与生成物同步 / 全库无未定义名）")

    # 打 zip 包（使用 UTF-8 文件名，避免中文文件名乱码）
    zip_path = os.path.join(RELEASE_DIR, f"NTP_Server_{new_version}.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(deliver_dir):
            for fn in files:
                full = os.path.join(root, fn)
                arc = os.path.relpath(full, deliver_dir)
                info = zipfile.ZipInfo(filename=arc.encode("utf-8").decode("utf-8"))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.filename = arc
                info.flag_bits |= 0x800  # 设置 UTF-8 文件名标志
                with open(full, "rb") as src:
                    zf.writestr(info, src.read())

    # 清理临时 build/dist 目录
    shutil.rmtree(os.path.join(RELEASE_DIR, "_build"), ignore_errors=True)
    shutil.rmtree(os.path.join(RELEASE_DIR, "_dist"), ignore_errors=True)

    print(f"[build] 完成。产物目录: {deliver_dir}")
    print(f"[build] ZIP 包: {zip_path}")


if __name__ == "__main__":
    main()
