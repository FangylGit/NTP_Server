#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】"一键安装到 Windows"的那个工具
# ======================================================================
# 这个文件是独立的小程序（会打包成 install_service.exe），平时不参与授时。
# 现场部署时运行它，把主程序登记成开机自动运行的计划任务：
#   1. 读 config.ini 里要用的端口等信息。
#   2. 在 Windows 计划任务里建一条"开机/登录时以最高权限启动本程序"，
#      并设好程序所在目录（不然找不到配置文件）、失败时自动重启。
#   3. 处理 Windows 自带的校时服务，避免两个程序抢着改系统时间。
#   4. 安装 / 卸载 / 停止 / 重启 / 看状态，对应命令 --install、
#      --uninstall、--stop、--restart、--status；几个 .bat 文件只是
#      帮用户取得管理员权限后调用它。
# 关键判断：需要管理员权限；已经装过、端口被占等情况会给出提示而不是硬来。
# ======================================================================
"""
NTP 服务安装/卸载工具 V1.0
==========================
所有安装/卸载/启停逻辑都在这里，batch 文件仅负责提权 + 调用本脚本。

用法：
  install_service.exe --install     # 安装并启动（创建计划任务 + 后台运行）
  install_service.exe --uninstall   # 卸载并恢复 w32time
  install_service.exe --stop        # 仅停止运行中的 NTP 实例
  install_service.exe --restart     # 停止旧实例再启动（通过计划任务后台启动）
  install_service.exe --status      # 查看服务运行状态

V1.0 关键特性：
  - 计划任务改用 XML 定义创建，避免命令行 /tr 双重引号导致任务创建失败
  - 设置 WorkingDirectory，确保 SYSTEM 账户运行时能找到 config.ini
  - 添加 RestartOnFailure 策略（崩溃后 60 秒自动重启，最多 999 次）
  - start.bat 改为调用 install_service.exe --restart，服务在后台运行而非前台
  - 安装/卸载时按 config.ini 动态创建/删除防火墙规则（NTP/HTTP/Modbus 端口）
"""
import sys
import os
import logging
import subprocess
import ctypes
import time
import util_time  # M9：时间格式化单一真源（fmt_dt/fmt_stamp 等，替代散落 strftime）
import tempfile
import ini_util  # 纯工具：config.ini 读取（UTF-8 BOM / 插值语义单一真源，复用主程序同一份实现）
from defaults import PORT_DEFAULTS  # M3：端口/开关出厂默认的唯一真相源（与 ntp_server.DEFAULTS 共享，杜绝两处漂移）

# 脚本所在目录（PyInstaller 打包后用 sys.executable 的目录）
if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)  # 程序根目录，打包后取 sys.executable 所在目录
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))  # 程序根目录，打包后取 sys.executable 所在目录

# NTP 服务器可执行文件路径
# 打包模式（frozen）：直接调用 ntp_server.exe
# 源码模式：调用 python ntp_server.py
if getattr(sys, "frozen", False):
    NTP_EXE = os.path.join(BASE_DIR, "ntp_server.exe")  # NTP 服务器可执行文件路径
    PY_EXE = None  # Python 解释器路径（源码模式使用）
    SCRIPT = None  # ntp_server.py 脚本路径（源码模式使用）
else:
    NTP_EXE = None  # NTP 服务器可执行文件路径
    PY_EXE = sys.executable  # Python 解释器路径（源码模式使用）
    SCRIPT = os.path.join(BASE_DIR, "ntp_server.py")  # ntp_server.py 脚本路径（源码模式使用）

LOG_FILE = os.path.join(BASE_DIR, "install_log.txt")  # install_service 日志文件路径

# 计划任务名称
TASK_NAME = "LAN_NTP_Server"  # Windows 计划任务名称

# Windows Service（方案 B）服务名，与 ntp_service.py 中 _svc_name_ 一致
SVC_NAME = "WinNTPServer"  # Windows 系统服务名称

# 服务化模式：task=计划任务（默认）/ service=系统服务；兼容 "--mode service" 与 "--mode=service" 两种写法
_service_mode = "task"
for _a in sys.argv:
    if _a.startswith("--mode"):
        _val = _a.split("=", 1)[1] if "=" in _a else ""
        if _val == "service" or "service" in sys.argv:
            _service_mode = "service"
            break
SERVICE_MODE = _service_mode  # 当前安装模式

# Windows 进程创建标志
CREATE_NO_WINDOW = 0x08000000  # Windows 进程创建标志：不创建新窗口
DETACHED_PROCESS = 0x00000008  # Windows 进程创建标志：分离进程
CREATE_NEW_PROCESS_GROUP = 0x00000200  # Windows 进程创建标志：创建新进程组


def read_config_ports():
    """从 config.ini 读取端口与 Modbus 配置（默认 NTP=123，HTTP=18080，Modbus 关闭/5020/从站 1）。

    install_service.exe 打包后不直接依赖 config.ini，
    但如果存在则读取以支持自定义端口与 Modbus 地址。
    兜底默认值必须与 ntp_server.DEFAULTS 保持一致（Modbus 默认关闭、端口 5020、从站地址 1），
    否则会出现"没带 config.ini 装出来的防火墙规则与程序实际监听不一致"。
    """
    defaults = dict(PORT_DEFAULTS)  # M3：直接复用唯一真相源，不再手写字面量默认值
    config_path = os.path.join(BASE_DIR, "config.ini")
    if not os.path.exists(config_path):
        return defaults
    try:
        cp = ini_util.read_ini(config_path)  # 读取配置文件（统一走 ini_util：自动去除 UTF-8 BOM、关闭插值）
        if cp.has_option("server", "ntp_port"):
            defaults["ntp_port"] = cp.getint("server", "ntp_port")
        if cp.has_option("server", "http_port"):
            defaults["http_port"] = cp.getint("server", "http_port")
        if cp.has_section("modbus"):
            if cp.has_option("modbus", "port"):
                defaults["modbus_port"] = cp.getint("modbus", "port")
            if cp.has_option("modbus", "enabled"):
                defaults["modbus_enabled"] = cp.get("modbus", "enabled").strip().lower() in ("true", "1", "yes", "on")
            if cp.has_option("modbus", "unit_id"):
                defaults["modbus_unit_id"] = cp.getint("modbus", "unit_id")
            if cp.has_option("modbus", "base_addr"):
                defaults["modbus_base_addr"] = cp.getint("modbus", "base_addr")
    except Exception as _e:
        logging.warning("install_service: best-effort 步骤异常被静默吞掉: %s", _e)
    return defaults


def ntp_cmd(extra_args=""):
    """构建启动/停止 NTP 服务器的命令字符串（供 subprocess.run shell=True 使用）。

    打包模式（frozen）：直接调用 ntp_server.exe
    源码模式：调用 python ntp_server.py

    注意：返回值包含引号，适用于 shell=True 的场景。
    """
    if NTP_EXE:
        base = f'"{NTP_EXE}"'
    else:
        base = f'"{PY_EXE}" "{SCRIPT}"'
    if extra_args:
        return f'{base} {extra_args}'
    return base


def get_ntp_exe_path():
    """返回 NTP 可执行文件路径（不含引号）和参数（供 XML / Popen 使用）"""
    if NTP_EXE:
        return NTP_EXE, ""
    else:
        return PY_EXE, f'"{SCRIPT}"'


def log(msg):
    """同时输出到控制台和安装日志文件"""
    line = f"[{util_time.fmt_hms()}] {msg}"
    print(line)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception as _e:
        logging.warning("install_service: best-effort 步骤异常被静默吞掉: %s", _e)


def is_admin():
    """检查当前是否以管理员权限运行"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


# shell=True 下若命令串混入这些字符，几乎都是注入（反弹 shell 的 &、管道 |、命令分隔 ; 等）。
# 本模块命令只由常量/受管路径拼成，正常不会出现；一旦有人把不可信输入拼进来就直接拒绝，
# 从根上消除 shell 注入面，而不是靠"相信输入都是常量"。（注意：允许 " 与 '，因为 schtasks/netsh
# 等 Windows 命令需要它们做工具级引号，而非 shell 引号。）
_SHELL_INJECTION_METACHARS = set("&|;<>()`$")


def run(cmd, check=False, timeout=30):
    """执行命令，返回 (返回码, 标准输出, 标准错误)。

    - cmd 为 list：以 shell=False 执行（无 shell 注入面，推荐写法）。
    - cmd 为 str：维持 shell=True 兼容旧调用，但拒绝含 shell 元字符（& | ; < > ` $ ( )）的命令，
      防止不可信输入被拼进命令行后形成注入。
    """
    if isinstance(cmd, str):
        if any(ch in _SHELL_INJECTION_METACHARS for ch in cmd):
            logging.error("install_service: 拒绝疑似注入的命令（含 shell 元字符）: %r", cmd)
            return 1, "", "command rejected: shell metacharacters detected"
        shell = True
    else:
        shell = False
    try:
        r = subprocess.run(cmd, shell=shell, capture_output=True,
                           text=True, encoding="gbk", errors="ignore", timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except Exception as e:
        return -1, "", str(e)


def check_port_listening(port, proto="TCP"):
    """检查指定端口是否在监听（直接查询 netstat，避免 shell 管道拼接，去除 shell=True 注入面）。"""
    try:
        r = subprocess.run(["netstat", "-ano"], capture_output=True,
                           text=True, encoding="gbk", errors="ignore", timeout=30)
        out = r.stdout
    except Exception:
        return False
    needle = ":%d " % int(port)
    for line in (out or "").splitlines():
        if proto == "TCP" and "LISTENING" in line and needle in line:
            return True
        if proto == "UDP" and line.strip().startswith("UDP") and needle in line:
            return True
    return False


def get_local_ip():
    """获取本机局域网 IP（通过 UDP 连接 8.8.8.8 探测出口 IP，不会真正发包）"""
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))  # 连接到远程地址
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


# ======================================================================
# 计划任务管理（使用 XML 定义，避免引号转义问题）
# ======================================================================
def build_task_xml():
    """构建 Windows 计划任务的 XML 定义。

    使用 XML 格式的优势：
    1. 自动处理路径中的空格和特殊字符，无需手动转义引号
    2. 可以设置 WorkingDirectory（SYSTEM 账户默认工作目录是 C:\\Windows\\System32）
    3. 可以配置 RestartOnFailure 策略（进程崩溃后自动重启）
    4. 可以设置 ExecutionTimeLimit=PT0S（永不超时）
    """
    exe_path, script_arg = get_ntp_exe_path()

    # XML 转义路径中的特殊字符（& < > " '）
    import xml.sax.saxutils as saxutils
    exe_escaped = saxutils.escape(exe_path, {'"': '&quot;'})
    arg_escaped = saxutils.escape(script_arg, {'"': '&quot;'}) if script_arg else ""
    work_escaped = saxutils.escape(BASE_DIR, {'"': '&quot;'})

    xml_content = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>LAN NTP Time Server - 局域网 NTP 授时服务</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe_escaped}</Command>
      <Arguments>{arg_escaped}</Arguments>
      <WorkingDirectory>{work_escaped}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>"""
    return xml_content


def create_scheduled_task():
    """使用 XML 定义创建计划任务。

    返回 (成功: bool, 消息: str)
    """
    xml_content = build_task_xml()

    # 写入临时 XML 文件（Windows schtasks 要求 UTF-16 编码）
    xml_file = os.path.join(BASE_DIR, "logs", "_task_def.xml")
    os.makedirs(os.path.dirname(xml_file), exist_ok=True)
    try:
        with open(xml_file, "w", encoding="utf-16") as f:
            f.write(xml_content)
    except Exception as e:
        return False, f"无法写入 XML 文件: {e}"

    # 先删除旧任务（可能存在旧定义）
    run(f'schtasks /delete /tn "{TASK_NAME}" /f')

    # 用 XML 创建新任务
    code, out, err = run(f'schtasks /create /tn "{TASK_NAME}" /xml "{xml_file}" /f')

    # 清理临时文件
    try:
        os.remove(xml_file)  # 删除文件
    except Exception as _e:
        logging.warning("install_service: best-effort 步骤异常被静默吞掉: %s", _e)

    if code != 0:
        msg = f"计划任务创建失败 (返回码={code})"
        if err:
            msg += f": {err.strip()}"
        if out:
            msg += f" | {out.strip()}"
        return False, msg

    # 验证任务已创建，并检查 /tr 是否正确
    vcode, vout, verr = run(f'schtasks /query /tn "{TASK_NAME}" /fo LIST /v')
    if vcode != 0:
        return False, "计划任务创建后验证失败（查询不到任务）"

    # 检查任务要运行的命令是否包含 ntp_server
    if vout and "ntp_server" not in vout.lower():
        return False, f"计划任务命令不正确，可能路径有误。详情:\n{vout[:500]}"

    return True, "计划任务创建成功（XML 定义，含工作目录 + 崩溃自动重启）"


def task_exists():
    """检查计划任务是否存在"""
    code, _, _ = run(f'schtasks /query /tn "{TASK_NAME}" /fo LIST')
    return code == 0


# ======================================================================
# Windows Service（方案 B）辅助函数
# ======================================================================
def svc_cmd(action):
    """构建 ntp_service 命令字符串；ntp_service.exe 不存在时返回 None。

    打包模式（frozen）：调用同目录 ntp_service.exe
    源码模式：调用 python ntp_service.py
    """
    if getattr(sys, "frozen", False):
        svc = os.path.join(BASE_DIR, "ntp_service.exe")  # 服务封装可执行文件
        if not os.path.exists(svc):
            return None
        return f'"{svc}" {action}'
    script = os.path.join(BASE_DIR, "ntp_service.py")  # 服务封装脚本
    if not os.path.exists(script):
        return None
    return f'"{sys.executable}" "{script}" {action}'


def service_installed():
    """检查 Windows Service 是否已注册"""
    code, _, _ = run(["sc", "query", SVC_NAME])
    return code == 0


def read_panel_scheme():
    """从 config.ini 读取面板协议（http/https），用于生成正确的面板访问 URL。

    注意：本函数是**独立进程**视角（安装/启动工具，不 import webauth），拿不到
    运行期状态，所以返回的是"按配置的预期协议"。真正的"实际生效协议"以服务进程
    内的 `webauth.panel_scheme()` 为准 —— 它会在证书准备失败时如实返回 http。
    两者不一致的场景：配置开了 HTTPS 但 cryptography 缺失/证书文件损坏。
    """
    config_path = os.path.join(BASE_DIR, "config.ini")
    if os.path.exists(config_path):
        try:
            cp = ini_util.read_ini(config_path)  # 读取配置文件（统一走 ini_util：自动去除 UTF-8 BOM、关闭插值）
            if cp.has_option("server", "tls_enabled"):
                if cp.get("server", "tls_enabled").strip().lower() in ("true", "1", "yes", "on"):
                    return "https"
        except Exception:
            pass
    return "http"


def start_via_task():
    """通过计划任务启动 NTP 服务（后台运行）。

    返回 (成功: bool, 消息: str)
    """
    if not task_exists():
        return False, "计划任务不存在，请先运行 install.bat 安装"

    code, out, err = run(f'schtasks /run /tn "{TASK_NAME}"')
    if code != 0:
        return False, f"schtasks /run 失败 (返回码={code}): {err.strip() if err else ''}"

    return True, "已通过计划任务启动"


def start_direct():
    """直接后台启动 ntp_server.exe（当计划任务不可用时的后备方案）。

    使用 DETACHED_PROCESS 标志使进程独立于当前控制台运行，
    关闭 install_service.exe 窗口不会影响已启动的 ntp_server.exe。
    """
    exe_path, script_arg = get_ntp_exe_path()

    # 构建启动命令
    if script_arg:
        cmd = [exe_path, SCRIPT]
    else:
        cmd = [exe_path]

    try:
        # DETACHED_PROCESS: 进程独立于父进程的控制台
        # CREATE_NEW_PROCESS_GROUP: 新进程组，使进程不受 Ctrl+C 影响
        proc = subprocess.Popen(
            cmd,
            creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            cwd=BASE_DIR,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            close_fds=True,
        )
        return True, f"已直接后台启动 (PID={proc.pid})"
    except Exception as e:
        return False, f"直接启动失败: {e}"


def verify_process_running(wait_seconds=5):
    """等待并验证 NTP 服务进程是否在运行（检查 HTTP 端口）"""
    ports = read_config_ports()
    http_port = ports["http_port"]
    for i in range(wait_seconds):
        if check_port_listening(http_port, "TCP"):
            return True
        time.sleep(1)
    return False


# ======================================================================
# 安装 / 卸载 / 停止 / 重启
# ======================================================================
def install():
    """安装 NTP 服务：停止 w32time → 配置防火墙 → 创建计划任务 → 启动 → 验证"""
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write(f"=== 安装日志 {util_time.fmt_dt()} ===\n")

    log("=" * 50)
    log("局域网 NTP 授时服务器 - 安装")
    log("=" * 50)

    if not is_admin():
        log("[错误] 需要管理员权限！请右键 install.bat -> 以管理员身份运行")
        return False

    log("[OK] 管理员权限确认")

    # Step 1: 停止 w32time
    log("[1/6] 停止并禁用 w32time ...")
    run(["net", "stop", "w32time"])
    run(["sc", "config", "w32time", "start=", "disabled"])
    log("      完成")

    # Step 2: 读取 config.ini 并配置防火墙（端口与 Modbus 地址均从配置读取）
    log("[2/6] 读取 config.ini ...")
    ports = read_config_ports()
    ntp_port = ports["ntp_port"]
    http_port = ports["http_port"]
    modbus_port = ports["modbus_port"]
    modbus_enabled = ports["modbus_enabled"]
    modbus_unit_id = ports["modbus_unit_id"]
    modbus_base_addr = ports["modbus_base_addr"]
    log(f"      NTP 端口: UDP {ntp_port}")
    log(f"      HTTP 端口: TCP {http_port}")
    if modbus_enabled:
        log(f"      Modbus TCP 端口: {modbus_port}, 从站地址: {modbus_unit_id}, 寄存器基址: {modbus_base_addr}")
    else:
        log(f"      Modbus TCP: 已禁用")
    fw_udp_name = f"LAN-NTP-UDP-{ntp_port}"
    fw_tcp_name = f"LAN-NTP-TCP-{http_port}"
    fw_modbus_name = f"LAN-NTP-Modbus-{modbus_port}"
    if modbus_enabled:
        log(f"[2/6] 配置防火墙规则 (UDP {ntp_port} + TCP {http_port} + Modbus TCP {modbus_port}) ...")
    else:
        log(f"[2/6] 配置防火墙规则 (UDP {ntp_port} + TCP {http_port}) ...")
    run(f'netsh advfirewall firewall delete rule name="{fw_udp_name}"')
    run(f'netsh advfirewall firewall delete rule name="{fw_tcp_name}"')
    run(f'netsh advfirewall firewall delete rule name="{fw_modbus_name}"')
    run(f'netsh advfirewall firewall add rule name="{fw_udp_name}" dir=in action=allow protocol=UDP localport={ntp_port}')
    run(f'netsh advfirewall firewall add rule name="{fw_tcp_name}" dir=in action=allow protocol=TCP localport={http_port}')
    if modbus_enabled:
        run(f'netsh advfirewall firewall add rule name="{fw_modbus_name}" dir=in action=allow protocol=TCP localport={modbus_port}')
    log("      完成")

    # Step 3: 清理旧实例（防止残留进程导致新实例无法启动）
    log("[3/6] 清理可能残留的旧 NTP 实例 ...")
    # 优先通过计划任务停止（避免启动额外进程触发 RestartOnFailure）
    task_stopped = False
    if task_exists():
        ok, _ = stop_via_task()
        task_stopped = ok
        time.sleep(2)
    # 后备：仅当计划任务不存在或停止失败时才用 --stop
    if not task_stopped:
        run(ntp_cmd("--stop"))
        time.sleep(2)
    # 强制清理残留的 ntp_server 进程
    run(["taskkill", "/F", "/IM", "ntp_server.exe"], timeout=10)
    time.sleep(1)
    # 清理残留的 PID 文件（旧机器拷贝可能带来）
    pid_file = os.path.join(BASE_DIR, "logs", "ntp_server.pid")
    if os.path.exists(pid_file):
        try:
            os.remove(pid_file)  # 删除文件
            log("      已清理残留 PID 文件")
        except Exception:
            pass
    log("      完成")

    # Step 4: 注册服务化（方案 A：计划任务 / 方案 B：Windows Service）
    use_service = SERVICE_MODE == "service" and svc_cmd("install") is not None
    if SERVICE_MODE == "service" and not use_service:
        log("      [警告] 指定了 --mode service 但未找到 ntp_service.exe，回退为计划任务方案")
    if use_service:
        log("[4/6] 注册 Windows Service（方案 B） ...")
        code, out, err = run(svc_cmd("install"), timeout=60)
        if code == 0:
            log("      [OK] 系统服务注册成功（services.msc 可管理，开机自启）")
            # 配置 SCM 故障恢复策略：进程异常退出（含面板重启的非零退出码）10 秒后自动拉起，
            # 作为面板重启 helper 脚本的兜底看门狗
            code2, _, err2 = run('sc failure WinNTPServer reset= 86400 actions= restart/10000/restart/10000/restart/10000', timeout=30)
            if code2 == 0:
                log("      [OK] 已配置故障恢复策略（崩溃/面板重启后 10 秒自动拉起）")
            else:
                log(f"      [警告] 故障恢复策略配置失败: {(err2 or '').strip()}（不影响安装）")
        else:
            log(f"      [错误] 服务注册失败 (返回码={code}): {(err or out or '').strip()}")
            log("      安装失败！请检查日志。")
            return False
    else:
        log("[4/6] 创建开机自启计划任务（方案 A，XML 定义） ...")
        ok, msg = create_scheduled_task()
        if ok:
            log(f"      [OK] {msg}")
        else:
            log(f"      [错误] {msg}")
            log("      尝试直接后台启动作为后备 ...")
            ok2, msg2 = start_direct()
            if ok2:
                log(f"      [OK] {msg2}")
            else:
                log(f"      [错误] {msg2}")
                log("      安装失败！请检查日志。")
                return False

    # Step 5: 启动服务
    log("[5/6] 启动服务 ...")
    if use_service:
        code, out, err = run(svc_cmd("start"), timeout=60)
        log(f"      {'[OK] 服务已启动' if code == 0 else f'[警告] 服务启动返回码={code}: {(err or out or '').strip()}'}")
    elif task_exists():
        ok, msg = start_via_task()
        log(f"      {msg}")
    else:
        ok, msg = start_direct()
        log(f"      {msg}")

    log("      等待服务启动 ...")
    time.sleep(5)

    # Step 6: 验证（使用配置的端口）
    log("[6/6] 验证服务状态 ...")
    if check_port_listening(ntp_port, "UDP"):
        log(f"      [OK] UDP {ntp_port} 端口已监听")
    else:
        log(f"      [警告] UDP {ntp_port} 端口未检测到监听（可能需要几秒启动时间或尚未激活授权）")

    if check_port_listening(http_port, "TCP"):
        log(f"      [OK] TCP {http_port} 端口已监听")
    else:
        log(f"      [警告] TCP {http_port} 端口未检测到监听（可能需要几秒启动时间）")

    ip = get_local_ip()
    scheme = read_panel_scheme()  # 面板协议（http/https，随 TLS 配置变化）
    panel_url = f"{scheme}://{ip}:{http_port}/activate"
    log("=" * 50)
    log("安装完成！")
    log(f"  监控面板: {scheme}://{ip}:{http_port}")
    log(f"  激活页面: {panel_url}")
    log(f"  NTP 端口: UDP {ntp_port}")
    log(f"  局域网客户端将 NTP 服务器指向 {ip}")
    log(f"  安装日志: {LOG_FILE}")
    log("")
    log("  服务已在后台运行，无需保持命令行窗口打开。")
    log("  开机会自动启动，崩溃后会自动重启。")
    log("=" * 50)

    # 自动打开浏览器访问激活页面（非阻塞）
    log("正在打开浏览器访问激活页面 ...")
    try:
        subprocess.run(  # 执行外部命令并等待完成
            ["cmd", "/c", "start", "", panel_url],  # 使用 start 命令非阻塞打开默认浏览器
            shell=False,  # 直接传列表，避免 shell 转义问题
            creationflags=CREATE_NO_WINDOW,  # 不显示命令行窗口
            timeout=10,  # 设置超时时间
        )
        log("  浏览器已启动")
    except Exception as e:
        log(f"  [警告] 自动打开浏览器失败，请手动访问: {panel_url} ({e})")

    return True


def _kill_ntp_processes_by_path():
    """按可执行文件路径精确终止本目录下的 ntp_server 进程。
    返回终止的进程数。避免 taskkill /F /IM 全局误杀其他目录的实例。
    """
    if not NTP_EXE:
        # 源码模式：用 wmic 匹配 python.exe + ntp_server.py 命令行
        run('wmic process where "name=\'python.exe\' and commandline like \'%ntp_server%\'" call terminate', timeout=10)
        return 0
    target = os.path.normpath(NTP_EXE).lower()
    killed = 0
    try:
        r = subprocess.run(
            ["wmic", "process", "where", "name='ntp_server.exe'",
             "get", "ProcessId,ExecutablePath", "/format:csv"],
            # 显式按 GBK 解码：wmic 输出跟随系统代码页，与 run() 保持同一约定；
            # 若解释器开了 UTF-8 模式（PYTHONUTF8=1），默认解码会因中文路径直接抛 UnicodeDecodeError
            capture_output=True, text=True, encoding="gbk", errors="ignore", timeout=10,
        )
        for line in (r.stdout or "").splitlines():
            line = line.strip()
            if not line or line.startswith("Node,"):
                continue
            # wmic csv 的实际列序是 Node,ExecutablePath,ProcessId（本机实测输出，
            # 见下方验证命令），因此 PID 固定为最后一列、路径在中间列：
            #   wmic process where "name='ntp_server.exe'" get ProcessId,ExecutablePath /format:csv
            # 先按最后一个逗号切出 PID，再把剩余部分按第一个逗号切出路径（路径含逗号也不会错位）。
            head, _, pid_str = line.rpartition(",")
            if "," not in head:
                continue
            pid_str = pid_str.strip()
            exe_path = head.split(",", 1)[1].strip().strip('"')  # 去掉 wmic 对含逗号字段加的引号
            exe_path = os.path.normpath(exe_path).lower() if exe_path else ""
            if pid_str.isdigit() and exe_path == target:
                subprocess.run(["taskkill", "/F", "/PID", pid_str],  # 执行外部命令并等待完成
                               capture_output=True, timeout=5)
                killed += 1
    except Exception:
        # wmic 不可用（新版 Windows 已移除）时回退全局 taskkill
        run(["taskkill", "/F", "/IM", "ntp_server.exe"], timeout=10)
        killed = 0  # 回退模式：精确计数不可用，记 0（避免打印"-1 个残留进程"的误导文案）


def uninstall():
    """卸载 NTP 服务：停止实例 → 删除计划任务 → 删除防火墙规则 → 恢复 w32time"""
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write(f"=== 卸载日志 {util_time.fmt_dt()} ===\n")

    log("=" * 50)
    log("局域网 NTP 授时服务器 - 卸载")
    log("=" * 50)

    if not is_admin():
        log("[错误] 需要管理员权限！")
        return False

    log("[1/4] 停止运行中的 NTP 实例 ...")
    # Windows Service（方案 B）：先停止并移除系统服务
    if service_installed():
        log("      检测到 Windows Service，正在停止并移除 ...")
        run(svc_cmd("stop"), timeout=30)
        time.sleep(3)  # 等待服务完全停止
        run(svc_cmd("remove"), timeout=30)
        log("      系统服务已移除")
    # 优先通过计划任务停止
    task_stopped = False
    if task_exists():
        ok, _ = stop_via_task()
        task_stopped = ok
        time.sleep(2)
    # 后备：仅当计划任务停止失败时才用 --stop
    if not task_stopped:
        run(ntp_cmd("--stop"))
        time.sleep(2)
    # 强制清理残留进程（按可执行文件路径精确匹配，避免误杀其他目录的实例）
    killed = _kill_ntp_processes_by_path()
    if killed:
        log(f"      已终止 {killed} 个残留进程")
    time.sleep(1)
    log("      完成")

    log("[2/4] 停止并删除计划任务 ...")
    run(f'schtasks /delete /tn "{TASK_NAME}" /f')
    log("      完成")

    log("[3/4] 删除防火墙规则 ...")
    ports = read_config_ports()
    ntp_port = ports["ntp_port"]
    http_port = ports["http_port"]
    modbus_port = ports["modbus_port"]
    modbus_enabled = ports["modbus_enabled"]
    run(f'netsh advfirewall firewall delete rule name="LAN-NTP-UDP-{ntp_port}"')
    run(f'netsh advfirewall firewall delete rule name="LAN-NTP-TCP-{http_port}"')
    run(f'netsh advfirewall firewall delete rule name="LAN-NTP-Modbus-{modbus_port}"')
    # 兼容旧版固定端口规则名
    run('netsh advfirewall firewall delete rule name="LAN-NTP-UDP-123"')
    run('netsh advfirewall firewall delete rule name="LAN-NTP-TCP-8080"')
    log("      完成")

    log("[4/4] 恢复 w32time 服务 ...")
    run("sc config w32time start= demand")
    run("net start w32time")
    log("      完成")

    log("=" * 50)
    # 验证端口已释放
    log("验证端口释放 ...")
    ports_released = True
    if check_port_listening(ntp_port, "UDP"):
        log(f"  [警告] UDP {ntp_port} 仍在监听")
        ports_released = False
    if check_port_listening(http_port, "TCP"):
        log(f"  [警告] TCP {http_port} 仍在监听")
        ports_released = False
    if modbus_enabled and check_port_listening(modbus_port, "TCP"):
        log(f"  [警告] Modbus TCP {modbus_port} 仍在监听")
        ports_released = False
    if ports_released:
        log("  所有端口已释放 [OK]")

    log("卸载完成！w32time 已恢复为按需启动。")
    log("=" * 50)
    return True


def stop_via_task():
    """通过计划任务停止 NTP 服务（schtasks /end）。

    优势：不启动额外的 ntp_server.exe 进程，避免 RestartOnFailure 误判。
    返回 (成功: bool, 消息: str)
    """
    if not task_exists():
        return False, "计划任务不存在"
    code, out, err = run(f'schtasks /end /tn "{TASK_NAME}"', timeout=15)
    if code != 0:
        return False, f"schtasks /end 失败 (返回码={code}): {err.strip() if err else ''}"
    return True, "已通过计划任务停止"


def stop_service():
    """仅停止运行中的 NTP 实例。

    优先使用 schtasks /end（避免启动额外进程），后备 taskkill。
    """
    log("=" * 50)
    log("停止 NTP 服务")
    log("=" * 50)

    log("[1/2] 停止服务 ...")
    # 优先通过计划任务停止（不启动额外进程，避免 RestartOnFailure 误判）
    task_stopped = False
    if task_exists():
        ok, msg = stop_via_task()
        log(f"      {msg}")
        task_stopped = ok
        time.sleep(3)

    # 后备：仅当计划任务不存在或停止失败时，才发送 --stop 命令
    # （--stop 会启动新的 ntp_server.exe 进程，可能触发 RestartOnFailure）
    if not task_stopped:
        run(ntp_cmd("--stop"), timeout=30)
        time.sleep(2)

    # 强制清理残留进程
    if NTP_EXE:
        run(["taskkill", "/F", "/IM", "ntp_server.exe"], timeout=10)
    else:
        # 源码模式下只杀含 ntp_server 的 python 进程（避免误杀其他 Python 程序）
        run('wmic process where "name=\'python.exe\' and commandline like \'%ntp_server%\'" call terminate', timeout=10)
    time.sleep(1)

    log("[2/2] 验证端口已释放 ...")
    ports = read_config_ports()
    ntp_port = ports["ntp_port"]
    http_port = ports["http_port"]
    ntp_active = check_port_listening(ntp_port, "UDP")
    http_active = check_port_listening(http_port, "TCP")
    if not ntp_active and not http_active:
        log("      [OK] 端口已释放")
        log("=" * 50)
        log("停止完成")
        log("=" * 50)
        return True
    else:
        log("      [警告] 端口仍被占用：")
        if ntp_active:
            log(f"        {ntp_port} 端口仍在监听")
        if http_active:
            log(f"        {http_port} 端口仍在监听")
        log("      可能进程未完全退出，稍后再试或使用 taskkill /F 强制结束")
        log("=" * 50)
        return False


def restart_service():
    """先停止旧实例再启动（通过计划任务后台启动）。

    关键修复：使用 schtasks /end 停止计划任务，而非启动额外的 ntp_server.exe --stop 进程，
    避免 RestartOnFailure 策略误判进程崩溃而自动重启，导致多实例冲突。
    """
    log("=" * 50)
    log("重启 NTP 服务")
    log("=" * 50)

    if not is_admin():
        log("[错误] 需要管理员权限！")
        return False

    log("[1/3] 停止旧实例 ...")
    # 优先通过计划任务停止（不启动额外进程，避免 RestartOnFailure 误判）
    task_stopped = False
    if task_exists():
        ok, msg = stop_via_task()
        log(f"      {msg}")
        task_stopped = ok
        time.sleep(3)

    # 后备：仅当计划任务不存在或停止失败时，才发送 --stop 命令
    if not task_stopped:
        run(ntp_cmd("--stop"), timeout=30)
        time.sleep(2)

    # 强制清理残留进程
    log("[2/3] 清理残留进程并检查端口 ...")
    if NTP_EXE:
        run(["taskkill", "/F", "/IM", "ntp_server.exe"], timeout=10)
    else:
        run('wmic process where "name=\'python.exe\' and commandline like \'%ntp_server%\'" call terminate', timeout=10)
    time.sleep(2)

    # 清理残留 PID 文件
    pid_file = os.path.join(BASE_DIR, "logs", "ntp_server.pid")
    if os.path.exists(pid_file):
        try:
            os.remove(pid_file)  # 删除文件
        except Exception:
            pass

    ports = read_config_ports()
    ntp_port = ports["ntp_port"]
    http_port = ports["http_port"]
    if check_port_listening(ntp_port, "UDP") or check_port_listening(http_port, "TCP"):
        log("      [警告] 端口仍被占用，等待释放 ...")
        time.sleep(3)

    log("[3/3] 启动服务 ...")

    # Windows Service（方案 B）：优先通过 SCM 启动
    if service_installed():
        code, out, err = run(svc_cmd("start"), timeout=60)
        log(f"      {'已通过系统服务启动' if code == 0 else f'服务启动返回码={code}: {(err or out or '').strip()}'}")
    # 优先通过计划任务启动（后台运行）
    elif task_exists():
        ok, msg = start_via_task()
        log(f"      {msg}")
    else:
        log("      计划任务不存在，直接后台启动 ...")
        ok, msg = start_direct()
        log(f"      {msg}")

    log("      等待服务启动 ...")
    time.sleep(5)

    # 验证
    running = verify_process_running(wait_seconds=5)
    if running:
        ip = get_local_ip()
        log("      [OK] 服务已在后台运行")
        log("=" * 50)
        log(f"重启完成！面板: {read_panel_scheme()}://{ip}:{read_config_ports()['http_port']}")
        log("服务在后台运行，可安全关闭此窗口。")
        log("=" * 50)
        return True
    else:
        log("      [警告] 服务可能未正常启动")
        log("      请查看 logs/ntp_server.log 排查原因")
        log("=" * 50)
        return False


def show_status():
    """显示服务运行状态"""
    log("=" * 50)
    log("NTP 服务状态")
    log("=" * 50)

    # 检查 Windows Service（方案 B）
    if service_installed():
        _, sout, _ = run(f'sc query {SVC_NAME}')
        state = "运行中" if "RUNNING" in (sout or "") else "已停止"
        log(f"  系统服务(方案B): 已注册，状态: {state}")
    else:
        log(f"  系统服务(方案B): 未注册")

    # 检查计划任务
    if task_exists():
        _, tout, _ = run(f'schtasks /query /tn "{TASK_NAME}" /fo LIST /v')
        # 提取关键信息
        last_run = ""
        last_result = ""
        task_cmd = ""
        for line in (tout or "").splitlines():
            line = line.strip()
            if line.startswith("上次运行时间"):
                last_run = line.split(":", 1)[1].strip()
            elif line.startswith("上次结果"):
                last_result = line.split(":", 1)[1].strip()
            elif line.startswith("要运行的任务"):
                task_cmd = line.split(":", 1)[1].strip()
        log(f"  计划任务: 已创建")
        log(f"  上次运行: {last_run or '未知'}")
        log(f"  上次结果: {last_result or '未知'} (0=成功)")
        log(f"  任务命令: {task_cmd or '未知'}")
    else:
        log(f"  计划任务: 未创建（请运行 install.bat 安装）")

    log("")

    # 检查进程
    _, tout, _ = run('tasklist /FI "IMAGENAME eq ntp_server.exe" /FO CSV /NH')
    if tout and "ntp_server.exe" in tout:
        log(f"  NTP 进程: 运行中")
        for line in tout.strip().splitlines():
            log(f"    {line}")
    else:
        _, pout, _ = run('tasklist /FI "IMAGENAME eq python.exe" /FO CSV /NH')
        if pout and "python.exe" in pout:
            log(f"  Python 进程: 运行中（可能包含 NTP 服务）")
        else:
            log(f"  NTP 进程: 未运行")

    log("")

    # 检查端口（从 config.ini 读取，支持自定义端口）
    ports = read_config_ports()
    http_port = ports["http_port"]
    ntp_port = ports["ntp_port"]

    p_http_ok = check_port_listening(http_port, "TCP")
    log(f"  HTTP {http_port} 端口: {'已监听 [OK]' if p_http_ok else '未监听'}")

    p_ntp_ok = check_port_listening(ntp_port, "UDP")
    log(f"  NTP {ntp_port} 端口:  {'已监听 [OK]' if p_ntp_ok else '未监听（可能未激活授权）'}")

    log("")

    # 检查防火墙
    _, fout, _ = run(f'netsh advfirewall firewall show rule name="LAN-NTP-TCP-{http_port}"')
    log(f"  防火墙 TCP {http_port}: {'已配置 [OK]' if fout and 'LAN-NTP' in fout else '未配置'}")
    _, fout2, _ = run(f'netsh advfirewall firewall show rule name="LAN-NTP-UDP-{ntp_port}"')
    log(f"  防火墙 UDP {ntp_port}:  {'已配置 [OK]' if fout2 and 'LAN-NTP' in fout2 else '未配置'}")

    log("")
    ip = get_local_ip()
    log(f"  本机 IP: {ip}")
    log(f"  监控面板: {read_panel_scheme()}://{ip}:{http_port}")
    log("=" * 50)


# ======================================================================
# 主入口
# ======================================================================
def countdown_exit(seconds=15):
    """操作完成后倒计时自动关闭（按任意键立即退出）。

    替代原"按回车键退出"的交互等待：
    - 有人值守场景：倒计时期间可看清输出，按任意键可立即退出；
    - 无控制台场景（计划任务/远程调用）：msvcrt 不可用，退化为静默等待后退出。
    """
    print()
    print(f"操作完成，{seconds} 秒后自动关闭（按任意键立即退出） ...")
    try:
        import msvcrt  # 局部导入 Windows 控制台按键检测
        for remaining in range(seconds, 0, -1):
            print(f"\r剩余 {remaining:2d} 秒 ", end="", flush=True)  # 同行刷新倒计时
            # 每秒分 10 次检测按键，保证按键响应延迟不超过 0.1 秒
            for _ in range(10):
                if msvcrt.kbhit():
                    msvcrt.getwch()  # 消耗按键，避免残留到后续输入
                    print()  # 换行
                    return
                time.sleep(0.1)  # 短暂休眠
        print()  # 倒计时结束，换行退出
    except Exception:
        # 无控制台（如计划任务/服务环境）：msvcrt 不可用，静默等待后退出
        time.sleep(seconds)


if __name__ == "__main__":
    # 根据命令行参数分发到对应功能；无参数时默认执行安装
    if "--uninstall" in sys.argv:
        uninstall()          # 卸载服务、计划任务、防火墙规则，恢复 w32time
    elif "--stop" in sys.argv:
        stop_service()       # 仅停止运行中的 NTP 实例
    elif "--restart" in sys.argv:
        restart_service()    # 停止旧实例后再启动（用于配置更新后）
    elif "--status" in sys.argv:
        show_status()        # 显示计划任务、进程、端口、防火墙状态
    else:
        install()            # 默认执行安装（创建计划任务、防火墙规则、启动服务）
    countdown_exit(15)       # 完成后倒计时 15 秒自动关闭（按任意键立即退出）
