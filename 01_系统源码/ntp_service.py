# -*- coding: utf-8 -*-
"""Windows Service 封装（方案 B）：将 ntp_server 注册为真正的系统服务。

与"计划任务方案 A"的关系：
- 方案 A（install_service.exe，schtasks）：无额外依赖，适合大多数现场。
- 方案 B（本文件，pywin32）：注册为 SCM 系统服务，适合安全策略只认
  Windows Service 的客户环境；支持 services.msc 管理、开机自启、失败恢复。

用法（需管理员权限）：
  ntp_service.exe install    安装服务（自动启动类型）
  ntp_service.exe start      启动服务
  ntp_service.exe stop       停止服务
  ntp_service.exe restart    重启服务
  ntp_service.exe remove     卸载服务
  ntp_service.exe debug      前台调试运行（不注册服务）
"""

# ======================================================================
# 【给新手的白话说明】把本程序变成 Windows 里的"系统服务"
# ======================================================================
# 一般用法是双击 exe 或用计划任务启动（见 install_service.py）。
# 有些单位只认 Windows 自带的"服务"列表（里面能设开机自启、失败自动重启），
# 本文件就是给这种场景用的"外壳"：它自己不报时，只是把 ntp_server.py 的
# 主函数包起来，交给系统统一管理。
#
# 怎么用（要管理员权限，install/start/stop 这些就是要做的动作）：
#   install 登记服务；start 启动；stop 停止；remove 卸载；
#   debug 不登记服务、直接在前台跑一次，方便排查问题。
#
# 启动过程：系统叫醒它 → SvcDoRun 先把命令行参数清干净、切到程序所在目录
# （不然找不到 config.ini）→ 调 ntp_server.main()，此后一直卡在那儿干活；
# 在"服务"里点停止 → SvcStop 调 request_shutdown() 让主循环自己退出。
# 服务窗口里看不到任何打印，所以出问题时会把线索写进
# logs/svc_startup_trace.log 这个小本子（_startup_trace 负责写）。
# ======================================================================
import os
import sys

# 非打包运行时：把 01_系统源码/ 目录加入模块搜索路径，以便 import ntp_server
if not getattr(sys, "frozen", False):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # 加入源码目录

import servicemanager  # pywin32 服务日志模块（写 Windows 事件日志）
import win32event  # pywin32 事件对象（服务停止信号）
import win32service  # pywin32 服务状态常量
import win32serviceutil  # pywin32 服务框架基类


class WinNTPService(win32serviceutil.ServiceFramework):
    """NTP_Server 系统服务封装。

    SCM 调用流程：SvcDoRun（启动）→ 运行 ntp_server.main() → SvcStop（停止）。
    """

    _svc_name_ = "WinNTPServer"  # 服务内部名（注册表键名）
    _svc_display_name_ = "WIN NTP 授时服务器"  # services.msc 显示名
    _svc_description_ = "局域网 NTP 授时与 Modbus TCP 时间转发服务（NTP_Server）"  # 服务描述

    def __init__(self, args):
        super().__init__(args)  # 调用父类构造
        # 停止事件：SvcStop 置位，等待主循环退出时使用
        self._stop_event = win32event.CreateEvent(None, 0, 0, None)  # 创建手动重置事件

    def SvcStop(self):
        """SCM 请求停止服务：通知 ntp_server 主循环退出。"""
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)  # 上报"停止中"状态
        try:
            import ntp_server
            ntp_server.request_shutdown()  # 请求优雅停机（_running=False）
        except Exception as e:
            servicemanager.LogErrorMsg(f"停止 NTP_Server 服务时出错: {e}")  # 写事件日志
        win32event.SetEvent(self._stop_event)  # 置位停止事件

    def SvcDoRun(self):
        """SCM 启动服务入口：运行 ntp_server 主函数。"""
        servicemanager.LogMsg(  # 记录服务启动事件
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, ""),
        )
        try:
            # SCM 启动时 sys.argv 不含 ntp_server 参数，但可能带服务控制参数，
            # 清理后避免 ntp_server 的 argparse 解析失败
            sys.argv = [sys.argv[0]]  # 仅保留程序名
            # SCM 以 System32 为工作目录启动服务；切换到程序目录，
            # 确保 config.ini / logs/ 等相对路径解析正确
            os.chdir(os.path.dirname(os.path.abspath(  # 切换工作目录
                sys.executable if getattr(sys, "frozen", False) else __file__)))
            import ntp_server
            os.environ["NTP_SERVICE_MODE"] = "1"  # 标记 SCM 服务模式（面板 /api/restart 据此走 Stop/Start-Service 重启链路）
            ntp_server.main()  # 运行主函数（阻塞，直到 request_shutdown）
            _startup_trace("ntp_server.main() 正常返回")  # 记录主函数返回
        except SystemExit as se:  # 捕获 SystemExit（preflight 失败等场景）
            _startup_trace(f"ntp_server.main() SystemExit: code={se.code}")  # 记录退出码定位问题
        except BaseException as e:  # 捕获所有异常（含 KeyboardInterrupt），防止静默死亡
            import traceback  # 局部导入
            _startup_trace(f"ntp_server.main() 异常: {e}\n{traceback.format_exc()}")  # 记录异常堆栈
            servicemanager.LogErrorMsg(f"NTP_Server 服务异常退出: {e}")  # 写事件日志
        servicemanager.LogMsg(  # 记录服务停止事件
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STOPPED,
            (self._svc_name_, ""),
        )


# SCM 已知的命令行指令（用于区分"人工命令行调用"与"SCM 启动"）
_SVC_COMMANDS = {"install", "update", "remove", "start", "stop", "restart", "debug"}  # 服务管理指令集合


def _startup_trace(msg: str):
    """SCM 启动路径的跟踪日志：服务启动失败时 SCM 不会显示任何输出，
    写入固定文件便于定位静默崩溃（排障后可删除该文件）。"""
    try:
        trace_file = os.path.join(
            os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__)),
            "logs", "svc_startup_trace.log")
        os.makedirs(os.path.dirname(trace_file), exist_ok=True)
        with open(trace_file, "a", encoding="utf-8") as f:
            import datetime as _dt  # 局部导入
            f.write(f"[{_dt.datetime.now()}] {msg}\n")  # 写入跟踪信息
    except Exception:
        pass  # 跟踪日志失败不影响主流程


# ----------------------------------------------------------------------
# 给新手：只有"直接运行这个文件"时下面这段才会执行（被别的程序导入时不执行）。
# 这里要先分清两种情况：
#   · 系统服务管理器把我们叫醒：命令行里没有 install/start/stop 这类动作，
#     就直接进 StartServiceCtrlDispatcher 交给系统管，否则服务会启动超时。
#   · 管理员在命令行敲了 install/start/stop/debug：交给现成的服务命令行
#     处理函数去执行对应动作。
# is_scm_start 这个变量记的就是"这次是不是系统叫醒的"。
# ----------------------------------------------------------------------
if __name__ == "__main__":
    # 判定是否为 SCM 启动：无参数，或第一个参数不是已知管理指令
    # （SCM 可能透传服务名等启动参数，不能用 len(sys.argv)==1 一刀切）
    is_scm_start = len(sys.argv) == 1 or sys.argv[1] not in _SVC_COMMANDS  # 是否由 SCM 启动
    _startup_trace(f"启动路径判定: argv={sys.argv}, is_scm_start={is_scm_start}")  # 记录判定依据
    if is_scm_start:  # 由 SCM（服务控制管理器）启动
        # 关键：SCM 启动服务时必须直接进入服务控制分发器。
        # 若误走 HandleCommandLine 会打印 usage 并退出，导致 SCM 报
        # "服务没有及时响应启动或控制请求"。
        try:
            _startup_trace("进入 StartServiceCtrlDispatcher")  # 记录进入分发器
            servicemanager.Initialize()  # 初始化服务管理器
            servicemanager.PrepareToHostSingle(WinNTPService)  # 注册服务类
            servicemanager.StartServiceCtrlDispatcher()  # 进入 SCM 控制分发循环
            _startup_trace("StartServiceCtrlDispatcher 已退出")  # 记录正常退出
        except Exception as e:
            import traceback  # 局部导入
            _startup_trace(f"SCM 启动异常: {e}\n{traceback.format_exc()}")  # 记录异常堆栈
            raise  # 重新抛出异常
    else:
        # 解析 install/start/stop/remove/debug 等命令行
        win32serviceutil.HandleCommandLine(WinNTPService)  # 进入服务命令行处理
