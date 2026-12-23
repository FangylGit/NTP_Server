# -*- coding: utf-8 -*-
"""单实例保护与进程管理域（P3 拆分）：同一台机器上只允许跑一个服务端。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

■ 本域负责什么
    · 启动前体检 —— 端口是否已被监听、PID 文件指向的进程是否还活着、
      那个进程的命令行是不是本程序（防止 PID 复用误判）；
    · PID 文件 —— 写入与清理，作为"我在跑"的登记；
    · 停止已有实例 —— `--stop` 时优雅关掉另一个实例；
    · 优雅退出 —— SIGINT/SIGTERM 与 Windows 控制台关闭事件统一转成"清 PID + 停循环"。

■ 为什么要用三种检测叠加（改动前请读完）
  只看端口：进程崩了但端口处于 TIME_WAIT 会误判"有人占着"；
  只看 PID：PID 会被系统复用，可能指向一个完全无关的进程；
  所以必须**端口 + PID + 进程命令行**三者交叉核验，任一不成立都当作"没有别的实例"。

■ 与主模块的约定（详见 alarm.py 文件头的完整说明）
  1) 本域状态（_PID_FILE / _windows_ctrl_handler_ref）在本文件内是普通模块级全局；
     **域外一律以 `instance.xxx` 访问**；
  2) 仍留在主模块的东西一律按属性写 `ns.xxx` —— 尤其是 `_running`：它是全局
     运行标志，被几乎所有域读取。本域只负责把它置 False，绝不能自己持有一份；
  3) `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
     **不得在导入期访问 ns 的任何属性**。
"""

# ======================================================================
# 【给新手的白话说明】保证同一台电脑只跑一个本程序
# ======================================================================
# 如果开了两份，它们会抢同一个端口，结果谁都报不准时间。所以开机时先由
# 主程序调用 check_existing_instance 做一次"查岗"：
#   ① 有没有一张写着上次进程号的小纸条（PID 文件）？没有 → 可以启动。
#   ② 纸条上的进程号还在不在？不在 → 上次是异常退出，删掉纸条，可以启动。
#   ③ 这个进程号真的是本程序吗？（号码会被系统回收重复用）不是 → 可以启动。
#   ④ 网页面板端口是不是已经被它占着？是 → 确实有实例在跑，拒绝再开一份。
# 四个判断层层递进，只要有一个不成立就当作"没人在跑"，避免误拦启动。
# 启动成功后 _write_pid_file 写下自己的进程号；正常退出时 _remove_pid_file
# 把纸条删掉。命令行的 --stop / --restart 则靠 stop_existing_instance 按
# 纸条找到旧程序，请它把活干完再退出。
# 另外这里还接管 Ctrl+C、关控制台窗口等"用户想关掉程序"的动作，统一变成
# "清纸条 + 通知主循环退出"，好让存盘、关端口这些收尾工作正常做完。
# ======================================================================
import ctypes  # Windows 控制台关闭事件（SetConsoleCtrlHandler）
import logging
import os  # PID 文件路径与进程号
import signal  # SIGINT / SIGTERM 优雅退出
import socket  # 端口监听检测
import subprocess  # 读取其它进程的命令行（核验是不是本程序）
import sys  # 解释器与平台判定
import time  # 等待已有实例退出

import net  # M8：端口监听探测单一真源
import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）
_PID_FILE = None  # 在 main() 中赋值

_windows_ctrl_handler_ref = None  # Windows 控制台关闭事件回调引用，防止 ctypes 回调被 GC 回收

def _is_process_alive(pid: int) -> bool:
    """检查指定 PID 的进程是否存活（跨平台，Windows 用 tasklist，POSIX 用 os.kill(pid, 0)）"""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"],
                capture_output=True, text=True, timeout=5,
            )
            return str(pid) in (r.stdout or "")
        except Exception:
            return False
    else:
        try:
            os.kill(pid, 0)  # 向进程发送信号
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            # 进程存在但属于其他用户（如 root 启动的服务、当前为非 root）：不能误判为已退出
            return True

def _process_cmdline(pid: int) -> str:
    """获取 PID 对应进程的命令行（用于判断是否是 ntp_server.py，避免误判同名 python 进程）"""
    if sys.platform == "win32":
        try:
            r = subprocess.run(
                ["wmic", "process", "where", f"ProcessId={pid}", "get", "CommandLine"],
                capture_output=True, text=True, timeout=5,
            )
            return r.stdout or ""
        except Exception:
            return ""
    else:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                return f.read().decode("utf-8", "replace")
        except Exception:
            return ""

def _is_port_listening(port: int, use_tcp: bool = True) -> bool:
    """端口监听探测（委托给 net.is_port_listening 单一真源，见 M8）。

    UDP 调用会由 net.is_port_listening 显式抛 NotImplementedError（见 M10）。
    """
    return net.is_port_listening(port, use_tcp=use_tcp)

# ----------------------------------------------------------------------
# 给新手：开机"查岗"的主函数。返回 True 表示"确实有另一个本程序在跑，
# 这次别启动了"；返回 False 表示"可以放心启动"。
# 下面一连串 if 就是四道检查：纸条在不在 → 纸条里的进程还在不在 →
# 那个进程是不是本程序 → 面板端口是不是真被它占着。
# 每一道检查不通过时会顺手把过期的纸条删掉，并返回"可以启动"，
# 免得一张上次崩溃留下的旧纸条把程序永远挡在门外。
# ----------------------------------------------------------------------
def check_existing_instance() -> bool:
    """
    检查是否已有实例在运行。
    返回 True 表示已有可用实例（应退出），False 表示可以启动。
    判定顺序：PID 文件不存在 → 可启动；PID 进程不存在 → 清理后可启动；
              命令行不含 ntp_server.py → 非本程序，可覆盖；HTTP 端口在监听 → 实例正常，拒绝启动。
    """
    if not _PID_FILE or not os.path.exists(_PID_FILE):
        return False
    try:
        with open(_PID_FILE, "r") as f:
            pid = int(f.read().strip())
    except (ValueError, IOError):
        _remove_pid_file()
        return False

    if not _is_process_alive(pid):
        logging.warning("发现残留 PID 文件，但进程 %d 已退出，将覆盖", pid)
        _remove_pid_file()
        return False

    cmdline = _process_cmdline(pid)
    # 兼容 .py 和 .exe 两种运行模式
    if "ntp_server" not in cmdline:
        logging.warning("PID %d 不是本程序（cmdline=%r），将覆盖", pid, cmdline[:80])
        _remove_pid_file()
        return False

    if _is_port_listening(ns.cfg["http_port"], use_tcp=True):
        logging.error("已有 NTP 服务器实例在运行（PID=%d，HTTP 端口 %d 在监听），拒绝重复启动",
                      pid, ns.cfg["http_port"])
        return True

    logging.warning("PID %d 是本程序但 HTTP 端口未监听（可能僵尸），将覆盖", pid)
    _remove_pid_file()
    return False

def _write_pid_file():
    """写入当前进程 PID 到文件"""
    try:
        with open(_PID_FILE, "w") as f:
            f.write(str(os.getpid()))
        logging.info("已写入 PID 文件: %s (PID=%d)", _PID_FILE, os.getpid())
    except Exception as e:
        logging.warning("无法写入 PID 文件 %s: %s", _PID_FILE, e)

def _remove_pid_file():
    """删除 PID 文件（如果存在）。多策略：先 os.remove，失败则 cmd del，最后兜底截断为空。"""
    if not _PID_FILE or not os.path.exists(_PID_FILE):
        return
    # 策略 1：os.remove（生产环境正常）
    try:
        os.remove(_PID_FILE)  # 删除文件
        return
    except Exception:
        pass
    # 策略 2：cmd del（沙箱/权限不足时）。改用列表式参数 + shell=False，避免命令注入温床
    try:
        if sys.platform == "win32":
            subprocess.run(["cmd", "/c", "del", "/F", _PID_FILE],  # 列表式、不启用 shell
                           capture_output=True, timeout=5, shell=False)
        else:
            subprocess.run(["rm", "-f", _PID_FILE], capture_output=True, timeout=5, shell=False)  # 执行外部命令并等待完成
        if not os.path.exists(_PID_FILE):
            return
    except Exception:
        pass
    # 策略 3：截断为空（兜底，让下次 check_existing_instance 判定 PID=空 → 覆盖）
    try:
        with open(_PID_FILE, "w") as f:
            f.write("")
        logging.warning("无法删除 PID 文件，已截断为空")
    except Exception:
        logging.warning("无法清理 PID 文件: %s", _PID_FILE)

def stop_existing_instance(timeout=6.0):
    """
    停止已运行的实例：读 PID 文件 → 尝试优雅停止 → 超时则强制终止 → 清理 PID 文件。
    返回 True 表示成功停止或原本就没有实例。
    """
    if not _PID_FILE or not os.path.exists(_PID_FILE):
        return True
    try:
        with open(_PID_FILE, "r") as f:
            pid = int(f.read().strip())
    except (ValueError, IOError):
        _remove_pid_file()
        return True

    if not _is_process_alive(pid):
        _remove_pid_file()
        return True

    # 防止自杀：如果 PID 文件中记录的是当前进程自己的 PID，说明是 --stop 等子命令进程
    if pid == os.getpid():
        logging.warning("PID 文件指向当前进程自身，清理后退出")
        _remove_pid_file()
        return True

    logging.info("正在停止旧实例 (PID=%d)…", pid)
    if sys.platform == "win32":
        # Windows: 先尝试 taskkill（可能触发 CTRL_CLOSE_EVENT），
        # 再用 /F /T 强制终止进程树（控制台程序通常不响应无 /F 的 taskkill）
        subprocess.run(["taskkill", "/PID", str(pid)],  # 执行外部命令并等待完成
                       capture_output=True, timeout=5,
                       encoding="utf-8", errors="ignore")
        # 等待 2 秒看是否退出
        graceful_deadline = time.monotonic() + 2.0
        while time.monotonic() < graceful_deadline:
            if not _is_process_alive(pid):
                break
            time.sleep(0.3)
        # 仍在运行 → 强制终止整个进程树
        if _is_process_alive(pid):
            logging.info("旧实例未响应优雅退出，强制终止 (PID=%d)", pid)
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],  # 执行外部命令并等待完成
                           capture_output=True, timeout=5,
                           encoding="utf-8", errors="ignore")
    else:
        try:
            os.kill(pid, signal.SIGTERM)  # 向进程发送信号
        except Exception:
            pass
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not _is_process_alive(pid):
                break
            time.sleep(0.3)
        if _is_process_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)  # 向进程发送信号
            except Exception:
                pass

    time.sleep(1.0)  # 等待端口完全释放
    if _is_process_alive(pid):
        logging.error("无法终止旧实例 PID=%d", pid)
        return False
    _remove_pid_file()
    return True

def _signal_handler(signum, frame):
    """信号处理：触发优雅退出"""
    # 原 global _running —— 这些状态留在主模块，本函数按 ns.xxx 属性访问（详见本文件头约定）
    logging.info("收到信号 %d，正在优雅退出…", signum)
    ns._running = False  # 全局运行标志，False 时触发优雅退出

def _register_windows_close_handler():
    """Windows 专用：注册控制台关闭事件处理（X 按钮 / 任务管理器结束）。
    确保点 X 关闭控制台时也能执行 atexit 清理（删 PID 文件）。
    关键：ctypes 回调必须保存到模块级全局变量，否则函数返回后会被 GC 回收，
    Windows 再次调用回调时访问无效内存，导致服务启动数秒后崩溃退出。
    """
    global _windows_ctrl_handler_ref
    if sys.platform != "win32":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        HANDLER_ROUTINE = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_ulong)

        def _ctrl_handler(ctrl_type):
            # CTRL_CLOSE_EVENT=2, CTRL_LOGOFF_EVENT=5, CTRL_SHUTDOWN_EVENT=6
            if ctrl_type in (2, 5, 6):
                # 原 global _running —— 这些状态留在主模块，本函数按 ns.xxx 属性访问（详见本文件头约定）
                ns._running = False  # 全局运行标志，False 时触发优雅退出
                _remove_pid_file()
                return True
            return False

        _windows_ctrl_handler_ref = HANDLER_ROUTINE(_ctrl_handler)  # 保存到模块级全局变量防 GC 回收
        kernel32.SetConsoleCtrlHandler(_windows_ctrl_handler_ref, True)
    except Exception:
        _windows_ctrl_handler_ref = None  # 注册失败时清空引用
        pass  # 非控制台模式（如 PyInstaller --windowed）无控制台，忽略
