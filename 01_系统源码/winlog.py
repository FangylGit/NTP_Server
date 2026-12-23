# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】把重要错误也写进 Windows 自己的"事件查看器"
# ======================================================================
# 程序平时把日志写在 logs 文件夹。装成系统服务后没有窗口可看，现场排障
# 习惯打开 Windows 的"事件查看器"，本文件就是把比较严重的日志（错误级）
# 也送一份过去。
# 大致流程：开机时主程序调用 _init_windows_eventlog_handler，把这里的
# _WindowsEventLogHandler 挂到日志系统里 → 之后每写一条日志，emit 会先
# 判断够不够严重 → 够严重就转交 Windows 记一笔，不够就跳过。
# 关键判断：等级不到 ERROR 的不写；写不进去（权限或接口问题）也只是记一笔
# 失败，绝不影响正在报时的主程序。
# ======================================================================
# Windows 事件日志处理器域（P3 单体拆域：从 ntp_server.py 抽出）
# ---------------------------------------------------------------------------
# 职责：把 ERROR 及以上级别的日志写入 Windows 事件日志，便于现场在「事件查看器」
# 里排查服务端崩溃/异常，而无需登录翻文本日志。
# 依赖：仅 ctypes + logging，不引用主模块运行态（无 ns 依赖），因此是一个高度
# 自包含的域；由 main 在启动期的日志初始化阶段调用
# winlog._init_windows_eventlog_handler(fmt) 接入 logging 处理器链。
# 设计要点：使用 ctypes 直接调 advapi32，刻意不依赖 pywin32，保证 32 位标准库
# 运行环境即可工作（现场很多机器没有装 pywin32）。
import ctypes  # 导入 ctypes 模块供本程序调用 Windows API 使用
import logging


# ======================================================================
# Windows 事件日志处理器（使用 ctypes，避免依赖 pywin32）
# ======================================================================
class _WindowsEventLogHandler(logging.Handler):
    """将 ERROR 及以上日志写入 Windows 事件日志，不依赖 pywin32。"""

    def __init__(self, source="WinNtpServer"):
        logging.Handler.__init__(self)  # 调用父类构造完成 logging.Handler 初始化
        self.source = source  # 事件源名称（注册表中显示为 WinNtpServer）
        self._h_event_log = None  # 事件日志句柄，注册成功前为 None
        self._register()  # 构造时即尝试注册事件源，失败也不影响主流程

    def _register(self):
        try:  # 尝试调用 RegisterEventSourceW 注册事件源
            self._h_event_log = ctypes.windll.advapi32.RegisterEventSourceW(None, self.source)
        except Exception as e:
            self._h_event_log = None  # 注册失败则记为空，emit 时直接跳过
            logging.warning("Windows 事件日志源注册失败（降级为不写事件日志）: %s", e)

    def emit(self, record):
        if not self._h_event_log or record.levelno < logging.ERROR:  # 未注册或级别低于 ERROR 不写
            return
        try:  # 调用 ReportEventW 写入一条错误事件
            advapi32 = ctypes.windll.advapi32  # 取 advapi32 动态库引用
            msg = self.format(record)  # 按已设 Formatter 格式化日志文本
            p_msg = ctypes.c_wchar_p(msg)  # 转为宽字符指针供 API 接收
            advapi32.ReportEventW(
                self._h_event_log,
                1,          # EVENTLOG_ERROR_TYPE
                0, 0, None,
                1, 0,
                ctypes.byref(p_msg),  # 指向消息字符串数组
                None,
            )
        except Exception:
            self.handleError(record)  # 交给 logging 的兜底错误处理，避免向上抛

    def close(self):
        if self._h_event_log:  # 仅当句柄有效才反注册
            try:  # 调用 DeregisterEventSource 释放事件日志句柄
                ctypes.windll.advapi32.DeregisterEventSource(self._h_event_log)
            except Exception:
                pass
        logging.Handler.close(self)  # 调用父类 close 完成 logging.Handler 收尾


def _init_windows_eventlog_handler(fmt):
    """初始化并返回 Windows 事件日志处理器；失败返回 None。

    返回 None 的语义：事件日志只是「锦上添花」的日志通道，现场没有事件日志权限
    （或注册失败）时，文本日志与控制台日志仍应正常工作，绝不能因辅助通道失败
    而阻断服务启动。调用方据此把返回值并入 handlers 列表即可（None 则忽略）。
    """
    try:  # 构造并装配处理器
        h = _WindowsEventLogHandler("WinNtpServer")  # 创建事件日志处理器实例
        h.setFormatter(logging.Formatter(fmt))  # 复用主日志格式串
        h.setLevel(logging.ERROR)  # 只承接 ERROR 及以上，避免事件日志被 INFO 刷屏
        return h  # 返回装配完成的handler
    except Exception as e:
        logging.warning("初始化 Windows 事件日志处理器失败（降级为不启用）: %s", e)
        return None  # 任意异常都降级为「不启用事件日志」
