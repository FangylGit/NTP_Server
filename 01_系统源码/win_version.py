# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】同一个"读 exe 版本号"的小工具
# ======================================================================
# 这个文件和发版、升级有关，平时运行服务器时你基本感觉不到它。
#
# 它干什么：
#   给一个 .exe 文件路径，读出这个文件里写死的"文件版本"四个数字，
#   例如 (2, 0, 1, 0)。读不到就返回 None（不是报错，交给调用方决定怎么办）。
#
# 谁会用到它：
#   1. 服务器管理客户端升级时，要读升级包 exe 的版本，才知道该不该下发升级；
#   2. 服务端打包脚本打包完要回读一次，确认版本号真的写进去了；
#   3. 客户端打包脚本也要回读一次，原因相同。
#
# 为什么要单独放一个文件：
#   这三件事以前各自抄了一遍几乎一样的 Windows 系统调用代码。抄三份最容易出的事故是：
#   打包脚本认为"写对了"，可服务端用另一套读法却"读不到"，结果面板一直显示
#   "没有升级包"，而且三处都不报错。现在统一走这一个函数，三处看到的版本必然一致。
# ======================================================================
"""共享的 Windows PE 版本资源读取，供服务端与两个构建脚本共用。"""

__all__ = ["read_pe_version_quad"]


def read_pe_version_quad(path):
    """读 Windows PE 文件的「文件版本」资源，返回 (主, 次, 修订, 构建) 四元组。

    任何异常或没有版本资源都返回 None —— 调用方各自决定是降级、提示还是判构建失败。
    这里使用系统自带的 version.dll，而不是手工解析 PE 资源节：后者要处理资源目录、
    语言子目录和多级对齐，代码长且极易出错。
    """
    try:
        import ctypes
        from ctypes import wintypes

        ver = ctypes.WinDLL("version")

        # 必须显式声明参数和返回类型。ctypes 默认按 C int 处理，宽字符路径指针会被
        # 截断，表现为"调用成功但结果为空"的静默失败（本项目踩过这个坑）。
        ver.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        ver.GetFileVersionInfoSizeW.restype = wintypes.DWORD
        ver.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
                                           wintypes.DWORD, ctypes.c_void_p]
        ver.GetFileVersionInfoW.restype = wintypes.BOOL
        ver.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR,
                                       ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
        ver.VerQueryValueW.restype = wintypes.BOOL

        dummy = wintypes.DWORD()
        size = ver.GetFileVersionInfoSizeW(str(path), ctypes.byref(dummy))
        if not size:
            return None

        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(str(path), 0, size, buf):
            return None

        val = ctypes.c_void_p()
        length = wintypes.UINT()
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(val), ctypes.byref(length)):
            return None
        if not val or not length.value:
            return None

        class _VS_FIXEDFILEINFO(ctypes.Structure):
            """PE 版本资源中的固定信息块（字段顺序即 Win32 定义，不可调整）。"""
            _fields_ = [
                ("dwSignature", wintypes.DWORD),
                ("dwStrucVersion", wintypes.DWORD),
                ("dwFileVersionMS", wintypes.DWORD),
                ("dwFileVersionLS", wintypes.DWORD),
                ("dwProductVersionMS", wintypes.DWORD),
                ("dwProductVersionLS", wintypes.DWORD),
                ("dwFileFlagsMask", wintypes.DWORD),
                ("dwFileFlags", wintypes.DWORD),
                ("dwFileOS", wintypes.DWORD),
                ("dwFileType", wintypes.DWORD),
                ("dwFileSubtype", wintypes.DWORD),
                ("dwFileDateMS", wintypes.DWORD),
                ("dwFileDateLS", wintypes.DWORD),
            ]

        info = ctypes.cast(val, ctypes.POINTER(_VS_FIXEDFILEINFO)).contents
        if info.dwSignature != 0xFEEF04BD:
            return None

        ms, ls = info.dwFileVersionMS, info.dwFileVersionLS
        return (ms >> 16) & 0xFFFF, ms & 0xFFFF, (ls >> 16) & 0xFFFF, ls & 0xFFFF
    except Exception:
        return None
