# -*- coding: utf-8 -*-
"""网络辅助：端口监听探测（M8 单一真源）。

历史上 _is_port_listening 在 instance.py 与 11 个 e2e 脚本里各自重复实现，既难维护
又容易漂移。这里收敛为唯一实现，所有调用方（含 instance / ntp_server / e2e helper）
都应复用本函数，不要再就地重写探测逻辑。
"""
import logging  # 探测异常日志
import socket  # TCP 连接探测


def is_port_listening(port: int, use_tcp: bool = True) -> bool:
    """检查本地端口是否在监听（仅 TCP：直接连接测试）。

    UDP 监听检测在本服务不适用：管理面板只用 TCP 暴露；NTP/Modbus 走 UDP，用 bind/connect
    探测既会干扰真实监听又不可靠，故对 UDP 调用显式抛错，避免静默返回 False 制造"未占用"
    的假象（见 M10）。返回 True 表示端口已被占用（有服务在监听）。任何异常都按"未监听"处理。
    """
    if not use_tcp:
        raise NotImplementedError(
            "UDP 端口监听检测未实现：管理面板仅用 TCP，调用方应改用 use_tcp=True")
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.8)  # 设置套接字超时
        rc = s.connect_ex(("127.0.0.1", int(port)))
        return rc == 0
    except Exception:
        return False
    finally:
        if s:
            s.close()
