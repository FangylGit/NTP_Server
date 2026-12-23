# -*- coding: utf-8 -*-
"""NTP 转发代理（形态一）单元测试与端到端转发测试。"""
import socket  # 导入 socket 模块供本程序使用
import struct  # 导入 struct 模块供本程序使用
import threading  # 导入 threading 模块供本程序使用
import time  # 导入 time 模块供本程序使用

import ntp_server as ns  # 导入被测模块

# 转发域已抽到独立模块（P3）。这些符号的真正所有者是 relay 模块 —— 必须从这里访问，
# 若仍写 ns.xxx，拿到的是主模块里的第二个副本（不存在或不再更新），测试会变成假绿。
import relay  # 导入转发域模块

T_RELAY_PORT = 41124  # 转发代理监听测试端口
T_UPSTREAM_PORT = 41125  # 模拟目标 NTP 服务器端口


def _reset():
    """重置测试相关全局状态。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    relay._relay_stats = {"relayed": 0, "timeouts": 0, "errors": 0}  # 清空统计


# ---------- 目标地址解析 ----------

def test_parse_target_with_port():
    """host:port 格式应正确解析。"""
    assert relay.parse_relay_target("192.168.1.1:123") == ("192.168.1.1", 123)
    assert relay.parse_relay_target("ntp.aliyun.com:1124") == ("ntp.aliyun.com", 1124)


def test_parse_target_default_port():
    """未指定端口时默认 123。"""
    assert relay.parse_relay_target("192.168.1.1") == ("192.168.1.1", 123)


def test_parse_target_invalid():
    """非法格式返回 None。"""
    assert relay.parse_relay_target("") is None
    assert relay.parse_relay_target(None) is None
    assert relay.parse_relay_target("host:abc") is None
    assert relay.parse_relay_target(":123") is None
    assert relay.parse_relay_target("host:99999") is None


# ---------- 端到端转发 ----------

def _fake_upstream_server(ready: threading.Event, stop: threading.Event):
    """模拟目标 NTP 服务器：收到请求后回一个带正确 Origin Timestamp 的响应。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 设置/更新变量值
    sock.bind(("127.0.0.1", T_UPSTREAM_PORT))  # 绑定测试端口
    sock.settimeout(0.5)  # 设置套接字超时
    ready.set()  # 通知主线程已就绪
    while not stop.is_set():  # 条件为真时持续循环
        try:  # 开启异常捕获块，保护易错代码
            data, addr = sock.recvfrom(2048)  # 接收请求
        except socket.timeout:  # 捕获异常，防止程序中断并记录
            continue  # 跳过本次循环，进入下一次迭代
        if len(data) < 48:  # 条件判断：条件成立时执行
            continue  # 跳过本次循环，进入下一次迭代
        resp = bytearray(48)  # 构造 48 字节响应
        resp[0] = (0 << 6) | (4 << 3) | 4  # Mode=4（服务器）
        resp[1] = 1  # Stratum 1
        resp[24:32] = data[40:48]  # Origin Timestamp 回显客户端发送时戳
        sock.sendto(bytes(resp), addr)  # 回发响应
    sock.close()  # 关闭套接字或文件


def test_relay_forwards_packet_verbatim():
    """转发代理应原样转发请求并按 Origin Timestamp 回发响应。"""
    _reset()
    ns.cfg["bind_addr"] = "127.0.0.1"
    ns.cfg["relay_listen_port"] = T_RELAY_PORT
    ns.cfg["relay_target"] = f"127.0.0.1:{T_UPSTREAM_PORT}"
    ns.cfg["relay_timeout"] = 2.0
    ns._running = True

    ready = threading.Event()  # 上游就绪事件
    stop = threading.Event()  # 上游停止事件
    up = threading.Thread(target=_fake_upstream_server, args=(ready, stop), daemon=True)  # 设置/更新变量值
    up.start()  # 启动模拟上游
    assert ready.wait(3), "模拟上游未就绪"

    relay_th = threading.Thread(target=relay.ntp_relay_loop, daemon=True)  # 设置/更新变量值
    relay_th.start()  # 启动转发代理
    time.sleep(0.5)  # 等待代理绑定端口

    try:  # 开启异常捕获块，保护易错代码
        # 构造带唯一时戳的客户端请求
        pkt = bytearray(48)  # 设置/更新变量值
        pkt[0] = (0 << 6) | (4 << 3) | 3  # Mode=3（客户端）
        unique_ts = struct.pack("!II", 0xDEADBEEF, 0x12345678)  # 唯一标识时戳
        pkt[40:48] = unique_ts  # 填入 Transmit Timestamp
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 设置/更新变量值
        s.settimeout(3.0)  # 设置套接字超时
        s.sendto(bytes(pkt), ("127.0.0.1", T_RELAY_PORT))  # 发给转发代理
        resp, _ = s.recvfrom(128)  # 等待回发响应
        s.close()  # 关闭套接字或文件
        assert len(resp) == 48  # 响应为 48 字节
        assert resp[24:32] == unique_ts  # Origin Timestamp 保持设备原值（原样转发证据）
        assert (resp[0] & 0x07) == 4  # 服务器模式响应
        assert relay._relay_stats["relayed"] == 1  # 成功计数 +1
    finally:  # 无论是否异常都执行，用于收尾
        ns._running = False  # 停止代理循环
        stop.set()  # 停止模拟上游
        relay_th.join(timeout=3)  # 等待代理线程退出
        up.join(timeout=3)  # 等待上游线程退出
        ns._running = True  # 恢复运行标志（供其他测试）
