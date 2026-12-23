# -*- coding: utf-8 -*-
"""NTP 应用层代理（形态二）单元测试与端到端代查代答测试。"""
import socket  # 导入 socket 模块供本程序使用
import struct  # 导入 struct 模块供本程序使用
import threading  # 导入 threading 模块供本程序使用
import time  # 导入 time 模块供本程序使用

import ntp_server as ns  # 导入被测模块

# 转发域已抽到独立模块（P3）。这些符号的真正所有者是 relay 模块 —— 必须从这里访问，
# 若仍写 ns.xxx，拿到的是主模块里的第二个副本（不存在或不再更新），测试会变成假绿。
import relay  # 导入转发域模块

T_RELAY2_PORT = 41126   # 应用层代理监听测试端口
T_TARGET_PORT = 41127   # 模拟目标 NTP 服务器端口
# 模拟目标服务器使用的"目标时钟"基准（与本机时钟故意错开 +100 秒，
# 用于验证应答时戳来自目标时钟而非本机时钟）
TARGET_CLOCK_AHEAD = 100.0


def _reset():
    """重置测试相关全局状态。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    relay._relay2_stats = {"relayed": 0, "errors": 0}  # 清空统计


def _ntp_to_unix(data: bytes) -> float:
    """解析 8 字节 NTP 时戳为 Unix 时间（浮点秒）。"""
    sec, frac = struct.unpack("!II", data)  # 解包秒与小数部分
    return (sec - ns.NTP_EPOCH) + frac / 2 ** 32  # 返回结果给调用方


# ---------- 应答构造函数 ----------

def _fake_result():
    """构造一份模拟的目标查询结果（目标时钟比本机快 100 秒）。"""
    return {
        "offset": TARGET_CLOCK_AHEAD,       # 目标时钟相对本机快 100 秒
        "delay": 0.01,                      # 往返延迟 10ms
        "server_time": time.time() + TARGET_CLOCK_AHEAD,  # 目标发送时刻
        "leap": 0,
        "stratum": 1,
        "root_delay": 0.001,
        "root_dispersion": 0.002,
        "ref_id": "GPS",
        "kod": None,
    }


def test_relay2_response_origin_echo():
    """应答必须回显下游请求的 Transmit Timestamp。"""
    _reset()
    req = bytearray(48)
    req[40:48] = struct.pack("!II", 0xCAFEBABE, 0x00FF00FF)  # 唯一发送时戳
    result = _fake_result()
    now = time.time()
    resp = relay.build_relay2_response(bytes(req), result, now, now - 0.005, now)
    assert resp[24:32] == bytes(req[40:48])  # Origin 回显
    assert (resp[0] & 0x07) == 4  # 服务器模式


def test_relay2_response_uses_target_clock():
    """应答的接收/发送时戳必须基于目标时钟（而非本机时钟）。"""
    _reset()
    req = bytearray(48)
    result = _fake_result()
    t_recv = time.time()            # 收到目标响应的本地时刻
    t_req = t_recv - 0.02           # 20ms 前收到下游请求
    t_resp = t_recv + 0.001         # 1ms 后发出应答
    resp = relay.build_relay2_response(bytes(req), result, t_recv, t_req, t_resp)
    tx_ts = _ntp_to_unix(resp[40:48])   # 应答中的发送时戳
    rx_ts = _ntp_to_unix(resp[32:40])   # 应答中的接收时戳
    # 发送时戳 ≈ 目标时钟（server_time + 1ms），应接近本机时间 +100s
    assert abs(tx_ts - (result["server_time"] + 0.001)) < 0.01
    # 接收时戳 = 目标时钟在收到下游请求时刻的值（比发送时戳早约 21ms）
    assert abs((tx_ts - rx_ts) - 0.021) < 0.01
    # 关键断言：时戳带上了目标时钟的 +100s 偏移，证明不是用本机时钟
    assert tx_ts > time.time() + 90


def test_relay2_response_stratum_increment():
    """应答层级应为目标层级 +1。"""
    _reset()
    req = bytearray(48)
    result = _fake_result()  # stratum=1
    now = time.time()
    resp = relay.build_relay2_response(bytes(req), result, now, now, now)
    assert resp[1] == 2  # 1 + 1 = 2
    result["stratum"] = 15
    resp = relay.build_relay2_response(bytes(req), result, now, now, now)
    assert resp[1] == 15  # 封顶 15，不溢出


# ---------- 端到端代查代答 ----------

def _fake_target_server(ready: threading.Event, stop: threading.Event):
    """模拟目标 NTP 服务器：以"本机时间 +100 秒"的目标时钟应答。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 设置/更新变量值
    sock.bind(("127.0.0.1", T_TARGET_PORT))  # 绑定测试端口
    sock.settimeout(0.5)  # 设置套接字超时
    ready.set()  # 通知主线程已就绪
    while not stop.is_set():  # 条件为真时持续循环
        try:  # 开启异常捕获块，保护易错代码
            data, addr = sock.recvfrom(2048)  # 接收请求
        except socket.timeout:  # 捕获异常，防止程序中断并记录
            continue  # 跳过本次循环，进入下一次迭代
        if len(data) < 48:  # 条件判断：条件成立时执行
            continue  # 跳过本次循环，进入下一次迭代
        target_now = time.time() + TARGET_CLOCK_AHEAD  # 目标时钟当前时刻
        resp = bytearray(48)  # 构造 48 字节响应
        resp[0] = (0 << 6) | (4 << 3) | 4  # Mode=4（服务器）
        resp[1] = 1  # Stratum 1
        resp[24:32] = data[40:48]  # Origin 回显
        resp[32:40] = ns.unix_to_ntp(target_now)  # Receive Timestamp
        resp[40:48] = ns.unix_to_ntp(target_now)  # Transmit Timestamp（query_upstream 解析此字段）
        sock.sendto(bytes(resp), addr)  # 回发响应
    sock.close()  # 关闭套接字或文件


def test_relay2_end_to_end_proxy_answer():
    """下游请求应得到以目标时钟为基准的应答（代查代答，非报文转发）。"""
    _reset()
    ns.cfg["bind_addr"] = "127.0.0.1"
    ns.cfg["relay2_listen_port"] = T_RELAY2_PORT
    ns.cfg["relay2_target"] = f"127.0.0.1:{T_TARGET_PORT}"
    ns.cfg["relay2_timeout"] = 2.0
    ns._running = True

    ready = threading.Event()  # 目标就绪事件
    stop = threading.Event()  # 目标停止事件
    up = threading.Thread(target=_fake_target_server, args=(ready, stop), daemon=True)  # 设置/更新变量值
    up.start()  # 启动模拟目标
    assert ready.wait(3), "模拟目标未就绪"

    relay_th = threading.Thread(target=relay.ntp_relay2_loop, daemon=True)  # 设置/更新变量值
    relay_th.start()  # 启动应用层代理
    time.sleep(0.5)  # 等待代理绑定端口

    try:  # 开启异常捕获块，保护易错代码
        pkt = bytearray(48)  # 下游客户端请求
        pkt[0] = (0 << 6) | (4 << 3) | 3  # Mode=3（客户端）
        unique_ts = struct.pack("!II", 0xABCD1234, 0x56789ABC)  # 唯一发送时戳
        pkt[40:48] = unique_ts
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 设置/更新变量值
        s.settimeout(4.0)  # 设置套接字超时
        s.sendto(bytes(pkt), ("127.0.0.1", T_RELAY2_PORT))  # 发给应用层代理
        resp, _ = s.recvfrom(128)  # 等待应答
        s.close()  # 关闭套接字或文件

        assert len(resp) == 48  # 应答为 48 字节
        assert resp[24:32] == unique_ts  # Origin 回显下游发送时戳
        assert (resp[0] & 0x07) == 4  # 服务器模式
        assert resp[1] == 2  # 层级 = 目标(1) + 1
        tx_ts = _ntp_to_unix(resp[40:48])  # 应答发送时戳
        # 时戳应基于目标时钟（本机 +100s 附近），证明同步的是目标时间
        assert tx_ts > time.time() + 90
        assert relay._relay2_stats["relayed"] == 1  # 成功计数 +1
        assert relay._relay2_stats["errors"] == 0  # 无错误
    finally:  # 无论是否异常都执行，用于收尾
        ns._running = False  # 停止代理循环
        stop.set()  # 停止模拟目标
        relay_th.join(timeout=3)  # 等待代理线程退出
        up.join(timeout=3)  # 等待目标线程退出
        ns._running = True  # 恢复运行标志（供其他测试）


def test_relay2_no_answer_when_target_down():
    """目标不可达时不应答下游（下游自然超时），并计错误数。"""
    _reset()
    ns.cfg["bind_addr"] = "127.0.0.1"
    ns.cfg["relay2_listen_port"] = T_RELAY2_PORT
    ns.cfg["relay2_target"] = "127.0.0.1:41999"  # 无服务监听的端口
    ns.cfg["relay2_timeout"] = 0.6
    ns._running = True

    relay_th = threading.Thread(target=relay.ntp_relay2_loop, daemon=True)  # 设置/更新变量值
    relay_th.start()  # 启动应用层代理
    time.sleep(0.5)  # 等待代理绑定端口

    try:  # 开启异常捕获块，保护易错代码
        pkt = bytearray(48)
        pkt[0] = (0 << 6) | (4 << 3) | 3
        pkt[40:48] = struct.pack("!II", 1, 2)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 设置/更新变量值
        s.settimeout(2.0)  # 设置套接字超时
        s.sendto(bytes(pkt), ("127.0.0.1", T_RELAY2_PORT))
        try:  # 开启异常捕获块，保护易错代码
            s.recvfrom(128)  # 不应收到任何应答
            assert False, "目标不可达时竟收到应答"
        except socket.timeout:  # 捕获异常，防止程序中断并记录
            pass  # 预期：下游超时
        s.close()  # 关闭套接字或文件
        assert relay._relay2_stats["errors"] >= 1  # 错误计数增加
        assert relay._relay2_stats["relayed"] == 0  # 无成功应答
    finally:  # 无论是否异常都执行，用于收尾
        ns._running = False  # 停止代理循环
        relay_th.join(timeout=3)  # 等待代理线程退出
        ns._running = True  # 恢复运行标志（供其他测试）
