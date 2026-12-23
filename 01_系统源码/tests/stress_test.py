# -*- coding: utf-8 -*-
"""NTP_Server 压力 / 稳定性测试脚本（独立运行，非 pytest）。

用法示例：
  # NTP 压测：目标 1000 请求/秒，持续 10 秒
  python stress_test.py --ntp --ntp-rate 1000 --duration 10

  # Modbus 压测：20 并发连接，每连接 200 次请求
  python stress_test.py --modbus --modbus-clients 20 --modbus-requests 200

  # 组合压测
  python stress_test.py --ntp --modbus --ntp-rate 500 --duration 30

输出指标：发送/接收/超时计数、实际吞吐（pps）、丢包率、平均/最大延迟。
"""
import argparse  # 导入 argparse 模块供本程序使用
import socket  # 导入 socket 模块供本程序使用
import struct  # 导入 struct 模块供本程序使用
import threading  # 导入 threading 模块供本程序使用
import time  # 导入 time 模块供本程序使用

NTP_EPOCH = 2208988800  # NTP 纪元偏移（1900 → 1970 秒数差）


# ======================================================================
# NTP UDP 压测
# ======================================================================
class NtpStats:  # 定义类，封装状态与行为
    """NTP 压测统计（线程安全计数器）"""

    def __init__(self):  # 定义函数 __init__()，封装相关逻辑
        self.lock = threading.Lock()  # 计数器锁
        self.sent = 0  # 已发送请求数
        self.received = 0  # 收到响应数
        self.timeouts = 0  # 超时未响应数
        self.latencies = []  # 成功请求的往返延迟列表（秒）

    def add_sent(self):  # 定义函数 add_sent()，封装相关逻辑
        with self.lock:  # 使用上下文管理器自动管理资源
            self.sent += 1  # 发送计数 +1

    def add_ok(self, latency: float):  # 定义函数 add_ok()，封装相关逻辑
        with self.lock:  # 使用上下文管理器自动管理资源
            self.received += 1  # 响应计数 +1
            self.latencies.append(latency)  # 记录延迟

    def add_timeout(self):  # 定义函数 add_timeout()，封装相关逻辑
        with self.lock:  # 使用上下文管理器自动管理资源
            self.timeouts += 1  # 超时计数 +1


def _ntp_worker(host: str, port: int, rate_per_thread: float, duration: float, stats: NtpStats):
    """单个 NTP 压测线程：按速率配额持续发送请求直到时长结束。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 创建 UDP 套接字
    sock.settimeout(1.0)  # 响应等待超时（超过视为丢包）
    interval = 1.0 / rate_per_thread if rate_per_thread > 0 else 0  # 每请求间隔
    deadline = time.time() + duration  # 压测截止时间
    while time.time() < deadline:  # 条件为真时持续循环
        pkt = bytearray(48)  # NTP 请求报文（48 字节）
        pkt[0] = (0 << 6) | (4 << 3) | 3  # LI=0, VN=4, Mode=3（客户端）
        ntp_ts = time.time() + NTP_EPOCH  # 当前 NTP 时间戳
        struct.pack_into("!II", pkt, 40, int(ntp_ts), int((ntp_ts % 1) * 2 ** 32))  # 填发送时戳
        t0 = time.time()  # 计时起点
        stats.add_sent()  # 发送计数
        try:  # 开启异常捕获块，保护易错代码
            sock.sendto(bytes(pkt), (host, port))  # 发送请求
            sock.recvfrom(48)  # 等待响应
            stats.add_ok(time.time() - t0)  # 记录成功与延迟
        except socket.timeout:  # 捕获异常，防止程序中断并记录
            stats.add_timeout()  # 记录超时
        if interval > 0:  # 条件判断：条件成立时执行
            time.sleep(interval)  # 速率控制
    sock.close()  # 关闭套接字或文件


def run_ntp_stress(host: str, port: int, rate: int, duration: float, threads: int):
    """运行 NTP 压测并输出统计报告。"""
    stats = NtpStats()  # 统计对象
    per_thread = rate / threads  # 每线程速率配额
    print(f"[NTP] 目标 {host}:{port}，总速率 {rate} pps × {duration}s（{threads} 线程）")  # 打印压测参数
    ts = [threading.Thread(target=_ntp_worker, args=(host, port, per_thread, duration, stats), daemon=True)  # 创建工作线程
          for _ in range(threads)]
    t0 = time.time()  # 计时起点
    for t in ts:  # 遍历循环处理集合元素
        t.start()  # 启动线程
    for t in ts:  # 遍历循环处理集合元素
        t.join()  # 等待线程结束
    elapsed = time.time() - t0  # 实际耗时
    loss = stats.timeouts / max(1, stats.sent) * 100  # 丢包率
    avg_lat = sum(stats.latencies) / max(1, len(stats.latencies)) * 1000  # 平均延迟（ms）
    max_lat = max(stats.latencies) * 1000 if stats.latencies else 0  # 最大延迟（ms）
    print(f"[NTP] 发送 {stats.sent} / 响应 {stats.received} / 超时 {stats.timeouts}")  # 打印计数
    print(f"[NTP] 实际吞吐 {stats.received / elapsed:.0f} pps，丢包率 {loss:.2f}%，"  # 打印吞吐与丢包
          f"平均延迟 {avg_lat:.2f} ms，最大延迟 {max_lat:.2f} ms")
    return stats.timeouts == 0 or loss < 1.0  # 丢包率 <1% 视为通过


# ======================================================================
# Modbus TCP 压测
# ======================================================================
class ModbusStats:  # 定义类，封装状态与行为
    """Modbus 压测统计"""

    def __init__(self):  # 定义函数 __init__()，封装相关逻辑
        self.lock = threading.Lock()  # 计数器锁
        self.ok = 0  # 成功请求数
        self.busy = 0  # 被限流拒绝数（Server Device Busy，属服务端保护行为）
        self.errors = 0  # 真实失败请求数（异常响应/连接中断）
        self.connect_errors = 0  # 连接失败数

    def add_ok(self):  # 定义函数 add_ok()，封装相关逻辑
        with self.lock:  # 使用上下文管理器自动管理资源
            self.ok += 1  # 成功计数 +1

    def add_busy(self):  # 定义函数 add_busy()，封装相关逻辑
        with self.lock:  # 使用上下文管理器自动管理资源
            self.busy += 1  # 限流计数 +1

    def add_error(self):  # 定义函数 add_error()，封装相关逻辑
        with self.lock:  # 使用上下文管理器自动管理资源
            self.errors += 1  # 失败计数 +1

    def add_conn_error(self):  # 定义函数 add_conn_error()，封装相关逻辑
        with self.lock:  # 使用上下文管理器自动管理资源
            self.connect_errors += 1  # 连接失败计数 +1


def _modbus_worker(host: str, port: int, unit_id: int, requests: int, stats: ModbusStats):
    """单个 Modbus 压测线程：建立一条连接并连续发送 FC03 读请求。

    响应分类：
    - FC=0x03：正常响应 → ok
    - FC=0x83 且异常码=0x06（Server Device Busy）：被服务端限流 → busy（保护行为，非故障）
    - 其他：真实错误 → errors
    """
    try:  # 开启异常捕获块，保护易错代码
        sock = socket.create_connection((host, port), timeout=3.0)  # 建立 TCP 连接
        sock.settimeout(2.0)  # 响应超时
    except OSError:  # 捕获异常，防止程序中断并记录
        stats.add_conn_error()  # 记录连接失败
        return  # 结束函数返回 None
    for i in range(requests):  # 遍历循环处理集合元素
        req = struct.pack("!HHHBBHH", i & 0xFFFF, 0, 6, unit_id, 3, 0, 8)  # FC03 读 8 寄存器
        try:  # 开启异常捕获块，保护易错代码
            sock.sendall(req)  # 发送请求
            resp = sock.recv(260)  # 接收响应
            if len(resp) >= 9 and resp[7] == 3:  # 条件判断：功能码回显正常
                stats.add_ok()  # 成功计数
            elif len(resp) >= 9 and resp[7] == 0x83 and resp[8] == 0x06:  # 上一条件不成立时继续判断本条件
                stats.add_busy()  # Server Device Busy（限流保护）
            else:  # 以上条件均不成立时执行
                stats.add_error()  # 其他异常响应
        except OSError:  # 捕获异常，防止程序中断并记录
            stats.add_error()  # 记录失败
            break  # 连接断开则退出本线程
    sock.close()  # 关闭套接字或文件


def run_modbus_stress(host: str, port: int, unit_id: int, clients: int, requests: int):
    """运行 Modbus 压测并输出统计报告。"""
    stats = ModbusStats()  # 统计对象
    print(f"[Modbus] 目标 {host}:{port}，并发连接 {clients} × 每连接 {requests} 请求")  # 打印压测参数
    ts = [threading.Thread(target=_modbus_worker, args=(host, port, unit_id, requests, stats), daemon=True)  # 创建工作线程
          for _ in range(clients)]
    t0 = time.time()  # 计时起点
    for t in ts:  # 遍历循环处理集合元素
        t.start()  # 启动线程
    for t in ts:  # 遍历循环处理集合元素
        t.join()  # 等待线程结束
    elapsed = time.time() - t0  # 实际耗时
    total = stats.ok + stats.busy + stats.errors  # 总请求数
    print(f"[Modbus] 成功 {stats.ok} / 限流拒绝 {stats.busy} / 真实失败 {stats.errors} / 连接失败 {stats.connect_errors}")  # 打印计数
    print(f"[Modbus] 实际吞吐 {stats.ok / max(0.01, elapsed):.0f} req/s，"  # 打印吞吐
          f"成功率 {stats.ok / max(1, total) * 100:.2f}%（限流占比 {stats.busy / max(1, total) * 100:.2f}%）")
    # 判定：真实失败率 <1% 即通过（被限流是服务端的正常保护行为，不计为故障）
    return stats.connect_errors == 0 and stats.errors / max(1, total) < 0.01  # 返回结果给调用方


# ======================================================================
# 主入口
# ======================================================================
def main():  # 定义函数 main()，封装相关逻辑
    ap = argparse.ArgumentParser(description="NTP_Server 压力测试工具")  # 创建参数解析器
    ap.add_argument("--host", default="127.0.0.1", help="目标主机（默认 127.0.0.1）")  # 添加参数
    ap.add_argument("--ntp", action="store_true", help="执行 NTP UDP 压测")  # 添加参数
    ap.add_argument("--ntp-port", type=int, default=1123, help="NTP 端口（默认 1123，--test 模式端口）")  # 添加参数
    ap.add_argument("--ntp-rate", type=int, default=200, help="NTP 目标请求速率（请求/秒）")  # 添加参数
    ap.add_argument("--ntp-threads", type=int, default=4, help="NTP 压测线程数")  # 添加参数
    ap.add_argument("--duration", type=float, default=10.0, help="NTP 压测时长（秒）")  # 添加参数
    ap.add_argument("--modbus", action="store_true", help="执行 Modbus TCP 压测")  # 添加参数
    ap.add_argument("--modbus-port", type=int, default=5020, help="Modbus 端口（默认 5020）")  # 添加参数
    ap.add_argument("--modbus-unit", type=int, default=1, help="Modbus 从站地址（默认 1）")  # 添加参数
    ap.add_argument("--modbus-clients", type=int, default=10, help="Modbus 并发连接数")  # 添加参数
    ap.add_argument("--modbus-requests", type=int, default=100, help="每连接请求数")  # 添加参数
    args = ap.parse_args()  # 解析命令行

    if not args.ntp and not args.modbus:  # 条件判断：条件成立时执行
        ap.error("请至少指定 --ntp 或 --modbus 之一")  # 未指定压测类型
    ok = True  # 总体通过标志
    if args.ntp:  # 条件判断：条件成立时执行
        ok = run_ntp_stress(args.host, args.ntp_port, args.ntp_rate, args.duration, args.ntp_threads) and ok  # NTP 压测
    if args.modbus:  # 条件判断：条件成立时执行
        ok = run_modbus_stress(args.host, args.modbus_port, args.modbus_unit, args.modbus_clients, args.modbus_requests) and ok  # Modbus 压测
    print("=" * 50)  # 打印分隔线
    print(f"压测结果: {'通过' if ok else '存在异常（见上方统计）'}")  # 打印结论
    raise SystemExit(0 if ok else 1)  # 以退出码反映结果


if __name__ == "__main__":  # 条件判断：条件成立时执行
    main()  # 脚本直接执行时进入主入口
