# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】给车间设备（PLC）用的另一种"报时窗口"
# ======================================================================
# 有些设备不会用 NTP 问时间，只会用一种叫 Modbus 的老办法读"寄存器"
# （可以理解成设备上几个固定编号的小格子）。本文件就是把当前时间拆成
# 年、月、日、时、分、秒，分别放进这些格子里，设备来读就能拿到时间。
# 默认这个功能是关着的，开启后守在 5020 端口（不是 123）。
# 大致流程：等设备连上来 → 看它想读哪几个格子 → 按编号把时间/状态填好
# → 回给设备 → 顺手记一笔访问记录。
# 除了时间，还额外准备了几格"健康状态"：有没有告警、时间偏了多少、
# 连续几次对表失败等，方便监控系统一眼看出这台钟准不准。
# 关键判断：设置里 modbus_enabled 为假时，启动函数直接什么都不做。
# ======================================================================
"""Modbus 域（P3 拆分）：Modbus TCP 时间转发服务（功能码 03，读保持寄存器）。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

■ 本域负责什么
  把本机时间（经上游校准 + 按 display_tz_offset 换算的"显示时间"）暴露为
  Modbus TCP 保持寄存器，供 PLC/上位机直接读取；并额外提供 4 个告警/状态寄存器
  （告警状态字 / 当前偏移 / 连续同步失败轮数 / 系统状态码），对标硬件钟的干接点告警。

■ 本域会**读取**其它域的状态（这是它与 relay 域最大的不同）
  holdover 状态、同步失败轮数、slew 微调标志、授权状态、当前时间与偏移
  —— 全部通过 `ns.xxx` 属性访问取得（原因见 alarm.py 文件头：cfg 会被整体替换）。

与主模块的约定（详见 alarm.py 文件头的完整说明）
--------------------------------------------------------------
1) 本域状态（MODBUS_* 常量 / _modbus_* 变量）在本文件内是普通模块级全局；
   **域外（api_status / api_metrics / api_modbus_clients / /ready 探针 /
   授权到期停机 / main 退出）一律以 `modbus.xxx` 访问** —— 写在主模块里
   就是第二个副本，两边各自漂移（面板永远显示 0 且零报错）。
2) 仍留在主模块的东西（cfg / _running / 时钟与授权查询函数）
   一律按属性写 `ns.xxx`。
3) 本模块顶部 `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
   **不得在导入期访问 ns 的任何属性**。
4) `log_modbus_request()` 与 `_modbus_requests_total` 一并下沉到本模块：
   前者是"本域的行为"（唯一调用者是本域的请求处理函数），后者是它的计数；
   二者内部用到的数据库队列（ns._db_queue / storage._db / storage._db_lock）仍留在主模块或归 storage 域。
"""
import collections  # 限流用的 deque
import ctypes  # 端口冲突弹窗的 Win32 调用
import logging
import queue  # 请求日志入队满时捕获 queue.Full
import socket  # TCP 监听
import struct  # MBAP/PDU 报文打包解析
import sys  # 非 Windows 平台的 stderr 输出
import threading  # 每连接一个线程 + 统计字典锁
import time  # 请求时间戳与限流窗口

import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）
import storage  # 该域的状态/函数已搬到域模块
import licensing  # 该域的状态/函数已搬到域模块
import holdover  # 该域的状态/函数已搬到域模块
import upstream  # 该域的状态/函数已搬到域模块

# ======================================================================
# Modbus TCP 时间转发服务
# ======================================================================
# 功能码 03（读保持寄存器），数据格式 word（16 位大端）
# 寄存器排布（偏移基于 modbus_base_addr）：
#   +0 年（如 2026）  +1 月  +2 日  +3 时  +4 分  +5 秒
#   +6 毫秒（0~999）  +7 星期（1=周一 … 7=周日）
# 告警状态字扩展（PLC 可直接读取告警状态，对标硬件钟的干接点告警）：
#   +8  告警状态字（位标志，见 _modbus_status_word 注释）
#   +9  当前偏移（有符号 int16，单位 ms，负值按二进制补码存储）
#   +10 连续上游同步失败轮数（uint16）
#   +11 系统状态码（0=正常 1=holdover保持中 2=holdover超时 3=未同步 4=授权停止）
# 时间源与 NTP 授时一致（served_now()，含上游偏移校准）
MODBUS_REG_COUNT = 12            # 保持寄存器总数：8 个时间 word + 4 个状态 word
_modbus_stats = {"requests": 0, "errors": 0}   # 累计请求数/错误数，用于面板统计
# 客户端信息字典：键为客户端 IP，值为该 IP 的统计信息
# port=最近源端口 count=累计请求数 first_seen=首次请求时间戳 last_seen=最近请求时间戳
_modbus_clients = {}  # Modbus 客户端信息字典（IP -> 统计信息）
_modbus_active_conns = {}        # {ip: 当前活跃连接数}，用于判断 Modbus 客户端是否在线
# Modbus 速率限制日志（IP -> 最近请求时间戳队列）
_modbus_rate_log = {}            # {ip: collections.deque of float timestamps}，按 IP 记录请求时间戳
# Modbus 速率限制字典的锁
_modbus_rate_lock = threading.Lock()  # 保护 _modbus_active_conns / _modbus_rate_log 的锁
# Modbus 统计数据的锁
_modbus_stats_lock = threading.Lock()          # 保护上面三个统计字典的线程锁
_modbus_bound = False            # 标记 Modbus TCP 监听是否成功绑定端口
# Modbus 最近错误（面板展示 Modbus 服务异常）
_modbus_last_error = ""          # 最近一次绑定/运行失败的错误文本，面板可展示
# Modbus 是否启用 TLS（配置项 modbus_tls 加载后的值）
_modbus_tls = threading.local()  # 线程局部变量：保存当前连接的对端地址，供请求记录使用
_modbus_server_socket = None     # Modbus TCP 监听 socket（供授权到期时强制关闭）

# Modbus 请求累计计数（Prometheus 指标 modbus_requests_total 的唯一取值来源）
_modbus_requests_total = 0


def log_modbus_request(client_ip: str, client_port: int, unit_id: int, func_code: int,
                       start_addr: int, quantity: int, exception: int = None):
    """记录一次 Modbus TCP 请求到数据库。

    同 log_request：v1.2.7 改为入队 + 后台批量 flush，主循环无磁盘 IO。
    """
    global _modbus_requests_total
    _modbus_requests_total += 1  # Prometheus 计数器：Modbus 请求总数
    now = time.time()  # 记录请求时间戳
    # 入队元组：("MB", (ts, ip, port, unit_id, func_code, start_addr, quantity, exception))
    item = ("MB", (now, client_ip, client_port, unit_id, func_code, start_addr, quantity, exception))
    try:
        ns._db_queue.put_nowait(item)  # 非阻塞入队
    except queue.Full:  # 队列满，降级同步写
        try:
            with storage._db_lock:
                storage._db.execute(
                    "INSERT INTO modbus_requests (ts, client_ip, client_port, unit_id, func_code, start_addr, quantity, exception) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    item[1],
                )
                storage._db.commit()
        except Exception as e:
            logging.warning("Modbus 请求日志降级同步写也失败：%s", e)


def _modbus_time_registers() -> list:
    """按 年/月/日/时/分/秒/毫秒/星期 生成 8 个 word 寄存器值（大端语义由打包处保证）。

    时间使用配置的显示时区（display_tz_offset，默认中国 UTC+8），
    与操作系统本地时区解耦——上位机 OS 设为任意时区都不影响寄存器输出。
    """
    # 通过 served_local_dt() 获取经上游校准且按显示时区换算的当前时间
    dt = ns.served_local_dt()
    # weekday() 返回 0=周一；isoweekday() 返回 1=周一 … 7=周日，采用后者更直观
    return [dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second,
            int(dt.microsecond / 1000), dt.isoweekday()]


# 告警状态字位定义（+8 寄存器），PLC 可按位判断或直接测试 bit15 综合告警位
MODBUS_ALARM_SYNC_FAIL = 0x0001    # bit0：上游同步失败（连续失败轮数超阈值）
MODBUS_ALARM_OFFSET = 0x0002       # bit1：时间偏差超阈值
# Modbus 告警寄存器 bit0：处于 holdover 保持模式
MODBUS_ALARM_HOLDOVER = 0x0004     # bit2：holdover 保持中（上游全断）
# Modbus 告警寄存器 bit3：holdover 超时精度失效
MODBUS_ALARM_HOLDOVER_EXPIRED = 0x0008  # bit3：holdover 已超时（精度失效）
# Modbus 告警寄存器 bit1：尚未首次成功同步
MODBUS_ALARM_NOT_SYNCED = 0x0010   # bit4：未同步（从未同步成功，且非本地时钟模式）
# Modbus 告警寄存器 bit2：正在进行时钟微调
MODBUS_ALARM_SLEW = 0x0020         # bit5：slew 微调进行中（信息位，非故障）
MODBUS_ALARM_LICENSE = 0x0040      # bit6：授权异常（未激活/已停止/剩余 ≤7 天）
MODBUS_ALARM_TIME_QUALITY = 0x0080  # bit7：时间质量已降级或不可信（NTP 应答已标降级）
MODBUS_ALARM_MASTER = 0x8000       # bit15：综合告警（bit0~bit4、bit6、bit7 任一置位）


def _modbus_status_word() -> int:
    """计算 Modbus 告警状态字（bit flags），供 +8 寄存器与单测使用。"""
    word = 0  # 状态字初始为 0
    # bit0：连续同步失败超阈值
    fail_th = int(ns.cfg.get("alarm_sync_fail_threshold", 0))
    if fail_th > 0 and ns._sync_fail_count >= fail_th:
        word |= MODBUS_ALARM_SYNC_FAIL
    # bit1：时间偏差超阈值
    off_th = int(ns.cfg.get("alarm_offset_threshold_ms", 0))
    if off_th > 0 and abs(ns.get_offset()) * 1000.0 > off_th:
        word |= MODBUS_ALARM_OFFSET
    # bit2/bit3：holdover 状态
    if holdover._holdover:
        word |= MODBUS_ALARM_HOLDOVER
    if holdover._holdover_expired:
        word |= MODBUS_ALARM_HOLDOVER_EXPIRED
    # bit4：未同步（local 模式下无上游概念，不报未同步）
    if not ns._synced and ns.cfg.get("clock_source", "upstream") != "local":
        word |= MODBUS_ALARM_NOT_SYNCED
    # bit5：slew 微调进行中（信息位）
    if upstream._slew_active:
        word |= MODBUS_ALARM_SLEW
    # bit6：授权异常（未激活/服务已停止，或剩余天数 ≤7 天）
    days_left = licensing.license_days_left()
    if not licensing._activated or (days_left is not None and 0 <= days_left <= 7):
        word |= MODBUS_ALARM_LICENSE
    # bit7：时间质量降级。NTP 应答里已经标了"降级 / 不可同步"，
    # PLC 也能从干接点状态字直接看到，不必只会读 NTP 报文。
    try:
        import redundancy  # 局部导入：降级等级归冗余域所有
        if redundancy.degrade_level() != "normal":
            word |= MODBUS_ALARM_TIME_QUALITY
    except Exception:
        pass  # 取不到等级时不影响其它告警位
    # bit15：综合告警位（除信息位 bit5 外任一告警置位）
    if word & ~MODBUS_ALARM_SLEW:
        word |= MODBUS_ALARM_MASTER
    return word


def _modbus_status_code() -> int:
    """计算系统状态码（+11 寄存器）：0=正常 1=holdover 2=holdover超时 3=未同步 4=授权停止。"""
    if not licensing._activated:
        return 4  # 授权停止（NTP/Modbus 即将或已经停止）
    if holdover._holdover_expired:
        return 2  # holdover 超时，精度失效
    if holdover._holdover:
        return 1  # holdover 保持中
    if not ns._synced and ns.cfg.get("clock_source", "upstream") != "local":
        return 3  # 未同步
    return 0  # 正常


def _modbus_status_registers() -> list:
    """生成 4 个告警/状态寄存器值（+8 ~ +11）。

    +9 偏移寄存器：有符号毫秒值按二进制补码存入 16 位 word（PLC 侧按 int16 解析）。
    """
    offset_ms = int(round(ns.get_offset() * 1000.0))  # 当前偏移（毫秒，有符号）
    offset_ms = max(-32000, min(32000, offset_ms))  # 钳制在 int16 安全范围内
    return [
        _modbus_status_word(),            # +8 告警状态字
        offset_ms & 0xFFFF,               # +9 偏移（补码）
        min(ns._sync_fail_count, 0xFFFF),    # +10 连续失败轮数
        _modbus_status_code(),            # +11 系统状态码
    ]


def _modbus_exception(req: bytes, unit: int, func: int, exc_code: int) -> bytes:
    """构造 Modbus 异常响应（功能码 | 0x80），供非法功能码或非法地址时返回。"""
    # 从请求 MBAP 头部复制事务标识 tid、协议标识 pid（均为网络字节序）
    tid, pid, _len = struct.unpack("!HHH", req[:6])
    # 异常 PDU：异常功能码 = 原功能码 | 0x80，后跟异常码
    pdu = bytes([func | 0x80, exc_code])
    # MBAP 头部：tid(2)+pid(2)+length(2，这里固定为 5=1 单元标识+1 功能码+1 异常码)+unit(1)
    return struct.pack("!HHHB", tid, pid, 5, unit) + pdu


def _modbus_handle_request(req: bytes) -> bytes:
    """解析一条 MBAP 请求并返回响应；仅支持功能码 03（读保持寄存器）。"""
    # MBAP(7 字节) + 功能码(1) + 起始地址(2) + 数量(2) = 12 字节，不足则不是完整帧
    if len(req) < 12:
        return b""
    # 解析 MBAP 头部与 PDU 前部：tid/pid/length/unit/func
    tid, pid, length, unit, func = struct.unpack("!HHHBB", req[:8])
    # Modbus TCP 的协议标识必须为 0，否则不是 Modbus TCP 协议，静默丢弃
    if pid != 0:
        return b""
    # length 字段表示后续 PDU 长度（含 unit），合法范围 1~256；异常则返回 0x03 非法数据值
    if length < 1 or length > 256:
        return _modbus_exception(req, unit, func, 0x03)
    # 非本从站地址不响应（保持静默，符合 Modbus 规范，避免误响应其他设备请求）
    if unit != int(ns.cfg["modbus_unit_id"]):
        return b""
    # 解析起始地址和读取数量（均为网络字节序 16 位无符号）
    start_addr, qty = struct.unpack("!HH", req[8:12])
    # 从全局配置读取保持寄存器起始偏移
    base = int(ns.cfg["modbus_base_addr"])
    addr = getattr(_modbus_tls, "addr", ("?", 0))
    ip, port = addr[0], addr[1]
    # 仅支持功能码 03；其他功能码返回异常 0x01（非法功能码）
    if func != 0x03:
        log_modbus_request(ip, port, unit, func, start_addr, qty, 0x01)
        return _modbus_exception(req, unit, func, 0x01)
    # 校验读取范围：数量必须合法，且起止地址必须落在本从站支持的寄存器区间内
    # Modbus 规范单次最多 125 个保持寄存器；超过按 0x03 非法数据值处理
    if qty < 1 or qty > 125:
        log_modbus_request(ip, port, unit, func, start_addr, qty, 0x03)
        return _modbus_exception(req, unit, func, 0x03)  # 非法数据值
    if qty > MODBUS_REG_COUNT or start_addr < base \
            or start_addr + qty > base + MODBUS_REG_COUNT:
        log_modbus_request(ip, port, unit, func, start_addr, qty, 0x02)
        return _modbus_exception(req, unit, func, 0x02)  # 非法数据地址
    # 请求速率限制：单 IP 在窗口内请求数超过阈值则返回 0x06 Server Device Busy
    if _modbus_check_rate_limit(ip):
        logging.warning("Modbus 客户端 %s 请求频率过高，返回 Server Device Busy", ip)
        log_modbus_request(ip, port, unit, func, start_addr, qty, 0x06)
        return _modbus_exception(req, unit, func, 0x06)  # Server Device Busy
    # 记录一次有效请求，用于面板展示客户端连接信息
    _modbus_note_request(addr)
    log_modbus_request(ip, port, unit, func, start_addr, qty, None)
    # 生成当前时间的 8 个寄存器值 + 4 个告警/状态寄存器值
    regs = _modbus_time_registers() + _modbus_status_registers()
    # 计算请求起始地址相对于基址的偏移
    offset = start_addr - base
    # 构造响应数据：1 字节字节数 + 每个寄存器 2 字节大端 word
    payload = struct.pack("!B", qty * 2) + b"".join(
        struct.pack("!H", regs[offset + i]) for i in range(qty)  # 按指定格式打包数据为大端字节
    )
    # PDU = 功能码 + 数据体
    pdu = bytes([func]) + payload
    # MBAP 头部：length = len(pdu) + 1（加 unit 本身占 1 字节）
    resp = struct.pack("!HHHB", tid, pid, len(pdu) + 1, unit) + pdu
    # 更新统计计数
    with _modbus_stats_lock:
        _modbus_stats["requests"] += 1
    return resp


def _modbus_check_rate_limit(ip: str) -> bool:
    """检查单个 IP 是否超过 Modbus 请求速率限制。返回 True 表示应限流。"""
    limit = int(ns.cfg.get("modbus_rate_limit", 0))  # 0 表示不限流
    if limit <= 0:
        return False
    window = float(ns.cfg.get("modbus_rate_window", 1.0))
    now = time.time()
    with _modbus_rate_lock:
        q = _modbus_rate_log.get(ip)
        if q is None:
            q = collections.deque()
            _modbus_rate_log[ip] = q
        # 移除窗口外的旧时间戳
        while q and q[0] < now - window:
            q.popleft()  # 从队列左侧弹出元素
        # 当前窗口内请求数已达上限
        if len(q) >= limit:
            return True
        q.append(now)  # 在队列右侧追加元素
    return False


def _modbus_note_request(addr):
    """记录一次有效请求对应的客户端信息（IP/源端口/次数/首见/最近）。"""
    # 从地址元组中提取 IP 和源端口
    ip, port = addr[0], addr[1]
    # 取当前时间戳作为首次/最近请求时间
    now = time.time()
    with _modbus_stats_lock:
        c = _modbus_clients.get(ip)
        if c is None:
            # 新 IP 首次出现：初始化全部字段
            _modbus_clients[ip] = {"port": port, "count": 1,
                                   "first_seen": now, "last_seen": now}
        else:
            # 已存在则更新源端口、计数、最近请求时间
            c["port"] = port
            c["count"] += 1
            c["last_seen"] = now


def _modbus_client_handler(conn: socket.socket, addr):
    """单个 Modbus TCP 客户端连接的读取循环（同一连接可收发多帧）。"""
    ip = addr[0]
    max_total = int(ns.cfg.get("modbus_max_connections", 0))  # 0 表示不限
    max_per_ip = int(ns.cfg.get("modbus_max_conn_per_ip", 0))  # 0 表示不限
    # 在连接建立阶段检查并发连接数限制，超限则拒绝并关闭连接
    with _modbus_rate_lock:
        if max_total > 0 and sum(_modbus_active_conns.values()) >= max_total:
            logging.warning("Modbus 总并发连接数已达上限 %d，拒绝 %s:%d", max_total, ip, addr[1])
            conn.close()
            return
        per_ip = _modbus_active_conns.get(ip, 0)
        if max_per_ip > 0 and per_ip >= max_per_ip:
            logging.warning("Modbus 单 IP %s 并发连接数已达上限 %d，拒绝新连接", ip, max_per_ip)
            conn.close()
            return
        # 该 IP 的活跃连接数加 1，用于面板判断在线状态
        _modbus_active_conns[ip] = per_ip + 1
    # 将当前连接的对端地址存入线程局部变量，供请求处理函数读取
    _modbus_tls.addr = addr
    logging.info("Modbus 客户端已连接：%s:%d", addr[0], addr[1])
    # 设置读超时为 5 秒：无数据时抛出 socket.timeout，避免连接挂死
    conn.settimeout(5.0)  # 设置套接字超时
    buf = b""  # 接收缓冲区，累积未处理字节
    try:
        # 持续读取，直到服务停止或连接异常
        while ns._running:
            try:
                # 每次最多读取 1024 字节，足够覆盖多条 Modbus 短帧
                chunk = conn.recv(1024)
            except socket.timeout:
                # 5 秒内无数据属于正常心跳空闲，继续循环
                continue
            except OSError:
                # 连接被对端关闭或本端已 shutdown，结束循环
                break
            if not chunk:
                # 对端正常关闭连接，结束循环
                break
            # 追加到缓冲区，准备按 MBAP 长度切分完整帧
            buf += chunk
            # MBAP 帧切分：前 6 字节头部，其中第 5-6 字节为后续 PDU 长度
            while len(buf) >= 7:
                # 从 MBAP 头部解析 length 字段，得到 PDU 长度
                frame_len = 6 + struct.unpack("!H", buf[4:6])[0]
                # 缓冲区数据不足一条完整帧时退出内层循环，等待更多数据
                if len(buf) < frame_len:
                    break
                # 切分出完整帧，剩余字节留到下一次循环处理
                frame, buf = buf[:frame_len], buf[frame_len:]
                try:
                    # 处理该帧并发送响应
                    resp = _modbus_handle_request(frame)
                    if resp:
                        conn.sendall(resp)  # 发送全部数据到 TCP 连接
                except Exception as e:
                    # 记录异常但保持连接，不让单个坏帧断开整条 TCP
                    logging.warning("Modbus 处理请求出错 %s:%d -> %s", addr[0], addr[1], e)
                    with _modbus_stats_lock:
                        _modbus_stats["errors"] += 1
    finally:
        # 无论正常退出还是异常，都要关闭 socket 释放资源
        conn.close()
        with _modbus_rate_lock:
            # 该 IP 活跃连接数减 1，归零时从字典移除
            n = _modbus_active_conns.get(ip, 1) - 1
            if n <= 0:
                _modbus_active_conns.pop(ip, None)  # 弹出字典/列表元素
            else:
                _modbus_active_conns[ip] = n
        logging.info("Modbus 客户端已断开：%s:%d", ip, addr[1])


def _popup_port_conflict(port: int, err: str):
    """端口被占用时弹窗提示（Windows 桌面消息框；SYSTEM 账户下投向活动会话）。"""
    # 组装弹窗文本，包含端口、错误原因、解决方案
    msg = (f"NTP 授时服务器 - Modbus TCP 端口冲突\n\n"
           f"端口 {port} 被占用，Modbus 转发服务无法启动。\n\n"
           f"错误详情：{err}\n\n"
           f"请检查占用该端口的程序，或在 config.ini 的 [modbus] 段修改 modbus_port。")
    # 仅在 Windows 下弹窗；其他平台直接打印到 stderr
    if sys.platform == "win32":
        def _show():
            import ctypes
            import ctypes.wintypes
            MB_ICONERROR = 0x10      # 错误图标
            MB_SYSTEMMODAL = 0x1000  # 系统模态，确保窗口置顶
            # 优先投向当前活动用户会话（服务以 SYSTEM 运行时普通 MessageBox 不可见）
            try:
                wtsapi32 = ctypes.windll.wtsapi32   # Windows Terminal Services API
                kernel32 = ctypes.windll.kernel32   # 用于获取活动控制台会话 ID
                session_id = kernel32.WTSGetActiveConsoleSessionId()
                title = "NTP 授时服务器 - 端口冲突"
                resp = ctypes.wintypes.DWORD()      # 接收返回值，这里不等待故不关注
                ok = wtsapi32.WTSSendMessageW(
                    ctypes.wintypes.HANDLE(-1),     # WTS_CURRENT_SERVER_HANDLE：本地服务器
                    ctypes.wintypes.DWORD(session_id),  # 目标会话 ID
                    ctypes.wintypes.LPWSTR(title), len(title) * 2,  # 标题（UTF-16 长度按字节）
                    ctypes.wintypes.LPWSTR(msg), len(msg) * 2,      # 消息内容（UTF-16 长度按字节）
                    ctypes.wintypes.DWORD(MB_ICONERROR | MB_SYSTEMMODAL),  # 样式
                    ctypes.wintypes.DWORD(0),       # 超时 0 表示不等待用户点击
                    ctypes.byref(resp), ctypes.wintypes.BOOL(False),
                )
                if ok:
                    return  # WTSSendMessageW 成功，无需回退到 MessageBox
            except Exception:
                pass  # 某些系统可能缺少 WTS API，捕获后使用普通弹窗
            # 回退：普通控制台会话直接弹 MessageBox
            ctypes.windll.user32.MessageBoxW(0, msg, "NTP 授时服务器 - 端口冲突",
                                             MB_ICONERROR | MB_SYSTEMMODAL)
        # 在独立线程中弹窗，避免阻塞主服务循环
        threading.Thread(target=_show, daemon=True).start()  # 创建并启动线程
    else:
        print("\n" + "!" * 56 + f"\n{msg}\n" + "!" * 56 + "\n", file=sys.stderr)


def modbus_server_loop():
    """Modbus TCP 时间转发主循环（独立线程）。"""
    global _modbus_bound, _modbus_last_error, _modbus_server_socket   # 修改全局状态，供面板/日志查看
    port = int(ns.cfg["modbus_port"])           # 从配置读取监听端口
    _modbus_server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # 创建 TCP socket
    # 设置 SO_REUSEADDR，允许快速重启后复用端口，避免 TIME_WAIT 导致启动失败
    _modbus_server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        # 绑定到配置的地址和端口
        _modbus_server_socket.bind((ns.cfg["bind_addr"], port))  # 绑定套接字到地址和端口
        # 开始监听，backlog 按 max_connections 动态设置（至少 8），避免大量半连接堆积
        max_total = int(ns.cfg.get("modbus_max_connections", 0))
        backlog = max(8, max_total) if max_total > 0 else 8
        _modbus_server_socket.listen(backlog)  # 开始监听传入连接
    except PermissionError:
        # 通常是因为绑定 1024 以下端口但没有管理员权限
        _modbus_last_error = f"绑定 TCP {port} 权限不足（需管理员身份运行）"  # Modbus 最近一次绑定/运行失败的错误文本
        logging.error("Modbus：%s", _modbus_last_error)
        import alarm
        alarm.infra_failure("Modbus 端口绑定", "%s，PLC 读不到时间寄存器" % _modbus_last_error)
        _modbus_server_socket.close()
        _modbus_server_socket = None
        _popup_port_conflict(port, "权限不足，请以管理员身份运行")
        return
    except OSError as e:
        # 常见原因是端口已被其他进程占用
        _modbus_last_error = f"绑定 TCP {port} 失败：{e}"  # Modbus 最近一次绑定/运行失败的错误文本
        logging.error("Modbus：%s（端口可能被占用）", _modbus_last_error)
        import alarm
        alarm.infra_failure("Modbus 端口绑定", "%s，PLC 读不到时间寄存器" % _modbus_last_error)
        _modbus_server_socket.close()
        _modbus_server_socket = None
        _popup_port_conflict(port, str(e))
        return
    _modbus_bound = True   # 标记绑定成功，面板显示运行中
    import alarm
    alarm.infra_recovered("Modbus 端口绑定", "Modbus TCP 端口已成功绑定")
    logging.info("Modbus TCP 时间转发已启动，监听 %s:%d，从站地址 %d，寄存器基址 %d",
                 ns.cfg["bind_addr"], port, int(ns.cfg["modbus_unit_id"]),
                 int(ns.cfg["modbus_base_addr"]))
    # 设置 accept 超时为 1 秒，使循环能定期检查 _running 退出标志
    _modbus_server_socket.settimeout(1.0)  # 设置套接字超时
    try:
        while ns._running:
            try:
                # 阻塞等待客户端连接，超时后回到循环顶部检查 _running
                conn, addr = _modbus_server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                # 监听 socket 被关闭，退出主循环
                break
            # 为每个客户端启动独立守护线程，支持并发多连接
            threading.Thread(target=_modbus_client_handler,  # 创建并启动线程
                             args=(conn, addr), daemon=True).start()
    finally:
        # 确保 socket 被关闭，释放端口
        try:
            _modbus_server_socket.close()
        except Exception:
            pass
        _modbus_server_socket = None
        _modbus_bound = False  # Modbus TCP 监听是否已成功绑定端口
        logging.info("Modbus TCP 服务已关闭")


_modbus_start_lock = threading.Lock()   # 保证 start_modbus_service 只启动一次的互斥锁
_modbus_started = False                 # 标记 Modbus 服务是否已启动


def start_modbus_service():
    """按配置启动 Modbus TCP 转发线程（仅启动一次）。"""
    global _modbus_started
    # 如果配置中禁用了 Modbus，直接跳过，不启动监听线程
    if not ns.cfg.get("modbus_enabled", False):
        logging.info("Modbus TCP 转发未启用（modbus_enabled=false）")
        return
    with _modbus_start_lock:
        # 二次检查，防止多线程竞争导致重复启动
        if _modbus_started:
            return
        _modbus_started = True
    # 启动后台守护线程运行 Modbus TCP 服务主循环
    threading.Thread(target=modbus_server_loop, daemon=True).start()  # 创建并启动线程
