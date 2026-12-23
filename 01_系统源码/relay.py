# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】"帮忙转发对时请求"的两种做法
# ======================================================================
# 有些网络里设备不能直接访问外网的标准钟，需要本程序帮忙转一下。
# 这里放着两种完全不同的转发方式，各有自己的开关，同时开也互不影响：
#   · 第一种（函数名带 relay、不带 2）：收到设备的时间请求，原封不动
#     转给上游钟，拿到答复也原封不动送回设备，自己不改内容。
#   · 第二种（函数名带 relay2）：自己去问上游钟，然后按本机时间重新
#     写一份答复给设备，相当于"代查代答"。
# 大致流程都是：守在指定端口收请求 → 按各自方式处理 → 回包 → 记统计。
# 关键判断：relay_enabled / relay2_enabled 分别控制两套功能，没开时对应
# 线程根本不会启动。别把这两套代码当成重复实现去合并。
# ======================================================================
"""转发域（P3 拆分）：NTP 转发代理的两种独立形态。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

★ 重要：这里装的是**两种互不相同的转发形态**，不是同一功能的两次迭代 ——
  形态一 relay  ：UDP 报文**原样转发**（不改内容，Origin Timestamp 保持设备原值，
                  认证 MAC 不受影响）→ 配置段 [relay]，键 relay_*。
  形态二 relay2 ：**应用层代查代答**（本机作为客户端去查上游，再按本机时钟构造应答，
                  可对下游做时钟校正）→ 配置段 [relay2]，键 relay2_*。
  两者各有独立的配置键、函数、统计字典与 Prometheus 指标，可同时开启、互不干扰。
  （历史教训：曾有人把它们当成"重复实现"打算合并 —— 见 tests/test_relay.py 与
   tests/test_relay2.py 顶部说明，两份测试同样不得合并。）

与主模块的约定（详见 alarm.py 文件头的完整说明，此处只列要点）
--------------------------------------------------------------
1) 本域状态（`_relay_*` / `_relay2_*`）在本文件内是普通模块级全局，域内正常读写；
   但**域外（api_status / api_metrics / 授权到期停机 / main）要以 `relay.xxx` 访问**，
   因为属性的真正所有者是本模块 —— 写在主模块里就是第二个副本，两边会各自漂移。
2) 仍留在主模块的东西（cfg / _running / 协议常量 / query_upstream / unix_to_ntp）
   一律按属性写 `ns.xxx`，原因同样见 alarm.py：`cfg` 会被整体替换，导入即失联。
3) 本模块顶部 `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
   **不得在导入期访问 ns 的任何属性**。
"""
import logging
import socket  # UDP 监听与转发
import struct  # NTP 报文的时间戳字段打包
import threading  # 统计字典线程锁与 relay2 缓存锁
import time  # 超时与时间戳

import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）


import upstream  # 该域的状态/函数已搬到域模块
# ======================================================================
# NTP 转发代理（形态一：UDP 报文原样转发）
# ======================================================================
# 工作原理：
#   下位机 → 本机监听端口（relay_listen_port）→ 报文原样转发到目标 NTP 服务器
#   → 目标响应按 Origin Timestamp（响应 24:32 字节 = 请求 40:48 字节）匹配
#   → 原样回发给对应下位机。
# 特点：报文内容不修改，Origin Timestamp 保持设备原值，认证 MAC 不受影响。
_relay_stats = {"relayed": 0, "timeouts": 0, "errors": 0}  # 转发成功/超时/错误计数
_relay_stats_lock = threading.Lock()  # 统计字典线程锁
# NTP Relay 模式 socket（监听 NTP 包并转发到下游客户端）
_relay_socket = None                  # 转发代理监听 socket（授权到期时强制关闭）


def parse_relay_target(raw: str):
    """解析转发目标配置 "host[:port]" 为 (host, port)（纯函数，便于单测）。

    未指定端口时默认 123；格式错误返回 None。
    """
    raw = (raw or "").strip()
    if not raw:
        return None
    if ":" in raw:
        host, port_str = raw.rsplit(":", 1)  # 按最后一个冒号分割
        try:
            port = int(port_str)
        except ValueError:
            return None
    else:
        host, port = raw, 123  # 默认 NTP 端口
    if not host or not (1 <= port <= 65535):
        return None
    return host, port


def ntp_relay_loop():
    """NTP 转发代理主循环：监听下游请求，原样转发到目标服务器并回发响应。

    实现要点：
    - 单上游 socket 复用：所有转发共用一个到目标的 socket，pending 表按
      Origin Timestamp（请求 40:48 字节）匹配响应（响应 24:32 字节）归属；
    - select 双 socket 轮询：监听 socket 与上游 socket 统一事件循环；
    - pending 条目带超时清理，防止目标无响应时表无限增长；
    - 目标域名解析失败不退出线程，每 30 秒重试（目标可能临时不可达）。
    """
    global _relay_socket
    import select  # 局部导入 select（I/O 多路复用）

    # ---- 解析并解析目标地址（失败时延迟重试，不杀线程）----
    target = parse_relay_target(ns.cfg.get("relay_target", ""))
    if not target:
        logging.error("NTP 转发代理：relay_target 未配置或格式错误（应为 host[:port]），代理未启动")
        return
    try:
        target_addr = (socket.gethostbyname(target[0]), target[1])  # 域名解析为 IP
    except OSError as e:
        logging.error("NTP 转发代理：目标 %s 解析失败（%s），30 秒后由热重载重试", ns.cfg["relay_target"], e)
        time.sleep(30)  # 等待配置修正（热重载会重启本线程的场景由外部控制）
        return

    # ---- 绑定监听 socket ----
    listen = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # 允许地址复用
    try:
        listen.bind((ns.cfg["bind_addr"], int(ns.cfg["relay_listen_port"])))  # 绑定监听端口
    except OSError as e:
        logging.error("NTP 转发代理：无法绑定 UDP %d（%s）", ns.cfg["relay_listen_port"], e)
        import alarm
        alarm.infra_failure("NTP 转发端口绑定",
                            "relay UDP %s 绑定失败：%s" % (ns.cfg["relay_listen_port"], e))
        listen.close()
        return
# NTP Relay 模式 socket（监听 NTP 包并转发到下游客户端）
    _relay_socket = listen  # 记录监听 socket（授权到期时强制关闭）
    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 上游 socket（复用）
    upstream.setblocking(False)  # 非阻塞，配合 select 使用
    listen.setblocking(False)  # 非阻塞，配合 select 使用
    pending = {}  # {origin_ts_bytes: (client_addr, expiry)} 待匹配响应表
    logging.info("NTP 转发代理已启动：监听 UDP %s:%d → 目标 %s:%d",
                 ns.cfg["bind_addr"], ns.cfg["relay_listen_port"], target_addr[0], target_addr[1])
    timeout_s = max(0.5, float(ns.cfg.get("relay_timeout", 3.0)))  # 响应等待超时

    try:
        while ns._running:
            now = time.time()  # 当前时间
            # 清理过期 pending（目标超时未响应）
            expired = [k for k, (addr, exp) in pending.items() if exp <= now]
            for k in expired:
                del pending[k]  # 删除过期条目
                with _relay_stats_lock:
                    _relay_stats["timeouts"] += 1  # 超时计数
            if expired:
                logging.debug("NTP 转发代理：%d 条转发超时（目标 %s 未响应）", len(expired), ns.cfg["relay_target"])

            try:
                readable, _, _ = select.select([listen, upstream], [], [], 1.0)
            except (OSError, ValueError):
                break  # socket 被外部关闭（授权到期），退出循环

            for sock in readable:  # 遍历就绪 socket
                if sock is listen:
                    # ---- 下游设备请求：登记 pending 并原样转发到目标 ----
                    try:
                        data, client_addr = listen.recvfrom(2048)
                    except OSError:
                        continue
                    if len(data) < 48:
                        continue  # 非标准 NTP 报文，丢弃
                    origin = data[40:48]  # 客户端发送时戳（响应匹配键）
                    pending[origin] = (client_addr, now + timeout_s)  # 登记待匹配
                    try:
                        upstream.sendto(data, target_addr)  # 原样转发到目标
                    except OSError as e:
                        del pending[origin]  # 转发失败，移除登记
                        with _relay_stats_lock:
                            _relay_stats["errors"] += 1  # 错误计数
                        logging.warning("NTP 转发代理：转发到目标失败：%s", e)
                else:  # 上游响应
                    # ---- 目标服务器响应：按 Origin Timestamp 匹配回对应下游 ----
                    try:
                        resp, _ = upstream.recvfrom(2048)
                    except OSError:
                        continue
                    if len(resp) < 48:
                        continue  # 非标准响应，丢弃
                    origin = resp[24:32]  # Origin Timestamp（= 原请求的 Transmit Timestamp）
                    entry = pending.pop(origin, None)  # 匹配 pending 条目
                    if entry:
                        try:
                            listen.sendto(resp, entry[0])  # 原样回发给下游设备
                            with _relay_stats_lock:
                                _relay_stats["relayed"] += 1  # 成功计数
                        except OSError:
                            pass  # 回发失败静默（客户端可能已断开）
    finally:
        try:
            listen.close()
            upstream.close()
        except Exception:
            pass
# NTP Relay 模式 socket（监听 NTP 包并转发到下游客户端）
        _relay_socket = None
        logging.info("NTP 转发代理已关闭")


# ======================================================================
# NTP 应用层代理（形态二：级联代理）
# ======================================================================
# 工作链路：
#   下位机 → 本机监听端口（relay2_listen_port）
#   → 本机作为 NTP 客户端向目标服务器发起一次新查询
#   → 以**目标时钟**为基准构造服务器应答回给下位机。
# 与形态一的区别：报文不转发，而是"代查代答"——下游同步的是目标的时间，
# 不要求本机时钟已同步；目标侧看到的客户端是本机（汇聚效应）。
_relay2_stats = {"relayed": 0, "errors": 0}  # 应答成功/查询失败计数
_relay2_stats_lock = threading.Lock()        # 统计字典线程锁
# NTP Relay2 模式 socket（同上，双实例支持）
_relay2_socket = None                        # 应用层代理监听 socket（授权到期时强制关闭）


def build_relay2_response(req_data: bytes, result: dict, t_target_recv: float,
                          t_req_local: float, t_resp_local: float) -> bytes:
    """根据目标查询结果，为下游请求构造 48 字节 NTP 服务器应答（纯函数，便于单测）。

    时钟映射原理：本机时钟与目标时钟可能存在偏差，不能直接填本机时间。
    以"收到目标响应的本地时刻 t_target_recv"为锚点，目标时钟 ≈
    server_time + (本地时刻 - t_target_recv)，应答中的接收/发送时戳均按
    目标时钟换算——下游设备计算出的偏差是相对目标时钟的，符合级联语义。

    :param req_data: 下游客户端的 NTP 请求报文（≥48 字节）
    :param result: upstream.query_upstream 返回的测量结果字典
    :param t_target_recv: 收到目标响应的本地时刻（time.time()）
    :param t_req_local: 收到下游请求的本地时刻
    :param t_resp_local: 发出下游应答的本地时刻
    """
    def target_clock(t_local: float) -> float:  # 本地时刻 → 目标时钟时刻
        return result["server_time"] + (t_local - t_target_recv)

    resp = bytearray(48)
    leap = result.get("leap", ns.LI_NO_WARNING) & 0x03  # 继承目标闰秒标志
    resp[0] = (leap << 6) | (ns.VN_VERSION << 3) | ns.MODE_SERVER
    resp[1] = min(15, int(result.get("stratum", 1)) + 1)  # 层级 = 目标层级 + 1
    resp[2] = 10          # Poll：2^10 = 1024s
    resp[3] = 0xE9        # Precision：-23（约 119ns）
    # 根延迟/根离散度：目标值叠加本机到目标的往返延迟，转为 16.16 定点
    root_delay = float(result.get("root_delay", 0.0)) + float(result.get("delay", 0.0))
    root_disp = float(result.get("root_dispersion", 0.0)) + 0.01  # 叠加少量本跳离散
    struct.pack_into("!I", resp, 4, min(0xFFFFFFFF, int(root_delay * 65536)))  # 将数据打包到指定缓冲区的偏移位置
    struct.pack_into("!I", resp, 8, min(0xFFFFFFFF, int(root_disp * 65536)))  # 将数据打包到指定缓冲区的偏移位置
    struct.pack_into("!I", resp, 12, ns.REF_ID)  # 参考源标识（本系统标识）
    resp[16:24] = ns.unix_to_ntp(result["server_time"])  # Reference Timestamp = 目标发送时刻
    if len(req_data) >= 48:
        resp[24:32] = req_data[40:48]  # Origin Timestamp：回显下游发送时戳
    resp[32:40] = ns.unix_to_ntp(target_clock(t_req_local))   # Receive：收到下游请求时的目标时钟
    resp[40:48] = ns.unix_to_ntp(target_clock(t_resp_local))  # Transmit：发出应答时的目标时钟
    return bytes(resp)


def ntp_relay2_loop():
    """NTP 应用层代理主循环：代下游向目标查询，以目标时钟应答。

    实现要点：
    - 每收到一个下游请求，向目标发起一次新的客户端查询（upstream.query_upstream）；
      1 秒内的连续请求复用最近一次查询结果（缓存），避免突发请求打爆目标；
    - 目标查询失败/超时时不应答（下游自然超时重试），并计错误数；
    - 目标为 Stratum 0（KOD 拒绝）时不应答；
    - 监听 socket 带 1 秒超时，循环检查 ns._running 标志优雅退出。
    """
    global _relay2_socket

    # ---- 解析目标地址（失败时延迟退出，与形态一同样容错）----
    target = parse_relay_target(ns.cfg.get("relay2_target", ""))
    if not target:
        logging.error("NTP 应用层代理：relay2_target 未配置或格式错误（应为 host[:port]），代理未启动")
        return
    try:
        target_ip = socket.gethostbyname(target[0])  # 域名解析为 IP
    except OSError as e:
        logging.error("NTP 应用层代理：目标 %s 解析失败（%s），30 秒后由热重载重试", ns.cfg["relay2_target"], e)
        time.sleep(30)  # 等待配置修正
        return
    target_server = f"{target_ip}:{target[1]}"  # query_upstream 接受的 "host:port" 形式

    # ---- 绑定监听 socket ----
    listen = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # 允许地址复用
    try:
        listen.bind((ns.cfg["bind_addr"], int(ns.cfg["relay2_listen_port"])))  # 绑定监听端口
    except OSError as e:
        logging.error("NTP 应用层代理：无法绑定 UDP %d（%s）", ns.cfg["relay2_listen_port"], e)
        import alarm
        alarm.infra_failure("NTP 应用层代理端口绑定",
                            "relay2 UDP %s 绑定失败：%s" % (ns.cfg["relay2_listen_port"], e))
        listen.close()
        return
    listen.settimeout(1.0)  # 接收超时，用于周期性检查退出标志
# NTP Relay2 模式 socket（同上，双实例支持）
    _relay2_socket = listen  # 记录监听 socket（授权到期时强制关闭）
    timeout_s = max(0.5, float(ns.cfg.get("relay2_timeout", 3.0)))  # 目标查询超时
    logging.info("NTP 应用层代理已启动：监听 UDP %s:%d → 目标 %s（代查代答，以下游同步目标时钟）",
                 ns.cfg["bind_addr"], ns.cfg["relay2_listen_port"], target_server)

    cache = None        # (result, t_target_recv) 最近一次目标查询缓存
    cache_lock = threading.Lock()  # 缓存读写锁
    try:
        while ns._running:
            try:
                data, client_addr = listen.recvfrom(2048)
            except socket.timeout:
                continue  # 超时仅用于检查 _running，继续循环
            except OSError:
                break  # socket 被外部关闭（授权到期），退出循环
            t_req = time.time()  # 收到下游请求的本地时刻
            if len(data) < 48:
                continue  # 非标准 NTP 报文，丢弃
            if (data[0] & 0x07) != ns.MODE_CLIENT:
                continue  # 只响应客户端模式请求

            # ---- 查询目标（1 秒缓存复用，避免突发请求打爆目标）----
            with cache_lock:
                if cache and (t_req - cache[1]) < 1.0:
                    result, t_target_recv = cache  # 复用缓存
                else:
                    result = upstream.query_upstream(target_server, timeout_s)  # 作为客户端查询目标
                    t_target_recv = time.time()  # 查询完成时刻（近似收到响应时刻）
                    if result and result.get("stratum", 0) > 0:
                        cache = (result, t_target_recv)  # 更新缓存（KOD 不缓存）

            if not result or result.get("stratum", 0) == 0:
                with _relay2_stats_lock:
                    _relay2_stats["errors"] += 1  # 查询失败计数
                logging.debug("NTP 应用层代理：目标 %s 查询失败或被拒绝，不应答下游 %s", target_server, client_addr[0])
                continue  # 目标不可达时不应答，下游自然超时重试

            # ---- 以目标时钟为基准构造应答并回发 ----
            resp = build_relay2_response(data, result, t_target_recv, t_req, time.time())
            try:
                listen.sendto(resp, client_addr)  # 回发给下游设备
                with _relay2_stats_lock:
                    _relay2_stats["relayed"] += 1  # 成功计数
            except OSError:
                pass  # 回发失败静默（客户端可能已断开）
    finally:
        try:
            listen.close()
        except Exception:
            pass
# NTP Relay2 模式 socket（同上，双实例支持）
        _relay2_socket = None
        logging.info("NTP 应用层代理已关闭")
