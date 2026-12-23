# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】定时去互联网"对表"，并校准本机时钟
# ======================================================================
# 报时准不准，取决于本机钟和互联网标准钟差多少。本文件负责求这个差值：
# 每隔一段时间（默认 15 分钟）问几个上游服务器"现在几点"，比一比，
# 把结果记到 ntp_server.py 的 _time_offset 里，供报时使用。
# 大致流程：把服务器名字换成 IP（记在缓存里，断网时不反复卡住）→ 向多个
# 上游各问几次 → 丢掉明显离谱的答案 → 算出一个可信的偏差 → 按偏差大小
# 决定怎么校准本机钟。
# 两种校准方式（这是下面那些 if 分支的关键）：
#   · 差得很多（默认超过 0.5 秒）：直接把系统时间拨过去，会有一次跳变。
#   · 差得不多：让系统时钟稍微走快或走慢一点点，慢慢磨平，时间不会跳。
# 全部上游都问不通时不改本机时间，交给 holdover.py 按平时的漂移速度撑着。
# 主要零件：query_upstream 负责问一次；主模块的 sync_loop 定时调用这里；
# 名字带 step / slew 的函数分别对应"直接拨"和"慢慢磨"。
# ======================================================================
"""上游同步与时钟校正域（P3 拆分）：DNS 解析、NTP 采样、步进校时、速率微调（slew）。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

■ 本域负责什么
  一条完整的链路，只服务于"取得准确时间并把本机时钟校正过去"：
    · DNS 解析 —— 带成功/失败双 TTL 缓存（无网络时不反复触发慢解析，网络恢复后尽快重试）；
    · NTP 采样 —— 多上游并发取样本，做离群剔除后给出可信偏差；
    · 步进校时 —— 大偏差用 SetSystemTime（会有时间跳变）；
    · 速率微调 —— 小偏差用 SetSystemTimeAdjustment（平滑收敛，无跳变）。

■ 两个必须记住的实现细节（都曾在生产环境炸过）
  1) `import ctypes.wintypes` **必须显式写**。只 `import ctypes` 不会加载 wintypes 子模块，
     slew 相关结构体取不到 → 微调静默失败，而代码走的是另一条合法分支、看不出错。
  2) `_slew_base_units` 是**系统原始**时钟调整量，停止微调时要用它恢复。
     若把它当成"本次微调的目标值"，停不下来或恢复错都会让系统时钟速率长期偏掉。

■ 与其它域的关系
  · 读主模块的 cfg / MODE_CLIENT / NTP_EPOCH / LI_NO_WARNING / VN_VERSION / _running。
  · 被 modbus 域读 `_slew_active`（微调中时时间质量降级）、被 Holdover 读同一状态；
    report 域调 `slew_stop` / `step_system_clock` / `slew_system_clock` 做手动校时。
    域外一律 `upstream.xxx`。

■ 与主模块的约定（详见 alarm.py 文件头的完整说明）
  1) 本域状态（_slew_* / _dns_cache / _k32 / _SLEW_LAST_ERROR / _REASON_TEXT）在本文件内
     是普通模块级全局；**域外一律以 `upstream.xxx` 访问** —— 主模块若留一份，
     modbus 与 Holdover 读到的就永远不会变（"微调中"标记不亮、零报错）；
  2) `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
     **不得在导入期访问 ns 的任何属性**。
"""
import ctypes  # 调用 Win32 SetSystemTime / SetSystemTimeAdjustment
import ctypes.wintypes  # 必须显式导入：仅 import ctypes 不会加载 wintypes（生产环境 slew 失败根因）
import logging
import os  # Linux 校时错误码文案（os.strerror）
import socket  # 与上游 NTP 通信
import struct  # NTP 报文打包/解包
import sys  # 平台判定（slew 仅 Windows 可用）
import threading  # DNS 解析的锁
import time  # 超时与时间戳
from datetime import datetime, timezone  # NTP 时间戳与本地时的换算

import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）


def _parse_upstream(server: str):
    """解析上游服务器字符串，支持 'host' 和 'host:port' 两种格式。
    返回 (host, port)，无端口时默认 123。
    """
    server = server.strip()
    if ":" in server:
        host, _, port_s = server.rpartition(":")
        try:
            return host.strip(), int(port_s.strip())
        except ValueError:
            pass
    return server, 123

def _is_ipv4_literal(host: str) -> bool:
    """判断主机名是否为 IPv4 点分字面量（是则无需 DNS 解析）。"""
    parts = host.split(".")  # 按点号切分
    if len(parts) != 4:  # 不是四段
        return False  # 非 IPv4 字面量
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)  # 每段均为 0~255 的数字

def resolve_host_bounded(host: str, timeout: float = 3.0):
    """带超时的域名解析（仅 IPv4），成功返回 IP 字符串，失败返回 None。

    背景（真实缺陷）：Python 的 socket.getaddrinfo 不支持超时参数。当现场网络/DNS
    不可达时，sendto(hostname) 内部的域名解析可能长时间阻塞，导致"一轮同步"耗时
    远超 sync_interval，面板倒计时因此被提前吃完、长时间停留在"同步中…"。
    用途：把解析放到子线程并限时等待，同时缓存结果，把单轮耗时约束在可控范围。
    """
    if _is_ipv4_literal(host):  # 已是 IP 字面量
        return host  # 直接使用，无需解析
    now = time.time()  # 当前时刻
    cached = _dns_cache.get(host)  # 取缓存
    if cached:  # 命中缓存
        ip, ts = cached  # 解包缓存元组
        ttl = _DNS_OK_TTL if ip else _DNS_FAIL_TTL  # 成功/失败采用不同 TTL
        if now - ts < ttl:  # 缓存未过期
            return ip  # 直接返回缓存结果（可能为 None）
    box = {}  # 用于在子线程与主线程之间传递解析结果

    def _do_resolve():  # 子线程中执行的实际解析
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)  # 仅解析 IPv4 地址
            box["ip"] = infos[0][4][0] if infos else None  # 取第一个解析结果
        except Exception as e:
            box["err"] = e  # 记录错误信息

    th = threading.Thread(target=_do_resolve, daemon=True)  # 守护线程执行解析
    th.start()  # 启动线程
    th.join(timeout)  # 最多等待 timeout 秒（超时则放弃等待，子线程随后自然结束）
    ip = box.get("ip")  # 取解析结果
    if len(_dns_cache) > 64:  # 简单上限：异常配置下避免缓存无限增长
        _dns_cache.clear()
    _dns_cache[host] = (ip, now)  # 写入缓存（失败也缓存，避免连续卡顿）
    if not ip:  # 解析失败或超时
        logging.debug("上游 %s 域名解析失败或超时，本轮跳过", host)
    return ip

# ----------------------------------------------------------------------
# 给新手：向**一个**上游标准钟问一次"现在几点"。
# 流程：把服务器名字换成 IP（失败就放弃这一家）→ 发一个空的时间请求包 →
# 等答复（超过设定秒数就当没答）→ 从答复里读出对方的时间 → 用发出和
# 收到的时刻算出"本机比它快 / 慢多少秒" → 连同诊断信息一起返回。
# 关键分支：名字解析不了、超时、回包太短或格式不对都返回 None，意思是
# "这家这次没问到"，由上层换别家，不会中断报时服务。
# ----------------------------------------------------------------------
def query_upstream(server: str, timeout: float = 3.0, diag=None):
    """查询单个上游 NTP 服务器一次，返回 NTP 测量结果字典或 None。

    返回字典字段：
      offset, delay, server_time, leap, stratum,
      root_delay, root_dispersion, ref_id, kod

    :param diag: 可选诊断字典。传入时写入原因码（reason/reason_text）、解析 IP、
                 解析耗时、往返时延等，供面板区分"解析失败 / 无响应 / 报文非法 / 正常"。
    """
    host, port = _parse_upstream(server)  # 拆出主机与端口
    # 先把主机名解析为 IP（带超时 + 缓存）：getaddrinfo 本身不支持超时，
    # 若现场 DNS 不可达，sendto(hostname) 会在内核里长时间阻塞，把单轮同步耗时拖长，
    # 进而使面板倒计时被提前吃完、长时间停留在"同步中…"。此处把解析约束在可控时间内。
    t_resolve0 = time.time()  # 解析开始时刻（用于统计 DNS 耗时）
    ip = resolve_host_bounded(host, timeout=min(3.0, max(1.0, timeout)))
    dns_ms = round((time.time() - t_resolve0) * 1000, 1)  # 解析耗时（毫秒）
    if not ip:  # 解析失败或超时
        _diag_set(diag, "dns_fail", resolved_ip=None, dns_ms=dns_ms)  # 记录原因：域名解析失败
        return None  # 本轮放弃该上游，避免继续阻塞
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)  # 设置套接字超时
        req = bytearray(48)
        req[0] = (ns.LI_NO_WARNING << 6) | (ns.VN_VERSION << 3) | ns.MODE_CLIENT
        t_send = time.time()
        sock.sendto(bytes(req), (ip, port))  # 向解析得到的 IP 发送 UDP 数据
        data, _ = sock.recvfrom(48)
        t_recv = time.time()
        if len(data) < 48:
            _diag_set(diag, "invalid", resolved_ip=ip, dns_ms=dns_ms,  # 记录原因：响应报文长度不足
                      recv_len=len(data))
            return None

        # 解析第一字节：Leap Indicator + Version + Mode
        li_vn_mode = data[0]
        leap = (li_vn_mode >> 6) & 0x03
        stratum = data[1]
        poll = data[2]
        precision = data[3]

        # 根延迟 / 根离散度：32 位定点数，高 16 位秒，低 16 位小数
        root_delay_raw = struct.unpack("!I", data[4:8])[0]
        root_delay = root_delay_raw / 2 ** 16
        root_dispersion_raw = struct.unpack("!I", data[8:12])[0]
        root_dispersion = root_dispersion_raw / 2 ** 16

        # 参考源标识：4 字节 ASCII 或 0.0.0.0
        ref_id_raw = data[12:16]
        if stratum == 0 or stratum == 1:
            ref_id = ref_id_raw.decode("ascii", errors="replace").strip("\x00")
        else:
            ref_id = ".".join(str(b) for b in ref_id_raw)

        # KOD（Kiss-o'-Death）：Stratum 0 且 ref_id 为 DENY/RATE/STEP 等
        kod = None
        if stratum == 0:
            kod = ref_id.strip().upper()
            if kod not in ("DENY", "RATER", "RATE", "STEP", "INIT"):
                kod = "UNKNOWN"

        # Transmit Timestamp（服务器发送时间）
        sec, frac = struct.unpack("!II", data[40:48])
        server_time = (sec - ns.NTP_EPOCH) + frac / 2 ** 32

        delay = t_recv - t_send  # 往返时延（服务器处理时间可忽略，作单程估计用）
        offset = server_time - (t_send + t_recv) / 2.0  # 本机相对上游的偏差（正=本机慢）
        # 正常收到响应：记录成功原因及可展示的协议要素，便于面板直接显示"报文已送达"
        _diag_set(diag, "kod" if kod else "ok", resolved_ip=ip, dns_ms=dns_ms,  # 写入诊断信息
                  rtt_ms=round(delay * 1000, 3), stratum=stratum, ref_id=ref_id,  # 往返时延/层级/参考源
                  offset_ms=round(offset * 1000, 3), recv_len=len(data), kod=kod)  # 偏差/报文长度/KOD
        return {
            "offset": offset,
            "delay": delay,
            "server_time": server_time,
            "leap": leap,
            "stratum": stratum,
            "root_delay": root_delay,
            "root_dispersion": root_dispersion,
            "ref_id": ref_id,
            "kod": kod,
        }
    except (socket.timeout, TimeoutError) as e:  # 报文已发出但服务器无响应（最容易被误判为网络故障）
        _diag_set(diag, "timeout", resolved_ip=ip, dns_ms=dns_ms, error=str(e))  # 记录原因：无响应
        logging.debug("上游 %s 查询超时（%ss）: %s", server, timeout, e)
        return None
    except Exception as e:
        _diag_set(diag, "error", resolved_ip=ip, dns_ms=dns_ms, error=str(e))  # 记录原因：其他异常
        logging.debug("上游 %s 查询失败: %s", server, e)
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

def _diag_set(diag, code: str, **extra):  # 定义函数 _diag_set()：统一写入诊断原因码
    """向诊断字典写入原因码与中文说明（diag 为 None 时静默跳过，便于不传诊断信息的调用方）。"""
    if diag is None:  # 未要求诊断
        return  # 直接返回
    diag["reason"] = code  # 原因码（供程序判断）
    diag["reason_text"] = _REASON_TEXT.get(code, code)  # 中文说明（供面板展示）
    for k, v in extra.items():  # 附加字段（解析 IP、实测偏移等）
        diag[k] = v  # 逐项写入

def _filter_samples(samples: list, reject_offset: float, diag=None):
    """对多次采样结果进行中位数滤波（MAD）。

    :param reject_offset: 【硬过滤】阈值（秒），仅用于剔除明显荒谬的测量值；<=0 表示不限制。

    ⚠ 历史缺陷（v1.2.4 及以前，现场实测已复现）：
      早期实现直接把用户配置的 max_accept_offset（默认 1.0s）当作此处的硬过滤阈值，
      且**没有回落分支**，于是当本机时钟真实漂移超过 1 秒时：
          偏差 >1s → 样本被全部剔除 → 返回 None → 面板显示"未响应/同步失败" → 永远不校时。
      这是一个自锁死锁（越需要校时越校不上），且故障现象与"网络不通"完全一致，
      极易把现场排查引向网络方向。v1.2.5 起把"荒谬值过滤"与"可接受偏差告警"彻底分离：
      本函数只做荒谬值过滤（阈值取 max_reject_offset，默认 24 小时）。

    - 使用 Median Absolute Deviation 计算稳定阈值，剔除离群点。
    - 返回剩余样本的中位数 offset，并附带**最优样本（往返延迟最小）**的元信息
      （stratum/root_delay/root_dispersion/ref_id/leap）；无可信样本则返回 None。
    """
    if not samples:
        _diag_set(diag, "no_sample")  # 没有任何成功样本
        return None
    # 先按「最大拒绝偏差」粗筛：仅剔除荒谬值（0 或负数表示不限制，用于手动测试场景）
    if reject_offset and reject_offset > 0:
        valid = [s for s in samples if abs(s["offset"]) <= reject_offset]  # 保留未超过拒绝阈值的样本
        dropped = len(samples) - len(valid)  # 被剔除的样本数
        if dropped:  # 有样本被剔除
            logging.warning("丢弃 %d 个偏差超过「最大拒绝偏差」%.1fs 的样本（判定为荒谬值）",
                            dropped, reject_offset)
    else:  # 不限制
        valid = list(samples)  # 全部样本参与计算
    if len(valid) < 1:
        _diag_set(diag, "reject_offset")  # 全部样本均为荒谬值
        return None

    def _pack(median_offset, best_sample, count):  # 组装返回结果（并入最优样本元信息）
        # 说明：元信息（层级/根延迟/根离散/参考源/闰秒位）取自往返延迟最小的样本。
        # 早期实现只回传 offset/delay，导致面板「根延迟 0.00ms、参考源 —」恒为空。
        return {
            "offset": median_offset,
            "delay": best_sample["delay"],
            "samples": count,
            "stratum": best_sample.get("stratum", 0),
            "root_delay": best_sample.get("root_delay", 0.0),
            "root_dispersion": best_sample.get("root_dispersion", 0.0),
            "ref_id": best_sample.get("ref_id", ""),
            "leap": best_sample.get("leap", 0),
        }

    if len(valid) <= 2:
        offsets = [s["offset"] for s in valid]
        median = offsets[len(offsets) // 2] if len(offsets) == 1 else (offsets[0] + offsets[1]) / 2.0
        best = min(valid, key=lambda s: s["delay"])  # 取往返延迟最小的样本作为元信息来源
        return _pack(median, best, len(valid))  # 返回封装后的结果

    offsets = sorted([s["offset"] for s in valid])
    n = len(offsets)
    median = offsets[n // 2] if n % 2 == 1 else (offsets[n // 2 - 1] + offsets[n // 2]) / 2.0
    mad = sorted([abs(o - median) for o in offsets])[n // 2]
    # MAD 阈值：1.5 倍 MAD + 5ms 噪声底，至少允许 50ms
    threshold = max(0.05, 1.5 * mad)
    filtered = [s for s in valid if abs(s["offset"] - median) <= threshold]
    if not filtered:
        filtered = valid  # 全部剔除时退回到粗筛结果
    chosen = sorted(filtered, key=lambda s: s["delay"])
    best = chosen[0]
    median_offset = offsets[len(offsets) // 2] if n % 2 == 1 else (offsets[n // 2 - 1] + offsets[n // 2]) / 2.0
    return _pack(median_offset, best, len(filtered))  # 返回封装后的结果

def query_upstream_samples(server: str, samples: int, timeout: float, reject_offset: float,
                           diag=None):  # diag：可选诊断字典，用于上报失败原因与逐包明细
    """对单个上游服务器采样多次并滤波，返回最佳测量结果或 None。

    :param reject_offset: 【硬过滤】最大拒绝偏差（秒），仅剔除荒谬值；<=0 表示不限制。
    :param diag: 传入时写入聚合原因码、解析 IP、逐包明细（samples_detail），供面板诊断显示。
    """
    collected = []  # 成功且未被 KOD 拒绝的样本
    detail = []  # 逐包明细（每个样本的成败与偏差），供"NTP 测试"面板与网络结构展示
    last_resolved = None  # 最近一次解析到的 IP（用于诊断透出，即使本轮结果被丢弃也能显示）
    last_dns_ms = None  # 最近一次域名解析耗时（毫秒）
    for i in range(samples):
        if not ns._running:
            break
        s_diag = {}  # 单个样本的诊断信息
        res = query_upstream(server, timeout=timeout, diag=s_diag)  # 单次查询（带诊断）
        if s_diag.get("resolved_ip"):  # 本次解析到了 IP
            last_resolved = s_diag["resolved_ip"]  # 记录（供聚合诊断使用）
        if s_diag.get("dns_ms") is not None:  # 本次有解析耗时
            last_dns_ms = s_diag["dns_ms"]  # 记录（供聚合诊断使用）
        detail.append({  # 汇总该样本的结果
            "index": i + 1,  # 样本序号（从 1 开始，便于面板展示）
            "ok": bool(res) and not (res or {}).get("kod"),  # 是否得到有效响应
            "reason": s_diag.get("reason"),  # 该样本失败原因码
            "reason_text": s_diag.get("reason_text"),  # 该样本失败原因（中文）
            "offset_ms": s_diag.get("offset_ms"),  # 该样本测得偏差（毫秒）
            "rtt_ms": s_diag.get("rtt_ms"),  # 该样本往返时延（毫秒）
        })
        if res and res.get("kod") is None:
            collected.append(res)  # 记入有效样本
        elif res and res.get("kod"):
            logging.warning("上游 %s 返回 KOD 包：%s", server, res["kod"])
            _diag_set(diag, "kod", kod=res["kod"], samples_detail=detail)  # 上报 KOD 原因
            return None  # KOD 表示服务器拒绝服务，直接丢弃该上游
    sub = {}  # 滤波阶段诊断
    out = _filter_samples(collected, reject_offset, diag=sub)  # 中位数滤波（仅剔除荒谬值）
    if diag is not None:  # 需要上报诊断信息
        diag["samples_detail"] = detail  # 逐包明细
        diag["ok_count"] = len(collected)  # 有效样本数
        diag["total_count"] = len(detail)  # 实发样本数
        diag["resolved_ip"] = last_resolved  # 解析到的 IP（DNS 正常性的直接证据）
        diag["dns_ms"] = last_dns_ms  # 域名解析耗时
        # 聚合原因码的选取原则：优先透传"最能定位问题"的底层原因
        # （解析失败 / 无响应 / 报文非法 / 异常），其次才是滤波阶段的原因。
        # 这样面板才能准确区分"NAT/防火墙拦了 UDP 123"与"报文正常但偏差被误判"。
        first_reason = next((d["reason"] for d in detail  # 取首个非正常样本的原因码
                             if d.get("reason") and d["reason"] != "ok"), None)
        if out:  # 有可用结果
            _diag_set(diag, "ok")  # 聚合原因：正常
        elif first_reason in ("dns_fail", "timeout", "invalid", "error"):  # 底层链路类原因优先
            _diag_set(diag, first_reason)  # 透传底层原因
        elif sub.get("reason"):  # 滤波阶段给出了原因（无样本 / 全部被判荒谬）
            _diag_set(diag, sub["reason"])  # 透传该原因
        else:  # 兜底原因
            _diag_set(diag, first_reason or "all_filtered")  # 样本均被剔除
    return out

# ----------------------------------------------------------------------
# Linux 原生校时（ctypes 调用 glibc，不依赖 pywin32 / chrony）
#   · 步进：clock_settime(CLOCK_REALTIME, timespec)
#   · 微调：adjtime(timeval delta) —— Linux 内核按不超过 500ppm 的速率平滑修正，
#           把 delta 时间逐步磨平；传 0 可取消尚未完成的微调。
# 需要 root 或 CAP_SYS_TIME 权限；无权限时返回 False 并告警，服务继续运行。
# ----------------------------------------------------------------------
class _LinuxTimeSpec(ctypes.Structure):  # clock_settime 入参（Linux x86_64 下 c_long 为 64 位）
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]


class _LinuxTimeVal(ctypes.Structure):  # adjtime 入参（秒 + 微秒）
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


_linux_libc_handle = None  # libc 句柄缓存（仅 Linux 使用）


def _linux_get_libc():
    """加载并配置 libc 的 clock_settime / adjtime 函数签名（仅 Linux）。"""
    global _linux_libc_handle
    if _linux_libc_handle is None:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.clock_settime.argtypes = [ctypes.c_int, ctypes.POINTER(_LinuxTimeSpec)]
        libc.clock_settime.restype = ctypes.c_int
        libc.adjtime.argtypes = [ctypes.POINTER(_LinuxTimeVal), ctypes.POINTER(_LinuxTimeVal)]
        libc.adjtime.restype = ctypes.c_int
        _linux_libc_handle = libc
    return _linux_libc_handle


def _linux_step_system_clock(offset: float) -> bool:
    """Linux 步进校时：clock_settime(CLOCK_REALTIME)。offset 正值=本机慢。"""
    try:
        corrected = time.time() + offset  # 目标时间（Unix 时间戳）
        sec = int(corrected)  # 取整秒
        nsec = int(round((corrected - sec) * 1_000_000_000))  # 剩余纳秒
        if nsec >= 1_000_000_000:  # 四舍五入进位
            sec += 1
            nsec -= 1_000_000_000
        elif nsec < 0:
            sec -= 1
            nsec += 1_000_000_000
        ts = _LinuxTimeSpec(sec, nsec)  # CLOCK_REALTIME 结构
        ctypes.set_errno(0)
        rc = _linux_get_libc().clock_settime(0, ctypes.byref(ts))  # CLOCK_REALTIME = 0
        if rc != 0:
            err = ctypes.get_errno()
            logging.warning("校正系统时钟失败: clock_settime errno=%d (%s)", err, os.strerror(err))
            return False
        return True
    except Exception as e:
        logging.warning("校正系统时钟失败: %s", e)
        return False


def _linux_slew_system_clock(offset: float) -> bool:
    """Linux 平滑微调：adjtime 会让内核慢慢磨平 offset（无时间跳变）。"""
    global _slew_active, _slew_warned, _SLEW_LAST_ERROR
    try:
        sec = int(offset // 1)  # 向负无穷取整，保证负数偏移的微秒部分为正
        usec = int(round((offset - sec) * 1_000_000))
        if usec >= 1_000_000:
            sec += 1
            usec -= 1_000_000
        delta = _LinuxTimeVal(sec, usec)
        old = _LinuxTimeVal()
        ctypes.set_errno(0)
        rc = _linux_get_libc().adjtime(ctypes.byref(delta), ctypes.byref(old))
        if rc != 0:
            err = ctypes.get_errno()
            _SLEW_LAST_ERROR = f"adjtime 返回失败，errno={err} ({os.strerror(err)})"
            if not _slew_warned:
                logging.warning("设置系统时钟微调失败（需要 root/CAP_SYS_TIME）: %s", _SLEW_LAST_ERROR)
                _slew_warned = True
            return False
        if not _slew_active:
            logging.info("时钟微调已启动：当前偏移 %+.3fs，Linux 内核按不超过 500ppm 平滑收敛（无时间跳变）",
                         offset)
        _slew_active = True
        return True
    except Exception as e:
        _SLEW_LAST_ERROR = f"调用异常: {e}"
        if not _slew_warned:
            logging.warning("设置系统时钟微调失败: %s", e)
            _slew_warned = True
        return False


def _linux_slew_stop():
    """Linux 停止微调：adjtime(0) 取消尚未完成的平滑修正（不会跳变时间）。"""
    try:
        zero = _LinuxTimeVal(0, 0)
        old = _LinuxTimeVal()
        ctypes.set_errno(0)
        rc = _linux_get_libc().adjtime(ctypes.byref(zero), ctypes.byref(old))
        if rc == 0:
            logging.info("时钟微调已停止，Linux 内核已取消未完成的平滑修正")
        else:
            err = ctypes.get_errno()
            logging.debug("取消时钟微调失败: adjtime errno=%d (%s)", err, os.strerror(err))
    except Exception as e:
        logging.debug("取消时钟微调异常: %s", e)


def step_system_clock(offset: float) -> bool:
    """校正系统时钟：Windows 用 SetSystemTime；Linux 用 clock_settime。"""
    try:
        if sys.platform != "win32":
            return _linux_step_system_clock(offset)
        import ctypes.wintypes

        class SYSTEMTIME(ctypes.Structure):  # 定义类，封装状态与行为
            _fields_ = [
                ("wYear", ctypes.wintypes.WORD),
                ("wMonth", ctypes.wintypes.WORD),
                ("wDayOfWeek", ctypes.wintypes.WORD),
                ("wDay", ctypes.wintypes.WORD),
                ("wHour", ctypes.wintypes.WORD),
                ("wMinute", ctypes.wintypes.WORD),
                ("wSecond", ctypes.wintypes.WORD),
                ("wMilliseconds", ctypes.wintypes.WORD),
            ]

        corrected = time.time() + offset
        dt = datetime.fromtimestamp(corrected, tz=timezone.utc)
        st = SYSTEMTIME()
        st.wYear = dt.year
        st.wMonth = dt.month
        st.wDay = dt.day
        st.wHour = dt.hour
        st.wMinute = dt.minute
        st.wSecond = dt.second
        st.wMilliseconds = int(dt.microsecond / 1000)
        ok = ctypes.windll.kernel32.SetSystemTime(ctypes.byref(st))
        return bool(ok)
    except Exception as e:
        logging.warning("校正系统时钟失败: %s", e)
        return False

def compute_slew_adjustment(offset: float, base_units: int, max_ppm: int) -> int:
    """根据当前偏移计算 SetSystemTimeAdjustment 的目标调整量（纯函数，便于单测）。

    Windows 时钟每 tick 前进 base_units 个 100ns 单位；将调整量增减 delta 即可改变走时速率。
    目标速率（ppm）与偏移成正比（比例控制），并钳制在 ±max_ppm 内：
      - 本机偏慢（offset>0）→ 加快时钟（增大调整量）
      - 本机偏快（offset<0）→ 减慢时钟（减小调整量）
    :param offset: 本机相对上游的偏移（秒，正值=本机慢）
    :param base_units: 系统原始每 tick 前进的 100ns 单位数（通常 156250，即 15.625ms）
    :param max_ppm: 允许的最大微调速率（百万分之一）
    :return: 应设置的 dwTimeAdjustment 值（100ns 单位/tick）
    """
    # 比例增益：1 秒偏移 → 满速 max_ppm；偏移越小速率越低，实现平滑收敛
    ppm = offset * max_ppm  # 线性映射：offset=1s 时达到 max_ppm
    ppm = max(-max_ppm, min(max_ppm, ppm))  # 钳制在 ±max_ppm
    # ppm → 每 tick 需增减的 100ns 单位数：delta = ppm/1e6 * base_units
    delta = int(round(ppm / 1_000_000.0 * base_units))  # 四舍五入到整数 tick 单位
    return base_units + delta

def _k32_dll():
    """以 use_last_error=True 方式加载 kernel32（GetLastError 才能读到真实错误码）。"""
    global _k32
    if _k32 is None:
        _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    return _k32

def enable_systemtime_privilege() -> bool:
    """通过 AdjustTokenPrivileges 启用 SeSystemtimePrivilege。

    背景：Windows 特权"存在"不等于"可用"——SeSystemtimePrivilege 在进程令牌中
    默认是**禁用**状态（即使 SYSTEM 账户），SetSystemTimeAdjustment 调用前必须
    显式启用，否则返回 ERROR_PRIVILEGE_NOT_HELD(1314)。
    本函数在进程启动时调用一次，对进程生命周期全局生效。
    :return: 是否成功启用
    """
    if sys.platform != "win32":
        # Linux：时钟校正需要 root（CAP_SYS_TIME）；以是否 root 作为能力判定
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False
    try:
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = _k32_dll()
        TOKEN_ADJUST_PRIVILEGES = 0x0020  # 令牌调整权限
        TOKEN_QUERY = 0x0008              # 令牌查询权限
        SE_PRIVILEGE_ENABLED = 0x00000002  # 特权启用标志

        class LUID(ctypes.Structure):  # 定义类，封装状态与行为
            """LUID 结构体（特权标识符）"""
            _fields_ = [("LowPart", ctypes.wintypes.DWORD),
                        ("HighPart", ctypes.wintypes.LONG)]

        class LUID_AND_ATTRIBUTES(ctypes.Structure):  # 定义类，封装状态与行为
            """LUID_AND_ATTRIBUTES 结构体（特权及属性）"""
            _fields_ = [("Luid", LUID),
                        ("Attributes", ctypes.wintypes.DWORD)]

        class TOKEN_PRIVILEGES(ctypes.Structure):  # 定义类，封装状态与行为
            """TOKEN_PRIVILEGES 结构体（令牌特权列表，仅含 1 项）"""
            _fields_ = [("PrivilegeCount", ctypes.wintypes.DWORD),
                        ("Privileges", LUID_AND_ATTRIBUTES * 1)]

        token = ctypes.wintypes.HANDLE()
        # GetCurrentProcess 伪句柄恒为 (HANDLE)-1；直接构造避免 ctypes 默认
        # c_int 返回值在 64 位下截断导致 ERROR_INVALID_HANDLE(6)
        pseudo_handle = ctypes.wintypes.HANDLE(-1)
        if not advapi.OpenProcessToken(
                pseudo_handle,
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                ctypes.byref(token)):
            return False  # 打开进程令牌失败
        try:
            luid = LUID()
            if not advapi.LookupPrivilegeValueW(
                    None, "SeSystemtimePrivilege", ctypes.byref(luid)):
                return False  # 查找特权标识失败
            tp = TOKEN_PRIVILEGES()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
            ok = advapi.AdjustTokenPrivileges(
                token, False, ctypes.byref(tp), 0, None, None)
            # AdjustTokenPrivileges 返回 True 不代表特权已生效，
            # 必须确认 GetLastError == ERROR_SUCCESS(0)（否则为 ERROR_NOT_ALL_ASSIGNED）
            return bool(ok) and ctypes.get_last_error() == 0
        finally:
            k32.CloseHandle(token)  # 关闭令牌句柄
    except Exception:
        return False

def _win_get_time_adjustment():
    """读取系统当前时钟调整参数。:return: (disabled, period_units, adjustment_units) 或 None"""
    global _SLEW_LAST_ERROR
    if sys.platform != "win32":
        return None
    try:
        disabled = ctypes.wintypes.BOOL()
        period = ctypes.wintypes.DWORD()
        adj = ctypes.wintypes.DWORD()
        ok = _k32_dll().GetSystemTimeAdjustment(
            ctypes.byref(adj), ctypes.byref(period), ctypes.byref(disabled))
        if not ok:
            _SLEW_LAST_ERROR = f"GetSystemTimeAdjustment 返回失败，GetLastError={ctypes.get_last_error()}"  # 记录失败原因
            return None
        return bool(disabled.value), period.value, adj.value
    except Exception as e:
        _SLEW_LAST_ERROR = f"调用异常: {e}"  # 记录异常原因（如 wintypes 未导入）
        return None

def _win_set_time_adjustment(adj_units: int, disabled: bool) -> bool:
    """设置系统时钟调整量。需要 SE_SYSTEMTIME_NAME 权限（管理员）。"""
    global _SLEW_LAST_ERROR
    if sys.platform != "win32":
        return False
    try:
        ok = _k32_dll().SetSystemTimeAdjustment(
            ctypes.wintypes.DWORD(max(0, int(adj_units))),  # 调整量（0 表示完全停摆，禁止负数）
            ctypes.wintypes.BOOL(disabled))
        if not ok:
            _SLEW_LAST_ERROR = f"SetSystemTimeAdjustment 返回失败，GetLastError={ctypes.get_last_error()}"  # 记录失败原因
        return bool(ok)
    except Exception as e:
        _SLEW_LAST_ERROR = f"调用异常: {e}"  # 记录异常原因
        return False

def slew_stop():
    """停止时钟微调，恢复系统默认时钟速率（SetSystemTimeAdjustment 归零）。

    为什么必须调：
      SetSystemTimeAdjustment 设置的时钟调整率是**内核级状态**，
      跨调用残留、跨进程不自动清零。如果进程在 slew 微调中被终止，
      残留的调整速率会让系统时钟持续偏快/偏慢——这是灾难性后果。

    3 个调用时机（语义各不同）：
      ① main.finally         → 进程退出前**务必**归零（最关键的保险）
      ② step_system_clock()  → 大步进校正前先停微调，避免速率叠加产生过冲
      ③ 进入/退出 holdover   → 切换到漂移估计外推模式，不再微调，归零防止残留
    """
    global _slew_active
    if not _slew_active:
        return
    if sys.platform != "win32":
        _linux_slew_stop()  # Linux：取消内核尚未完成的 adjtime 修正
        _slew_active = False
        return
    if _win_set_time_adjustment(_slew_base_units, _slew_base_disabled):
        logging.info("时钟微调已停止，系统时钟速率已恢复（偏差已收敛或发生步进）")
    _slew_active = False  # 时钟微调是否正在进行

def slew_capability_check() -> bool:
    """启动时检测 slew 微调能力（读+写系统时钟调整参数），并输出明确日志。

    目的：能力问题（权限/环境）在启动阶段即暴露，
    而不是等到首次同步触发微调时才发现并退化为步进模式。
    检测会立即恢复原参数，不影响系统时钟。
    """
    global _SLEW_LAST_ERROR
    if sys.platform != "win32":
        try:
            zero = _LinuxTimeVal(0, 0)
            old = _LinuxTimeVal()
            ctypes.set_errno(0)
            rc = _linux_get_libc().adjtime(ctypes.byref(zero), ctypes.byref(old))
            if rc != 0:
                err = ctypes.get_errno()
                _SLEW_LAST_ERROR = f"adjtime 返回失败，errno={err} ({os.strerror(err)})"
                logging.warning("slew 能力检测（Linux）：无 adjtime 权限（%s），微调不可用，将仅使用步进校正",
                                _SLEW_LAST_ERROR)
                return False
            logging.info("slew 能力检测（Linux）：可用（内核按不超过 500ppm 平滑微调）")
            return True
        except Exception as e:
            _SLEW_LAST_ERROR = f"调用异常: {e}"
            logging.warning("slew 能力检测（Linux）异常：%s，微调不可用，将仅使用步进校正", e)
            return False
    info = _win_get_time_adjustment()  # 读取当前参数
    if info is None:
        logging.warning("slew 能力检测：读取系统时钟调整参数失败（%s），微调不可用，将仅使用步进校正",
                        _SLEW_LAST_ERROR or "未知原因")
        return False
    disabled, period, base = info  # 解包原始参数
    # 写入探测：以原参数写回（不改变时钟行为），验证 SE_SYSTEMTIME_NAME 权限
    if not _win_set_time_adjustment(base, disabled):
        logging.warning("slew 能力检测：无设置权限（%s），微调不可用，将仅使用步进校正",
                        _SLEW_LAST_ERROR or "未知原因")
        return False
    logging.info("slew 能力检测：可用（tick 基准 %d，最大微调 ±%d ppm）",
                 base, int(ns.cfg.get("clock_slew_max_ppm", 200)))
    return True

# =====================================================================
# 【大白话：两种“对表”方式】
#   步进(step) = 直接把时钟拨到正确时间 —— 快，但那一瞬间时间会“跳”，不推荐常用。
#   微调(slew) = 不让时间跳，而是让电脑以后“走得稍快/稍慢一点”，
#                像调老挂钟的快慢针，慢慢把偏差磨平。下面的函数做的就是这件事。
# =====================================================================
def slew_system_clock(offset: float) -> bool:
    """使用 SetSystemTimeAdjustment 平滑微调系统时钟，消除小于步进阈值的偏差。

    与 step_system_clock（大步进、瞬间跳变）互补：
    小偏差通过改变时钟走时速率逐步磨平，不产生时间跳变，
    对依赖单调时间的工业应用更友好。

    :param offset: 本机相对上游的偏移（秒，正值=本机慢）
    :return: 是否成功设置微调速率
    """
    global _slew_active, _slew_warned, _slew_base_units, _slew_base_disabled
    if sys.platform != "win32":
        return _linux_slew_system_clock(offset)  # Linux：adjtime 平滑微调
    if not _slew_active:  # 首次进入微调：记录系统原始参数，便于停止时恢复
        info = _win_get_time_adjustment()
        if info is None:
            if not _slew_warned:
                logging.warning("无法读取系统时钟调整参数（%s），slew 微调不可用，将退化为仅步进模式",
                                _SLEW_LAST_ERROR or "未知原因")
                _slew_warned = True  # 只警告一次，避免每轮同步刷日志
            return False
        _slew_base_disabled, _period, _slew_base_units = info  # 保存原始参数
        if _slew_base_units == 0:
            _slew_base_units = 156250  # 罕见情况：读取到 0，回退到典型 tick 值（15.625ms）
    target = compute_slew_adjustment(  # 计算目标调整量
        offset, _slew_base_units, int(ns.cfg.get("clock_slew_max_ppm", 200)))
    if _win_set_time_adjustment(target, False):
        ppm = (target - _slew_base_units) / _slew_base_units * 1_000_000  # 实际速率（ppm）
        if not _slew_active:
            logging.info("时钟微调已启动：当前偏移 %+.3fs，调整速率 %+.1f ppm（平滑收敛，无时间跳变）", offset, ppm)
        _slew_active = True  # 标记微调进行中
        return True
    if not _slew_warned:
        logging.warning("设置系统时钟调整量失败（需要管理员权限），slew 微调不可用")
        _slew_warned = True  # 只警告一次
    return False

# DNS 解析缓存（host -> (expires_at, ip) 字典，减少重复 DNS 查询）
_dns_cache = {}          # 主机名 -> (解析出的 IPv4 或 None, 记录时间)：避免无网络时反复触发慢解析

# DNS 缓存命中 TTL（秒，解析成功时）
_DNS_OK_TTL = 300.0      # 解析成功结果的缓存有效期（秒）

# DNS 缓存失败 TTL（秒，解析失败时更短重试）
_DNS_FAIL_TTL = 20.0     # 解析失败结果的缓存有效期（秒，短一些以便网络恢复后尽快重试）

# 同步/测试失败原因码 → 中文说明（面板与网络结构直接展示，避免用"未响应"掩盖真实故障）
_REASON_TEXT = {  # 定义原因码文案映射表
    "ok": "正常",
    "no_sample": "未采集到有效样本",
    "dns_fail": "域名解析失败或超时（本机 DNS 不可达）",
    "timeout": "NTP 报文已发出但无响应（可能被防火墙/路由拦截 UDP 123）",
    "invalid": "上游响应报文非法（长度或版本不符）",
    "kod": "上游返回 Kiss-o'-Death 包，拒绝提供服务",
    "error": "查询过程发生异常",
    "reject_offset": "报文已送达，但测得偏差超过「最大拒绝偏差」，判定为荒谬值已丢弃",
    "all_filtered": "样本均被离群点滤波剔除",
}

# 上次 slew_capability_check 的错误信息（能力检测面板展示）
_SLEW_LAST_ERROR = ""       # slew 相关 Win32 调用的最近失败原因（诊断日志用）

# kernel32.dll 句柄（ctypes.windll.kernel32 单例，避免重复 LoadLibrary）
_k32 = None                 # kernel32 句柄缓存（use_last_error=True 加载，保证错误码可读）

# ---- slew 微调运行态 ----
_slew_active = False        # 时钟微调是否正在进行（SetSystemTimeAdjustment 已设置非零速率）

_slew_warned = False        # 微调 API 不可用警告是否已输出（避免日志刷屏）

# slew 微调的基准调整率（1/65536 秒/秒 单位，SetSystemTimeAdjustment 参数）
_slew_base_units = 0        # 系统原始时钟调整量（100ns/tick），微调停止时用于恢复

# slew 微调的基准禁用标志（SetSystemTimeAdjustment 参数）
_slew_base_disabled = True  # 系统原始 timeAdjustmentDisabled 标志
