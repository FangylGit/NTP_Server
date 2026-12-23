# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】查"这个 IP 对应哪块网卡"
# ======================================================================
# 网页面板的客户端列表要显示 MAC 地址（网卡的出厂编号，像设备身份证）。
# 本文件只做一件事：拿一批 IP，去 Windows 自己记的"邻居表"里查对应编号。
# 大致流程：一次性把整张邻居表读回来 → 过滤掉没用的行（广播地址、
# 全零地址、本机自己）→ 整理成"IP → 编号"的对照表 → 供面板显示。
# 两条要记住的限制（不是程序坏了）：
#   · 隔着路由器的设备查不到真实编号，表里只有网关的，这时宁可显示空，
#     也不拿网关的编号冒充设备；
#   · 邻居表会过期，设备刚接入时可能暂时查不到，过一会儿通信后自己会出现。
# 关键判断：查不到或跨网段时返回空字符串，前端就显示"—"。
# ======================================================================
"""网络发现域（v1.6.6 新增）：把 IP 解析成 MAC 地址（IPv4 邻居表）。

职责
----
面板的「客户端」页要显示每台终端的 MAC 地址（现场做设备台账、排查
"IP 变了但设备没变"、核对 PLC 型号时需要）。本域提供唯一能力：
**给定一批 IP，返回 IP → MAC 的映射**。

为什么自己实现（而不是用现成库）
--------------------------------
本项目铁律是"仅标准库"（无 pip 依赖，交付 exe 零外部运行时依赖）。于是：
  - pywin32 / psutil      → 引入第三方依赖，直接违铁律
  - `arp -a` 命令行       → 每次面板刷新都起子进程；且输出随系统语言变化，解析不可靠
  - PowerShell Get-NetNeighbor → 同上，且依赖 WMF/PowerShell 版本，现场老机器未必有

改用 `iphlpapi.dll!GetIpNetTable`：**一次调用取回整张邻居表**（而非逐 IP 查询），
ctypes 直接调即可，无子进程、无本地化输出依赖、32 位 Python 下同样可用。

物理限制（必须如实告知使用者）
------------------------------
邻居表是 **ARP 缓存**，其内容由操作系统按二层可达性维护：

  - 只有与本机**同一二层网段**（同一广播域）的设备才有真实 MAC；
  - 跨路由器/跨网段的客户端查不到 —— 邻居表里对应的是**网关**的 MAC，
    拿网关的 MAC 冒充客户端是**错误信息**，因此这里一律返回空；
  - 条目会随时间老化（ARP 缓存通常几十秒到数分钟），查不到也可能只是"缓存过期"，
    下一次刷新可能会出现。

因此面板上的 MAC 列**允许为空**（显示"—"），绝不编造。

依赖与约定
----------
1) 本域是**自包含**的：只依赖标准库 + Windows API，**不** import 主模块，
   因此没有 `.ns` 属性，**刻意不进** DOMAIN_MODULES 清单
   （与 winlog.py 同理：断言用错对象比没有断言更糟）。
   其守门由 build_release.py 的 EXE_SOURCE_FILES 清单 + 本文件自带单测承担。
2) 非 Windows 平台或 API 不可用时**安全降级**为空映射，绝不抛异常打断面板。
"""

import ctypes  # 调 Windows API
import ctypes.wintypes as wt  # 导入 wintypes 子模块（仅 import ctypes 不会加载它）
import logging
import socket  # inet_ntoa
import struct  # 打包 IPv4
import threading  # 缓存锁与后台刷新线程
import time  # 缓存 TTL 计时

# MIB_IPNETROW.bPhysAddr 的最大长度（MAX_PHYS_ADDR_LENGTH）
_MAX_PHYS_ADDR_LENGTH = 8

# 邻居表条目类型（dwType）：1=其他 2=无效 3=动态(ARP，真实 MAC) 4=静态
_TYPE_DYNAMIC = 3

# 缓存有效期（秒）。ARP 条目本身老化很快（通常几十秒~数分钟），
# 缓存比老化慢一点即可 —— 太短会白跑系统调用，太长会拿到已失效的 MAC。
_CACHE_TTL_S = 30.0

# 邻居表快照：(ip → mac) 与取表时刻
_cache = {}            # 缓存的映射表
_cache_at = 0.0        # 缓存生成时刻（time.monotonic）
_cache_lock = threading.Lock()
_refresh_lock = threading.Lock()   # 防止多个线程同时触发刷新


class _MibIpNetRow(ctypes.Structure):
    """MIB_IPNETROW（iphlpapi 的邻居表行结构）。"""
    _fields_ = [
        ("dwIndex", wt.DWORD),
        ("dwPhysAddrLen", wt.DWORD),
        ("bPhysAddr", ctypes.c_ubyte * _MAX_PHYS_ADDR_LENGTH),
        ("dwAddr", wt.DWORD),
        ("dwType", wt.DWORD),
    ]


class _MibIpNetTable(ctypes.Structure):
    """MIB_IPNETTABLE（表头 + 变长行数组）。"""
    _fields_ = [
        ("dwNumEntries", wt.DWORD),
        ("table", _MibIpNetRow * 1),
    ]


def _format_mac(raw: bytes) -> str:
    """把物理地址字节格式化成大写冒号分隔形式；非法则返回空串。"""
    if not raw or len(raw) > _MAX_PHYS_ADDR_LENGTH:
        return ""
    if len(set(raw)) == 1:
        # 全 0 或全 F 都不是任何设备的真实单播 MAC（组播/广播/未解析）
        return ""
    return ":".join("%02X" % b for b in raw)


def _is_multicast_or_broadcast(mac: str) -> bool:
    """判断 MAC 是否为组播或广播（这类地址不是任何一台设备的真实 MAC）。"""
    if not mac:
        return True
    first = mac.split(":")[0]
    # 组播：01:00:5E:xx:xx:xx（IANA 保留）；广播：FF:FF:FF:FF:FF:FF
    return first == "FF" or mac.startswith("01:00:5E")


def _row_to_entry(dw_addr: int, phys_addr: bytes, dw_type: int):
    """把一条邻居表原始记录转成 (ip, mac)；不应展示时返回 None。

    抽成独立纯函数的原因：过滤规则是本域**最容易写错**的部分（组播/广播/全 0/
    静态条目都会让面板显示错信息），必须能脱离系统调用独立测试。
    """
    if dw_type != _TYPE_DYNAMIC:
        return None  # 只取动态(ARP)条目：静态条目是人为写入的
    mac = _format_mac(phys_addr)
    if not mac or _is_multicast_or_broadcast(mac):
        return None
    ip = socket.inet_ntoa(struct.pack("I", dw_addr))
    return (ip, mac)


def _read_neighbor_table():
    """调用 GetIpNetTable 取回整张 IPv4 邻居表。

    :return: [(ip, mac), ...]；调用失败时抛异常（由调用方降级处理）。
    """
    iphlpapi = ctypes.WinDLL("iphlpapi.dll")
    fn = iphlpapi.GetIpNetTable
    # 显式声明签名：ctypes 默认按 C int 处理，返回值/指针会被截断
    fn.argtypes = [ctypes.POINTER(_MibIpNetTable), ctypes.POINTER(wt.DWORD), wt.BOOL]
    fn.restype = wt.DWORD

    size = wt.DWORD(0)
    # 第一次调用只为拿缓冲区大小（正常返回 ERROR_INSUFFICIENT_BUFFER = 122）
    rc = fn(ctypes.byref(_MibIpNetTable()), ctypes.byref(size), False)
    if rc != 122:
        raise OSError("GetIpNetTable 查询缓冲区大小失败，rc=%d" % rc)
    if size.value == 0:
        return []

    buf = ctypes.create_string_buffer(size.value)
    rc = fn(ctypes.cast(buf, ctypes.POINTER(_MibIpNetTable)), ctypes.byref(size), True)
    if rc != 0:
        raise OSError("GetIpNetTable 读取失败，rc=%d" % rc)

    tbl = ctypes.cast(buf, ctypes.POINTER(_MibIpNetTable)).contents
    # 变长数组不能用 tbl.table[i] 索引（声明长度固定为 1），必须按元素大小做指针算术
    base = ctypes.addressof(tbl) + ctypes.sizeof(_MibIpNetTable) - ctypes.sizeof(_MibIpNetRow)
    row_size = ctypes.sizeof(_MibIpNetRow)
    out = []
    for i in range(tbl.dwNumEntries):
        row = _MibIpNetRow.from_address(base + i * row_size)
        entry = _row_to_entry(row.dwAddr, bytes(row.bPhysAddr[:row.dwPhysAddrLen]), row.dwType)
        if entry:
            out.append(entry)
    return out


def _load_table():
    """读取邻居表并转成 dict。失败时返回空 dict（不抛异常）。"""
    try:
        return dict(_read_neighbor_table())
    except Exception as e:  # 捕获异常，防止面板因邻居表读取失败而整体报错
        logging.debug("读取邻居表失败（MAC 显示将留空）：%s", e)
        return {}


def get_mac_map(force_refresh: bool = False):
    """返回当前缓存的 {ip: mac} 映射；缓存过期时自动刷新。

    :param force_refresh: 强制重新读取系统邻居表（忽略 TTL）
    :return: {ip: mac} 字典；读取失败时返回空字典
    """
    global _cache, _cache_at
    now = time.monotonic()
    with _cache_lock:
        fresh = (now - _cache_at) < _CACHE_TTL_S
        if fresh and not force_refresh:
            return dict(_cache)
    # 刷新放锁外做（系统调用可能稍慢），但用 _refresh_lock 防止并发重复读
    if not _refresh_lock.acquire(blocking=False):
        # 另一个线程正在刷新：直接用现有缓存，不排队等待
        with _cache_lock:
            return dict(_cache)
    try:
        table = _load_table()
        with _cache_lock:
            _cache = table
            _cache_at = time.monotonic()
        return dict(table)
    finally:
        _refresh_lock.release()


def lookup_mac(ip: str) -> str:
    """查单个 IP 的 MAC 地址。

    :param ip: 点分十进制 IPv4 字符串
    :return: 大写冒号分隔的 MAC（如 "3C:7C:3F:1A:2B:3C"）；查不到返回空串
    """
    if not ip:
        return ""
    return get_mac_map().get(ip, "")


def lookup_many(ips) -> dict:
    """批量查 MAC（只查一次邻居表，而非每个 IP 查一次）。

    :param ips: IP 字符串序列
    :return: {ip: mac}，只含**查到**的条目（查不到的 IP 不出现在结果里）
    """
    table = get_mac_map()
    out = {}
    for ip in ips:
        mac = table.get(ip)
        if mac:
            out[ip] = mac
    return out


def start_background_refresh(interval_s: float = 20.0):
    """启动后台刷新线程（守护线程），周期性更新邻居表缓存。

    为什么需要后台刷新
    ------------------
    ARP 条目会老化：客户端持续通信时邻居表才有它的 MAC，一段时间不通信就可能被
    回收。若只在接口被调用时才刷新，面板每 2 秒轮询虽然也能拿到新值，
    但**首次**打开页面时表可能恰好是空的；后台预热能保证大多数时候随开随有。

    :param interval_s: 刷新间隔（秒）
    """
    def _loop():
        while True:
            try:
                get_mac_map(force_refresh=True)
            except Exception:  # 捕获异常，守护线程不得因异常退出
                pass
            time.sleep(max(5.0, float(interval_s)))

    t = threading.Thread(target=_loop, daemon=True, name="arp-refresh")
    t.start()
    return t


def mac_summary():
    """返回本次查询的元信息（供接口返回给前端说明来源与限制）。"""
    with _cache_lock:
        return {
            "entries": len(_cache),
            "age_s": round(time.monotonic() - _cache_at, 1) if _cache_at else None,
        }
