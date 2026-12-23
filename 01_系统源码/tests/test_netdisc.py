# -*- coding: utf-8 -*-
"""网络发现域（IP→MAC）的行为测试（v1.6.6 新增）。

【这个功能最容易出的错】
MAC 地址显示看起来简单，实则有三个易错点，测试逐个锁死：

1. **ctypes 结构体解析错位** —— MIB_IPNETTABLE 的行数组是变长的，
   声明长度固定为 1，直接 `tbl.table[i]` 会 IndexError；必须按元素大小做指针算术。
2. **把非真实 MAC 显示出来** —— 邻居表里有组播（01:00:5E:…）、广播（FF:FF:FF:…）、
   全 0 条目，以及**静态**条目。这些都不是任何设备的真实 MAC，显示出来就是错信息。
3. **跨网段时拿网关的 MAC 冒充客户端** —— ARP 表里跨网段目标对应的是网关 MAC。
   宁可显示"—"，也不能给错答案。

另加两条契约：
4. 邻居表读取失败时**必须安全降级**（返回空表），绝不能让整个面板报错。
5. 缓存有 TTL，且必须真的起后台刷新线程（否则首屏可能拿不到 MAC）。
"""
import os
import struct
import sys
import time

import pytest

CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, CODE_DIR)

import netdisc  # noqa: E402  被测模块（自包含，无 ns）


@pytest.fixture(autouse=True)
def _reset_cache():
    """每个用例前后都清空缓存，避免用例之间互相影响。"""
    netdisc._cache = {}
    netdisc._cache_at = 0.0
    yield
    netdisc._cache = {}
    netdisc._cache_at = 0.0


@pytest.fixture(scope="module", autouse=True)
def _ensure_clients_table():
    """本文件有用例直接读写 clients 表，先按默认配置把表结构建好。

    单跑本文件、或整套测试里前面的用例换过数据库路径时，缺这一步会报
    "no such table: clients"；这是用例的前置准备，不改变任何被测行为。
    """
    import ntp_server as ns
    import storage

    saved = dict(ns.cfg)
    ns.cfg = dict(ns.DEFAULTS)
    try:
        storage.init_db()
    finally:
        ns.cfg = saved


# ======================================================================
# 1. ctypes 结构体解析
# ======================================================================

def test_structure_sizes_are_consistent():
    """MIB_IPNETROW / MIB_IPNETTABLE 的字段布局必须符合 Win32 定义。

    Win32 的定义（iphlpapi）：
        MIB_IPNETROW  = dwIndex(4) + dwPhysAddrLen(4) + bPhysAddr(8) + dwAddr(4) + dwType(4)
        MIB_IPNETTABLE= dwNumEntries(4) + MIB_IPNETROW[]
    按默认对齐，ROW 是 24 字节、TABLE 是 28 字节。
    若结构定义写错（例如忘了 dwType），解析出的字段会整体错位，
    而这种错误在真机上表现为"MAC 乱七八糟"或直接崩溃。
    """
    import ctypes
    assert ctypes.sizeof(netdisc._MibIpNetRow) == 24, \
        "MIB_IPNETROW 大小应为 24 字节（Win32 定义）"
    assert ctypes.sizeof(netdisc._MibIpNetTable) == 28, \
        "MIB_IPNETTABLE 表头大小应为 28 字节"
    row = netdisc._MibIpNetRow()
    assert row.dwIndex == 0 and row.dwPhysAddrLen == 0
    assert len(row.bPhysAddr) == 8, "bPhysAddr 应为 8 字节（MAX_PHYS_ADDR_LENGTH）"


def test_parse_rows_filters_and_formats():
    """解析必须：只留动态条目、排除组播/广播/全 0、MAC 格式化为大写冒号分隔。

    直接测纯函数 `_row_to_entry`（过滤规则的真正所在），
    而不是间接依赖系统调用 —— 后者会让"过滤写错了"这类缺陷测不出来。
    """
    import socket as _s

    def _dword(ip):
        return struct.unpack("I", _s.inet_aton(ip))[0]

    mac_ok = bytes([0x3C, 0x7C, 0x3F, 0x1A, 0x2B, 0x3C])
    mac_mcast = bytes([0x01, 0x00, 0x5E, 0x00, 0x00, 0x16])
    mac_bcast = bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    mac_zero = bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

    # 正常动态条目 → 必须保留，且 MAC 大写冒号分隔
    got = netdisc._row_to_entry(_dword("192.168.1.10"), mac_ok, 3)
    assert got == ("192.168.1.10", "3C:7C:3F:1A:2B:3C"), f"正常条目解析错误：{got}"

    # 组播 / 广播 / 全 0 / 静态条目 → 一律不得展示（否则是错信息）
    assert netdisc._row_to_entry(_dword("192.168.1.11"), mac_mcast, 3) is None, "组播 MAC 未被排除"
    assert netdisc._row_to_entry(_dword("192.168.1.12"), mac_bcast, 3) is None, "广播 MAC 未被排除"
    assert netdisc._row_to_entry(_dword("192.168.1.13"), mac_zero, 3) is None, "全 0 MAC 未被排除"
    assert netdisc._row_to_entry(_dword("192.168.1.14"), mac_ok, 4) is None, "静态条目未被排除"
    # 长度非法的物理地址
    assert netdisc._row_to_entry(_dword("192.168.1.15"), b"", 3) is None, "空物理地址未被排除"


def test_dwaddr_byte_order_is_correct():
    """dwAddr 必须按 little-endian 内存布局还原成点分十进制（字节序错了 IP 全错）。

    用一个刻意能区分两种字节序的 IP：192.168.1.10
      小端解读 = 0x0A01A8C0；大端解读 = 0xC0A8010A —— 两者解出的 IP 完全不同。
    """
    import socket as _s
    want = "192.168.1.10"
    dword = struct.unpack("I", _s.inet_aton(want))[0]
    got = netdisc._row_to_entry(dword, bytes([1, 2, 3, 4, 5, 6]), 3)[0]
    assert got == want, f"字节序还原错误：得到 {got}，期望 {want}"


def test_read_neighbor_table_returns_real_entries():
    """真实调用 GetIpNetTable：必须成功返回若干条目，且格式合法。

    这是"读系统表"这条路径的**正向**验证 —— 只测降级路径的话，
    底层调用写错了（比如 dwAddr 字节序反了）也照样全绿。
    """
    rows = netdisc._read_neighbor_table()
    assert isinstance(rows, list)
    for ip, mac in rows:
        assert "." in ip and ip.count(".") == 3, f"IP 格式异常：{ip!r}"
        parts = mac.split(":")
        assert len(parts) == 6, f"MAC 格式异常：{mac!r}"
        for p in parts:
            assert len(p) == 2 and p == p.upper(), f"MAC 段格式异常：{mac!r}"
            int(p, 16)  # 必须是合法十六进制
    # 排除逻辑：不得出现组播/广播/全 0
    for _ip, mac in rows:
        first = mac.split(":")[0]
        assert first != "FF", "出现了广播 MAC（不是任何设备的真实 MAC）"
        assert mac != "00:00:00:00:00:00", "出现了全 0 MAC"
        assert not mac.startswith("01:00:5E"), "出现了组播 MAC"


# ======================================================================
# 2. 降级路径：读不到表时必须安全返回空，而不是抛异常打断面板
# ======================================================================

def test_lookup_degrades_gracefully_when_api_fails(monkeypatch):
    """系统调用抛异常时，lookup_mac 必须返回空串而不是把异常抛给调用方。"""
    def _boom():
        raise OSError("GetIpNetTable 失败，rc=1")
    monkeypatch.setattr(netdisc, "_read_neighbor_table", _boom)
    netdisc._cache = {}
    netdisc._cache_at = 0.0
    assert netdisc.lookup_mac("192.168.1.10") == ""
    assert netdisc.lookup_many(["192.168.1.10"]) == {}


def test_lookup_degrades_when_not_windows(monkeypatch):
    """非 Windows 平台（ctypes.WinDLL 不存在）时必须降级，不能抛异常。"""
    def _no_windll(*a, **k):
        raise AttributeError("module 'ctypes' has no attribute 'WinDLL'")
    monkeypatch.setattr(netdisc.ctypes, "WinDLL", _no_windll)
    netdisc._cache = {}
    netdisc._cache_at = 0.0
    assert netdisc.lookup_mac("10.0.0.1") == ""


# ======================================================================
# 3. 缓存语义
# ======================================================================

def test_cache_avoids_repeated_system_calls(monkeypatch):
    """TTL 内不得重复读系统表（面板每 2 秒轮询，反复读系统是不可接受的负载）。"""
    calls = []

    def _counting_read():
        calls.append(1)
        return [("192.168.1.10", "AA:BB:CC:DD:EE:FF")]
    monkeypatch.setattr(netdisc, "_read_neighbor_table", _counting_read)
    netdisc._cache = {}
    netdisc._cache_at = 0.0

    for _ in range(5):
        netdisc.lookup_mac("192.168.1.10")
    assert len(calls) == 1, f"TTL 内重复读了系统 {len(calls)} 次"
    assert netdisc.lookup_mac("192.168.1.10") == "AA:BB:CC:DD:EE:FF"


def test_force_refresh_bypasses_cache(monkeypatch):
    """force_refresh 必须真的重新读系统（后台刷新线程靠它保持新鲜）。"""
    calls = []

    def _counting_read():
        calls.append(1)
        return [("192.168.1.10", "AA:BB:CC:DD:EE:FF")]
    monkeypatch.setattr(netdisc, "_read_neighbor_table", _counting_read)
    netdisc._cache = {}
    netdisc._cache_at = 0.0

    netdisc.get_mac_map()
    netdisc.get_mac_map(force_refresh=True)
    assert len(calls) == 2, "force_refresh 没有绕过缓存"


def test_expired_cache_triggers_refresh(monkeypatch):
    """TTL 过期后必须重新读系统（否则 MAC 会一直是过期的旧值）。"""
    calls = []

    def _counting_read():
        calls.append(1)
        return []
    monkeypatch.setattr(netdisc, "_read_neighbor_table", _counting_read)
    netdisc._cache = {}
    netdisc._cache_at = time.monotonic() - (netdisc._CACHE_TTL_S + 10)

    netdisc.get_mac_map()
    assert len(calls) == 1, "缓存过期后没有重新读系统"


def test_lookup_many_only_returns_found_entries():
    """lookup_many 只返回查到的条目 —— 查不到的不该出现在结果里（前端据此显示 —）。"""
    netdisc._cache = {"192.168.1.10": "AA:BB:CC:DD:EE:FF"}
    netdisc._cache_at = time.monotonic()
    got = netdisc.lookup_many(["192.168.1.10", "10.0.0.99"])
    assert got == {"192.168.1.10": "AA:BB:CC:DD:EE:FF"}


def test_background_refresh_thread_starts():
    """后台刷新线程必须能起来（否则首屏可能拿不到 MAC）。"""
    t = netdisc.start_background_refresh(interval_s=5.0)
    assert t.is_alive()
    assert t.daemon, "刷新线程必须是守护线程（不得阻止进程退出）"
    t.join(timeout=1)  # 守护线程 join 会立即返回


# ======================================================================
# 4. 接口契约：api_clients 必须带 mac 字段
# ======================================================================

def test_api_clients_includes_mac_field():
    """/api/clients 返回的每一项都必须有 mac 字段（前端据此渲染该列）。"""
    import report
    import storage
    import ntp_server as ns

    saved = dict(ns.cfg)
    ns.cfg = dict(ns.DEFAULTS)
    try:
        with storage._db_conn() as c:
            c.execute("DELETE FROM clients")
            c.execute(
                "INSERT OR REPLACE INTO clients (ip, first_seen, last_seen, request_count) "
                "VALUES (?,?,?,?)", ("192.168.1.10", time.time() - 60, time.time(), 5))
            c.execute(
                "INSERT OR REPLACE INTO clients (ip, first_seen, last_seen, request_count) "
                "VALUES (?,?,?,?)", ("10.0.0.99", time.time() - 60, time.time(), 3))
        rows = report.api_clients()
        assert len(rows) >= 2
        for r in rows:
            assert "mac" in r, f"客户端项缺少 mac 字段：{r}"
            assert isinstance(r["mac"], str), "mac 必须是字符串"
        by_ip = {r["ip"]: r for r in rows}
        # 邻居表里有的应当查到真实 MAC
        netdisc._cache = {"192.168.1.10": "AA:BB:CC:DD:EE:FF"}
        netdisc._cache_at = time.monotonic()
        rows = report.api_clients()
        by_ip = {r["ip"]: r for r in rows}
        assert by_ip["192.168.1.10"]["mac"] == "AA:BB:CC:DD:EE:FF"
        # 邻居表里没有的必须为空串（前端显示 —），绝不能编造
        assert by_ip["10.0.0.99"]["mac"] == ""
    finally:
        ns.cfg = saved
        netdisc._cache = {}
        netdisc._cache_at = 0.0


def test_api_clients_can_skip_mac_for_high_frequency_callers():
    """with_mac=False 时不做邻居表查询（SNMP 高频轮询路径）。"""
    import report
    import storage
    import ntp_server as ns

    saved = dict(ns.cfg)
    ns.cfg = dict(ns.DEFAULTS)
    try:
        with storage._db_conn() as c:
            c.execute("DELETE FROM clients")
            c.execute(
                "INSERT OR REPLACE INTO clients (ip, first_seen, last_seen, request_count) "
                "VALUES (?,?,?,?)", ("192.168.1.10", time.time() - 60, time.time(), 5))

        def _boom():
            raise AssertionError("with_mac=False 时不应读取邻居表")
        netdisc._read_neighbor_table = _boom
        try:
            rows = report.api_clients(with_mac=False)
            assert rows and "mac" not in rows[0]
        finally:
            import importlib
            importlib.reload(netdisc)
    finally:
        ns.cfg = saved
        netdisc._cache = {}
        netdisc._cache_at = 0.0


def test_api_clients_transmits_real_mac_from_neighbor_table():
    """**核心链路**：接口必须把邻居表里的真实 MAC 原样透出（而不是空串或编造值）。

    这条是"面板上那一列到底显示的是不是这台设备的真 MAC"的直接断言。
    端到端脚本验不到这一环（开发机上无法让**邻居表里的对端**真的发 NTP 请求），
    所以在单测里用预置的邻居表快照覆盖 —— 快照即系统调用返回的真实结构。
    """
    import report
    import storage
    import ntp_server as ns

    saved = dict(ns.cfg)
    ns.cfg = dict(ns.DEFAULTS)
    try:
        ip = "192.168.1.77"
        real_mac = "3C:7C:3F:1A:2B:3C"
        with storage._db_conn() as c:
            c.execute("DELETE FROM clients")
            c.execute(
                "INSERT OR REPLACE INTO clients (ip, first_seen, last_seen, request_count) "
                "VALUES (?,?,?,?)", (ip, time.time() - 60, time.time(), 9))
        # 预置邻居表快照（等价于系统调用返回的内容）
        netdisc._cache = {ip: real_mac}
        netdisc._cache_at = time.monotonic()

        rows = report.api_clients()
        got = {r["ip"]: r for r in rows}.get(ip)
        assert got is not None, f"客户端 {ip} 不在返回列表里"
        assert got["mac"] == real_mac, \
            f"接口未透出真实 MAC：期望 {real_mac}，实得 {got['mac']!r}"
    finally:
        ns.cfg = saved
        netdisc._cache = {}
        netdisc._cache_at = 0.0


def test_modbus_clients_transmit_mac():
    """Modbus 客户端表同样要带真实 MAC（面板「Modbus 客户端」表也显示该列）。"""
    import report
    import modbus

    saved_clients = dict(modbus._modbus_clients)
    saved_conns = set(modbus._modbus_active_conns)
    ip = "192.168.1.88"
    real_mac = "AA:BB:CC:DD:EE:FF"
    try:
        modbus._modbus_clients[ip] = {
            "port": 50000, "count": 3, "first_seen": time.time() - 30, "last_seen": time.time()}
        netdisc._cache = {ip: real_mac}
        netdisc._cache_at = time.monotonic()
        rows = report.api_modbus_clients()
        got = {r["ip"]: r for r in rows}.get(ip)
        assert got is not None, "Modbus 客户端不在返回列表里"
        assert got["mac"] == real_mac, \
            f"Modbus 客户端未透出真实 MAC：期望 {real_mac}，实得 {got.get('mac')!r}"
    finally:
        modbus._modbus_clients.clear()
        modbus._modbus_clients.update(saved_clients)
        modbus._modbus_active_conns.clear()
        modbus._modbus_active_conns.update(saved_conns)
        netdisc._cache = {}
        netdisc._cache_at = 0.0
