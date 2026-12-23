# -*- coding: utf-8 -*-
"""客户端心跳自报 MAC 的链路测试（v1.6.6 新增）。

【为什么要有这个文件】
"MAC 由客户端上报"这条链路横跨三段，每一段都能单独坏掉且**不报错**：

  ① 客户端采集：取到的是不是**实际通信那块网卡**的 MAC
     （uuid.getnode() 在装了 VMware/蓝牙的机器上会取到虚拟网卡 —— 实测已复现）；
  ② 传输与落库：心跳报文里带了，服务端校验后写进 managed_clients.mac；
  ③ 展示：面板「客户端」页按 IP 把自报的 MAC 关联回来，优先级高于 ARP 邻居表。

任何一段断了，现场表现都是"MAC 那一列空着"或"显示的是网关的 MAC"，
而服务端日志一片正常。故固化为可反复执行的断言。
"""
import os
import sys
import tempfile
import time

import pytest

CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, CODE_DIR)

import clients  # noqa: E402  受管客户端域（心跳 upsert）
import ntp_server as ns  # noqa: E402  主模块
import report  # noqa: E402  报表域（客户端列表接口）
import storage  # noqa: E402  存储域


@pytest.fixture()
def tmp_db():
    """建临时库并初始化（绝不用正式库）；结束还原配置快照。

    与 tests/test_device_acl.py 的 _with_tmp_db 同一套做法：
    心跳 upsert 走的是 storage._db（模块级连接），必须先 init_db 才有表。
    """
    tmp = tempfile.mktemp(suffix=".db")
    snapshot = dict(ns.cfg)
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["db_path"] = tmp
    storage.init_db()
    try:
        yield tmp
    finally:
        ns.cfg = snapshot
        try:
            os.remove(tmp)
        except OSError:
            pass


# ======================================================================
# 1. MAC 格式校验（外部输入，必须严格）
# ======================================================================

def test_normalize_mac_accepts_valid_forms():
    """合法 MAC 应被接受并归一化成大写冒号分隔。"""
    assert clients._normalize_mac("3C:7C:3F:1A:2B:3C") == "3C:7C:3F:1A:2B:3C"
    assert clients._normalize_mac("3c:7c:3f:1a:2b:3c") == "3C:7C:3F:1A:2B:3C"
    assert clients._normalize_mac("3C-7C-3F-1A-2B-3C") == "3C:7C:3F:1A:2B:3C"
    assert clients._normalize_mac("  3C:7C:3F:1A:2B:3C  ") == "3C:7C:3F:1A:2B:3C"


def test_normalize_mac_rejects_garbage():
    """非法 MAC 必须一律被拒（心跳是外部输入，不能让脏数据进设备台账）。"""
    for bad in ("", None, "abc", "3C:7C:3F:1A:2B", "3C:7C:3F:1A:2B:3C:FF",
                "GG:7C:3F:1A:2B:3C", "3C:7C:3F:1A:2B:3C; DROP TABLE",
                "<script>alert(1)</script>", "3C7C3F1A2B3C", 12345, ["3C:7C:3F:1A:2B:3C"]):
        assert clients._normalize_mac(bad) == "", f"非法 MAC 未被拒绝：{bad!r}"


# ======================================================================
# 2. 心跳 upsert 落库
# ======================================================================

def _heartbeat(mc="MC-MAC-TEST", mac=None, ip="10.9.8.7"):
    """构造一次心跳（走真实的 upsert 链路，不 mock 数据库）。"""
    hb = {"machine_code": mc, "hostname": "MAC-TEST-PC", "client_version": "1.3.1",
          "os": "Windows 10", "applied_rev": 0, "autostart": True,
          "last_offset": 0.001, "last_delay": 0.002, "_src_ip": ip}
    if mac is not None:
        hb["mac"] = mac
    return clients._client_upsert(hb)


def test_heartbeat_stores_reported_mac(tmp_db):
    """心跳带 MAC → 落库 → 回读得到同一个 MAC。"""
    rec = _heartbeat(mac="3C:7C:3F:1A:2B:3C")
    assert rec is not None, "心跳未落库"
    assert rec["mac"] == "3C:7C:3F:1A:2B:3C", f"MAC 未正确落库：{rec.get('mac')!r}"


def test_heartbeat_rejects_invalid_mac(tmp_db):
    """心跳带非法 MAC → 落库为空串（不写脏数据）。"""
    rec = _heartbeat(mc="MC-MAC-BAD", mac="not-a-mac")
    assert rec is not None
    assert rec.get("mac") in (None, ""), f"非法 MAC 被写进了台账：{rec.get('mac')!r}"


def test_heartbeat_without_mac_keeps_previous_value(tmp_db):
    """旧版客户端不带 mac 字段时，**不得抹掉已记录的 MAC**。

    这是"心跳自报"与"心跳覆盖"之间的关键区别：现场客户端升级是分批的，
    一台旧客户端发一次不带 mac 的心跳，就把台账里的 MAC 清空 —— 面板又变成空列。
    """
    _heartbeat(mc="MC-MAC-KEEP", mac="3C:7C:3F:1A:2B:3C")
    rec2 = _heartbeat(mc="MC-MAC-KEEP", mac=None)   # 模拟旧客户端心跳
    assert rec2["mac"] == "3C:7C:3F:1A:2B:3C", \
        f"未上报 MAC 的心跳把已有 MAC 抹掉了：{rec2.get('mac')!r}"


def test_heartbeat_overwrites_mac_when_new_value_valid(tmp_db):
    """上报了新的合法 MAC → 应更新（网卡换了也要跟上）。"""
    _heartbeat(mc="MC-MAC-UPD", mac="3C:7C:3F:1A:2B:3C")
    rec = _heartbeat(mc="MC-MAC-UPD", mac="AA:BB:CC:DD:EE:FF")
    assert rec["mac"] == "AA:BB:CC:DD:EE:FF"


# ======================================================================
# 3. 客户端列表接口：自报优先于 ARP
# ======================================================================

def test_api_clients_prefers_reported_mac_over_arp(tmp_db):
    """同一个 IP 同时有自报 MAC 与 ARP 条目时，**自报优先**。

    为什么自报优先：自报是终端自己报的、一定是它自己那块网卡；
    ARP 表里的那条可能是网关的（跨网段时），甚至可能是同 IP 换了设备后的旧值。
    """
    import netdisc
    saved_cache = dict(netdisc._cache)
    try:
        ip = "10.9.8.7"
        # 造一条自报记录
        _heartbeat(mc="MC-MAC-PRIO", mac="3C:7C:3F:1A:2B:3C", ip=ip)
        # 造一条 clients 表记录（该 IP 发过 NTP 请求）
        with storage._db_conn() as c:
            c.execute("DELETE FROM clients WHERE ip = ?", (ip,))
            c.execute(
                "INSERT OR REPLACE INTO clients (ip, first_seen, last_seen, request_count) "
                "VALUES (?,?,?,?)", (ip, time.time() - 30, time.time(), 9))
        # 同时在 ARP 表里放一条**不同的** MAC
        netdisc._cache = {ip: "AA:BB:CC:DD:EE:FF"}
        netdisc._cache_at = time.monotonic()

        rows = report.api_clients()
        got = {r["ip"]: r for r in rows}.get(ip)
        assert got is not None, f"客户端 {ip} 不在列表里"
        assert got["mac"] == "3C:7C:3F:1A:2B:3C", \
            f"自报 MAC 未优先：期望 3C:7C:3F:1A:2B:3C，实得 {got['mac']!r}"
        assert got.get("mac_source") == "reported", \
            f"mac_source 应为 reported，实得 {got.get('mac_source')!r}"
    finally:
        netdisc._cache = saved_cache


def test_api_clients_falls_back_to_arp_when_not_reported(tmp_db):
    """没有自报记录时，回退到 ARP 邻居表（未装客户端的设备靠它）。"""
    import netdisc
    saved_cache = dict(netdisc._cache)
    try:
        ip = "10.9.8.8"
        with storage._db_conn() as c:
            c.execute("DELETE FROM clients WHERE ip = ?", (ip,))
            c.execute(
                "INSERT OR REPLACE INTO clients (ip, first_seen, last_seen, request_count) "
                "VALUES (?,?,?,?)", (ip, time.time() - 30, time.time(), 4))
        netdisc._cache = {ip: "AA:BB:CC:DD:EE:FF"}
        netdisc._cache_at = time.monotonic()
        rows = report.api_clients()
        got = {r["ip"]: r for r in rows}.get(ip)
        assert got is not None
        assert got["mac"] == "AA:BB:CC:DD:EE:FF"
        assert got.get("mac_source") == "arp"
    finally:
        netdisc._cache = saved_cache


def test_api_clients_mac_empty_when_unknown(tmp_db):
    """两处都查不到 → MAC 为空串（前端显示「—」），绝不编造。"""
    import netdisc
    saved_cache = dict(netdisc._cache)
    try:
        ip = "203.0.113.254"   # TEST-NET-3，保证不在任何表里
        with storage._db_conn() as c:
            c.execute("DELETE FROM clients WHERE ip = ?", (ip,))
            c.execute(
                "INSERT OR REPLACE INTO clients (ip, first_seen, last_seen, request_count) "
                "VALUES (?,?,?,?)", (ip, time.time() - 30, time.time(), 2))
        netdisc._cache = {}
        netdisc._cache_at = time.monotonic()
        rows = report.api_clients()
        got = {r["ip"]: r for r in rows}.get(ip)
        assert got is not None
        assert got["mac"] == "", f"查不到时不得编造 MAC，实得 {got['mac']!r}"
        assert got.get("mac_source") == ""
    finally:
        netdisc._cache = saved_cache


def test_reported_mac_prefers_latest_heartbeat(tmp_db):
    """同一 IP 有多条自报记录时，取**最近心跳**的那条。"""
    try:
        ip = "10.9.8.9"
        _heartbeat(mc="MC-OLD", mac="AA:BB:CC:DD:EE:01", ip=ip)
        # 把 OLD 的 last_seen 改早，模拟"它很久没心跳了"
        with storage._db_lock:
            storage._db.execute("UPDATE managed_clients SET last_seen=? WHERE machine_code=?",
                                 (time.time() - 600, "MC-OLD"))
            storage._db.commit()
        _heartbeat(mc="MC-NEW", mac="AA:BB:CC:DD:EE:02", ip=ip)
        got = report._reported_mac_by_ip().get(ip)
        assert got == "AA:BB:CC:DD:EE:02", f"未取最近心跳的 MAC：{got!r}"
    finally:
        pass


# ======================================================================
# 4. 数据库迁移：旧库必须有 mac 列
# ======================================================================

def test_managed_clients_table_has_mac_column(tmp_db):
    """managed_clients 表必须有 mac 列（旧库由 init_db 的 ALTER TABLE 补齐）。"""
    with storage._db_conn() as c:
        cols = [row[1] for row in c.execute("PRAGMA table_info(managed_clients)").fetchall()]
    assert "mac" in cols, f"managed_clients 表缺少 mac 列，现有列：{cols}"


def test_mac_column_appears_in_client_list_snapshot(tmp_db):
    """受管客户端列表接口要带出 mac 字段（面板「客户端管理」页要显示）。"""
    rec = _heartbeat(mc="MC-SNAP", mac="3C:7C:3F:AA:BB:CC")
    snap = {r["machine_code"]: r for r in clients._clients_snapshot()}
    got = snap.get("MC-SNAP")
    assert got is not None, "受管客户端快照里没有刚注册的终端"
    assert got.get("mac") == "3C:7C:3F:AA:BB:CC", f"快照未带出 MAC：{got.get('mac')!r}"
