# -*- coding: utf-8 -*-
"""NTP 服务设备访问控制（ACL）与「纯授时设备」台账的单元测试（v1.2.12 新增）。

【为什么单独一个文件】
现场终端分两类：装了 NTPClient.exe 的机器（可下发配置、远程升级），以及只把本机当
时间源的纯授时设备（PLC / 相机 / HMI / 未装客户端的 PC）。前者见 test_topology 与
面板的受管客户端列表；本文件覆盖后者，以及"允许/拒绝取时间"这条**安全相关**的链路。

【覆盖范围】
1. 配置项可被 config.ini 读到（off/deny/allow，非法值回退为 off 而不是阻断授时）。
2. ACL 缓存从数据库读取正确，三种模式的判定语义正确（黑名单/白名单/关闭）。
3. 判定必须能被"不查库"地复用（高频路径依赖缓存），且设备标记变更后立即生效。
4. 纯授时设备台账：排除已装客户端的机器与本机自身、平均间隔计算、在线判定。
5. 交付 config.ini 里必须带 acl_mode，且值等于源码默认值。
"""
import os
import sqlite3
import sys
import tempfile
import time

_CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # 01_系统源码/
sys.path.insert(0, _CODE_DIR)  # 代码目录加入模块搜索路径
import ntp_server as ns  # 导入被测服务模块
import storage  # 域模块：符号已从主模块搬到这里
import ntp_udp  # NTP 授时域（P3 拆分后：协议/ACL/worker 域状态与函数的真正所有者）
import clients  # 受管客户端域（P3 拆分后这些符号的真正所有者）
import config  # 配置加载域：load_config 的真正所有者（P3 拆分后）

CLIENT_INI = os.path.join(os.path.dirname(_CODE_DIR), "02_win系统程序", "服务端", "config.ini")  # 交付配置源文件


def _with_tmp_db():
    """建立临时数据库并初始化（返回路径）；同时把 ns.cfg 快照交给调用方恢复。"""
    tmp = tempfile.mktemp(suffix=".db")  # 临时库路径（避免污染正式库）
    snapshot = dict(ns.cfg)  # 保存配置快照，测试结束要还原
    ns.cfg = dict(ns.DEFAULTS)  # 从默认值出发
    ns.cfg["db_path"] = tmp  # 指向临时库
    ns.cfg["client_timeout"] = 1200  # 在线判定阈值（与默认一致，便于构造样本）
    storage.init_db()  # 建表（含 v1.2.12 新增的 acl / denied_count 两列）
    return tmp, snapshot


def _restore(snapshot):
    """恢复配置快照，避免污染同进程内其它测试用例。"""
    ns.cfg = snapshot


def _seed_devices(db, rows, managed_ips=()):
    """写入设备样本。

    rows: [(ip, first_seen, last_seen, request_count, note, acl, denied_count), ...]
    managed_ips: 需要写入 managed_clients 表的"已装客户端"IP（用于验证去重）
    """
    with sqlite3.connect(db) as c:  # 直接开连接写入样本
        for r in rows:
            c.execute(
                "INSERT OR REPLACE INTO clients "
                "(ip, first_seen, last_seen, prev_seen, request_count, note, acl, denied_count) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (r[0], r[1], r[2], r[1], r[3], r[4], r[5], r[6]),
            )
        for ip in managed_ips:  # 已装客户端的机器（也会发 NTP 请求，必须被台账排除）
            c.execute(
                "INSERT OR REPLACE INTO managed_clients (machine_code, hostname, ip, last_seen) "
                "VALUES (?,?,?,?)",
                ("MC-" + ip, "host-" + ip, ip, time.time()),
            )


# ======================================================================
# 1. 配置项读取（"漏登记即失效"的历史教训）
# ======================================================================

def _load_ini(text):
    """把 ini 文本写入临时文件并真实走一遍 load_config，返回加载结果。"""
    tmp = tempfile.mktemp(suffix=".ini")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    snapshot = dict(ns.cfg)
    try:
        config.load_config(tmp)
        return dict(ns.cfg)
    finally:
        ns.cfg = snapshot
        os.remove(tmp)


def test_acl_mode_is_configurable():
    """[ntp] acl_mode 必须能被读到（不登记的话"配置了也不生效"）。"""
    cfg = _load_ini("[ntp]\nacl_mode = deny\n")
    assert cfg["ntp_acl_mode"] == "deny", f"实际 {cfg['ntp_acl_mode']!r}"


def test_acl_mode_normalizes_illegal_value_to_off():
    """非法模式必须回退为 off（宁可放行，也不能因配置写错把整网设备挡掉）。"""
    ns.cfg["ntp_acl_mode"] = "banana"  # 直接塞非法值
    assert ntp_udp._ntp_acl_mode() == "off", ntp_udp._ntp_acl_mode()
    ns.cfg["ntp_acl_mode"] = "ALLOW"  # 大小写不敏感
    assert ntp_udp._ntp_acl_mode() == "allow"
    ns.cfg["ntp_acl_mode"] = "off"
    assert ntp_udp._ntp_acl_mode() == "off"


def test_client_mgmt_section_keys_are_configurable():
    """[client_mgmt] 段的键（含总开关的两种写法）与类型必须正确。"""
    cfg = _load_ini(
        "[client_mgmt]\nclient_mgmt_enabled = true\npsk = secret\n"
        "offline_seconds = 240\nheartbeat_interval = 30\nupgrade_dir = 升级包\n")
    assert cfg["client_mgmt_enabled"] is True, "扁平名 client_mgmt_enabled 应被识别"
    assert cfg["client_mgmt_psk"] == "secret"
    assert cfg["client_offline_seconds"] == 240, "必须是 int，否则使用处 int() 会抛异常"
    assert cfg["client_heartbeat_interval"] == 30
    assert cfg["client_upgrade_dir"] == "升级包"
    # 短名 enabled 与扁平名等价（与 [ntp] 段的 workers/ntp_workers 同一约定）
    cfg2 = _load_ini("[client_mgmt]\nenabled = false\n")
    assert cfg2["client_mgmt_enabled"] is False, "短名 enabled 应被识别"


def test_delivered_config_has_new_keys():
    """交付 config.ini 必须带上新增键：漏了它现场就等于没有默认值可依。"""
    from configparser import ConfigParser
    cp = ConfigParser()
    cp.read(CLIENT_INI, encoding="utf-8")
    assert cp.has_option("ntp", "acl_mode"), "交付 config.ini 缺少 [ntp] acl_mode"
    assert cp.get("ntp", "acl_mode").strip().lower() == str(ns.DEFAULTS["ntp_acl_mode"]).lower()
    assert cp.has_section("client_mgmt"), "交付 config.ini 缺少 [client_mgmt] 段"


# ======================================================================
# 2. ACL 判定语义（安全相关，必须钉死）
# ======================================================================

def test_acl_allows_when_disabled():
    """off 模式：任何设备都允许，名单不生效。"""
    tmp, snap = _with_tmp_db()
    try:
        ns.cfg["ntp_acl_mode"] = "off"
        _seed_devices(tmp, [("10.0.0.5", time.time() - 10, time.time(), 1, "", "deny", 0)])
        ntp_udp._ntp_acl_refresh(force=True)
        assert ntp_udp._ntp_acl_allows("10.0.0.5") is True, "off 模式下即使被标 deny 也应放行"
        assert ntp_udp._ntp_acl_allows("10.0.0.99") is True
    finally:
        _restore(snap)


def test_acl_deny_mode_semantics():
    """deny（黑名单）：名单内拒绝，其余放行。"""
    tmp, snap = _with_tmp_db()
    try:
        ns.cfg["ntp_acl_mode"] = "deny"
        _seed_devices(tmp, [
            ("10.0.0.5", time.time() - 10, time.time(), 3, "", "deny", 0),
            ("10.0.0.6", time.time() - 10, time.time(), 3, "", "allow", 0),
            ("10.0.0.7", time.time() - 10, time.time(), 3, "", "", 0),
        ])
        ntp_udp._ntp_acl_refresh(force=True)
        assert ntp_udp._ntp_acl_allows("10.0.0.5") is False, "被标 deny 的设备应被拒绝"
        assert ntp_udp._ntp_acl_allows("10.0.0.6") is True, "黑名单模式下标 allow 不影响判定（默认放行）"
        assert ntp_udp._ntp_acl_allows("10.0.0.7") is True, "未设置的设备应放行"
        assert ntp_udp._ntp_acl_allows("10.0.0.200") is True, "从未出现过的设备也应放行"
    finally:
        _restore(snap)


def test_acl_allow_mode_semantics():
    """allow（白名单）：只有明确标 allow 的设备可授时，其余一律拒绝。"""
    tmp, snap = _with_tmp_db()
    try:
        ns.cfg["ntp_acl_mode"] = "allow"
        _seed_devices(tmp, [
            ("10.0.0.5", time.time() - 10, time.time(), 3, "", "allow", 0),
            ("10.0.0.6", time.time() - 10, time.time(), 3, "", "deny", 0),
            ("10.0.0.7", time.time() - 10, time.time(), 3, "", "", 0),
        ])
        ntp_udp._ntp_acl_refresh(force=True)
        assert ntp_udp._ntp_acl_allows("10.0.0.5") is True
        assert ntp_udp._ntp_acl_allows("10.0.0.6") is False
        assert ntp_udp._ntp_acl_allows("10.0.0.7") is False, "白名单模式下未标记的设备应被拒绝"
        assert ntp_udp._ntp_acl_allows("10.0.0.200") is False, "白名单模式下陌生设备应被拒绝"
    finally:
        _restore(snap)


def test_acl_uses_cache_until_ttl():
    """判定必须走缓存：高频路径上不允许逐包查库。"""
    tmp, snap = _with_tmp_db()
    try:
        ns.cfg["ntp_acl_mode"] = "deny"
        _seed_devices(tmp, [])
        ntp_udp._ntp_acl_refresh(force=True)  # 缓存"名单为空"
        # 绕过数据库直接改库里的标记：TTL 内不应被读到（证明没有逐包查库）
        with sqlite3.connect(tmp) as c:
            c.execute("INSERT INTO clients (ip, first_seen, last_seen, request_count, acl) "
                      "VALUES ('10.0.0.5', ?, ?, 1, 'deny')", (time.time(), time.time()))
        assert ntp_udp._ntp_acl_allows("10.0.0.5") is True, "TTL 内应仍用旧缓存"
        ntp_udp._ntp_acl_refresh(force=True)  # 强制刷新后才生效
        assert ntp_udp._ntp_acl_allows("10.0.0.5") is False, "强制刷新后应立即生效"
    finally:
        _restore(snap)


def test_acl_log_is_rate_limited():
    """被拒日志按 IP 限频：设备会持续重试，逐包记日志会刷满磁盘。"""
    ntp_udp._ntp_acl_log_at.clear()
    ntp_udp._ntp_acl_log_denied("10.9.9.9", "deny")
    first = ntp_udp._ntp_acl_log_at.get("10.9.9.9")
    assert first is not None, "首次应记录"
    ntp_udp._ntp_acl_log_denied("10.9.9.9", "deny")  # 立刻再来一次
    assert ntp_udp._ntp_acl_log_at.get("10.9.9.9") == first, "60 秒内不应刷新记录时间"
    ntp_udp._ntp_acl_log_at.clear()


# ======================================================================
# 3. 设备标记的写入
# ======================================================================

def test_device_acl_set_validates_and_applies():
    """设置设备标记：非法值必须拒绝，合法值必须立刻影响判定。"""
    tmp, snap = _with_tmp_db()
    try:
        ns.cfg["ntp_acl_mode"] = "deny"
        _seed_devices(tmp, [("10.0.0.5", time.time() - 10, time.time(), 3, "", "", 0)])
        ntp_udp._ntp_acl_refresh(force=True)
        assert ntp_udp._ntp_acl_allows("10.0.0.5") is True
        assert clients._device_acl_set("10.0.0.5", "banana") is False, "非法标记必须被拒绝"
        assert clients._device_acl_set("10.0.0.200", "deny") is False, "不在记录中的 IP 不能被设置"
        assert clients._device_acl_set("10.0.0.5", "deny") is True
        assert ntp_udp._ntp_acl_allows("10.0.0.5") is False, "设置后必须立即生效（不能等 5 秒 TTL）"
        assert clients._device_acl_set("10.0.0.5", "") is True, "空值=跟随全局模式，应允许"
        assert ntp_udp._ntp_acl_allows("10.0.0.5") is True
    finally:
        _restore(snap)


def test_device_acl_set_rejects_unknown_ip():
    """不存在的 IP 返回 False（面板据此提示"该设备还没请求过时间"）。"""
    tmp, snap = _with_tmp_db()
    try:
        assert clients._device_acl_set("172.31.255.254", "deny") is False
    finally:
        _restore(snap)


# ======================================================================
# 4. 纯授时设备台账
# ======================================================================

def test_pure_devices_excludes_managed_and_self():
    """台账必须排除"已装客户端的机器"与本机自身，否则设备会被重复统计。"""
    tmp, snap = _with_tmp_db()
    try:
        now = time.time()
        _seed_devices(
            tmp,
            [
                ("10.0.0.5", now - 1000, now - 10, 11, "3 号线 PLC", "", 0),   # 纯授时设备
                ("10.0.0.6", now - 1000, now - 10, 11, "装了客户端的机器", "", 0),  # 应被排除
                ("127.0.0.1", now - 1000, now - 10, 5, "本机回环", "", 0),      # 应被排除
                ("10.0.0.9", now - 1000, now - 10, 5, "服务器自己", "", 0),      # 应被排除（本机 IP）
                ("10.0.0.7", now - 1000, now - 99999, 3, "已掉线的相机", "", 2),  # 离线 + 被拒过
            ],
            managed_ips=["10.0.0.6"],
        )
        old_local = ns.get_local_ip
        ns.get_local_ip = lambda: "10.0.0.9"  # 固定"本机 IP"，让断言可复现
        try:
            devs = clients._pure_devices()
        finally:
            ns.get_local_ip = old_local
        ips = [d["ip"] for d in devs]
        assert "10.0.0.6" not in ips, "已装客户端的机器不应出现在纯授时设备台账里"
        assert "127.0.0.1" not in ips, "回环地址不是设备"
        assert "10.0.0.9" not in ips, "本机自身不是设备"
        assert set(ips) == {"10.0.0.5", "10.0.0.7"}, f"实际 {ips}"
        assert ips == sorted(ips, key=ns._ip_key), "应按 IP 数值升序排列"
        d5 = [d for d in devs if d["ip"] == "10.0.0.5"][0]
        assert d5["note"] == "3 号线 PLC"
        assert d5["online"] is True
        assert abs(d5["avg_interval"] - 99.0) < 1.0, f"平均间隔应为 (1000-10)/10≈99，实际 {d5['avg_interval']}"
        d7 = [d for d in devs if d["ip"] == "10.0.0.7"][0]
        assert d7["online"] is False, "超过 client_timeout 未请求应判为离线"
        assert d7["denied_count"] == 2, "被拒次数应透传给面板"
    finally:
        _restore(snap)


def test_pure_device_stats_counts_denied_by_mode():
    """统计口径：黑名单只看显式 deny，白名单把"未标记"也算作被拒。"""
    devices = [
        {"ip": "1.1.1.1", "online": True, "note": "A", "acl": "deny"},
        {"ip": "1.1.1.2", "online": False, "note": "", "acl": "allow"},
        {"ip": "1.1.1.3", "online": True, "note": "", "acl": ""},
    ]
    snap = dict(ns.cfg)
    try:
        ns.cfg["ntp_acl_mode"] = "off"
        s = clients._pure_device_stats(devices)
        assert s == {"total": 3, "online": 2, "offline": 1, "noted": 1, "denied": 0}, s
        ns.cfg["ntp_acl_mode"] = "deny"
        s = clients._pure_device_stats(devices)
        assert s["denied"] == 1, "黑名单模式下只有显式 deny 才算被拒"
        ns.cfg["ntp_acl_mode"] = "allow"
        s = clients._pure_device_stats(devices)
        assert s["denied"] == 2, "白名单模式下「未标记」与 deny 都属于实际被拒"
    finally:
        ns.cfg = snap


def test_pure_device_avg_interval_none_when_single_request():
    """只请求过 1 次的设备：平均间隔应为 None（不能除零，也不能瞎报一个值）。"""
    tmp, snap = _with_tmp_db()
    try:
        now = time.time()
        _seed_devices(tmp, [("10.0.0.8", now - 5, now - 5, 1, "新设备", "", 0)])
        old_local = ns.get_local_ip
        ns.get_local_ip = lambda: "192.168.99.99"
        try:
            devs = clients._pure_devices()
        finally:
            ns.get_local_ip = old_local
        assert devs[0]["avg_interval"] is None, f"实际 {devs[0]['avg_interval']!r}"
    finally:
        _restore(snap)
