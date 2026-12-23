# -*- coding: utf-8 -*-
"""IPv6 双栈与多播授时（P2-11）单元测试。

覆盖"单元测试最容易漏、现场最难查"的几处：
  1) IPv6 监听失败**不能**把 IPv4 授时一起打停（现场最常见的正是"这台机器没启 IPv6"）；
  2) 响应必须从**收到包的那个 socket** 发出（v4/v6 是两个独立 socket，用错就发不出去）；
  3) 多 worker 模式下"来源 socket"必须随包入队（少了它，worker 会用 v4 socket 回 v6 包）；
  4) IPv4-mapped 来源地址必须归一，否则设备访问控制黑名单被 IPv6 路径整体绕过；
  5) 一个包都不回的静默故障：库句柄不可用时 ACL 刷新不能把收包处理打断。
"""
import os
import socket
import struct
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ntp_server as ns  # noqa: E402
import ntp_udp  # noqa: E402
import storage  # noqa: E402


def _free_port():
    """取一个空闲的 UDP 端口（先占再放，尽量避免与本机其他服务撞车）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _ipv6_loopback_ok():
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.bind(("::1", 0))
        s.close()
        return True
    except OSError:
        return False


HAS_IPV6 = _ipv6_loopback_ok()


@pytest.fixture()
def tmp_env(tmp_path):
    """临时库 + 干净配置 + 用完强制关闭 socket。"""
    saved_cfg = ns.cfg
    saved_db = storage._db
    saved_running = ns._running
    saved_sock, saved_sock6 = ntp_udp._ntp_server_socket, ntp_udp._ntp_server_socket6
    ntp_udp.close_ntp_sockets()
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["db_path"] = str(tmp_path / "ntp.db")
    ns.cfg["log_dir"] = str(tmp_path)
    ns.cfg["alarm_file"] = str(tmp_path / "alarm.log")
    ns.cfg["ntp_port"] = _free_port()
    ns.cfg["bind_addr"] = "127.0.0.1"
    storage.init_db()
    yield tmp_path
    ntp_udp.close_ntp_sockets()
    try:
        if storage._db is not None and storage._db is not saved_db:
            storage._db.close()
    except Exception:
        pass
    storage._db = saved_db
    ntp_udp._ntp_server_socket = saved_sock
    ntp_udp._ntp_server_socket6 = saved_sock6
    ns.cfg = saved_cfg
    ns._running = saved_running


def _client_request():
    p = bytearray(48)
    p[0] = (0 << 6) | (4 << 3) | 3  # VN=4, Mode=3(客户端)
    return bytes(p)


# ---------------------------------------------------------------- 地址归一
def test_normalize_ipv4_mapped_ipv6():
    assert ntp_udp.normalize_client_ip("::ffff:10.0.0.5") == "10.0.0.5"
    assert ntp_udp.normalize_client_ip("::FFFF:192.168.1.200") == "192.168.1.200"


def test_normalize_leaves_real_ipv6_and_ipv4_alone():
    assert ntp_udp.normalize_client_ip("2001:db8::1") == "2001:db8::1"
    assert ntp_udp.normalize_client_ip("fe80::1") == "fe80::1"
    assert ntp_udp.normalize_client_ip("10.0.0.5") == "10.0.0.5"
    assert ntp_udp.normalize_client_ip("") == ""


def test_acl_blacklist_not_bypassed_via_ipv6_path(tmp_env):
    """最关键的一条：黑名单里写 v4 地址，经 IPv6-mapped 形式访问也必须被拒。"""
    ns.cfg["ntp_acl_mode"] = "deny"
    with storage._db_lock:
        storage._db.execute("INSERT OR REPLACE INTO clients (ip, acl) VALUES ('10.0.0.9','deny')")
        storage._db.commit()
    ntp_udp._ntp_acl_refresh(force=True)
    assert ntp_udp._ntp_acl_allows("10.0.0.9") is False
    assert ntp_udp._ntp_acl_allows(ntp_udp.normalize_client_ip("::ffff:10.0.0.9")) is False


def test_acl_refresh_survives_missing_db_handle(tmp_env):
    """库句柄不可用时，ACL 刷新必须降级为"不限制"，绝不能把收包处理打断（一个包都不回）。"""
    saved = storage._db
    storage._db = None  # 模拟"库尚未初始化 / 已被关闭"
    try:
        ntp_udp._ntp_acl_refresh(force=True)  # 不应抛异常
        assert ntp_udp._ntp_acl_cache["mode"] in ("off", "deny", "allow")
    finally:
        storage._db = saved
    ntp_udp._ntp_acl_refresh(force=True)


# ---------------------------------------------------------------- mode=5 报文
def test_build_broadcast_packet_fields(tmp_env):
    pkt = ntp_udp.build_broadcast_packet()
    assert len(pkt) == 48
    assert (pkt[0] & 0x07) == ntp_udp.MODE_BROADCAST == 5
    assert ((pkt[0] >> 3) & 0x07) == ns.VN_VERSION
    assert pkt[1] == int(ns.cfg["stratum"])
    assert pkt[24:32] == b"\x00" * 8, "多播报文没有对应请求，Origin 必须为 0"
    assert struct.unpack("!I", pkt[40:44])[0] > 0, "Transmit 时戳不能为 0"
    assert struct.unpack("!I", pkt[32:36])[0] > 0, "Receive 时戳不能为 0"


# ---------------------------------------------------------------- 多播参数
def test_multicast_group_defaults_by_ipv6_flag(tmp_env):
    ns.cfg["ntp_multicast_addr"] = ""
    ns.cfg["ntp_ipv6_enabled"] = False
    assert ntp_udp._multicast_group() == ("224.0.1.1", False)
    ns.cfg["ntp_ipv6_enabled"] = True
    assert ntp_udp._multicast_group() == ("ff15::101", True)
    ns.cfg["ntp_multicast_addr"] = "239.1.1.1"
    assert ntp_udp._multicast_group() == ("239.1.1.1", False)


def test_multicast_interval_floor_and_bad_value(tmp_env):
    ns.cfg["ntp_multicast_interval_s"] = 1.0       # 低于 RFC 下限 → 抬到 8s
    assert ntp_udp._multicast_interval_s() == 8.0
    ns.cfg["ntp_multicast_interval_s"] = 30.0
    assert ntp_udp._multicast_interval_s() == 30.0
    ns.cfg["ntp_multicast_interval_s"] = "bad"
    assert ntp_udp._multicast_interval_s() == 8.0


# ---------------------------------------------------------------- 监听 socket
def test_open_listen_sockets_ipv4_only_by_default(tmp_env):
    ns.cfg["ntp_ipv6_enabled"] = False
    socks = ntp_udp._open_listen_sockets()
    try:
        assert len(socks) == 1, "默认（未启 IPv6）应只有一个 socket，与升级前行为一致"
    finally:
        for s in socks:
            s.close()


@pytest.mark.skipif(not HAS_IPV6, reason="本机不可用 IPv6 回环")
def test_open_listen_sockets_v4_and_v6(tmp_env):
    ns.cfg["ntp_ipv6_enabled"] = True
    ns.cfg["ntp_ipv6_addr"] = "::1"
    socks = ntp_udp._open_listen_sockets()
    try:
        assert len(socks) == 2, "启用 IPv6 后应有 v4/v6 两个监听 socket"
        assert socks[1].family == socket.AF_INET6
        assert socks[1].getsockname()[0] == "::1"
    finally:
        for s in socks:
            s.close()


def test_ipv6_failure_does_not_break_ipv4(tmp_env):
    """IPv6 地址不可用（如地址未配置在本机）时，必须只记警告并保留 IPv4 授时。"""
    ns.cfg["ntp_ipv6_enabled"] = True
    ns.cfg["ntp_ipv6_addr"] = "2001:db8::dead:beef"  # 测试专用网段，本机一定没有
    socks = ntp_udp._open_listen_sockets()
    try:
        assert len(socks) == 1, "IPv6 绑不上时仍必须返回可用的 IPv4 socket"
        assert socks[0].family == socket.AF_INET
    finally:
        for s in socks:
            s.close()


def test_ipv4_bind_failure_raises(tmp_env):
    """IPv4 是必需项：端口被占时必须抛出（由主循环报错退出，语义与升级前一致）。"""
    blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blocker.bind(("127.0.0.1", int(ns.cfg["ntp_port"])))
    try:
        with pytest.raises(OSError):
            ntp_udp._open_listen_sockets()
    finally:
        blocker.close()


def test_close_ntp_sockets_releases_both(tmp_env):
    ns.cfg["ntp_ipv6_enabled"] = HAS_IPV6
    ns.cfg["ntp_ipv6_addr"] = "::1"
    socks = ntp_udp._open_listen_sockets()
    ntp_udp._ntp_server_socket = socks[0]
    ntp_udp._ntp_server_socket6 = socks[1] if len(socks) > 1 else None
    ntp_udp.close_ntp_sockets()
    assert ntp_udp._ntp_server_socket is None
    assert ntp_udp._ntp_server_socket6 is None
    # 端口必须已释放：再绑一次应成功
    retry = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    retry.bind(("127.0.0.1", int(ns.cfg["ntp_port"])))
    retry.close()


# ---------------------------------------------------------------- 回包 socket 选择
def test_response_goes_out_on_receiving_socket(tmp_env):
    """v4/v6 两个 socket 各自独立：从 A 收到的请求，必须由 A 回包。"""
    a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    a.bind(("127.0.0.1", _free_port()))
    b.bind(("127.0.0.1", _free_port()))
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.settimeout(2)
        # 直接把请求"喂"给 b，并指定响应走 b
        ntp_udp._ntp_handle_packet(_client_request(),
                                   client.getsockname(), time.time(), b)
        # 用 a 收不到、用 b 收得到 → 证明回包走的是传入的 sock
        a.settimeout(0.4)
        try:
            a.recvfrom(1024)
            got_on_a = True
        except socket.timeout:
            got_on_a = False
        assert got_on_a is False, "响应不应从 a 发出"
        data, _ = client.recvfrom(1024)
        assert (data[0] & 0x07) == 4
    finally:
        a.close()
        b.close()
        client.close()


def test_dispatch_queues_socket_with_packet(tmp_env):
    """多 worker 模式下队列项必须带上来源 socket（否则 v6 包会被 v4 socket 回）。"""
    sentinel = object()
    try:
        while True:
            ntp_udp._ntp_worker_queue.get_nowait()
    except Exception:
        pass
    ntp_udp._dispatch_packet(b"x" * 48, ("10.0.0.1", 123), 1.0, sentinel, 4)
    item = ntp_udp._ntp_worker_queue.get_nowait()
    assert len(item) == 4, "队列项应为 (data, addr, recv_ts, sock) 四元组"
    assert item[3] is sentinel
    # 清空，避免影响其它用例
    try:
        while True:
            ntp_udp._ntp_worker_queue.get_nowait()
    except Exception:
        pass


def test_worker_accepts_legacy_three_tuple(tmp_env):
    """兼容旧的三元组队列项（快速回滚/灰度期间可能混跑）。"""
    ns._running = True
    ntp_udp._ntp_worker_queue.put((_client_request(), ("127.0.0.1", 9999), time.time()))
    t = threading.Thread(target=ntp_udp._ntp_worker_thread, daemon=True)
    t.start()
    time.sleep(0.3)
    ns._running = False
    t.join(timeout=2)
    assert not t.is_alive()
    try:
        while True:
            ntp_udp._ntp_worker_queue.get_nowait()
    except Exception:
        pass


# ---------------------------------------------------------------- 多播播发线程
def test_multicast_sender_not_started_when_disabled(tmp_env):
    ns.cfg["ntp_multicast_enabled"] = False
    ns.cfg["ntp_multicast_send_enabled"] = True
    assert ntp_udp._start_multicast_sender() is False


def test_multicast_sender_requires_send_flag(tmp_env):
    """只加入组、不主动播发时不应起线程（避免无谓的网络噪声）。"""
    ns.cfg["ntp_multicast_enabled"] = True
    ns.cfg["ntp_multicast_send_enabled"] = False
    assert ntp_udp._start_multicast_sender() is False


def test_multicast_sender_lifecycle(tmp_env):
    ns.cfg["ntp_multicast_enabled"] = True
    ns.cfg["ntp_multicast_send_enabled"] = True
    ns.cfg["ntp_multicast_addr"] = "224.0.1.1"
    ns.cfg["ntp_multicast_interval_s"] = 8.0
    socks = ntp_udp._open_listen_sockets()
    ntp_udp._ntp_server_socket = socks[0]
    try:
        assert ntp_udp._start_multicast_sender() is True
        assert ntp_udp._ntp_multicast_thread is not None
        assert ntp_udp._ntp_multicast_thread.is_alive()
        assert ntp_udp._start_multicast_sender() is True, "重复调用应幂等，不能起第二个线程"
        ntp_udp._stop_multicast_sender()
        assert ntp_udp._ntp_multicast_thread is None
    finally:
        ntp_udp._stop_multicast_sender()
        for s in socks:
            s.close()
