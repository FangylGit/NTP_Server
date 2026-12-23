# -*- coding: utf-8 -*-
"""IPv6 双栈与多播授时（P2-11）端到端验证。

【为什么必须做端到端而不是只跑单元测试】
本项的关键路径全是"真 socket 行为"，单元测试天然看不见：
  · IPv4 与 IPv6 是两个**独立**监听 socket，主循环必须用 select 同时等两者；
    单选一个、或把响应从错误的 socket 发回去，单元测试（只调 build_response）全绿，
    现场表现却是"IPv6 客户端永远收不到回包"。
  · 多 worker 模式下包要连同"来源 socket"一起入队 —— 队列少带一个元素，
    worker 就用主 socket 回 IPv6 的包，直接发不出去且只在运行日志里留一行 warning。
  · 双栈 socket 收到的 IPv4 来源地址是 ::ffff:x.x.x.x，若不做归一，
    设备访问控制的黑名单会被 IPv6 路径**整体绕过**（面板上完全看不出异常）。

【怎么在没有 IPv6 网络的情况下验证】
绑定 IPv6 回环 ::1 即可获得真实的 IPv6 收发路径，无需真实 IPv6 组网。

【安全性】只用高端口（默认 18123）+ 只绑回环地址，不碰正式服务、不改系统时钟。
"""
import os
import socket
import struct
import sys
import threading
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))  # 01_系统源码/ 目录（域模块所在）

import ntp_server as ns  # noqa: E402
import ntp_udp  # noqa: E402

PORT = 18123
_chk = {"ok": 0, "fail": 0}


def check(cond, msg):
    if cond:
        _chk["ok"] += 1
        print("  [OK] %s" % msg)
    else:
        _chk["fail"] += 1
        print("  [FAIL] %s" % msg)


def client_request():
    """构造一个标准的 NTP v4 客户端请求（48 字节）。"""
    p = bytearray(48)
    p[0] = (0 << 6) | (4 << 3) | 3  # LI=0, VN=4, Mode=3(客户端)
    return bytes(p)


def assert_server_reply(data, tag):
    """校验这是一份合法的服务器响应（mode=4/stratum 合理/发时戳非 0）。"""
    ok = len(data) >= 48 and (data[0] & 0x07) == 4
    tx = struct.unpack("!I", data[40:44])[0] if len(data) >= 48 else 0
    check(ok and tx > 0, "%s 收到合法响应（mode=%d，stratum=%d，tx=%d）"
          % (tag, data[0] & 0x07 if data else -1, data[1] if data else -1, tx))


def main():
    ns.cfg = dict(ns.DEFAULTS)
    # 临时库/日志目录：绝不碰正式数据（默认 db_path 会落在 logs/ 下的正式库里）
    tmp_dir = os.path.join(os.path.dirname(_HERE), "build", "_e2e_ipv6")
    os.makedirs(tmp_dir, exist_ok=True)
    ns.cfg["db_path"] = os.path.join(tmp_dir, "ntp.db")
    ns.cfg["log_dir"] = tmp_dir
    ns.cfg["alarm_file"] = os.path.join(tmp_dir, "alarm.log")
    ns.cfg["ntp_port"] = PORT
    ns.cfg["bind_addr"] = "0.0.0.0"
    ns.cfg["ntp_workers"] = 2            # 特意走多 worker 路径：验证"来源 socket"随包入队
    ns.cfg["ntp_ipv6_enabled"] = True
    ns.cfg["ntp_ipv6_addr"] = "::1"      # 只绑回环：无需真实 IPv6 组网
    ns.cfg["ntp_multicast_enabled"] = True
    ns.cfg["ntp_multicast_addr"] = ""    # 留空 → 因 ipv6_enabled=True 取缺省 ff15::101
    ns.cfg["ntp_multicast_send_enabled"] = False
    ns._running = True
    ns._synced = True
    ns._last_sync = time.time()
    import storage  # 存储域：ACL 名单与请求日志都要读库，必须先建库（真实启动流程同此顺序）
    storage.init_db()

    print("[1] 启动真实 NTP 主循环（IPv6 ::1 + 多播组 ff15::101，worker=2）")
    th = threading.Thread(target=ntp_udp.ntp_server_loop, daemon=True)
    th.start()
    time.sleep(1.2)
    check(ntp_udp._ntp_server_socket is not None, "IPv4 监听 socket 已建立")
    check(ntp_udp._ntp_server_socket6 is not None, "IPv6 监听 socket 已建立")
    print("     v4=%s  v6=%s" % (ntp_udp._ntp_server_socket.getsockname(),
                                 ntp_udp._ntp_server_socket6.getsockname()))

    print("[2] IPv4 真实收发")
    try:
        c4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c4.settimeout(3)
        c4.sendto(client_request(), ("127.0.0.1", PORT))
        assert_server_reply(c4.recvfrom(1024)[0], "IPv4")
    finally:
        c4.close()

    print("[3] IPv6 真实收发（关键：响应必须从 v6 socket 发出）")
    try:
        c6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        c6.settimeout(3)
        c6.sendto(client_request(), ("::1", PORT))
        assert_server_reply(c6.recvfrom(1024)[0], "IPv6")
    except socket.timeout:
        check(False, "IPv6 请求超时未收到响应（响应很可能从 v4 socket 发出去了）")
    finally:
        c6.close()

    print("[4] mode=5 多播/广播报文构造")
    pkt = ntp_udp.build_broadcast_packet()
    check((pkt[0] & 0x07) == 5, "报文模式为 5（broadcast/multicast server）")
    check(pkt[24:32] == b"\x00" * 8, "Origin Timestamp 为 0（多播无对应请求）")
    check(struct.unpack("!I", pkt[40:44])[0] > 0, "Transmit Timestamp 非 0")
    check(len(pkt) == 48, "报文长度 48 字节")

    print("[5] IPv4-mapped 地址归一（防止黑名单被 IPv6 路径绕过）")
    check(ntp_udp.normalize_client_ip("::ffff:10.0.0.5") == "10.0.0.5",
          "::ffff:10.0.0.5 → 10.0.0.5")
    check(ntp_udp.normalize_client_ip("::ffff:192.168.1.200") == "192.168.1.200",
          "::ffff:192.168.1.200 → 192.168.1.200")
    check(ntp_udp.normalize_client_ip("2001:db8::1") == "2001:db8::1",
          "纯 IPv6 地址不被误改")
    check(ntp_udp.normalize_client_ip("10.0.0.5") == "10.0.0.5",
          "纯 IPv4 地址原样返回")

    print("[6] ACL 黑名单经 IPv6 路径同样命中")
    ns.cfg["ntp_acl_mode"] = "deny"
    with storage._db_lock:
        storage._db.execute(
            "INSERT OR REPLACE INTO clients (ip, acl) VALUES ('10.0.0.9','deny')")
        storage._db.commit()
    ntp_udp._ntp_acl_refresh(force=True)
    check(ntp_udp._ntp_acl_allows("10.0.0.9") is False, "黑名单 IPv4 地址被拒")
    check(ntp_udp._ntp_acl_allows(
        ntp_udp.normalize_client_ip("::ffff:10.0.0.9")) is False,
        "同一地址经 IPv6-mapped 形式同样被拒（未绕过）")
    ns.cfg["ntp_acl_mode"] = "off"

    print("[7] 关闭流程：v4/v6 一并释放")
    ns._running = False
    th.join(timeout=5)
    check(not th.is_alive(), "主循环已退出")
    check(ntp_udp._ntp_server_socket is None and ntp_udp._ntp_server_socket6 is None,
          "两个 socket 句柄均已置空")

    print("\n=== IPv6/多播端到端：%d 项通过，%d 项失败 ===" % (_chk["ok"], _chk["fail"]))
    return 0 if _chk["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
