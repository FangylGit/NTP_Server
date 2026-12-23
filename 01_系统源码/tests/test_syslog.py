# -*- coding: utf-8 -*-
"""Syslog 转发域单元测试。

覆盖六件"看着像能用、其实静默出错"的事：
  1) PRI 计算（facility*8+severity）与等级映射 —— 算错了日志平台会把日志归错类，
     而设备侧毫无报错；
  2) RFC 5424 / 3164 两种格式的必需字段 —— 尤其 5424 的 VERSION 位与空字段必须写
     "-"（写空串会被解析器判非法整条丢弃）；
  3) 时间戳带时区（跨设备对齐时间线的前提）；
  4) 服务器地址解析（含 IPv6 与非法端口）；
  5) 非阻塞语义 —— 这是本域最核心的设计约束：日志平台不可达时绝不能拖慢授时；
  6) 真实的 UDP 端到端投递（起假接收端，验证真的收到报文）。
"""
import logging  # 构造日志记录
import os  # 临时环境
import queue  # 队列满的场景需要新建一条无人消费的队列
import socket  # 端到端假接收端
import sys  # 路径
import time  # 超时与时间戳

import pytest  # 夹具

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ntp_server as ns  # noqa: E402  被测（主）模块
import syslog_fwd  # noqa: E402  被测域模块


@pytest.fixture()
def clean_cfg():
    """干净配置 + 清理运行态，用例之间互不污染。"""
    saved = ns.cfg
    saved_stats = dict(syslog_fwd._syslog_stats)
    ns.cfg = dict(ns.DEFAULTS)
    try:
        syslog_fwd.stop_syslog_forwarding()
        syslog_fwd._syslog_stats.update({"sent": 0, "dropped": 0, "errors": 0, "reconnects": 0})
        yield ns.cfg
    finally:
        try:
            syslog_fwd.stop_syslog_forwarding()
        except Exception:
            pass
        syslog_fwd._syslog_stats.clear()
        syslog_fwd._syslog_stats.update(saved_stats)
        ns.cfg = saved


# ---------- 1. PRI 与等级映射 ----------

def test_pri_and_severity_mapping():
    """PRI = facility*8 + severity；Python 等级映射到 syslog severity。"""
    assert syslog_fwd.severity_of(logging.CRITICAL) == 2
    assert syslog_fwd.severity_of(logging.ERROR) == 3
    assert syslog_fwd.severity_of(logging.WARNING) == 4
    assert syslog_fwd.severity_of(logging.INFO) == 6
    assert syslog_fwd.severity_of(logging.DEBUG) == 7
    # 未知等级按 INFO(6) 处理，不得抛 KeyError 打挂日志链路
    assert syslog_fwd.severity_of(12345) == 6
    # local7(23) + INFO(6) => 190
    msg = syslog_fwd.build_rfc5424(6, "T", "h", "a", "p", "m", "x", facility=23)
    assert msg.startswith("<190>1 "), msg


def test_pri_is_clamped_to_valid_range():
    """PRI 必须落在 0..191，越界值要被夹紧（否则接收端直接判非法）。"""
    assert syslog_fwd.build_rfc5424(0, "T", "h", "a", "p", "m", "x", facility=0).startswith("<0>")
    # facility 超上限 + severity 超上限
    msg = syslog_fwd.build_rfc5424(99, "T", "h", "a", "p", "m", "x", facility=99)
    pri = int(msg[1:msg.index(">")])
    assert 0 <= pri <= 191, f"PRI 越界未夹紧：{pri}"


# ---------- 2. 报文格式 ----------

def test_rfc5424_structure_and_empty_fields_are_dash():
    """RFC 5424 的 VERSION 固定为 1；空字段必须写 "-" 而不是空串。"""
    msg = syslog_fwd.build_rfc5424(6, "2026-09-22T00:00:00.000+08:00", "", "",
                                   "", "", "hello", facility=23)
    body = msg[msg.index(">") + 1:]
    parts = body.split(" ")
    assert parts[0] == "1", "RFC5424 的 VERSION 字段必须是 1"
    assert len(parts) >= 7, f"RFC5424 字段数不足：{msg}"
    assert parts[2] == "-", "空 hostname 应写 -"
    assert parts[3] == "-", "空 appname 应写 -"
    assert parts[6] == "-", "无结构化数据应写 -（空串会被判非法）"
    assert msg.endswith("hello")


def test_rfc3164_structure():
    """RFC 3164 格式：<PRI>Mmm dd hh:mm:ss HOST TAG: MSG。"""
    msg = syslog_fwd.build_rfc3164(6, "Sep 22 08:30:00", "srv1", "hi",
                                   facility=23, tag="win-ntp-server")
    assert msg.startswith("<190>Sep 22 08:30:00 srv1 win-ntp-server: hi"), msg


def test_rfc3164_day_is_space_padded():
    """RFC 3164 要求日期不足两位时用空格补齐（'Sep  2' 而不是 'Sep 02'）。"""
    # 2026-09-02 08:00:00 的本地时间
    ts = time.mktime((2026, 9, 2, 8, 0, 0, 0, 0, -1))
    s = syslog_fwd.rfc3164_timestamp(ts)
    assert s.startswith("Sep  2 "), f"日期未按标准用空格补齐：{s!r}"


# ---------- 3. 时间戳 ----------

def test_rfc5424_timestamp_has_millis_and_zone():
    """5424 时间戳必须带毫秒与显式时区偏移（跨设备对齐时间线的前提）。"""
    s = syslog_fwd.rfc5424_timestamp(1758470400.123)  # 固定时刻
    assert "T" in s, s
    assert "." in s, "缺少毫秒"
    assert (s.endswith("Z") or ("+" in s[10:]) or ("-" in s[10:])), \
        f"缺少时区信息：{s}"


# ---------- 4. 服务器地址解析 ----------

def test_parse_server_variants():
    """服务器地址解析：缺省 514、指定端口、IPv6、非法端口退回 514。"""
    assert syslog_fwd.parse_server("") is None
    assert syslog_fwd.parse_server("   ") is None
    assert syslog_fwd.parse_server("10.0.0.9") == ("10.0.0.9", 514)
    assert syslog_fwd.parse_server("10.0.0.9:1514") == ("10.0.0.9", 1514)
    assert syslog_fwd.parse_server("10.0.0.9:abc") == ("10.0.0.9", 514)
    assert syslog_fwd.parse_server("fe80::1") == ("fe80::1", 514)
    assert syslog_fwd.parse_server("[fe80::1]:1514") == ("fe80::1", 1514)


# ---------- 5. 非阻塞语义 ----------

def test_disabled_start_is_noop(clean_cfg):
    """未启用时 start 什么都不做：不挂 Handler、不起线程。"""
    clean_cfg["syslog_enabled"] = False
    syslog_fwd.start_syslog_forwarding()
    assert syslog_fwd._syslog_running is False
    assert syslog_fwd._syslog_handler is None
    assert syslog_fwd.syslog_status()["running"] is False
    assert syslog_fwd.send_test_message() is False


def test_enabled_but_no_server_is_noop(clean_cfg):
    """启用但未配服务器地址：不启动（避免无意义地挂一个永远发不出去的 Handler）。"""
    clean_cfg["syslog_enabled"] = True
    clean_cfg["syslog_server"] = ""
    syslog_fwd.start_syslog_forwarding()
    assert syslog_fwd._syslog_running is False


def test_stop_is_idempotent(clean_cfg):
    """stop 可重复调用（热重载会走到），不得抛异常。"""
    syslog_fwd.stop_syslog_forwarding()
    syslog_fwd.stop_syslog_forwarding()
    assert syslog_fwd._syslog_handler is None


def test_handler_filters_below_min_level(clean_cfg):
    """低于最低等级的日志不得入队（否则 DEBUG 会刷爆日志平台）。"""
    clean_cfg["syslog_enabled"] = True
    clean_cfg["syslog_server"] = "127.0.0.1:15140"
    clean_cfg["syslog_min_level"] = "WARNING"
    syslog_fwd.start_syslog_forwarding()
    try:
        q = syslog_fwd._syslog_queue
        h = syslog_fwd._syslog_handler
        rec_debug = logging.LogRecord("t", logging.DEBUG, "f", 1, "dbg", None, None)
        rec_err = logging.LogRecord("t", logging.ERROR, "f", 1, "err", None, None)
        h.emit(rec_debug)
        h.emit(rec_err)
        assert q.qsize() == 1, f"等级过滤失效，队列里有 {q.qsize()} 条"
    finally:
        syslog_fwd.stop_syslog_forwarding()


def test_handler_drops_when_queue_full_without_raising(clean_cfg):
    """队列满时丢弃并计数，**绝不抛异常**（否则一条日志就能打挂授时循环）。

    为什么必须先把消费端"摘开"再灌满队列：
      队列在本域里是"生产快（Handler）—消费慢（网络）"的解耦层，发送线程会持续
      `get()`。若直接对着**正在被消费的**队列灌满再 emit，从 `q.full()` 判定为真
      到 `put_nowait` 之间只要发送线程取走一条（UDP 一次 sendto 就能取走），
      入队就会成功、丢弃计数为 0 —— 断言随即失败。这个窗口极窄（单跑本模块 40 轮
      未复现），但在全量运行的高负载下会被 GIL 切换命中，实测出现过一次"队列满未计数"。
      故这里先把模块级 `_syslog_queue` 换成一条**没人消费**的新队列：发送线程读的是
      模块全局（每轮循环重新取值），而 Handler 持有的是构造时捕获的旧队列 —— 于是
      旧队列可以被灌满且保持满，丢弃判定变成确定性的。测完还原全局引用。
    """
    clean_cfg["syslog_enabled"] = True
    clean_cfg["syslog_server"] = "127.0.0.1:15141"
    syslog_fwd.start_syslog_forwarding()
    real_q = syslog_fwd._syslog_queue
    try:
        q = real_q                      # Handler 持有的那条（灌满它才有意义）
        h = syslog_fwd._syslog_handler
        assert h._q is real_q, "Handler 未持有启动时创建的队列，测试前提不成立"
        syslog_fwd._syslog_queue = queue.Queue(maxsize=8)  # 发送线程改读这条（永远空）
        # 先把队列灌满
        while not q.full():
            q.put_nowait("x")
        before = syslog_fwd._syslog_stats["dropped"]
        rec = logging.LogRecord("t", logging.ERROR, "f", 1, "boom", None, None)
        h.emit(rec)  # 不得抛异常
        assert syslog_fwd._syslog_stats["dropped"] == before + 1, "队列满未计数"
    finally:
        syslog_fwd._syslog_queue = real_q   # 还原，避免污染后续用例
        syslog_fwd.stop_syslog_forwarding()


# ---------- 6. 端到端投递 ----------

def test_udp_end_to_end_delivery(clean_cfg):
    """真实 UDP 端到端：起假接收端，logging 一条应能被收到且 PRI/内容正确。

    为什么要在用例里临时替换 root.handlers：pytest 的 logging 插件会在测试期间
    替换/接管 root logger 的 handler 链，本域的 Handler 会被挡在链路之外 —— 那样
    测到的就只是"logger 等级过滤"，而不是"Handler → 队列 → 发送线程 → UDP"整条链路。
    这里显式把链路接成 logger → 本域 Handler，测完立刻还原。
    """
    recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # 端口交给 OS 分配，不要写死：固定端口一旦被别的测试/本机进程占用，
    # 用例会以"超时"的形式失败，看起来像产品问题，实则是测试自伤。
    recv.bind(("127.0.0.1", 0))
    recv.settimeout(10.0)  # 发送是异步线程：全量跑时 CPU 负载高，3 秒不够
    clean_cfg["syslog_enabled"] = True
    clean_cfg["syslog_server"] = "127.0.0.1:%d" % recv.getsockname()[1]
    clean_cfg["syslog_proto"] = "udp"
    clean_cfg["syslog_format"] = "rfc5424"
    clean_cfg["syslog_facility"] = 23
    clean_cfg["syslog_min_level"] = "INFO"
    root = logging.getLogger()
    old_level = root.level
    old_handlers = root.handlers[:]
    try:
        syslog_fwd.start_syslog_forwarding()
        root.setLevel(logging.INFO)
        root.handlers[:] = [syslog_fwd._syslog_handler]
        root.info("端到端测试消息 E2E-MARKER")
        data, _ = recv.recvfrom(4096)
        text = data.decode("utf-8", "replace")
        assert "E2E-MARKER" in text, f"未收到测试消息：{text!r}"
        assert text.startswith("<190>1 "), f"PRI/VERSION 不对：{text!r}"
        # 稍等发送线程把计数更新
        for _ in range(20):
            if syslog_fwd._syslog_stats["sent"] > 0:
                break
            time.sleep(0.05)
        assert syslog_fwd._syslog_stats["sent"] >= 1
    finally:
        root.handlers[:] = old_handlers
        root.setLevel(old_level)
        syslog_fwd.stop_syslog_forwarding()
        recv.close()


def test_reload_noop_when_config_unchanged(clean_cfg):
    """热重载：开关没变、配置快照没变时不得重启（重启会丢队列并有短暂盲区）。"""
    clean_cfg["syslog_enabled"] = True
    clean_cfg["syslog_server"] = "127.0.0.1:15143"
    syslog_fwd.start_syslog_forwarding()
    try:
        thread_before = syslog_fwd._syslog_thread
        syslog_fwd.reload_syslog()
        assert syslog_fwd._syslog_thread is thread_before, "配置未变却重启了转发线程"
    finally:
        syslog_fwd.stop_syslog_forwarding()


def test_reload_stops_when_disabled(clean_cfg):
    """热重载：从启用改为关闭时，应摘除 Handler 并停线程。"""
    clean_cfg["syslog_enabled"] = True
    clean_cfg["syslog_server"] = "127.0.0.1:15144"
    syslog_fwd.start_syslog_forwarding()
    assert syslog_fwd._syslog_running is True
    clean_cfg["syslog_enabled"] = False
    syslog_fwd.reload_syslog()
    assert syslog_fwd._syslog_running is False
    assert syslog_fwd._syslog_handler is None


def test_syslog_status_shape(clean_cfg):
    """状态字典字段形状（面板 / /metrics 依赖）。"""
    clean_cfg["syslog_enabled"] = True
    clean_cfg["syslog_server"] = "10.1.2.3:514"
    clean_cfg["syslog_proto"] = "tcp"
    st = syslog_fwd.syslog_status()
    for k in ("enabled", "server", "proto", "format", "facility", "min_level",
              "appname", "running", "attached", "queue_size", "last_error", "stats"):
        assert k in st, f"状态字典缺少 {k}"
    assert st["enabled"] is True and st["server"] == "10.1.2.3:514"
    for k in ("sent", "dropped", "errors", "reconnects"):
        assert k in st["stats"]
