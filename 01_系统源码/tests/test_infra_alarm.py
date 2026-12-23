# -*- coding: utf-8 -*-
"""关键基础设施故障告警（M7）与冗余线程 / 时间质量体检（M6）的单元测试。

挡住的失效模式：
1. 底层故障只写一行日志、运维看不到；故障好了之后"进行中"告警也不闭环；
2. 同类持续故障每来一批就刷一条告警；
3. 告警链路自己出异常，反而把写库或授时主流程拖垮；
4. 互检线程卡死、时间质量降级没有对外的状态与 /metrics 指标。
"""
import os
import queue
import sqlite3
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import alarm  # noqa: E402
import holdover  # noqa: E402
import ntp_server as ns  # noqa: E402
import ntp_udp  # noqa: E402
import redundancy  # noqa: E402
import report  # noqa: E402
import storage  # noqa: E402


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    """每个用例都从干净状态开始：拦截对外发送，只记录"发了什么"。"""
    monkeypatch.setattr(ns, "cfg", dict(ns.DEFAULTS))
    monkeypatch.setattr(holdover, "_holdover", False)
    monkeypatch.setattr(holdover, "_holdover_expired", False)
    with alarm._infra_lock:
        alarm._infra_failures.clear()
    alarm._alarm_active.clear()
    alarm._alarm_last_sent.clear()
    alarm._alarm_stats.clear()
    with redundancy._PEER_LOCK:
        redundancy._STATE.update({
            "running": False, "enabled": False, "mode": "standalone",
            "started_ts": 0.0, "last_check": 0.0, "check_interval": 30,
            "peers": [], "active": False, "takeover": False,
        })
        redundancy._PEER_STATUS.clear()
    fired, cleared = [], []
    monkeypatch.setattr(alarm, "trigger_alarm",
                        lambda lvl, title, msg: fired.append((lvl, title, msg)))
    monkeypatch.setattr(alarm, "clear_alarm",
                        lambda title, msg="": (cleared.append((title, msg)), True)[1])
    return fired, cleared


# ---------- 告警出口本身：节流、闭环、绝不抛异常 ----------

def test_infra_failure_dedup_and_recovery(_clean):
    fired, cleared = _clean
    assert alarm.infra_failure("数据库写库", "第 1 批丢失") is True
    assert alarm.infra_failure("数据库写库", "第 2 批丢失") is False
    assert len(fired) == 1
    assert fired[0][0] == "ERROR"
    assert fired[0][1] == alarm.INFRA_TITLE_PREFIX + "数据库写库"
    st = alarm.infra_status()
    assert st["failing"] == ["数据库写库"]
    assert st["total"] == 2
    assert alarm.infra_recovered("数据库写库", "写入已恢复") is True
    assert cleared[0][0] == alarm.INFRA_TITLE_PREFIX + "数据库写库"
    assert alarm.infra_status()["failing"] == []
    assert alarm.infra_recovered("数据库写库") is False


def test_infra_failure_repeats_after_window(monkeypatch, _clean):
    fired, _ = _clean
    monkeypatch.setattr(alarm, "_infra_repeat_seconds", lambda: 0.0)
    assert alarm.infra_failure("NTP 端口绑定", "仍绑不上") is True
    assert alarm.infra_failure("NTP 端口绑定", "仍绑不上") is True
    assert len(fired) == 2


def test_infra_alarm_failure_never_raises(monkeypatch, _clean):
    def boom(*args, **kwargs):
        raise RuntimeError("告警通道挂了")
    monkeypatch.setattr(alarm, "trigger_alarm", boom)
    assert alarm.infra_failure("数据库写库", "写失败") is False
    assert alarm.infra_status()["failing"] == ["数据库写库"]
    assert alarm.infra_status()["failing"]  # 查询本身也不能抛


# ---------- 记账链路：写库失败 / 队列积压 ----------

class _GoodDB:
    def executemany(self, *args):
        pass

    def execute(self, *args):
        pass

    def commit(self):
        pass


class _BadDB(_GoodDB):
    def executemany(self, *args):
        raise sqlite3.OperationalError("disk full")


def test_db_commit_failure_alarms_then_clears(monkeypatch, _clean):
    fired, cleared = _clean
    row = ("NTP", (time.time(), "192.168.1.20", 123, 4, 3, 0.0))
    monkeypatch.setattr(storage, "_db", _BadDB())
    storage._db_commit_batch([row])
    assert "数据库写库" in alarm.infra_status()["failing"]
    assert any(t == alarm.INFRA_TITLE_PREFIX + "数据库写库" for _, t, _ in fired)
    monkeypatch.setattr(storage, "_db", _GoodDB())
    storage._db_commit_batch([row])
    assert "数据库写库" not in alarm.infra_status()["failing"]
    assert any(t == alarm.INFRA_TITLE_PREFIX + "数据库写库" for t, _ in cleared)


def test_log_request_queue_full_alarms(monkeypatch, _clean):
    class _FullQueue:
        def put_nowait(self, item):
            raise queue.Full()
    monkeypatch.setattr(ns, "_db_queue", _FullQueue())
    monkeypatch.setattr(storage, "_db", _GoodDB())
    storage.log_request("192.168.1.20", 123, 4, 3, 0.0)
    assert "写库队列积压" in alarm.infra_status()["failing"]


# ---------- 授时链路：端口绑定失败 / worker 队列丢包 ----------

def test_ntp_bind_failure_alarms(monkeypatch, _clean):
    def boom():
        raise PermissionError("需要管理员")
    monkeypatch.setattr(ntp_udp, "_open_listen_sockets", boom)
    ntp_udp.ntp_server_loop()
    assert "NTP 端口绑定" in alarm.infra_status()["failing"]


def test_worker_queue_full_alarms_then_clears(monkeypatch, _clean):
    class _FullQueue:
        def put(self, *args, **kwargs):
            raise queue.Full()

    class _GoodQueue:
        def put(self, *args, **kwargs):
            pass

    args = (b"x", ("192.168.1.20", 123), time.time(), None, 2)
    monkeypatch.setattr(ntp_udp, "_ntp_worker_queue", _FullQueue())
    ntp_udp._dispatch_packet(*args)
    assert "NTP 处理队列积压" in alarm.infra_status()["failing"]
    monkeypatch.setattr(ntp_udp, "_ntp_worker_queue", _GoodQueue())
    ntp_udp._dispatch_packet(*args)
    assert "NTP 处理队列积压" not in alarm.infra_status()["failing"]


# ---------- 冗余体检：线程卡死 / 时间不可信 ----------

def test_stalled_thread_is_reported_and_exposed(_clean):
    with redundancy._PEER_LOCK:
        redundancy._STATE.update({
            "running": True, "enabled": True,
            "started_ts": time.time() - 1000.0, "last_check": 0.0})
    assert redundancy.thread_health()["stalled"] is True
    st = redundancy.redundancy_status()
    assert st["thread_stalled"] is True
    assert "冗余互检线程" in alarm.infra_status()["failing"]


def test_healthy_thread_is_not_reported(_clean):
    assert redundancy.thread_health()["stalled"] is False
    st = redundancy.redundancy_status()
    assert st["thread_stalled"] is False
    assert alarm.infra_status()["failing"] == []


def test_unsynchronized_time_quality_alarms(_clean):
    holdover._holdover_expired = True
    redundancy.redundancy_status()
    assert "时间质量不可信" in alarm.infra_status()["failing"]


def test_degraded_time_quality_alarms(_clean):
    holdover._holdover = True
    redundancy.redundancy_status()
    assert "时间质量降级" in alarm.infra_status()["failing"]


# ---------- 对外可观测：/metrics ----------

def test_metrics_expose_infra_and_thread_fields(_clean):
    alarm.infra_failure("数据库写库", "写失败")
    text = report.api_metrics()
    for name in ("ntp_infra_failing", "ntp_infra_failures_total",
                 "ntp_infra_failure", "ntp_redundancy_thread_stalled"):
        assert name in text, "/metrics 缺 %s" % name
    assert 'ntp_infra_failure{kind="数据库写库"} 1' in text
    assert "ntp_infra_failing 1" in text


# ---------- 第三轮：可配置节流 / 通道体检 / 降级拒绝新客户端 ----------

def test_infra_repeat_interval_is_configurable(monkeypatch, _clean):
    ns.cfg["alarm_infra_repeat_seconds"] = 0.0  # 无效值回退出厂默认
    assert alarm._infra_repeat_seconds() == alarm._INFRA_REPEAT_SECONDS_DEFAULT
    ns.cfg["alarm_infra_repeat_seconds"] = 5.0
    assert alarm._infra_repeat_seconds() == 5.0


def test_test_channels_reports_each_channel(monkeypatch, _clean):
    monkeypatch.setattr(alarm, "_post_json", lambda *a, **kw: True)
    monkeypatch.setattr(ns, "cfg", dict(ns.DEFAULTS, alarm_webhook="http://127.0.0.1/hook"))
    r = alarm.test_channels()
    assert r["webhook"] is True
    assert "syslog" in r and "smtp" in r and "ok" in r


def test_reject_new_client_only_when_unsynchronized(monkeypatch, _clean):
    monkeypatch.setattr(ntp_udp, "_ntp_known_clients", set())
    ns.cfg["redundancy_reject_new_clients"] = True
    holdover._holdover_expired = True
    assert ntp_udp._reject_new_client(("10.0.0.9", 123)) is True
    monkeypatch.setattr(ntp_udp, "_ntp_known_clients", {"10.0.0.8"})
    assert ntp_udp._reject_new_client(("10.0.0.8", 123)) is False
    ns.cfg["redundancy_reject_new_clients"] = False
    assert ntp_udp._reject_new_client(("10.0.0.9", 123)) is False
    holdover._holdover_expired = False
    ns.cfg["redundancy_reject_new_clients"] = True
    assert ntp_udp._reject_new_client(("10.0.0.9", 123)) is False
