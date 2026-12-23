# -*- coding: utf-8 -*-
"""工业级冗余补强的单元测试（P0：切换决策 / 防脑裂 / 质量标记 / 对账 / 指标）。

挡住的失效模式：
1. 升级后默认单机报文被改坏（对外行为必须逐字节不变）；
2. 两边都断网还抢着提升为优选源（脑裂）；
3. 时间已不可信却仍对外宣称"已同步"；
4. 切换耗时、切换次数、双主疑似、配置漂移没有对外可查的出口。
"""
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ntp_server as ns  # noqa: E402
import ntp_udp  # noqa: E402
import redundancy  # noqa: E402
import holdover  # noqa: E402
import report  # noqa: E402


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    """每个用例都从"默认单机、已对上表"的干净状态开始。"""
    monkeypatch.setattr(ns, "cfg", dict(ns.DEFAULTS))
    monkeypatch.setattr(ns, "_synced", True)
    monkeypatch.setattr(ns, "_upstream", "127.0.0.1")
    monkeypatch.setattr(ns, "_last_sync", time.time())
    monkeypatch.setattr(holdover, "_holdover", False)
    monkeypatch.setattr(holdover, "_holdover_expired", False)
    with redundancy._PEER_LOCK:
        redundancy._STATE.update({
            "mode": "standalone", "role": "primary", "takeover": False,
            "active": False, "peers": [], "switch_count": 0,
            "first_failure_ts": 0.0, "last_switch_duration_ms": 0.0,
            "last_switch_reason": "", "split_brain_suspected": False,
            "config_drift": False, "_split_alarm_fired": False,
            "_drift_alarm_fired": False,
        })
        redundancy._STATE["alarmed_offsets"] = set()
        redundancy._PEER_STATUS.clear()
    yield


# ---------- 默认行为护栏 ----------

def test_default_standalone_packet_unchanged():
    """默认单机：LI=0、stratum=配置值、参考标识=LOCL，与改造前完全一致。"""
    resp = ntp_udp.build_response(bytes(bytearray(48)), time.time())
    assert resp[0] & 0xC0 == 0
    assert resp[1] == ns.cfg["stratum"]
    assert resp[12:16] == ns.REF_ID.to_bytes(4, "big")


def test_standalone_time_quality_returns_none():
    assert redundancy.time_quality() is None
    assert redundancy.degrade_level() == "normal"


# ---------- 时间质量标记 / 分级降级 ----------

def test_holdover_expired_marks_unsynchronized():
    holdover._holdover_expired = True
    q = redundancy.time_quality()
    assert q["li"] == 3 and q["stratum"] == 16
    resp = ntp_udp.build_response(bytes(bytearray(48)), time.time())
    assert resp[0] & 0xC0 == 0xC0
    assert resp[1] == 16


def test_holdover_degrades_one_level():
    holdover._holdover = True
    q = redundancy.time_quality()
    assert q["level"] == "degraded"
    assert q["stratum"] == ns.cfg["stratum"] + 1
    assert q["li"] == ns.LI_NO_WARNING


# ---------- 切换决策与防脑裂 ----------

def test_decide_activation_requires_witness():
    assert redundancy.decide_activation("hot_standby", "secondary", True, False) is False
    assert redundancy.decide_activation("hot_standby", "secondary", True, True) is True
    assert redundancy.decide_activation("hot_standby", "secondary", False, True) is False
    assert redundancy.decide_activation("active_active", "primary", True, True) is False


def test_peer_active_seen_blocks_promotion():
    """对端也在宣告优选时不提升，避免两边同时自称主机。"""
    assert redundancy.decide_activation("hot_standby", "primary", False, True, True) is False
    assert redundancy.decide_activation("hot_standby", "secondary", True, True, True) is False


def test_witness_requires_recent_sync(monkeypatch):
    monkeypatch.setattr(ns, "_upstream", "")
    monkeypatch.setattr(ns, "_last_sync", time.time() - 10)
    assert redundancy.witness_ok() is True
    monkeypatch.setattr(ns, "_last_sync", time.time() - 3600)
    assert redundancy.witness_ok() is False
    monkeypatch.setattr(ns, "_synced", False)
    assert redundancy.witness_ok() is False


def test_apply_activation_records_switch_and_duration(monkeypatch):
    ns.cfg["redundancy_mode"] = "hot_standby"
    with redundancy._PEER_LOCK:
        redundancy._STATE.update({"mode": "hot_standby", "role": "primary",
                                  "first_failure_ts": time.time() - 2.0})
    saved = []
    monkeypatch.setattr(redundancy, "_save_state", lambda: saved.append(1))
    redundancy._apply_activation()
    assert redundancy._STATE["active"] is True
    assert redundancy._STATE["switch_count"] == 1
    assert redundancy._STATE["last_switch_duration_ms"] >= 1900
    assert saved, "切换记录必须落盘，重启后才能查到"


# ---------- 配置对账 / 新告警 ----------

def test_config_fingerprint_stable_and_changes_with_settings():
    a = redundancy.config_fingerprint()
    assert len(a) == 4 and all(c in "0123456789ABCDEF" for c in a)
    ns.cfg["stratum"] = 9
    assert redundancy.config_fingerprint() != a


def test_hot_standby_active_marks_better_stratum():
    ns.cfg["redundancy_mode"] = "hot_standby"
    with redundancy._PEER_LOCK:
        redundancy._STATE["active"] = True
    q = redundancy.time_quality()
    assert q["stratum"] == ns.cfg["stratum"] - 1
    assert q["ref_id"] == redundancy.peer_ref_id()
    resp = ntp_udp.build_response(bytes(bytearray(48)), time.time())
    assert resp[1] == ns.cfg["stratum"] - 1


def test_split_brain_alarm(monkeypatch):
    ns.cfg["redundancy_mode"] = "hot_standby"
    with redundancy._PEER_LOCK:
        redundancy._STATE.update({"active": True, "peers": ["192.168.1.11"]})
        redundancy._PEER_STATUS["192.168.1.11"] = {
            "reachable": True, "stratum": ns.cfg["stratum"] - 1,
            "offset": 0.0, "ref_id": redundancy.config_fingerprint()}
    fired = []
    monkeypatch.setattr(redundancy.alarm, "trigger_alarm",
                        lambda lvl, title, msg: fired.append(title))
    redundancy._check_quality_alarms()
    assert redundancy.SPLIT_BRAIN_TITLE in fired
    assert redundancy._STATE["split_brain_suspected"] is True


def test_config_drift_alarm(monkeypatch):
    ns.cfg["redundancy_mode"] = "hot_standby"
    expected = redundancy.config_fingerprint()
    other = "0000" if expected != "0000" else "1111"
    with redundancy._PEER_LOCK:
        redundancy._STATE["peers"] = ["192.168.1.11"]
        redundancy._PEER_STATUS["192.168.1.11"] = {
            "reachable": True, "stratum": ns.cfg["stratum"],
            "offset": 0.0, "ref_id": other}
    fired = []
    monkeypatch.setattr(redundancy.alarm, "trigger_alarm",
                        lambda lvl, title, msg: fired.append(title))
    redundancy._check_quality_alarms()
    assert redundancy.DRIFT_TITLE in fired
    assert redundancy._STATE["config_drift"] is True


def test_offset_alarm_and_clear(monkeypatch):
    ns.cfg["redundancy_mode"] = "hot_standby"
    with redundancy._PEER_LOCK:
        redundancy._STATE["peers"] = ["192.168.1.11"]
        redundancy._PEER_STATUS["192.168.1.11"] = {
            "reachable": True, "stratum": ns.cfg["stratum"],
            "offset": 1.0, "ref_id": redundancy.config_fingerprint()}
    fired, cleared = [], []
    monkeypatch.setattr(redundancy.alarm, "trigger_alarm",
                        lambda lvl, title, msg: fired.append(title))
    monkeypatch.setattr(redundancy.alarm, "clear_alarm",
                        lambda title, msg="": cleared.append(title))
    redundancy._check_quality_alarms()
    assert any(t.startswith(redundancy.OFFSET_TITLE) for t in fired)
    with redundancy._PEER_LOCK:
        redundancy._PEER_STATUS["192.168.1.11"]["offset"] = 0.0
    redundancy._check_quality_alarms()
    assert any(t.startswith(redundancy.OFFSET_TITLE) for t in cleared)


# ---------- 对外可观测 ----------

def test_status_exposes_switch_fields():
    st = redundancy.redundancy_status()
    for key in ("active", "degrade_level", "quorum_ok", "split_brain_suspected",
                "config_drift", "config_fingerprint", "switch_count",
                "last_switch_ts", "last_switch_duration_ms", "last_switch_reason"):
        assert key in st, "状态接口缺 %s" % key


def test_metrics_expose_redundancy_fields():
    text = report.api_metrics()
    for name in ("ntp_redundancy_active", "ntp_redundancy_switches_total",
                 "ntp_redundancy_last_switch_duration_ms",
                 "ntp_redundancy_split_brain", "ntp_time_quality"):
        assert name in text, "/metrics 缺 %s" % name
