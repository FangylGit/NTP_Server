# -*- coding: utf-8 -*-
"""双机故障注入演练（M15）：把一次热备接管从头到尾跑一遍，逐环节校验。

与 test_redundancy_ha.py 的区别：那个文件按函数逐个验证；这里按**时间顺序**
串起「主机失联 → 上游见证 → 备机提升 → 应答变化 → 指标/审计/验收 → 重启读回」，
确保合起来以后没有断点。用构造状态代替真起两台机器，可在 CI 里稳定重跑；
真双机拔网线演练仍需现场执行（见评估报告 §八）。
"""
import os
import struct
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import alarm  # noqa: E402
import holdover  # noqa: E402
import modbus  # noqa: E402
import ntp_server as ns  # noqa: E402
import ntp_udp  # noqa: E402
import redundancy  # noqa: E402
import report  # noqa: E402
import snmp  # noqa: E402


@pytest.fixture(autouse=True)
def _drill(monkeypatch, tmp_path):
    """一场演练的起点：热备备机、上游正常、状态文件落在临时目录。"""
    monkeypatch.setattr(ns, "cfg", dict(ns.DEFAULTS))
    ns.cfg["redundancy_mode"] = "hot_standby"
    ns.cfg["redundancy_role"] = "secondary"
    ns.cfg["log_dir"] = str(tmp_path)
    monkeypatch.setattr(ns, "_synced", True)
    monkeypatch.setattr(ns, "_upstream", "127.0.0.1")
    monkeypatch.setattr(ns, "_last_sync", time.time())
    monkeypatch.setattr(holdover, "_holdover", False)
    monkeypatch.setattr(holdover, "_holdover_expired", False)
    monkeypatch.setattr(holdover, "_holdover_since", 0.0)
    monkeypatch.setattr(holdover, "_holdover_drift", 0.0)
    audited = []
    monkeypatch.setattr(ns, "audit_log",
                        lambda action, detail, *a: audited.append((action, detail)))
    with redundancy._PEER_LOCK:
        redundancy._STATE.update({
            "running": False, "enabled": True, "mode": "hot_standby",
            "role": "secondary", "takeover": False, "active": False,
            "peers": ["192.168.1.10"], "switch_count": 0,
            "switch_history": [], "first_failure_ts": 0.0,
            "last_switch_ts": 0.0, "last_switch_duration_ms": 0.0,
            "last_switch_reason": "", "split_brain_suspected": False,
            "config_drift": False, "quorum_ok": True,
            "started_ts": 0.0, "last_check": 0.0, "check_interval": 30,
        })
        redundancy._STATE["alarmed_offsets"] = set()
        redundancy._PEER_STATUS.clear()
    with alarm._infra_lock:
        alarm._infra_failures.clear()
    yield audited


# ---------- 全流程演练 ----------

def test_full_failover_sequence(_drill):
    audited = _drill
    # 1) 主机第一次没回应，记下时刻
    redundancy._STATE["first_failure_ts"] = time.time() - 2.0
    redundancy._STATE["takeover"] = True
    # 2) 上游见证必须成立，且对端没有同时宣告优选
    assert redundancy.witness_ok() is True
    assert redundancy.decide_activation("hot_standby", "secondary", True, True) is True
    # 3) 真正执行切换
    redundancy._apply_activation()
    st = redundancy.redundancy_status()
    assert st["active"] is True
    assert st["switch_count"] == 1
    assert st["last_switch_duration_ms"] >= 1900
    assert len(st["switch_history"]) == 1
    assert st["switch_history"][0]["reason"]
    # 4) NTP 应答确实变成"优选源"
    q = redundancy.time_quality()
    assert q["stratum"] == ns.cfg["stratum"] - 1
    assert q["level"] == "normal"
    resp = ntp_udp.build_response(bytes(bytearray(48)), time.time())
    assert resp[1] == q["stratum"]
    assert resp[12:16] != ns.REF_ID.to_bytes(4, "big")
    # 5) 验收结论：RTO 达标，但 RPO 明确报"不具备复制"
    acc = st["acceptance"]
    assert acc["rto_ok"] is True
    assert acc["rpo_data_replicated"] == 0
    # 6) 切换留下审计行
    assert any(a == "冗余角色切换" for a, _ in audited)
    # 7) 模拟重启：次数与逐次历史都从状态文件读回
    redundancy._STATE["switch_count"] = 0
    redundancy._STATE["switch_history"] = []
    redundancy._load_state()
    assert redundancy._STATE["switch_count"] == 1
    assert len(redundancy._STATE["switch_history"]) == 1


def test_no_witness_blocks_promotion(monkeypatch, _drill):
    monkeypatch.setattr(ns, "_synced", False)
    monkeypatch.setattr(ns, "_upstream", "")
    monkeypatch.setattr(ns, "_last_sync", 0.0)
    assert redundancy.witness_ok() is False
    assert redundancy.decide_activation("hot_standby", "secondary", True, False) is False
    redundancy._STATE["takeover"] = True
    redundancy._apply_activation()
    assert redundancy._STATE["active"] is False


def test_peer_active_seen_blocks_promotion(_drill):
    assert redundancy.decide_activation(
        "hot_standby", "secondary", True, True, peer_active_seen=True) is False


# ---------- 降级联动与误差上界 ----------

def test_unsynchronized_dispersion_is_large(_drill):
    holdover._holdover_expired = True
    q = redundancy.time_quality()
    assert q["li"] == 3 and q["stratum"] == 16
    assert q["root_dispersion"] == int(16.0 * 65536)
    resp = ntp_udp.build_response(bytes(bytearray(48)), time.time())
    assert struct.unpack_from("!I", resp, 8)[0] == q["root_dispersion"]
    assert snmp._m_time_quality() == 2
    assert snmp._m_holdover_expired() == 1
    assert modbus._modbus_status_word() & modbus.MODBUS_ALARM_TIME_QUALITY
    assert report.api_status()["degrade_level"] == "unsynchronized"


def test_degraded_dispersion_grows_with_holdover_time(_drill):
    holdover._holdover = True
    holdover._holdover_since = time.time() - 3600.0
    holdover._holdover_drift = 1e-5
    q = redundancy.time_quality()
    assert q["level"] == "degraded"
    assert q["root_dispersion"] > 1
    resp = ntp_udp.build_response(bytes(bytearray(48)), time.time())
    assert struct.unpack_from("!I", resp, 8)[0] > 1


def test_standalone_packet_unchanged(monkeypatch, _drill):
    monkeypatch.setattr(ns, "cfg", dict(ns.DEFAULTS))
    assert redundancy.time_quality() is None
    resp = ntp_udp.build_response(bytes(bytearray(48)), time.time())
    assert resp[1] == ns.cfg["stratum"]
    assert struct.unpack_from("!I", resp, 4)[0] == 1
    assert struct.unpack_from("!I", resp, 8)[0] == 1


# ---------- RTO 验收与可配置阈值 ----------

def test_rto_over_target_raises_alarm(monkeypatch, _drill):
    fired = []
    monkeypatch.setattr(alarm, "trigger_alarm", lambda *a: fired.append(a))
    ns.cfg["redundancy_rto_target_ms"] = 1.0
    redundancy._STATE["first_failure_ts"] = time.time() - 2.0
    redundancy._STATE["takeover"] = True
    redundancy._apply_activation()
    assert redundancy.acceptance_report()["rto_ok"] is False
    assert any(redundancy.SWITCH_SLOW_TITLE in str(a[1]) for a in fired)


def test_thresholds_are_configurable(_drill):
    ns.cfg["redundancy_offset_threshold"] = 2.0
    ns.cfg["redundancy_witness_max_age"] = 30.0
    ns.cfg["redundancy_rto_target_ms"] = 500.0
    assert redundancy._offset_threshold() == 2.0
    assert redundancy._witness_max_age() == 30.0
    assert redundancy._rto_target_ms() == 500.0
    ns.cfg["redundancy_offset_threshold"] = "填错了"
    assert redundancy._offset_threshold() == redundancy.OFFSET_ALARM_THRESHOLD


def test_metrics_expose_acceptance_fields(_drill):
    text = report.api_metrics()
    for name in ("ntp_redundancy_rto_target_ms", "ntp_redundancy_last_rto_ms",
                 "ntp_redundancy_rto_ok", "ntp_redundancy_rpo_data_replicated"):
        assert name in text, "/metrics 缺 %s" % name


# ---------- 告警通道与体检 ----------

def test_webhook_retries_before_giving_up(monkeypatch, _drill):
    calls = []

    def boom(*args, **kwargs):
        calls.append(1)
        raise OSError("网络抖了一下")

    monkeypatch.setattr(alarm.urllib.request, "urlopen", boom)
    monkeypatch.setattr(alarm.time, "sleep", lambda _s: None)
    assert alarm._post_json("http://127.0.0.1:9/hook", {"msg": "x"}) is False
    assert len(calls) == alarm._WEBHOOK_RETRIES + 1


def test_silence_is_capped_at_one_day(_drill):
    alarm.set_alarm_silence(99999, "演练", "-")
    assert alarm.get_alarm_silence_status()["remaining_seconds"] <= 1440 * 60
    alarm.set_alarm_silence(0)


def test_watchdog_tick_never_raises(monkeypatch, _drill):
    monkeypatch.setattr(redundancy, "_restart_peer_thread_if_dead", lambda: False)
    redundancy._watchdog_tick()
