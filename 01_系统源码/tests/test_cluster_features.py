# -*- coding: utf-8 -*-
"""v1.6.0 集群增强与验收能力单测：仲裁 / VIP / 跨机同步 / BMCA / 审计签名 / 可用性。"""
import os
import sys
import time
import json
import hmac
import hashlib

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import alarm  # noqa: E402
import holdover  # noqa: E402
import ntp_server as ns  # noqa: E402
import ptp  # noqa: E402
import redundancy  # noqa: E402
import report  # noqa: E402


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    monkeypatch.setattr(ns, "cfg", dict(ns.DEFAULTS))
    ns.cfg["log_dir"] = str(tmp_path)
    monkeypatch.setattr(ns, "_synced", True)
    monkeypatch.setattr(ns, "_upstream", "127.0.0.1")
    monkeypatch.setattr(ns, "_last_sync", time.time())
    monkeypatch.setattr(holdover, "_holdover", False)
    monkeypatch.setattr(holdover, "_holdover_expired", False)
    redundancy._QUORUM_CACHE.update({"ts": 0.0, "result": None})
    redundancy._avail_samples.update({"total": 0, "good": 0})
    redundancy._REPLICA_SYNC_LAST = 0.0
    with alarm._infra_lock:
        alarm._infra_failures.clear()
    with redundancy._PEER_LOCK:
        redundancy._STATE.update({
            "enabled": True, "running": False, "mode": "standalone",
            "role": "primary", "active": False, "peers": [],
            "switch_count": 0, "switch_history": [], "config_drift": False,
            "last_switch_duration_ms": 0.0, "last_switch_reason": "",
        })
    yield tmp_path


# ---------- M1 quorum ----------

def test_quorum_default_equals_local_witness(monkeypatch, _clean):
    monkeypatch.setattr(redundancy, "_probe_witness", lambda h: (_ for _ in ()).throw(
        AssertionError("没配见证时不应发起网络探测")))
    q = redundancy.quorum_vote()
    assert q == {"ok": True, "votes": 1, "total": 1, "detail": {"本机上游": True}}
    assert redundancy.witness_ok() is True


def test_quorum_needs_simple_majority(monkeypatch, _clean):
    ns.cfg["redundancy_quorum_witnesses"] = "10.0.0.1,10.0.0.2,10.0.0.3"
    monkeypatch.setattr(redundancy, "_probe_witness", lambda h: h == "10.0.0.1")
    q = redundancy.quorum_vote()
    assert q["total"] == 4 and q["votes"] == 2 and q["ok"] is False
    monkeypatch.setattr(redundancy, "_probe_witness", lambda h: True)
    redundancy._QUORUM_CACHE.update({"ts": 0.0, "result": None})
    assert redundancy.quorum_vote()["ok"] is True


def test_vip_apply_is_noop_when_disabled(monkeypatch, _clean):
    def boom(*a, **kw):
        raise AssertionError("默认关闭时不应执行 netsh")
    monkeypatch.setattr("subprocess.run", boom)
    redundancy._vip_apply(True)


def test_vip_apply_linux_uses_ip_addr(monkeypatch, _clean):
    """Linux 分支必须使用 iproute2 的 ip addr（而非 Windows 的 netsh）。"""
    import subprocess
    import types
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(subprocess, "run", fake_run)
    ns.cfg["redundancy_vip_enabled"] = True
    ns.cfg["redundancy_vip_address"] = "192.168.1.200"
    ns.cfg["redundancy_vip_interface"] = "eth0"
    redundancy._vip_apply(True)
    redundancy._vip_apply(False)
    assert calls[0] == ["ip", "addr", "add", "192.168.1.200/24", "dev", "eth0"]
    assert calls[1] == ["ip", "addr", "del", "192.168.1.200/24", "dev", "eth0"]


# ---------- M3 跨机同步 ----------

def test_replica_roundtrip_with_signature(_clean):
    ns.cfg["redundancy_replica_enabled"] = True
    ns.cfg["redundancy_replica_key"] = "同一把钥匙"
    payload = redundancy.export_replica()
    assert payload["signature"] and "redundancy_replica_key" not in payload["keys"]
    r = redundancy.import_replica(payload)
    assert r["ok"] is True and r["diff"] == {}


def test_replica_rejects_bad_signature(_clean):
    ns.cfg["redundancy_replica_enabled"] = True
    ns.cfg["redundancy_replica_key"] = "同一把钥匙"
    payload = redundancy.export_replica()
    payload["keys"]["stratum"] = 99
    assert redundancy.import_replica(payload)["reason"] == "签名校验失败"


def test_replica_requires_enable_and_key(_clean):
    assert redundancy.import_replica({})["ok"] is False
    ns.cfg["redundancy_replica_enabled"] = True
    assert redundancy.import_replica({})["ok"] is False


def test_replica_apply_updates_running_config(_clean):
    ns.cfg["redundancy_replica_enabled"] = True
    ns.cfg["redundancy_replica_key"] = "k"
    payload = redundancy.export_replica()
    payload["signature"] = ""  # 重签：改了内容必须重算，签名才有意义
    import hashlib
    import hmac
    import json
    body = json.dumps({k: v for k, v in payload.items() if k != "signature"},
                      ensure_ascii=False, sort_keys=True).encode("utf-8")
    payload["signature"] = hmac.new(b"k", body, hashlib.sha256).hexdigest()
    # 用远端值制造差异
    payload["keys"]["stratum"] = 7
    body = json.dumps({k: v for k, v in payload.items() if k != "signature"},
                      ensure_ascii=False, sort_keys=True).encode("utf-8")
    payload["signature"] = hmac.new(b"k", body, hashlib.sha256).hexdigest()
    r = redundancy.import_replica(payload, apply=True)
    assert r["ok"] is True and "stratum" in r["applied"] and ns.cfg["stratum"] == 7


# ---------- M5 BMCA ----------

def test_bmca_prefers_better_priority():
    local = {"priority1": 128, "priority2": 128, "clock_id": "aa"}
    remote = {"priority1": 10, "priority2": 128, "clock_id": "bb"}
    r = ptp.bmca_select(local, [remote])
    assert r["winner"] == "remote" and r["clock_id"] == "bb"
    assert ptp.bmca_select(remote, [local])["winner"] == "local"


def test_bmca_tiebreak_is_deterministic():
    a = {"priority1": 128, "clock_id": "aa"}
    b = {"priority1": 128, "clock_id": "bb"}
    assert ptp.bmca_select(a, [b])["clock_id"] == ptp.bmca_select(b, [a])["clock_id"]


def test_ptp_status_exposes_bmca():
    assert ptp.ptp_status()["bmca"]["winner"] == "local"


# ---------- M4 可用性与指标 ----------

def test_availability_samples_accumulate():
    redundancy._avail_tick()
    redundancy._watchdog_tick()
    r = redundancy.availability_report()
    assert r["samples"] >= 2 and 0 <= r["ratio"] <= 100


def test_acceptance_exposes_quorum_and_availability():
    acc = redundancy.acceptance_report()
    assert "availability" in acc and "quorum" in acc
    assert "ntp_availability_ratio" in report.api_metrics()


def test_new_routes_are_declared():
    for key in ("POST /api/alarm-channel/test", "GET /api/acceptance",
                "GET /api/replica/export", "POST /api/replica/import"):
        assert key in ns.ROUTE_AUTH and key in ns.ROUTE_MIN_ROLE


# ---------- M8 审计签名 ----------

def test_audit_signature_detects_tampering(monkeypatch, _clean):
    d = str(_clean)
    monkeypatch.setattr(ns, "_audit_log_dir", lambda: d)
    monkeypatch.setattr(ns, "_audit_log_path", lambda: os.path.join(d, "audit.log"))
    ns.audit_log("测试动作", "细节", "127.0.0.1")
    r = ns.audit_signature_verify()
    assert r["status"] == "ok" and r["verified"] == 1
    p = os.path.join(d, "audit.log")
    with open(p, "r", encoding="utf-8") as f:
        lines = f.readlines()
    lines[0] = lines[0].rstrip("\r\n") + " 被改过\n"
    with open(p, "w", encoding="utf-8") as f:
        f.writelines(lines)
    assert ns.audit_signature_verify()["status"] == "broken"


# ---------- M5 PTP 自动让贤（BMCA yield）----------

def test_ptp_yield_off_always_advertises(_clean):
    ns.cfg["ptp_bmca_yield_enabled"] = False
    ptp._ptp_remote_announces[:] = [{"priority1": 0, "clock_id": "better"}]
    assert ptp._ptp_should_advertise() is True


def test_ptp_yield_on_yields_when_remote_is_better(monkeypatch, _clean):
    ns.cfg["ptp_bmca_yield_enabled"] = True
    # 对端 priority1=0 比本机 128 更优 → 本机应停发
    ptp._ptp_remote_announces[:] = [{"priority1": 0, "clock_id": "bbbbbbbbbbbb",
                                     "clock_class": 6, "clock_accuracy": 0x20,
                                     "clock_variance": 0, "priority2": 128}]
    assert ptp._ptp_should_advertise() is False
    # 没有任何远端候选时（多播里没收到别人）→ 必判本机胜出，绝不误停发
    ptp._ptp_remote_announces[:] = []
    assert ptp._ptp_should_advertise() is True


def test_ptp_parse_announce_strips_self(monkeypatch, _clean):
    # 造一个 Announce：header(34) + body；header[0] 低 4 位 = messageType(0xB=Announce)
    def make_announce(identity: bytes) -> bytes:
        body = bytearray(34 + 27)
        body[0] = 0x0B                      # messageType = Announce
        body[34 + 13] = 0                   # grandmasterPriority1 = 0（更优）
        body[34 + 14] = 6                   # clockClass
        body[34 + 15] = 0x20                # clockAccuracy
        body[34 + 16:34 + 18] = (0).to_bytes(2, "big")
        body[34 + 18] = 128                 # priority2
        body[34 + 19:34 + 27] = identity    # grandmasterIdentity
        return bytes(body)

    ds = ptp._parse_announce(make_announce(bytes(range(8))))
    assert ds and ds["priority1"] == 0 and ds["clock_id"] == bytes(range(8)).hex()
    # 收到自己发的（同 clock_id）应被 _handle_received 过滤掉
    ptp._ptp_remote_announces[:] = []
    monkeypatch.setattr(ptp, "clock_identity", lambda: bytes(range(8)))
    ptp._handle_received(make_announce(bytes(range(8))), ("239.0.0.1", 320))
    assert ptp._ptp_remote_announces == []
    # 收到他人的（clock_id 不同）应被收录
    monkeypatch.setattr(ptp, "clock_identity", lambda: bytes(range(16, 24)))
    ptp._handle_received(make_announce(bytes(range(8))), ("239.0.0.2", 320))
    assert len(ptp._ptp_remote_announces) == 1


# ---------- M3 跨机同步自动触发 ----------

class _FakeResp:
    def __init__(self, data):
        self._d = data.encode("utf-8")
    def read(self):
        return self._d
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


def test_replica_auto_sync_detects_drift(monkeypatch, _clean):
    ns.cfg["redundancy_replica_enabled"] = True
    ns.cfg["redundancy_replica_auto"] = True
    ns.cfg["redundancy_replica_key"] = "shared"
    ns.cfg["redundancy_replica_peer_url"] = "http://peer/api/replica/export"
    ns.cfg["redundancy_availability_target"] = 99.9
    # 对端导出：stratum 与本机不同，应触发"双机配置漂移"告警
    import json as _json
    payload = {"version": 1, "ts": 1, "keys": {"stratum": 1},
               "fingerprint": "x", "switch_count": 0}
    body = _json.dumps({k: v for k, v in payload.items()}, sort_keys=True).encode("utf-8")
    payload["signature"] = __import__("hmac").new(
        b"shared", body, __import__("hashlib").sha256).hexdigest()
    monkeypatch.setattr("urllib.request.urlopen",
                        lambda *a, **k: _FakeResp(_json.dumps(payload)))
    monkeypatch.setattr("urllib.request.Request", lambda *a, **k: None)
    redundancy.replica_sync_tick()
    titles = set(alarm._infra_failures.keys())
    assert "双机配置漂移" in titles


def test_replica_auto_sync_respects_throttle_and_flags(monkeypatch, _clean):
    # 全关时不应发起任何网络请求
    called = {"n": 0}
    monkeypatch.setattr("urllib.request.urlopen",
                        lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    redundancy.replica_sync_tick()
    assert called["n"] == 0
    # 全部打开但 URL 为空也不该报错
    ns.cfg["redundancy_replica_enabled"] = True
    ns.cfg["redundancy_replica_auto"] = True
    ns.cfg["redundancy_replica_key"] = "shared"
    ns.cfg["redundancy_replica_peer_url"] = ""
    redundancy.replica_sync_tick()
    assert called["n"] == 0


# ---------- M3 运行时状态复制（部分 RPO）----------

def _signed_payload(keys, state, silence):
    payload = {"version": 1, "ts": 1, "keys": keys, "fingerprint": "x",
               "switch_count": state.get("switch_count", 0),
               "runtime_state": state, "alarm_silence": silence}
    body = json.dumps({k: v for k, v in payload.items() if k != "signature"},
                      ensure_ascii=False, sort_keys=True).encode("utf-8")
    payload["signature"] = hmac.new(b"shared", body, hashlib.sha256).hexdigest()
    return payload


def test_rpo_count_reflects_enabled(monkeypatch, _clean):
    assert redundancy.rpo_replicated_count() == 0
    ns.cfg["redundancy_replica_enabled"] = True
    assert redundancy.rpo_replicated_count() == len(redundancy._REPLICA_STATE_KEYS) + 1


def test_rpo_applies_runtime_state_only_when_explicit(monkeypatch, _clean):
    ns.cfg["redundancy_replica_enabled"] = True
    ns.cfg["redundancy_replica_key"] = "shared"
    redundancy._STATE["switch_count"] = 0
    redundancy._STATE["switch_history"] = []
    monkeypatch.setattr(alarm, "_alarm_silent_until", 0.0)
    payload = _signed_payload(
        {"stratum": 1},
        {"switch_count": 3, "switch_history": [{"at": 1}],
         "last_switch_duration_ms": 50.0, "last_switch_reason": "peer lost",
         "config_drift": True},
        {"until": 1234.0, "reason": "维护"})
    # apply=False：只比对、不落盘，本地状态保持不变
    res = redundancy.import_replica(payload, apply=False)
    assert res["state_diff"] and res["applied"] == []
    assert redundancy._STATE["switch_count"] == 0
    # apply=True：运维显式触发，才把切换状态与告警静默灌进来
    res = redundancy.import_replica(payload, apply=True)
    assert redundancy._STATE["switch_count"] == 3
    assert redundancy._STATE["last_switch_reason"] == "peer lost"
    assert alarm._alarm_silent_until == 1234.0
    assert "alarm_silence" in res["applied"]


def test_rpo_exports_runtime_state(monkeypatch, _clean):
    ns.cfg["redundancy_replica_enabled"] = True
    ns.cfg["redundancy_replica_key"] = "shared"
    redundancy._STATE["switch_count"] = 2
    monkeypatch.setattr(alarm, "_alarm_silent_until", 555.0)
    p = redundancy.export_replica()
    assert "runtime_state" in p and p["runtime_state"]["switch_count"] == 2
    assert p["alarm_silence"]["until"] == 555.0
