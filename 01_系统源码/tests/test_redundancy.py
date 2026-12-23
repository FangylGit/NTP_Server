# -*- coding: utf-8 -*-
"""双机冗余对端互检（redundancy 域）的单元测试（v1.4.0 新增）。

挡住的失效模式：
1. 配置键只在部分地方登记（CONFIG_FIELDS / CONFIG_SCHEMA / DEFAULTS 脱节）；
2. 对端故障不告警 / 恢复不闭环 / 双机均失联不触发高级别告警；
3. 下载路由 / 面板接口没登记鉴权级别；
4. 校时脚本 / 文档没真正支持多服务器（冗余是纸面功能）。
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ntp_server as ns  # noqa: E402
import _frontend_gen as g  # noqa: E402
import redundancy  # noqa: E402
from config import CONFIG_FIELDS, CONFIG_SCHEMA  # noqa: E402


def _cfg(**kw):
    """构造一份测试用配置字典（覆盖 redundancy 相关默认值）。"""
    base = {
        "redundancy_enabled": True,
        "redundancy_peers": "192.168.1.11",
        "redundancy_check_interval": 30,
        "redundancy_fail_threshold": 3,
        "redundancy_alarm_on_fail": True,
        "sync_timeout": 3.0,
    }
    base.update(kw)
    return base


# ---------- 配置三处齐全 ----------

def test_redundancy_config_registered_everywhere():
    keys = ("redundancy_enabled", "redundancy_peers", "redundancy_check_interval",
            "redundancy_fail_threshold", "redundancy_alarm_on_fail",
            "redundancy_mode", "redundancy_role")
    field_keys = {f[0] for f in CONFIG_FIELDS}
    for k in keys:
        assert k in field_keys, "CONFIG_FIELDS 缺 %s" % k
        assert k in CONFIG_SCHEMA, "CONFIG_SCHEMA 缺 %s" % k
        assert k in ns.DEFAULTS, "DEFAULTS 缺 %s（面板会读到 null）" % k


# ---------- 运行模式三选一（v1.4.1）----------

def test_standalone_mode_disables_check(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="standalone"))
    redundancy.reload_redundancy()
    assert redundancy._STATE["mode"] == "standalone"
    assert redundancy._STATE["enabled"] is False  # 单机运行：不互检


def test_mode_empty_falls_back_to_enabled_switch(monkeypatch):
    """1.4.0 已部署的配置没有 mode 键 → 必须按旧开关推导，升级后行为不变。"""
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="", redundancy_enabled=True))
    assert redundancy.effective_mode() == "active_active"
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="", redundancy_enabled=False))
    assert redundancy.effective_mode() == "standalone"


def test_mode_takes_precedence_over_enabled(monkeypatch):
    """mode 一旦显式配置就以它为准（否则面板改了模式却不生效，属静默失效）。"""
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="hot_standby", redundancy_enabled=False))
    assert redundancy.effective_mode() == "hot_standby"
    redundancy.reload_redundancy()
    assert redundancy._STATE["enabled"] is True
    assert redundancy._STATE["role"] == "primary"  # 未配角色时默认主


def test_invalid_mode_and_role_fall_back(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="cluster", redundancy_role="master"))
    redundancy.reload_redundancy()
    assert redundancy._STATE["mode"] == "active_active"  # 非法值按 enabled=true 推导
    assert redundancy._STATE["role"] == "primary"        # 非法角色回退为主


def test_status_exposes_mode_role_takeover(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="hot_standby", redundancy_role="secondary"))
    redundancy.reload_redundancy()
    st = redundancy.redundancy_status()
    assert st["mode"] == "hot_standby" and st["role"] == "secondary"
    assert st["takeover"] is False and st["enabled"] is True


# ---------- 热备接管 ----------

def _set_peer(peer, reachable, fail_count, alarm_fired=False):
    with redundancy._PEER_LOCK:
        redundancy._PEER_STATUS[peer] = {"reachable": reachable, "fail_count": fail_count,
                                         "alarm_fired": alarm_fired}


def test_hot_standby_secondary_takes_over_then_clears(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="hot_standby", redundancy_role="secondary"))
    redundancy.reload_redundancy()
    fired, cleared = [], []
    monkeypatch.setattr(redundancy.alarm, "trigger_alarm",
                        lambda lvl, title, msg: fired.append((lvl, title)))
    monkeypatch.setattr(redundancy.alarm, "clear_alarm",
                        lambda title, msg="": cleared.append(title))

    # 主机刚掉线、还没到阈值 → 不宣称接管（避免单次丢包就误报切换）
    _set_peer("192.168.1.11", False, 1)
    redundancy._check_takeover()
    assert fired == [] and redundancy._STATE["takeover"] is False

    # 连续失败到阈值 → 备机接管
    _set_peer("192.168.1.11", False, 3, alarm_fired=True)
    redundancy._check_takeover()
    assert fired == [("ERROR", redundancy.TAKEOVER_TITLE)]
    assert redundancy._STATE["takeover"] is True

    # 主机恢复 → 告警闭环
    _set_peer("192.168.1.11", True, 0)
    redundancy._check_takeover()
    assert redundancy.TAKEOVER_TITLE in cleared
    assert redundancy._STATE["takeover"] is False


def test_hot_standby_primary_never_takes_over(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="hot_standby", redundancy_role="primary"))
    redundancy.reload_redundancy()
    fired = []
    monkeypatch.setattr(redundancy.alarm, "trigger_alarm",
                        lambda lvl, title, msg: fired.append((lvl, title)))
    _set_peer("192.168.1.11", False, 3, alarm_fired=True)
    redundancy._check_takeover()
    assert fired == [] and redundancy._STATE["takeover"] is False


def test_active_active_never_takes_over(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="active_active", redundancy_role="secondary"))
    redundancy.reload_redundancy()
    fired = []
    monkeypatch.setattr(redundancy.alarm, "trigger_alarm",
                        lambda lvl, title, msg: fired.append((lvl, title)))
    _set_peer("192.168.1.11", False, 3, alarm_fired=True)
    redundancy._check_takeover()
    assert fired == []  # 双活无主备之分，不产生接管告警


def test_mode_change_resets_stale_alarms(monkeypatch):
    """从热备切回单机：已触发的接管/对端告警必须清除，否则运维看到的是过期信息。"""
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="hot_standby", redundancy_role="secondary"))
    redundancy.reload_redundancy()
    _set_peer("192.168.1.11", False, 3, alarm_fired=True)
    redundancy._STATE["takeover_alarm_fired"] = True
    redundancy._STATE["takeover"] = True
    cleared = []
    monkeypatch.setattr(redundancy.alarm, "clear_alarm",
                        lambda title, msg="": cleared.append(title))

    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_mode="standalone"))
    redundancy.reload_redundancy()
    assert redundancy.TAKEOVER_TITLE in cleared
    assert "冗余对端不可达：192.168.1.11" in cleared
    assert redundancy._STATE["takeover"] is False
    assert redundancy._STATE["takeover_alarm_fired"] is False


# ---------- 面板 / 文档 ----------

def test_config_schema_offers_mode_and_role_options():
    from adminops import _EXTENDED_CONFIG_GROUPS, _EXTENDED_CONFIG_OPTIONS
    assert _EXTENDED_CONFIG_OPTIONS["redundancy_mode"] == ["standalone", "active_active", "hot_standby"]
    assert _EXTENDED_CONFIG_OPTIONS["redundancy_role"] == ["primary", "secondary"]
    keys = {k for _s, _t, fields in _EXTENDED_CONFIG_GROUPS for k, _l, _h in fields}
    assert "redundancy_mode" in keys and "redundancy_role" in keys


def test_dashboard_shows_redundancy_mode_card():
    assert 'id="redundancyMode"' in g.DASHBOARD_HTML
    assert "hot_standby" in g.DASHBOARD_HTML  # 前端按模式渲染中文名 + 角色/接管


def test_dashboard_has_redundancy_tab_and_page():
    """侧边栏「冗余配置」独立页（v1.4.1）：菜单项、面板、切页加载钩子、保存函数缺一不可。"""
    h = g.DASHBOARD_HTML
    assert 'data-tab="redundancy"' in h, "侧边栏缺「冗余配置」菜单项"
    assert 'id="panel-redundancy"' in h, "缺冗余配置面板"
    assert "tab === 'redundancy'" in h, "switchTab 未挂冗余页加载钩子（切页不会加载数据）"
    assert "loadRedundancyPage" in h and "saveRedundancy" in h, "缺加载/保存函数"
    assert "redMode" in h and "redRole" in h and "redPeers" in h, "缺模式/角色/对端表单控件"
    # 独立页保存必须走 merge 语义（只提交 redundancy_* 键），不能把整套配置一起提交
    assert "redundancy_mode: $('redMode').value" in h
    # 对端状态明细应展示互检核心字段
    for k in ("可达", "时钟偏差", "Stratum", "连续失败", "最后错误"):
        assert k in h, "对端状态表缺字段：%s" % k


# ---------- 路由登记 ----------

def test_redundancy_route_declared():
    assert ns.ROUTE_AUTH.get("GET /api/redundancy") == ns.AUTH_LOGIN
    assert ns.ROUTE_MIN_ROLE.get("GET /api/redundancy") == ns.ROLE_VIEWER


# ---------- reload 解析对端列表 ----------

def test_reload_parses_comma_separated_peers(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_peers="192.168.1.11, 192.168.1.12"))
    redundancy.reload_redundancy()
    assert redundancy._STATE["peers"] == ["192.168.1.11", "192.168.1.12"]
    assert redundancy._STATE["enabled"] is True


def test_reload_drops_removed_peer(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_peers="192.168.1.11"))
    redundancy.reload_redundancy()
    with redundancy._PEER_LOCK:
        redundancy._PEER_STATUS["192.168.1.99"] = {"reachable": True}
    redundancy.reload_redundancy()
    with redundancy._PEER_LOCK:
        assert "192.168.1.99" not in redundancy._PEER_STATUS


# ---------- 对端探测与告警 ----------

def test_check_peer_reachable(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg())
    redundancy.reload_redundancy()
    fired = []
    cleared = []
    monkeypatch.setattr(redundancy.upstream, "query_upstream",
                        lambda peer, timeout, diag: {"offset": 0.001, "delay": 0.01,
                                                     "stratum": 2, "ref_id": "GPS"})
    monkeypatch.setattr(redundancy.alarm, "trigger_alarm",
                        lambda lvl, title, msg: fired.append((lvl, title)))
    monkeypatch.setattr(redundancy.alarm, "clear_alarm",
                        lambda title, msg="": cleared.append(title))
    assert redundancy._check_peer("192.168.1.11") is True
    st = redundancy.redundancy_status()["peer_status"]["192.168.1.11"]
    assert st["reachable"] is True and st["stratum"] == 2
    assert fired == []  # 首次成功不告警


def test_check_peer_fail_triggers_alarm_then_recovers(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_fail_threshold=2))
    redundancy.reload_redundancy()
    fired = []
    cleared = []
    monkeypatch.setattr(redundancy.upstream, "query_upstream",
                        lambda peer, timeout, diag: None)
    monkeypatch.setattr(redundancy.alarm, "trigger_alarm",
                        lambda lvl, title, msg: fired.append((lvl, title)))
    monkeypatch.setattr(redundancy.alarm, "clear_alarm",
                        lambda title, msg="": cleared.append(title))

    assert redundancy._check_peer("192.168.1.11") is False  # 第 1 次失败
    assert fired == []  # 未达阈值
    assert redundancy._check_peer("192.168.1.11") is False  # 第 2 次失败 → 达阈值
    assert fired == [("ERROR", "冗余对端不可达：192.168.1.11")]

    # 恢复：下一次可达应触发 clear_alarm 闭环
    monkeypatch.setattr(redundancy.upstream, "query_upstream",
                        lambda peer, timeout, diag: {"offset": 0.0, "delay": 0.01,
                                                     "stratum": 2, "ref_id": "GPS"})
    assert redundancy._check_peer("192.168.1.11") is True
    assert "冗余对端不可达：192.168.1.11" in cleared


# ---------- 双机均失联 ----------

def test_dual_failure_trigger_and_clear(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _cfg(redundancy_peers="192.168.1.11,192.168.1.12"))
    redundancy.reload_redundancy()
    with redundancy._PEER_LOCK:
        redundancy._STATE["dual_alarm_fired"] = False
        for p in redundancy._STATE["peers"]:
            redundancy._PEER_STATUS[p] = {"reachable": False}
    fired = []
    cleared = []
    monkeypatch.setattr(redundancy.holdover, "_holdover", True)
    monkeypatch.setattr(redundancy.alarm, "trigger_alarm",
                        lambda lvl, title, msg: fired.append((lvl, title)))
    monkeypatch.setattr(redundancy.alarm, "clear_alarm",
                        lambda title, msg="": cleared.append(title))

    redundancy._check_dual_failure()  # holdover + 全对端不可达 → 触发
    assert fired == [("ERROR", "双机均失联")]

    monkeypatch.setattr(redundancy.holdover, "_holdover", False)
    redundancy._check_dual_failure()  # 本机恢复 → 清除
    assert "双机均失联" in cleared


# ---------- 脚本 / 文档的多服务器支持 ----------

def test_windows_script_supports_multiple_servers():
    s = g.NTP_WINDOWS_SCRIPT
    assert "192.168.1.10,192.168.1.11" in s  # 默认双机地址
    assert "%NTP_SERVER:,= %" in s           # 逗号转空格（w32tm 用空格分隔多台）


def test_linux_script_supports_multiple_servers():
    s = g.NTP_LINUX_SCRIPT
    assert "192.168.1.10,192.168.1.11" in s
    assert "tr ',' ' '" in s  # 逗号转空格后循环生成多条 server 行


def test_guide_documents_redundancy():
    s = g.NTP_SETUP_GUIDE
    assert "双机冗余" in s
    assert "双机均失联" in s
    assert "热备" in s          # 三种运行模式
    assert "standalone" in s and "hot_standby" in s
    assert "接管" in s           # 热备接管语义
