# -*- coding: utf-8 -*-
"""M7：启动前自检（preflight_check）的自动化测试。

防止「以损坏状态静默启动」的安全网此前零测试覆盖，回归无人发现。
这里用真实端口占用 / 清空上游 / 缺失授权，断言 preflight 的返回 (ok, msgs) 符合预期；
并验证「授权未激活仅告警、不阻止启动」。
"""
import socket
import sys
import types

import pytest

import ntp_server as ns


def _args(test: bool = True):
    return types.SimpleNamespace(test=test)


def _free_port():
    """向 OS 申请一个当前空闲的 TCP 端口（极小竞态，CI 环境可接受）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("0.0.0.0", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _fresh_cfg():
    cfg = dict(ns.DEFAULTS)
    cfg["ntp_port"] = _free_port()      # 高位空闲端口，避免触发「需管理员」判定
    cfg["http_port"] = _free_port()
    cfg["upstream_servers"] = "ntp.aliyun.com"
    return cfg


def test_preflight_clean_passes(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _fresh_cfg())
    ok, msgs = ns.preflight_check(_args(test=True))
    assert ok is True, msgs
    assert any("PREFLIGHT OK" in m for m in msgs)


def test_preflight_blocks_when_http_port_in_use(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _fresh_cfg())
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("0.0.0.0", 0))           # 真实占用一个端口且不释放
    port = s.getsockname()[1]
    ns.cfg["http_port"] = port
    try:
        ok, msgs = ns.preflight_check(_args(test=True))
    finally:
        s.close()
    assert ok is False
    assert any("已被占用" in m for m in msgs), msgs


def test_preflight_blocks_when_upstream_missing(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _fresh_cfg())
    ns.cfg["clock_source"] = "upstream"
    ns.cfg["upstream_servers"] = "   "  # 仅空白 → 视为未配置
    ok, msgs = ns.preflight_check(_args(test=True))
    assert ok is False
    assert any("未配置上游" in m for m in msgs), msgs


def test_preflight_license_missing_is_warning_not_block(monkeypatch, tmp_path):
    # 授权未激活不应阻止启动，但必须给出告警提示
    monkeypatch.setattr(ns, "cfg", _fresh_cfg())
    monkeypatch.setattr(ns, "LICENSE_REQUIRED", True)
    ns.cfg["activation_file"] = str(tmp_path / "no_such_activation.dat")
    ok, msgs = ns.preflight_check(_args(test=False))  # test=False 才会走授权检查
    assert ok is True, msgs
    assert any("尚未激活" in m for m in msgs), msgs


def test_instance_process_alive_posix_permission_error(monkeypatch):
    """Linux 下 os.kill(pid,0) 抛 PermissionError 说明进程存在（属于其他用户），不能判死。"""
    import instance

    monkeypatch.setattr(sys, "platform", "linux")

    def deny(pid, sig):
        raise PermissionError("not owner")

    monkeypatch.setattr(instance.os, "kill", deny)
    assert instance._is_process_alive(12345) is True

    def gone(pid, sig):
        raise ProcessLookupError("no such process")

    monkeypatch.setattr(instance.os, "kill", gone)
    assert instance._is_process_alive(12345) is False


def test_preflight_warns_default_admin_password(monkeypatch):
    monkeypatch.setattr(ns, "cfg", _fresh_cfg())
    ns.cfg["admin_password"] = "admin@123"
    ok, msgs = ns.preflight_check(_args(test=True))
    assert any("默认/弱管理员密码" in m for m in msgs), msgs
    # 改密后不再告警
    ns.cfg["admin_password"] = "Z8k!vQ2#mP9x"
    ok2, msgs2 = ns.preflight_check(_args(test=True))
    assert not any("默认/弱管理员密码" in m for m in msgs2)
