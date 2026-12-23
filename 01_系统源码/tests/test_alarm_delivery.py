# -*- coding: utf-8 -*-
"""L13：补齐告警投递（webhook / SMTP）"通道可达"成功分支的测试覆盖。

历史实现只有"静默兜底"（失败返回 False + 写 WARNING），却没有断言真正走到
"通道可达"的成功分支。这里用 monkeypatch 把 urlopen / smtplib 替换为桩，
断言投递函数确实抵达成功分支且全程未抛异常（把"静默吞掉"变成"明确覆盖"）。
"""
import smtplib  # 全局 smtplib（alarm 内局部 import，补丁需打到这个模块本身）

import pytest  # 测试框架

import ntp_server as ns  # 配置来源
import alarm  # 被测告警域


class _FakeResp:
    """伪装 urllib 响应（支持 with 上下文）。"""
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        return False


class _FakeSMTPServer:
    """伪装 SMTP 连接：记录 login / sendmail 调用，不真正联网。"""
    def __init__(self, *args, **kwargs):
        self.login_called = False
        self.sent = None
    def login(self, user, password):  # noqa: 仅记录调用，不真正认证
        self.login_called = True
    def sendmail(self, frm, to, msg):  # noqa: 仅记录调用
        self.sent = (frm, to, msg)
    def starttls(self):  # noqa: STARTTLS 升级在桩里是空操作
        pass
    def quit(self):  # noqa: 不真正关闭连接
        pass


def test_post_json_reaches_reachable_branch(monkeypatch):
    """_post_json 应在 urlopen 成功时返回 True（抵达"通道可达"分支）。"""
    seen = {}
    def fake_urlopen(req, timeout=5):
        seen["url"] = req.full_url
        seen["data"] = req.data
        return _FakeResp()
    monkeypatch.setattr(alarm.urllib.request, "urlopen", fake_urlopen)
    ok = alarm._post_json("http://hook.example/x", {"k": "v"})
    assert ok is True
    assert seen["url"] == "http://hook.example/x"
    assert b'"k"' in seen["data"]  # 负载已序列化为 JSON 字节流


def test_smtp_send_reaches_reachable_branch(monkeypatch):
    """smtp_send 应在通道可达时返回 True（抵达"发送成功"分支，未抛异常）。"""
    monkeypatch.setattr(smtplib, "SMTP_SSL", lambda *a, **k: _FakeSMTPServer())
    monkeypatch.setattr(smtplib, "SMTP", lambda *a, **k: _FakeSMTPServer())
    ns.cfg["alarm_smtp_host"] = "smtp.example.com"
    ns.cfg["alarm_smtp_port"] = 465
    ns.cfg["alarm_smtp_user"] = "ops@example.com"
    ns.cfg["alarm_smtp_password"] = "secret"
    ns.cfg["alarm_smtp_to"] = "oncall@example.com"
    try:
        ok = alarm.smtp_send("告警主题", "告警正文")
        assert ok is True
    finally:
        for k in ("alarm_smtp_host", "alarm_smtp_port", "alarm_smtp_user",
                  "alarm_smtp_password", "alarm_smtp_to"):
            ns.cfg.pop(k, None)
