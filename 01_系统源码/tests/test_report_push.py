# -*- coding: utf-8 -*-
"""运行报表定时推送（P1-6）单元测试。

这些用例针对"定时任务静默失效"这一类最难发现的故障：
  1) 定时算错（日报跑成明天、周报挑错星期）—— 表面在跑，运维永远收不到；
  2) 推送失败只写日志、不告警 —— 过了两周才发现一封报表都没发出去；
  3) 失败后要等到下一个周期才重试 —— 一次网络抖动就要再等 24 小时；
  4) 通道默认没沿用告警配置 —— 运维把 SMTP 口令在两处各填一遍，漏一处就静默不工作；
  5) 启停不可靠 —— 关掉了线程还在跑（继续发邮件）或开着却没起线程。
"""
import os  # 路径
import sys  # 模块路径
import time  # 时间计算
from datetime import datetime, timedelta  # 期望的下次推送时刻

import pytest  # 夹具

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import alarm  # noqa: E402  告警域（报表推送复用其通道实现）
import ntp_server as ns  # noqa: E402  主模块
import report  # noqa: E402  报表域
import storage  # noqa: E402  存储域


@pytest.fixture()
def tmp_env(tmp_path):
    """临时库 + 干净配置；每个用例后强制停掉推送线程，避免线程泄漏影响后续用例。"""
    saved_cfg = ns.cfg
    saved_db = storage._db
    saved_push = dict(report._REPORT_PUSH)
    report.stop_report_push()
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["db_path"] = str(tmp_path / "ntp.db")
    ns.cfg["log_dir"] = str(tmp_path)
    ns.cfg["alarm_file"] = str(tmp_path / "alarm.log")
    storage.init_db()
    try:
        yield tmp_path
    finally:
        report.stop_report_push()
        try:
            if storage._db is not None and storage._db is not saved_db:
                storage._db.close()
        except Exception:
            pass
        storage._db = saved_db
        ns.cfg = saved_cfg
        with report._REPORT_PUSH_LOCK:
            report._REPORT_PUSH.update(saved_push)
            report._REPORT_PUSH["thread"] = None
            report._REPORT_PUSH["stop"] = None


# ---------------------------------------------------------------- 时刻解析与调度
def test_parse_hhmm_accepts_valid_and_rejects_junk(tmp_env):
    assert report._parse_hhmm("08:30") == (8, 30)
    assert report._parse_hhmm("00:00") == (0, 0)
    assert report._parse_hhmm("23:59") == (23, 59)
    # 非法值必须回退默认，绝不能抛异常让调度线程整个挂掉
    assert report._parse_hhmm("25:00") == (8, 30)
    assert report._parse_hhmm("08-30") == (8, 30)
    assert report._parse_hhmm("") == (8, 30)
    assert report._parse_hhmm(None) == (8, 30)


def test_report_period_falls_back_to_daily(tmp_env):
    ns.cfg["report_push_period"] = "weekly"
    assert report._report_period() == "weekly"
    ns.cfg["report_push_period"] = "hourly"  # 非法值
    assert report._report_period() == "daily"


def test_next_run_daily_before_and_after_target(tmp_env):
    ns.cfg["report_push_period"] = "daily"
    ns.cfg["report_push_time"] = "08:30"
    ns.cfg["report_push_interval_min"] = 0
    # 07:00 时 → 今天 08:30
    morning = datetime(2026, 9, 18, 7, 0, 0).timestamp()
    nxt = datetime.fromtimestamp(report.report_next_run(morning))
    assert (nxt.year, nxt.month, nxt.day, nxt.hour, nxt.minute) == (2026, 9, 18, 8, 30)
    # 09:00 时 → 明天 08:30
    later = datetime(2026, 9, 18, 9, 0, 0).timestamp()
    nxt2 = datetime.fromtimestamp(report.report_next_run(later))
    assert (nxt2.year, nxt2.month, nxt2.day, nxt2.hour, nxt2.minute) == (2026, 9, 19, 8, 30)


def test_next_run_weekly_lands_on_configured_weekday(tmp_env):
    ns.cfg["report_push_period"] = "weekly"
    ns.cfg["report_push_time"] = "09:00"
    ns.cfg["report_push_weekday"] = 1  # 周一
    ns.cfg["report_push_interval_min"] = 0
    # 2026-09-18 是周五 → 下一次应是 2026-09-21（周一）09:00
    fri = datetime(2026, 9, 18, 7, 0, 0).timestamp()
    nxt = datetime.fromtimestamp(report.report_next_run(fri))
    assert nxt.weekday() == 0, "应落在周一（weekday()==0）"
    assert (nxt.year, nxt.month, nxt.day, nxt.hour, nxt.minute) == (2026, 9, 21, 9, 0)


def test_next_run_interval_overrides_period(tmp_env):
    ns.cfg["report_push_interval_min"] = 30
    ns.cfg["report_push_period"] = "weekly"
    base = time.time()
    nxt = report.report_next_run(base)
    assert abs(nxt - (base + 1800)) < 2, "间隔模式应直接返回 now+30 分钟"
    # 非法/过小的间隔按 1 分钟兜底，避免把调度器打成死循环
    ns.cfg["report_push_interval_min"] = "abc"
    assert report.report_next_run(base) > base  # 非法值退回按天/周计算


# ---------------------------------------------------------------- 通道解析
def test_channel_inherits_alarm_channel(tmp_env):
    ns.cfg["report_push_channel"] = "inherit"
    ns.cfg["alarm_channel"] = "smtp"
    assert report._report_channel() == "smtp"
    ns.cfg["report_push_channel"] = "dingtalk"
    assert report._report_channel() == "dingtalk"


def test_smtp_conf_falls_back_to_alarm_config(tmp_env):
    """报表专用 SMTP 留空时，必须整组沿用告警 SMTP（避免口令填两遍）。"""
    ns.cfg["alarm_smtp_host"] = "smtp.example.com"
    ns.cfg["alarm_smtp_to"] = "ops@example.com"
    ns.cfg["alarm_smtp_port"] = 465
    ns.cfg["report_smtp_host"] = ""
    conf = alarm.smtp_conf("report_smtp", fallback_prefix="alarm_smtp")
    assert conf["host"] == "smtp.example.com"
    assert conf["to"] == ["ops@example.com"]
    # 显式配了 host 就用独立的
    ns.cfg["report_smtp_host"] = "report.example.com"
    ns.cfg["report_smtp_to"] = "a@x.com,b@x.com"
    conf2 = alarm.smtp_conf("report_smtp", fallback_prefix="alarm_smtp")
    assert conf2["host"] == "report.example.com"
    assert conf2["to"] == ["a@x.com", "b@x.com"]


# ---------------------------------------------------------------- 摘要文本
def test_summary_text_contains_key_metrics(tmp_env):
    txt = report.report_summary_text("daily")
    assert "日报" in txt
    assert "样本数" in txt and "同步可用率" in txt
    assert ns.VERSION in txt


# ---------------------------------------------------------------- 投递
def test_send_now_webhook_ok_and_records_state(tmp_env):
    sent = []
    orig = alarm._post_json
    alarm._post_json = lambda url, payload, timeout=5: sent.append((url, payload)) or True
    try:
        ns.cfg["report_push_channel"] = "inherit"
        ns.cfg["alarm_channel"] = "auto"
        ns.cfg["report_push_webhook"] = "https://example.com/hook"
        res = report.send_report_now(period="daily", trigger="manual")
    finally:
        alarm._post_json = orig
    assert res["ok"] is True, res
    assert res["detail"].startswith("已推送")
    assert sent and sent[0][0] == "https://example.com/hook"
    assert "text" in sent[0][1]
    assert report._REPORT_PUSH["sent"] == 1
    assert report._REPORT_PUSH["failed"] == 0
    assert report._REPORT_PUSH["last_ok"] is True
    assert report._REPORT_PUSH["last_trigger"] == "manual"


def test_send_now_webhook_failure_raises_alarm(tmp_env):
    """推送失败必须吼一声（否则"两周没收到报表"没人知道）。"""
    orig_post = alarm._post_json
    orig_alarm = alarm.trigger_alarm
    raised = []
    alarm._post_json = lambda url, payload, timeout=5: False
    alarm.trigger_alarm = lambda level, title, message: raised.append((level, title, message))
    try:
        ns.cfg["alarm_channel"] = "auto"
        ns.cfg["report_push_webhook"] = "https://example.com/hook"
        res = report.send_report_now(period="daily", trigger="schedule")
    finally:
        alarm._post_json = orig_post
        alarm.trigger_alarm = orig_alarm
    assert res["ok"] is False
    assert report._REPORT_PUSH["failed"] == 1
    assert report._REPORT_PUSH["last_error"]
    assert raised and raised[0][0] == "WARNING"
    assert "报表" in raised[0][1]


def test_deliver_prefers_dedicated_webhook_over_alarm(tmp_env):
    ns.cfg["alarm_webhook"] = "https://example.com/alarm-hook"
    ns.cfg["report_push_webhook"] = "https://example.com/report-hook"
    seen = []
    orig_post = alarm._post_json
    orig_trigger = alarm.trigger_alarm
    alarm._post_json = lambda url, payload, timeout=5: seen.append(url) or True
    alarm.trigger_alarm = lambda *a, **k: None
    try:
        report.send_report_now(period="daily")
    finally:
        alarm._post_json = orig_post
        alarm.trigger_alarm = orig_trigger
    assert seen == ["https://example.com/report-hook"]
    # 报表专用留空时回落到告警 webhook
    ns.cfg["report_push_webhook"] = ""
    seen.clear()
    alarm._post_json = lambda url, payload, timeout=5: seen.append(url) or True
    try:
        report.send_report_now(period="daily")
    finally:
        alarm._post_json = orig_post
    assert seen == ["https://example.com/alarm-hook"]


def test_feishu_payload_uses_msg_type_not_msgtype(tmp_env):
    """飞书自定义机器人的字段名是 msg_type（下划线），写成 msgtype 会被静默拒绝。"""
    captured = {}
    orig_post = alarm._post_json
    orig_trigger = alarm.trigger_alarm
    alarm._post_json = lambda url, payload, timeout=5: captured.update(payload) or True
    alarm.trigger_alarm = lambda *a, **k: None
    try:
        ns.cfg["report_push_webhook"] = "https://open.feishu.cn/open-apis/bot/v2/hook/abc"
        report.send_report_now(period="daily")
    finally:
        alarm._post_json = orig_post
        alarm.trigger_alarm = orig_trigger
    assert "msg_type" in captured and "msgtype" not in captured
    assert "content" in captured


def test_dingtalk_and_teams_payloads(tmp_env):
    captured = {}
    orig_post = alarm._post_json
    orig_trigger = alarm.trigger_alarm
    alarm._post_json = lambda url, payload, timeout=5: captured.update(payload) or True
    alarm.trigger_alarm = lambda *a, **k: None
    try:
        ns.cfg["report_push_webhook"] = "https://oapi.dingtalk.com/robot/send?access_token=x"
        report.send_report_now(period="daily")
        assert "markdown" in captured
        captured.clear()
        ns.cfg["report_push_webhook"] = "https://xxx.webhook.office.com/webhookb2/abc"
        report.send_report_now(period="daily")
        assert captured.get("@type") == "MessageCard"
    finally:
        alarm._post_json = orig_post
        alarm.trigger_alarm = orig_trigger


def test_send_now_without_channel_config_reports_clear_error(tmp_env):
    ns.cfg["report_push_webhook"] = ""
    ns.cfg["alarm_webhook"] = ""
    ns.cfg["alarm_channel"] = "auto"
    orig_trigger = alarm.trigger_alarm
    alarm.trigger_alarm = lambda *a, **k: None
    try:
        res = report.send_report_now(period="daily")
    finally:
        alarm.trigger_alarm = orig_trigger
    assert res["ok"] is False
    assert "Webhook" in res["detail"]  # 错误信息要能指导运维去改哪个配置


def test_smtp_channel_without_config_reports_clear_error(tmp_env):
    ns.cfg["report_push_channel"] = "smtp"
    ns.cfg["report_smtp_host"] = ""
    ns.cfg["alarm_smtp_host"] = ""
    ns.cfg["alarm_smtp_to"] = ""
    orig_trigger = alarm.trigger_alarm
    alarm.trigger_alarm = lambda *a, **k: None
    try:
        res = report.send_report_now(period="daily")
    finally:
        alarm.trigger_alarm = orig_trigger
    assert res["ok"] is False
    assert "SMTP" in res["detail"]


# ---------------------------------------------------------------- 通道连通性测试
def test_test_report_channel_sends_short_message(tmp_env):
    captured = {}
    orig_post = alarm._post_json
    alarm._post_json = lambda url, payload, timeout=5: captured.update(payload) or True
    try:
        ns.cfg["alarm_channel"] = "auto"
        ns.cfg["report_push_webhook"] = "https://example.com/hook"
        res = report.test_report_channel()
    finally:
        alarm._post_json = orig_post
    assert res["ok"] is True
    assert "连通性测试" in captured.get("text", "")


# ---------------------------------------------------------------- 启停与状态
def test_start_skipped_when_disabled(tmp_env):
    ns.cfg["report_push_enabled"] = False
    assert report.start_report_push() is False
    assert report.report_push_status()["running"] is False


def test_start_stop_thread_lifecycle(tmp_env):
    ns.cfg["report_push_enabled"] = True
    ns.cfg["report_push_interval_min"] = 600  # 足够长，测试期间不会真的发送
    assert report.start_report_push() is True
    assert report.report_push_status()["running"] is True
    assert report.start_report_push() is True, "重复调用应幂等，不能起第二个线程"
    report.stop_report_push()
    assert report.report_push_status()["running"] is False
    assert report._REPORT_PUSH["thread"] is None


def test_reload_starts_and_stops_on_toggle(tmp_env):
    ns.cfg["report_push_enabled"] = False
    ns.cfg["report_push_interval_min"] = 600
    assert report.reload_report_push() is False
    ns.cfg["report_push_enabled"] = True
    report.reload_report_push()
    assert report.report_push_status()["running"] is True
    ns.cfg["report_push_enabled"] = False
    report.reload_report_push()
    assert report.report_push_status()["running"] is False


def test_status_exposes_next_and_last_times(tmp_env):
    ns.cfg["report_push_enabled"] = True
    ns.cfg["report_push_interval_min"] = 600
    ns.cfg["report_push_webhook"] = "https://example.com/hook"
    report.start_report_push()
    st = report.report_push_status()
    assert st["enabled"] is True
    assert st["next_ts"] > time.time()
    assert st["next_time"], "面板要能直接显示下次推送时刻"
    assert st["webhook"] == "https://example.com/hook"
    assert st["period"] in ("daily", "weekly")
    assert st["channel"]
    report.stop_report_push()


def test_loop_recomputes_next_run_after_send(tmp_env):
    """推送成功后必须按配置重算下次时刻（而不是沿用失败重试的那个近点）。"""
    ns.cfg["report_push_enabled"] = True
    ns.cfg["report_push_period"] = "daily"
    ns.cfg["report_push_time"] = "08:30"
    ns.cfg["report_push_interval_min"] = 0
    ns.cfg["report_push_webhook"] = "https://example.com/hook"
    orig_post = alarm._post_json
    alarm._post_json = lambda url, payload, timeout=5: True
    try:
        report.send_report_now(period="daily", trigger="schedule")
    finally:
        alarm._post_json = orig_post
    nxt = report.report_next_run()
    assert nxt > time.time()
    # 下次时刻应落在未来 24 小时内的 08:30
    assert datetime.fromtimestamp(nxt).strftime("%H:%M") == "08:30"


def test_failure_retry_interval_used_on_failure(tmp_env):
    """失败时用 report_retry_min 而不是整周期，避免一次抖动要等一天。"""
    ns.cfg["report_retry_min"] = 5
    assert report._report_retry_interval_s() == 300.0
    ns.cfg["report_retry_min"] = 0           # 0 视为"未配置" → 兜底 15 分钟（不能退化成无限重试）
    assert report._report_retry_interval_s() == 900.0
    ns.cfg["report_retry_min"] = "bad"       # 非法 → 兜底 15 分钟
    assert report._report_retry_interval_s() == 900.0
    ns.cfg["report_retry_min"] = None
    assert report._report_retry_interval_s() == 900.0
