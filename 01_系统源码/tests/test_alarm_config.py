# -*- coding: utf-8 -*-
"""告警通道 / 去抖 / 授权到期提醒 / 配置备份与审计日志单元测试。"""
import os  # 导入 os 模块供本程序使用
import tempfile  # 导入 tempfile 模块供本程序使用
import time  # 导入 time 模块供本程序使用
from datetime import datetime, timedelta  # 从 datetime 模块导入指定对象

import ntp_server as ns  # 导入被测模块
import licensing  # 域模块：符号已从主模块搬到这里
import adminops  # 域模块：符号已从主模块搬到这里

# 告警域已抽到独立模块（P3），打桩/断言必须指向真正的所有者。
# 为什么不能继续打 ns._post_json：桩会打在 ntp_server 的副本上，而 alarm 内部调用的是
# 自己模块里那一份 —— 结果是测试绕过桩去**真的发 HTTP 请求**，却依然「看起来跑过了」，
# 属于最坏的一类假绿（测试没测到它声称要测的东西）。
import alarm  # 导入告警域模块


def _reset():
    """重置测试相关全局状态。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    alarm._alarm_last_sent = {}  # 清空告警去抖记录
    alarm._alarm_active = {}  # 清空"进行中"告警（否则前一个用例的残留会串味）
    alarm._alarm_stats = {}  # 清空告警聚合统计
    licensing._license_warned = set()  # 清空到期提醒记录
    licensing._in_grace = False  # 非试用期
    licensing._activation_info = {}  # 清空激活信息


# ---------- 告警通道识别 ----------

def test_detect_channel_wecom():
    """企业微信机器人 URL 应识别为 wecom。"""
    assert alarm.detect_alarm_channel("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc") == "wecom"


def test_detect_channel_dingtalk():
    """钉钉机器人 URL 应识别为 dingtalk。"""
    assert alarm.detect_alarm_channel("https://oapi.dingtalk.com/robot/send?access_token=abc") == "dingtalk"


def test_detect_channel_generic_webhook():
    """其他 URL 应识别为通用 webhook。"""
    assert alarm.detect_alarm_channel("https://example.com/hook") == "webhook"
    assert alarm.detect_alarm_channel("") == "webhook"


def test_detect_channel_feishu():
    """飞书自定义机器人 URL 应识别为 feishu（含国际版 larksuite）。"""
    assert alarm.detect_alarm_channel("https://open.feishu.cn/open-apis/bot/v2/hook/abc") == "feishu"
    assert alarm.detect_alarm_channel("https://open.larksuite.com/open-apis/bot/v2/hook/abc") == "feishu"


def test_detect_channel_teams():
    """Teams 传入 Webhook URL 应识别为 teams。"""
    assert alarm.detect_alarm_channel("https://xxx.webhook.office.com/webhookb2/abc") == "teams"
    assert alarm.detect_alarm_channel("https://xxx.webhook.office365.com/abc") == "teams"


# ---------- 告警去抖 ----------

def test_alarm_dedup_within_window():
    """去抖窗口内同类告警只远程发送一次。"""
    _reset()
    calls = []  # 记录实际发送次数
    ns.cfg["alarm_dedup_minutes"] = 10
    ns.cfg["alarm_webhook"] = "https://example.com/hook"
    orig = alarm._post_json  # 保存原函数
    alarm._post_json = lambda url, payload, timeout=5: calls.append(payload) or True  # 打桩
    try:  # 开启异常捕获块，保护易错代码
        alarm._send_alarm_remote("WARNING", "时间偏差过大", "第一次", "2026-09-12 00:00:00")
        alarm._send_alarm_remote("WARNING", "时间偏差过大", "第二次", "2026-09-12 00:00:10")
        assert len(calls) == 1  # 窗口期内第二次被去抖
    finally:  # 无论是否异常都执行，用于收尾
        alarm._post_json = orig  # 恢复原函数


def test_alarm_dedup_different_title_not_blocked():
    """不同标题的告警互不去抖。"""
    _reset()
    calls = []  # 记录实际发送次数
    ns.cfg["alarm_dedup_minutes"] = 10
    ns.cfg["alarm_webhook"] = "https://example.com/hook"
    orig = alarm._post_json  # 保存原函数
    alarm._post_json = lambda url, payload, timeout=5: calls.append(payload) or True  # 打桩
    try:  # 开启异常捕获块，保护易错代码
        alarm._send_alarm_remote("WARNING", "告警A", "x", "t")
        alarm._send_alarm_remote("WARNING", "告警B", "y", "t")
        assert len(calls) == 2  # 两个标题都应发送
    finally:  # 无论是否异常都执行，用于收尾
        alarm._post_json = orig  # 恢复原函数


def test_alarm_dedup_disabled():
    """dedup=0 时每次都发送。"""
    _reset()
    calls = []  # 记录实际发送次数
    ns.cfg["alarm_dedup_minutes"] = 0
    ns.cfg["alarm_webhook"] = "https://example.com/hook"
    orig = alarm._post_json  # 保存原函数
    alarm._post_json = lambda url, payload, timeout=5: calls.append(payload) or True  # 打桩
    try:  # 开启异常捕获块，保护易错代码
        alarm._send_alarm_remote("WARNING", "告警A", "1", "t")
        alarm._send_alarm_remote("WARNING", "告警A", "2", "t")
        assert len(calls) == 2  # 不去抖，两次都发
    finally:  # 无论是否异常都执行，用于收尾
        alarm._post_json = orig  # 恢复原函数


# ---------- 授权剩余天数与到期提醒 ----------

def test_license_days_left_permanent():
    """永久授权返回 -1。"""
    _reset()
    licensing._activation_info = {"expire_date": "PERMANENT"}
    assert licensing.license_days_left() == -1


def test_license_days_left_normal():
    """正常到期日期返回剩余天数。"""
    _reset()
    exp = (datetime.now() + timedelta(days=15)).strftime("%Y-%m-%d")  # 15 天后到期
    licensing._activation_info = {"expire_date": exp}
    assert licensing.license_days_left() in (14, 15)  # 允许边界误差 1 天


def test_license_expiry_reminder_fires_once_per_threshold():
    """同一档阈值只告警一次。"""
    _reset()
    fired = []  # 记录告警
    exp = (datetime.now() + timedelta(days=5)).strftime("%Y-%m-%d")  # 5 天后到期（命中 30/7 两档）
    licensing._activation_info = {"expire_date": exp}
    orig = alarm.trigger_alarm  # 保存原函数
    alarm.trigger_alarm = lambda level, title, message: fired.append(title)  # 打桩
    try:  # 开启异常捕获块，保护易错代码
        licensing._check_license_expiry_reminder()
        licensing._check_license_expiry_reminder()  # 第二次调用不应重复告警
        assert len(fired) == 2  # 30 天档 + 7 天档，共 2 次
    finally:  # 无论是否异常都执行，用于收尾
        alarm.trigger_alarm = orig  # 恢复原函数


def test_license_expiry_reminder_skips_grace():
    """试用期不触发授权到期提醒。"""
    _reset()
    fired = []  # 记录告警
    licensing._in_grace = True  # 试用期内
    licensing._activation_info = {"expire_date": (datetime.now() + timedelta(days=5)).strftime("%Y-%m-%d")}
    orig = alarm.trigger_alarm  # 保存原函数
    alarm.trigger_alarm = lambda level, title, message: fired.append(title)  # 打桩
    try:  # 开启异常捕获块，保护易错代码
        licensing._check_license_expiry_reminder()
        assert len(fired) == 0  # 试用期不提醒
    finally:  # 无论是否异常都执行，用于收尾
        alarm.trigger_alarm = orig  # 恢复原函数


# ---------- 配置备份 ----------

def test_config_backup_keeps_five():
    """配置备份只保留最近 5 份。"""
    _reset()
    with tempfile.TemporaryDirectory() as td:  # 临时目录
        ns.cfg["log_dir"] = td  # 日志目录指向临时目录
        cfg_file = os.path.join(td, "config.ini")  # 假配置文件
        for i in range(7):  # 连续备份 7 次
            with open(cfg_file, "w") as f:  # 使用上下文管理器自动管理资源
                f.write(f"[server]\nntp_port = {i}\n")  # 写入不同内容
            adminops._backup_config_file(cfg_file)
            time.sleep(1.1)  # 备份文件名精度到秒，需间隔避免重名
        backup_dir = os.path.join(td, "config_backups")  # 备份目录
        backups = [f for f in os.listdir(backup_dir) if f.endswith(".ini")]  # 列出备份
        assert len(backups) == 5  # 只保留 5 份


# ---------- 审计日志 ----------

def test_audit_log_writes_line():
    """审计日志应写入操作记录。"""
    _reset()
    with tempfile.TemporaryDirectory() as td:  # 临时目录
        ns.cfg["log_dir"] = td  # 日志目录指向临时目录
        ns.audit_log("修改配置", "变更项 [clock_step_threshold]，热更新", "192.168.1.10")
        with open(os.path.join(td, "audit.log"), encoding="utf-8") as f:  # 使用上下文管理器自动管理资源
            content = f.read()  # 读取审计日志
        assert "192.168.1.10" in content  # 包含来源 IP
        assert "修改配置" in content  # 包含操作类型
        assert "clock_step_threshold" in content  # 包含变更键


# ---------- 故障闭环：告警进行中状态与恢复通知（P0-4）----------

def test_alarm_active_tracked_and_cleared():
    """条件态告警应登记为"进行中"，clear_alarm 发恢复通知并从列表移除。"""
    _reset()
    sent = []  # 记录远程发送
    ns.cfg["alarm_file"] = ""  # 不落盘，专测状态机
    ns.cfg["alarm_webhook"] = "https://example.com/hook"
    ns.cfg["alarm_dedup_minutes"] = 10
    orig = alarm._post_json  # 保存原函数
    alarm._post_json = lambda url, payload, timeout=5: sent.append(payload) or True  # 打桩
    try:  # 开启异常捕获块，保护易错代码
        alarm.trigger_alarm("ERROR", "上游同步失败", "连续 3 轮失败")
        active = alarm.list_active_alarms()
        assert len(active) == 1
        assert active[0]["title"] == "上游同步失败"
        assert active[0]["level"] == "ERROR"
        sent.clear()
        assert alarm.clear_alarm("上游同步失败", "已恢复同步") is True
        assert alarm.list_active_alarms() == []  # 已移除
        assert len(sent) == 1  # 恢复通知已发出
        assert sent[0]["title"] == "已恢复：上游同步失败"
    finally:  # 无论是否异常都执行，用于收尾
        alarm._post_json = orig  # 恢复原函数


def test_clear_alarm_without_active_is_noop():
    """没有进行中的该类告警时，clear_alarm 不发任何通知。"""
    _reset()
    sent = []  # 记录远程发送
    ns.cfg["alarm_file"] = ""
    ns.cfg["alarm_webhook"] = "https://example.com/hook"
    orig = alarm._post_json  # 保存原函数
    alarm._post_json = lambda url, payload, timeout=5: sent.append(payload) or True  # 打桩
    try:  # 开启异常捕获块，保护易错代码
        assert alarm.clear_alarm("上游同步失败") is False
        assert sent == []  # 一条都不该发
    finally:  # 无论是否异常都执行，用于收尾
        alarm._post_json = orig  # 恢复原函数


def test_alarm_info_not_tracked_as_active():
    """INFO 是事件而非条件态，不应进"进行中"列表。"""
    _reset()
    ns.cfg["alarm_file"] = ""
    alarm.trigger_alarm("INFO", "同步源切换", "从 A 切到 B")
    assert alarm.list_active_alarms() == []


def test_alarm_event_title_not_tracked():
    """一次性事件型告警（防篡改用例）不应留在"进行中"列表里。"""
    _reset()
    ns.cfg["alarm_file"] = ""
    alarm.trigger_alarm("WARNING", "系统时钟被外部修改", "偏移 +5.0 秒")
    assert alarm.list_active_alarms() == []


def test_repeat_trigger_keeps_first_ts():
    """重复触发只刷新最近内容与次数，不重置起始时刻（否则持续时长永远归零）。"""
    _reset()
    ns.cfg["alarm_file"] = ""
    alarm.trigger_alarm("WARNING", "时间偏差过大", "第一次")
    first = alarm.list_active_alarms()[0]
    time.sleep(1.1)  # 拉开时间差，确保若被重置时长会明显变小
    alarm.trigger_alarm("WARNING", "时间偏差过大", "第二次")
    again = alarm.list_active_alarms()[0]
    assert again["count"] == 2  # 次数累加
    assert again["message"] == "第二次"  # 内容刷新为最近一次
    assert again["duration_seconds"] >= first["duration_seconds"]  # 起始时刻未被重置


def test_recovery_not_blocked_by_dedup():
    """同一告警反复恢复时，恢复通知不受去抖窗口限制（否则闭环会被吃掉）。"""
    _reset()
    sent = []  # 记录远程发送
    ns.cfg["alarm_file"] = ""
    ns.cfg["alarm_webhook"] = "https://example.com/hook"
    ns.cfg["alarm_dedup_minutes"] = 60  # 长窗口，正常告警第二次必被去抖
    orig = alarm._post_json  # 保存原函数
    alarm._post_json = lambda url, payload, timeout=5: sent.append(payload) or True  # 打桩
    try:  # 开启异常捕获块，保护易错代码
        for _ in range(2):  # 触发 → 恢复，再来一轮
            alarm.trigger_alarm("ERROR", "上游同步失败", "x")
            alarm.clear_alarm("上游同步失败")
        rec = [p for p in sent if str(p.get("title", "")).startswith("已恢复")]  # 恢复通知
        assert len(rec) == 2  # 两条都发出；若走去抖第二条会被吃掉
    finally:  # 无论是否异常都执行，用于收尾
        alarm._post_json = orig  # 恢复原函数


def test_api_alarm_stats_includes_active():
    """面板统计接口应带上"进行中"告警（供前端区分故障是否还在）。"""
    _reset()
    ns.cfg["alarm_file"] = ""
    alarm.trigger_alarm("ERROR", "上游同步失败", "x")
    st = alarm.api_alarm_stats()
    assert "active" in st
    assert any(a["title"] == "上游同步失败" for a in st["active"])
    assert st["active"][0]["duration_text"]  # 有可读时长
    assert st["active"][0]["since_iso"]  # 有起始时间


def test_format_duration_levels():
    """持续时长的可读格式化（秒/分/时/天四档）。"""
    assert alarm._format_duration(0) == "0秒"
    assert alarm._format_duration(45) == "45秒"
    assert alarm._format_duration(90) == "1分30秒"
    assert alarm._format_duration(3700) == "1小时1分"
    assert alarm._format_duration(90000) == "1天1小时0分"
    assert alarm._format_duration(-5) == "0秒"  # 负值防护


def test_teams_theme_color_by_level():
    """Teams 卡片主题色：恢复=绿、错误=红、其余=琥珀。"""
    assert alarm._teams_theme_color("RECOVERY") == "107C10"
    assert alarm._teams_theme_color("ERROR") == "D13438"
    assert alarm._teams_theme_color("WARNING") == "FFA500"
    assert alarm._teams_theme_color("") == "FFA500"


def test_feishu_payload_uses_msg_type():
    """飞书通道必须用 msg_type（下划线）字段，写错会静默 400。"""
    _reset()
    sent = []  # 记录远程发送
    ns.cfg["alarm_file"] = ""
    ns.cfg["alarm_webhook"] = "https://open.feishu.cn/open-apis/bot/v2/hook/x"
    ns.cfg["alarm_channel"] = "auto"
    orig = alarm._post_json  # 保存原函数
    alarm._post_json = lambda url, payload, timeout=5: sent.append(payload) or True  # 打桩
    try:  # 开启异常捕获块，保护易错代码
        alarm._send_alarm_remote("WARNING", "标题", "内容", "ts")
        assert sent[0]["msg_type"] == "post"
        assert "content" in sent[0]
        assert "msgtype" not in sent[0]  # 不能误用企微/钉钉的字段名
    finally:  # 无论是否异常都执行，用于收尾
        alarm._post_json = orig  # 恢复原函数


def test_teams_payload_is_messagecard():
    """Teams 通道应为 MessageCard 结构。"""
    _reset()
    sent = []  # 记录远程发送
    ns.cfg["alarm_file"] = ""
    ns.cfg["alarm_webhook"] = "https://x.webhook.office.com/webhookb2/y"
    ns.cfg["alarm_channel"] = "auto"
    orig = alarm._post_json  # 保存原函数
    alarm._post_json = lambda url, payload, timeout=5: sent.append(payload) or True  # 打桩
    try:  # 开启异常捕获块，保护易错代码
        alarm._send_alarm_remote("ERROR", "标题", "内容", "ts")
        assert sent[0]["@type"] == "MessageCard"
        assert sent[0]["themeColor"] == "D13438"
    finally:  # 无论是否异常都执行，用于收尾
        alarm._post_json = orig  # 恢复原函数
