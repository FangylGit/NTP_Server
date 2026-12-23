# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】出问题的时候怎么通知到人
# ======================================================================
# 什么时候用到：上游连不上、时间偏差太大、授权快到期、时钟被人改过等
# 情况，其它模块会调这里的函数说一句"出事了"，由本文件决定怎么提醒。
# 大致流程：收到一条告警 → 看同类告警是不是刚刚发过（避免十分钟内
# 刷屏）→ 记进本地告警文件/数据库、在面板上显示 → 再按设置往外面发：
# 企业微信、钉钉、邮件或自定义网址，没配就只留本地记录。
# 主要零件：名字带 trigger / emit 的函数是"报告出事"的入口；
# 带 wecom / dingtalk / smtp / webhook 的对应各种发送方式；
# 面板看告警列表、清除告警、静默设置也都在这个文件里。
# 关键判断：同类告警在设定的时间窗口内重复出现会被合并；问题恢复后
# 会记一条"已恢复"，方便确认真的过去了。
# ======================================================================
"""告警域（P3 拆分）：告警触发、聚合统计、静默、远程通道（Webhook/企微/钉钉/SMTP）。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

与主模块的约定（拆分后必须遵守，否则会出现"改了不生效"或"两个副本"）
------------------------------------------------------------------
1) 本模块自己的状态（`_alarm_*`）在本文件内是普通模块级全局，正常读写即可，
   **不需要** `ns.` 前缀 —— 它只属于本域。
2) 仍留在主模块的东西（`cfg` / `BASE_DIR` / `VERSION` / `audit_log` /
   `get_machine_code`）一律写 `ns.xxx`，且**必须按属性访问、不能提前 import 具体值**：
   测试与运行期都会整体替换 `cfg`（例如 `ns.cfg = dict(ns.DEFAULTS)`），
   `from ntp_server import cfg` 拿到的是当时的对象快照，之后主模块换了字典就失联。
   `ns.cfg` 是调用时按属性取，任何时刻都是当前值，语义与模块全局完全一致。
   写状态同理：`ns._x = v` 与 `global _x; _x = v` 完全等价。
3) 本模块顶部 `import ntp_server as ns` 属于**循环引用**，靠 ntp_server.py 顶部的
   模块别名保证成立（`sys.modules["ntp_server"] = sys.modules["__main__"]`）——
   没有那两行，以脚本/exe 方式启动时这里会**重新导入一份 ntp_server**，
   于是出现两份互不相干的状态（`_activated` 之类改了这边那边不知道），
   而症状是"某些功能偶发不生效"，极难排查。别名守卫有专门的测试守着。
4) 本模块**不得在导入期**访问 `ns.` 的任何属性（那时主模块还没执行完）。

拆分理由：告警链路（静默判定 → 本地记录 → 去抖 → 远程通道）与授时核心无耦合，
状态也只在域内流转，是耦合度最低的一个域。
"""
import util_time  # 共享时间格式化工具（fmt_dt/fmt_stamp/parse_ts_arg），替代散落 strftime
import json  # 告警负载序列化
import logging  # 应用日志（ERROR/WARNING 级别可被 Windows 事件日志捕获）
import os  # 路径与目录操作
import threading  # 聚合统计的互斥锁
import time  # 时间戳
import urllib.request  # Webhook / 企微 / 钉钉 的 HTTP POST
from datetime import datetime  # 时间显示与静默截止时间的可读格式

import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定第 2、3 条）

# ---- 告警静默（临时关闭告警）+ 告警聚合 ----
import licensing  # 该域的状态/函数已搬到域模块
# alarm_silent_until: float  静默截止时间戳（time.time()），None 或 0 表示不静默
# 场景：夜间运维临时屏蔽告警，不让告警通道刷屏（应用日志/告警文件仍照常写）
_alarm_silent_until = 0.0
_alarm_silent_reason = ""  # 静默原因（面板展示用）
# 告警聚合统计：title -> {"count": n, "first_ts": float, "last_ts": float}
# 用于面板 /api/alarm-stats 展示"某类告警今天触发了几次"
_alarm_stats = {}
_alarm_stats_lock = threading.Lock()

# ---- 进行中告警（故障闭环）----
# title -> {"first_ts", "last_ts", "level", "message", "count"}
#
# 语义：只登记**条件态**告警（WARNING/ERROR，如"同步失败""偏差过大""holdover 失联"）。
# INFO 是"事件"而非"条件"（同步源切换、上游恢复），登记进去就永远无人清除，
# 会让面板的"进行中"列表越长越假 —— 故按级别过滤。
# 条件解除时由 clear_alarm() 发一条"已恢复"并从这里移除，运维因此能等到闭环通知，
# 而不是只收到故障、永远不知道好了没有。
_alarm_active = {}
_alarm_active_lock = threading.Lock()

_ALARM_TRACK_LEVELS = ("WARNING", "ERROR")  # 会被登记为"进行中"的级别

# 一次性"事件"型告警：检测即处置，不存在"持续进行中"的语义，故不进 _alarm_active。
# 例：防篡改检测到外部改钟后立刻重锚基准，随后由正常同步把时钟拉回来 ——
# 它是一条"发生过什么"的通知，不是一个等着被解除的条件。
# 让这类标题留在"进行中"列表里，只会让面板上的故障数永远虚高。
_ALARM_EVENT_TITLES = ("系统时钟被外部修改",)


def is_condition_alarm(level: str, title: str) -> bool:
    """这条告警是否属于"**条件态**"（存在"仍未恢复"语义，可被 clear_alarm 闭环）。

    ⚠ 这是"什么算未恢复"的**唯一判定源**，两处必须都调它：
      ① 本域 trigger_alarm() 的内存登记（_alarm_active）；
      ② storage.api_alarm_query() 从 alarm_events 表推导 unresolved。
    曾出现的缺陷：②只按"最后一条事件是 trigger"推导，没套这两个条件，
    于是 INFO 级的"新客户端接入"、一次性的"系统时钟被外部修改"都被算成
    "未恢复告警"，面板顶部的未恢复清单里挂着永不消失的条目 ——
    而内存态接口说没有，两个数据源当面对不上。

    条件态的判据（两个都是必要条件）：
      · 级别属于 _ALARM_TRACK_LEVELS —— INFO 是"事件"（同步源切换、上游恢复），
        登记进去就永远无人清除；
      · 标题不在 _ALARM_EVENT_TITLES —— 一次性事件没有"解除"这个动作。
    """
    lv = (level or "").upper()
    return lv in _ALARM_TRACK_LEVELS and (title or "") not in _ALARM_EVENT_TITLES


def set_alarm_silence(minutes: int, reason: str = "", client_ip: str = "-"):
    """临时静默所有告警通道（远程发送跳过，日志/文件仍正常写）。

    场景：凌晨做变更前，临时屏蔽 2 小时告警，不让企微/钉钉刷屏。
    minutes=0 表示立即取消静默。

    Args:
        minutes: 静默分钟数。0=取消静默。
        reason: 静默原因（面板展示，帮助事后复盘"为什么今天没收到告警"）。
        client_ip: 发起方 IP。**必须由调用方传入**：静默是能让全站告警"闭嘴"的操作，
                   审计记录里没有"谁做的"就失去了追责能力（历史上这里漏传，
                   审计行一直是 `[-] 告警静默: …`，按 IP 检索查不到、
                   也看不出是本地点的还是远端点的）。
    """
    global _alarm_silent_until, _alarm_silent_reason
    # 单次静默上限 24 小时：以前一次可以静默几十天，等于把全站告警永久关掉，
    # 连「已恢复」通知也一起被吞掉。夹取后再写审计，记录的是实际生效值。
    minutes = min(max(0, int(minutes or 0)), 1440)
    if minutes <= 0:
        _alarm_silent_until = 0.0
        _alarm_silent_reason = ""
        logging.info("告警静默已取消")
    else:
        _alarm_silent_until = time.time() + minutes * 60
        _alarm_silent_reason = reason or "手动静默"
        logging.warning("告警已静默 %d 分钟（原因：%s）", minutes, _alarm_silent_reason)
    ns.audit_log("告警静默",
                 "静默 %d 分钟（原因：%s）" % (minutes or 0, _alarm_silent_reason or "取消"),
                 client_ip)


def get_alarm_silence_status() -> dict:
    """返回当前告警静默状态（供 /api/alarm-silence 面板查询）。"""
    remaining = max(0, _alarm_silent_until - time.time())
    return {
        "silenced": remaining > 0,
        "remaining_seconds": int(remaining),
        "reason": _alarm_silent_reason,
        "until_iso": datetime.fromtimestamp(_alarm_silent_until).isoformat() if _alarm_silent_until else None,
    }


def _format_duration(seconds: float) -> str:
    """把持续秒数格式化为可读文本（如 "3小时12分"），用于恢复通知。"""
    s = int(max(0, seconds))
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return f"{d}天{h}小时{m}分"
    if h:
        return f"{h}小时{m}分"
    if m:
        return f"{m}分{s}秒"
    return f"{s}秒"


def _append_alarm_file(line: str):
    """把一行告警文本追加到告警文件（路径可为相对 BASE_DIR）。

    触发与恢复正常走这里，保证"故障"和"已恢复"落在同一个文件里、能对着看。
    """
    alarm_path = ns.cfg.get("alarm_file", "")
    if not alarm_path:
        return
    try:
        if not os.path.isabs(alarm_path):
            alarm_path = os.path.join(ns.BASE_DIR, alarm_path)
        os.makedirs(os.path.dirname(alarm_path), exist_ok=True)
        with open(alarm_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception as e:
        logging.debug("写入告警文件失败: %s", e)


def list_active_alarms() -> list:
    """返回当前"进行中"的告警列表（供面板与 /metrics 展示故障是否还在）。"""
    now = time.time()
    with _alarm_active_lock:
        items = [
            {
                "title": title,
                "level": st.get("level", ""),
                "message": st.get("message", ""),
                "count": st.get("count", 0),
                "since_iso": util_time.fmt_dt(st["first_ts"]),
                "duration_seconds": int(max(0, now - st.get("first_ts", now))),
                "duration_text": _format_duration(now - st.get("first_ts", now)),
            }
            for title, st in _alarm_active.items()
        ]
    items.sort(key=lambda x: x["duration_seconds"], reverse=True)
    return items


def api_alarm_stats() -> dict:
    """返回告警聚合统计（面板查看"今天触发了几次某类告警"）。"""
    # 先清理超过 24h 的历史（防止内存泄漏）
    cutoff = time.time() - 86400
    with _alarm_stats_lock:
        stale = [k for k, v in _alarm_stats.items() if v.get("last_ts", 0) < cutoff]
        for k in stale:
            del _alarm_stats[k]
        return {
            "stats": dict(_alarm_stats),
            "silence": get_alarm_silence_status(),
            "active": list_active_alarms(),  # 故障闭环：还在进行中的告警
        }


# ----------------------------------------------------------------------
# 给新手：其它模块发现问题时就调这个函数，三个参数分别是严重程度、
# 一句话标题、具体说明。
# 大致流程：先看是不是"持续中"的同类告警并登记开始时间 → 写本地日志和
# 告警文件、存进数据库 → 再看是不是刚发过（去抖窗口内就不重复发）→
# 最后按设置发到企业微信、钉钉、邮件或自定义地址。
# 关键分支：就算设了静默，本地记录和数据库仍会留下痕迹，方便事后查证。
# ----------------------------------------------------------------------
def trigger_alarm(level: str, title: str, message: str):
    """触发一次告警：写告警文件、调用 Webhook、写入 ERROR 日志（EventLog 可捕获）。

    告警链优先级：静默判定 → 本地记录（应用日志 + 告警文件 + 聚合统计）→ 远程发送。
    静默期间**只跳过远程发送**，本地三条通道不受影响——运维事后仍能在面板/日志里看到。
    """
    # ---- 1. 更新告警聚合统计（面板展示用，24h 窗口）----
    now_t = time.time()
    with _alarm_stats_lock:
        existing = _alarm_stats.get(title, {"count": 0, "first_ts": now_t, "last_ts": now_t})
        existing["count"] = existing.get("count", 0) + 1
        existing["last_ts"] = now_t
        _alarm_stats[title] = existing

    # ---- 1b. 登记"进行中"状态（条件态告警专有：供 clear_alarm 算时长并发恢复通知）----
    # 判定统一走 is_condition_alarm() —— 与 storage 从事件流推导"未恢复"用的是同一把尺子，
    # 两处各写一遍条件，迟早只改一处，于是面板顶部清单与内存态接口当面对不上。
    if is_condition_alarm(level, title):
        with _alarm_active_lock:
            act = _alarm_active.get(title)
            if act is None:
                # 首次触发：记下起始时刻，恢复通知据此算出"持续多久"
                _alarm_active[title] = {"first_ts": now_t, "last_ts": now_t,
                                        "level": level, "message": message, "count": 1}
            else:
                # 已在进行中：只刷新最近内容与次数，**不重置 first_ts**（否则时长永远归零）
                act["last_ts"] = now_t
                act["level"] = level
                act["message"] = message
                act["count"] = act.get("count", 1) + 1

    # ---- 2. 写本地通道（不受静默影响）----
    ts = util_time.fmt_dt()
    full = f"[{ts}] [{level}] {title}: {message}"
    if level.upper() == "ERROR":
        logging.error("[ALARM] %s: %s", title, message)
    else:
        logging.warning("[ALARM] %s: %s", title, message)
    _append_alarm_file(full)

    # ---- 2b. 落库（v1.5.0）：内存统计 24h 滚动、文件不便查询，历史必须入库 ----
    # 局部导入并在异常里兜底：告警是主链路，不能因为账本写不下就发不出告警。
    # 位置刻意放在"远程发送之前" —— 静默期间也要留下历史记录，
    # 否则运维第二天问"昨晚到底报过警没有"时，静默恰好把证据也一起藏掉了。
    try:
        import storage
        storage.record_alarm_event(level, storage._ALARM_TRIGGER, title, message)
    except Exception as e:
        logging.debug("告警落库失败: %s", e)

    # ---- 3. 静默判定 ----
    if _alarm_silent_until > 0 and time.time() < _alarm_silent_until:
        logging.info("告警已静默，跳过远程发送（剩余 %.0f 秒，原因：%s）",
                     _alarm_silent_until - time.time(), _alarm_silent_reason)
        return

    # ---- 4. 远程告警通道（webhook / 企微 / 钉钉 / SMTP），带去抖 ----
    _send_alarm_remote(level, title, message, ts)

    # ---- 5. SNMP Trap（网管纳管）：与远程通道同为"对外通知"，同样受静默约束 ----
    # 局部导入：未部署 SNMP 的现场不必加载该域，也避免告警域在导入期就依赖它。
    try:
        import snmp  # SNMP 域：把告警推给网管（未启用时 send_trap 零开销返回）
        snmp.send_trap(level, title, message)
    except Exception as e:
        logging.debug("SNMP Trap 通知失败: %s", e)


def clear_alarm(title: str, message: str = "") -> bool:
    """宣告某类告警已恢复：条件解除时调用，发一条"已恢复"通知并清除进行中状态。

    返回是否真的存在"进行中"的该类告警 —— 不存在时返回 False 且不发通知。
    这一点很重要：调用方可以在每次同步成功时无脑调 `clear_alarm("上游同步失败")`，
    而不会在从未失败过的情况下，给运维发一堆莫名其妙的"已恢复"。

    与 trigger_alarm 对称：同样写应用日志 + 告警文件（闭环可对照），
    远程通道同样受静默约束（静默期间不打扰运维），但**不受去抖窗口影响** ——
    恢复通知是一次性事件，被去抖吃掉就永远收不到闭环了。

    Args:
        title: 与 trigger_alarm 完全一致的告警标题（作为配对键）。
        message: 恢复说明；留空时用通用文案。
    """
    with _alarm_active_lock:
        st = _alarm_active.pop(title, None)
    if st is None:
        return False  # 该告警当前并未处于"进行中"，无需发恢复通知

    duration = _format_duration(time.time() - st.get("first_ts", time.time()))
    ts = util_time.fmt_dt()
    detail = message or "条件已恢复正常"
    full = f"[{ts}] [RECOVERY] {title}: {detail}（持续 {duration}，期间触发 {st.get('count', 1)} 次）"
    logging.info("[ALARM-RECOVERY] %s: %s（持续 %s）", title, detail, duration)
    _append_alarm_file(full)

    # 落库（v1.5.0）：恢复行带上持续秒数，面板直接显示"这次故障持续了多久"，
    # 不必再去把两条记录相减 —— 相减需要按 title 配对且容易被跨天/重启干扰。
    try:
        import storage
        storage.record_alarm_event("RECOVERY", storage._ALARM_RECOVERY, title, detail,
                                   duration=time.time() - st.get("first_ts", time.time()))
    except Exception as e:
        logging.debug("恢复事件落库失败: %s", e)

    # 静默：与触发侧一致 —— 静默期间不打扰运维，但本地记录已写完
    if _alarm_silent_until > 0 and time.time() < _alarm_silent_until:
        logging.info("告警已静默，跳过恢复通知的远程发送（原因：%s）", _alarm_silent_reason)
        return True

    _send_alarm_remote("RECOVERY", f"已恢复：{title}",
                       f"{detail}（持续 {duration}）", ts, dedup=False)
    try:
        import snmp  # SNMP 域：恢复也推一条 Trap，网管侧的故障单才能自动闭环
        snmp.send_trap("RECOVERY", f"已恢复：{title}", f"{detail}（持续 {duration}）")
    except Exception as e:
        logging.debug("SNMP 恢复 Trap 发送失败: %s", e)
    return True


# ======================================================================
# 【给新手】关键部件"坏了要说、好了也要说"的统一入口
# ======================================================================
# 数据库写不进、NTP 端口没绑上、处理队列丢包这类问题，以前只写一行日志，
# 运维不翻日志根本不知道。下面三个函数把它们变成正式告警：
#   infra_failure   —— 报告"某个部件坏了"，同类故障 60 秒内不重复刷屏；
#   infra_recovered —— 报告"它好了"，配对清掉面板上挂着的"进行中"告警；
#   infra_status    —— 给 /metrics 查询"现在还有几个部件是坏的"。
# 标题、计数、节流只在这里写一遍，各模块调用时只需给一句说明。
# 所有异常都在内部兜住：报不了警绝不能反过来拖垮授时或记账主流程。
# ======================================================================
INFRA_TITLE_PREFIX = "基础设施故障："
_INFRA_REPEAT_SECONDS_DEFAULT = 60.0  # 同类持续故障最快每 60 秒提醒一次（仅作缺省回退，不调用）
_infra_failures = {}          # {故障类别: {"fired", "last_ts", "count"}}
_infra_lock = threading.Lock()


def infra_failure(kind: str, message: str, level: str = "ERROR") -> bool:
    """报告一类关键部件故障；返回本次是否真的发出了一条告警。"""
    kind = str(kind or "未分类")
    now = time.time()
    with _infra_lock:
        st = _infra_failures.setdefault(
            kind, {"fired": False, "last_ts": 0.0, "count": 0})
        st["count"] = int(st.get("count", 0)) + 1
        # 已经报过且还在节流窗口里：只累计次数，不重复打扰运维
        if st["fired"] and now - st["last_ts"] < _infra_repeat_seconds():
            return False
        st["fired"] = True
        st["last_ts"] = now
        count = st["count"]
    try:
        trigger_alarm(level, INFRA_TITLE_PREFIX + kind,
                      "%s（累计 %d 次）" % (message, count))
    except Exception as exc:
        logging.debug("基础设施告警发送失败（可忽略）：%s", exc)
        return False
    return True


def infra_recovered(kind: str, message: str = "条件已恢复正常") -> bool:
    """宣告某类故障已恢复；没报过故障时什么也不做（不发莫名的"已恢复"）。"""
    if not _infra_failures:  # 快速路径：没有故障记录时连锁都不用拿
        return False
    kind = str(kind or "未分类")
    with _infra_lock:
        st = _infra_failures.get(kind)
        if not st or not st["fired"]:
            return False
        st["fired"] = False
        st["last_ts"] = time.time()
    try:
        return clear_alarm(INFRA_TITLE_PREFIX + kind, message)
    except Exception as exc:
        logging.debug("基础设施告警清除失败（可忽略）：%s", exc)
        return False


def infra_status() -> dict:
    """给 /metrics 与面板用的当前故障清单（不抛异常）。"""
    try:
        with _infra_lock:
            snapshot = {k: {"failing": bool(v["fired"]),
                            "count": int(v["count"]),
                            "last_ts": float(v["last_ts"])}
                        for k, v in _infra_failures.items()}
        return {
            "failing": sorted(k for k, v in snapshot.items() if v["failing"]),
            "total": sum(v["count"] for v in snapshot.values()),
            "detail": snapshot,
        }
    except Exception:
        return {"failing": [], "total": 0, "detail": {}}


def _infra_repeat_seconds() -> float:
    """同类故障最短重复提醒间隔（秒），可在面板调整；填错时回退出厂默认。"""
    try:
        value = float(ns.cfg.get("alarm_infra_repeat_seconds", _INFRA_REPEAT_SECONDS_DEFAULT))
        return value if value > 0 else _INFRA_REPEAT_SECONDS_DEFAULT
    except (TypeError, ValueError):
        return _INFRA_REPEAT_SECONDS_DEFAULT


def test_channels() -> dict:
    """一键体检各条告警通道：只做连通性探测，不写正式告警事件。

    面板改完 Webhook / SMTP 后点一下就能确认通不通，不用等真出故障才发现
    配置填错了。未配置的通道返回 None（不是失败），已配置但发不出去才是 False。
    """
    result = {}
    url = str(ns.cfg.get("alarm_webhook", "") or "").strip()
    result["webhook"] = (_post_json(url, {"msgtype": "text",
                                          "text": {"content": "NTP 告警通道连通性测试"}})
                         if url else None)
    try:
        conf = smtp_conf("alarm_smtp")
        result["smtp"] = (smtp_send("[连通性测试] NTP 告警通道",
                                    "这是一条测试邮件，无需处理。", conf=conf)
                          if conf["host"] and conf["to"] else None)
    except Exception as exc:
        result["smtp"] = False
        result["smtp_error"] = str(exc)
    try:
        import syslog_fwd
        result["syslog"] = bool(syslog_fwd.send_test_message())
    except Exception as exc:
        result["syslog"] = False
        result["syslog_error"] = str(exc)
    result["ok"] = all(v is not False for k, v in result.items() if k in
                       ("webhook", "smtp", "syslog"))
    return result


# 告警去抖状态：title -> 上次远程发送时间戳
_alarm_last_sent = {}  # 同类告警上次发送时间（用于去抖窗口判定）


def detect_alarm_channel(url: str) -> str:
    """按 Webhook URL 自动识别告警通道类型（纯函数，便于单测）。

    - qyapi.weixin.qq.com → wecom（企业微信机器人，markdown 格式）
    - oapi.dingtalk.com   → dingtalk（钉钉机器人，text 格式）
    - open.feishu.cn / open.larksuite.com → feishu（飞书自定义机器人，post 富文本）
    - webhook.office.com / *.office365.com → teams（Teams 传入 Webhook，MessageCard）
    - 其他 http(s) → webhook（通用 JSON POST）
    """
    u = (url or "").lower()
    if "qyapi.weixin.qq.com" in u:
        return "wecom"
    if "oapi.dingtalk.com" in u:
        return "dingtalk"
    if "open.feishu.cn" in u or "open.larksuite.com" in u:
        return "feishu"
    if "webhook.office.com" in u or "office365.com" in u or "webhook.office365" in u:
        return "teams"
    return "webhook"


_WEBHOOK_RETRIES = 2          # 首次失败后再试 2 次（共 3 次）
_WEBHOOK_RETRY_DELAY = 0.5   # 两次之间等半秒，给网络/对端一点恢复时间


def _post_json(url: str, payload: dict, timeout: int = 5) -> bool:
    """向指定 URL POST JSON；短暂抖动会重试，全失败才返回 False 并留 WARNING。

    以前只发一次、失败仅写 debug，现场网络抖一下告警就永久丢了，事后还查不到。
    """
    try:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    except Exception as e:
        logging.warning("告警内容无法序列化：%s", e)
        return False
    for attempt in range(_WEBHOOK_RETRIES + 1):
        try:
            req = urllib.request.Request(
                url, data=data,
                headers={"Content-Type": "application/json"},
                method="POST")
            urllib.request.urlopen(req, timeout=timeout)  # 发送请求
            return True
        except Exception as e:
            if attempt < _WEBHOOK_RETRIES:
                time.sleep(_WEBHOOK_RETRY_DELAY)
            else:
                logging.warning("告警通道 POST 连续 %d 次失败 (%s): %s",
                                _WEBHOOK_RETRIES + 1, url[:60], e)
    return False


def smtp_conf(prefix: str, fallback_prefix: str = "") -> dict:
    """按前缀读出一组 SMTP 配置；host 为空且给了 fallback_prefix 时整组回落到后备前缀。

    为什么需要 fallback：运行报表推送默认"沿用告警那套 SMTP"（运维只配一次邮箱即可），
    只有显式填了 report_smtp_host 才走独立配置。整组回落而不是逐键回落，是为了避免
    "host 用了告警的、密码却用了报表的空值"这种半吊子组合导致登录失败且难以定位。
    """
    def _read(p):
        return {
            "host": ns.cfg.get(p + "_host", "").strip(),
            "port": int(ns.cfg.get(p + "_port", 465) or 465),
            "user": str(ns.cfg.get(p + "_user", "")).strip(),
            "password": str(ns.cfg.get(p + "_password", "")).strip(),
            "to": [a.strip() for a in str(ns.cfg.get(p + "_to", "")).split(",") if a.strip()],
            "tls": bool(ns.cfg.get(p + "_tls", True)),
        }
    conf = _read(prefix)
    if not conf["host"] and fallback_prefix:
        conf = _read(fallback_prefix)
    return conf


def smtp_send(subject: str, text_body: str, html_body: str = "", conf=None) -> bool:
    """通用 SMTP 发送（纯文本 + 可选 HTML 富文本）。配置不全或发送失败返回 False。

    单一数据源：告警邮件与运行报表邮件共用这一段连接/认证/TLS/发件逻辑。
    conf 为 None 时按告警配置（alarm_smtp_*）读取，保持既有告警行为不变。
    """
    if conf is None:
        conf = smtp_conf("alarm_smtp")
    host = conf.get("host") or ""
    to_addrs = conf.get("to") or []
    if not host or not to_addrs:
        logging.debug("SMTP 未配置完整（缺少 host 或收件人），跳过")
        return False
    user = conf.get("user") or ""
    password = conf.get("password") or ""
    try:
        import smtplib  # 局部导入 smtplib
        from email.header import Header  # 局部导入邮件头编码
        from email.mime.multipart import MIMEMultipart  # 局部导入多段邮件（HTML 用）
        from email.mime.text import MIMEText  # 局部导入邮件构造

        if html_body:  # 报表邮件：同时带纯文本与 HTML 两种体裁，客户端自行择优渲染
            mail = MIMEMultipart("alternative")
            mail.attach(MIMEText(text_body, "plain", "utf-8"))
            mail.attach(MIMEText(html_body, "html", "utf-8"))
        else:
            mail = MIMEText(text_body, "plain", "utf-8")
        mail["Subject"] = Header(subject, "utf-8")  # 主题
        mail["From"] = user  # 发件人
        mail["To"] = ", ".join(to_addrs)  # 收件人列表

        port = int(conf.get("port") or 465)
        if conf.get("tls", True):
            server = smtplib.SMTP_SSL(host, port, timeout=10)  # SSL 加密连接（465）
        else:
            server = smtplib.SMTP(host, port, timeout=10)  # 明文/STARTTLS 连接
            if port == 587:
                server.starttls()  # 587 端口升级 TLS
        try:
            if user and password:
                server.login(user, password)  # 登录认证
            server.sendmail(user or f"ntp-server@{host}", to_addrs, mail.as_string())  # 发送邮件
        finally:
            server.quit()  # 关闭连接
        return True
    except Exception as e:
        logging.warning("SMTP 发送失败: %s", e)
        return False


def _send_alarm_smtp(level: str, title: str, message: str, ts: str) -> bool:
    """通过 SMTP 发送告警邮件。配置不全时返回 False。"""
    body = (f"级别: {level}\n标题: {title}\n内容: {message}\n"
            f"时间: {ts}\n机器码: {licensing.get_machine_code()}\n"
            f"来源: NTP_Server v{ns.VERSION}")  # 邮件正文
    return smtp_send(f"[{level}] {title} - NTP_Server", body)


def _send_alarm_remote(level: str, title: str, message: str, ts: str, dedup: bool = True):
    """按配置的通道发送远程告警（webhook/企微/钉钉/飞书/Teams/SMTP），支持同类告警去抖。

    去抖规则：同一 title 的告警在 alarm_dedup_minutes 窗口内只远程发送一次，
    避免断网等持续性故障导致告警刷屏（告警文件/应用日志不受影响，每次都写）。

    dedup=False 用于**恢复通知**：它是一次性事件，被去抖吃掉就永远收不到闭环。
    """
    # ---- 去抖判定 ----
    if dedup:
        window = int(ns.cfg.get("alarm_dedup_minutes", 10))  # 去抖窗口（分钟）
        if window > 0:
            now = time.time()
            last = _alarm_last_sent.get(title, 0)  # 该 title 上次发送时间
            if now - last < window * 60:
                logging.debug("告警去抖：[%s] 距上次发送 %.0f 秒（窗口 %d 分钟），跳过远程发送",
                              title, now - last, window)
                return  # 窗口期内跳过远程发送
            _alarm_last_sent[title] = now  # 记录本次发送时间
            if len(_alarm_last_sent) > 8192:  # 去抖表只增不清会泄漏内存，超阈值整体重置
                _alarm_last_sent.clear()

    channel = ns.cfg.get("alarm_channel", "auto").strip().lower()  # 配置的通道类型
    text = f"[{level}] {title}\n{message}\n时间: {ts}\n机器码: {licensing.get_machine_code()}"  # 统一告警文本

    # ---- SMTP 通道（独立配置，不看 webhook URL）----
    if channel == "smtp":
        _send_alarm_smtp(level, title, message, ts)
        return

    # ---- HTTP 类通道（webhook / 企微 / 钉钉）----
    webhook = ns.cfg.get("alarm_webhook", "").strip()
    if not webhook:
        return  # 未配置 URL，跳过
    if channel == "auto":
        channel = detect_alarm_channel(webhook)  # 按 URL 自动识别通道

    if channel == "wecom":  # 企业微信机器人：markdown 格式
        _post_json(webhook, {
            "msgtype": "markdown",
            "markdown": {"content": f"**[{level}] {title}**\n> {message}\n> 时间: {ts}\n> 机器码: {licensing.get_machine_code()}"},
        })
    elif channel == "dingtalk":  # 钉钉机器人：text 格式
        _post_json(webhook, {
            "msgtype": "text",
            "text": {"content": text},
        })
    elif channel == "feishu":  # 飞书自定义机器人：post 富文本
        # 注意字段名是 msg_type（下划线），与企微/钉钉的 msgtype 不同，写错会静默 400
        _post_json(webhook, {
            "msg_type": "post",
            "content": {"post": {"zh_cn": {
                "title": f"[{level}] {title}",
                "content": [[{"tag": "text", "text": f"{message}\n时间: {ts}\n机器码: {licensing.get_machine_code()}"}]],
            }}},
        })
    elif channel == "teams":  # Teams 传入 Webhook：MessageCard
        _post_json(webhook, {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": _teams_theme_color(level),
            "summary": f"[{level}] {title}",
            "title": f"[{level}] {title}",
            "text": f"{message}\n\n时间: {ts}\n机器码: {licensing.get_machine_code()}",
        })
    else:  # 通用 webhook：完整 JSON 负载
        _post_json(webhook, {
            "level": level,
            "title": title,
            "message": message,
            "timestamp": ts,
            "machine": licensing.get_machine_code(),
        })


def _teams_theme_color(level: str) -> str:
    """按告警级别给出 Teams 卡片的主题色（恢复=绿、故障=红、其余=琥珀）。"""
    lv = (level or "").upper()
    if lv == "RECOVERY":
        return "107C10"
    if lv == "ERROR":
        return "D13438"
    return "FFA500"
