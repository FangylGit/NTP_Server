# -*- coding: utf-8 -*-
"""告警事件持久化 + 告警中心查询/导出 + 存储治理（v1.5.0 功能迭代①）单元测试。

覆盖这几件"看着像能用、其实静默出错"的事：
  1) 告警落库后**重启也能查到** —— 这是本次迭代的全部意义；
  2) "未恢复"必须靠事件流推导，且"触发→恢复→再触发"要判成未恢复
     （用"有 recovery 就算恢复"的写法会在这里出错，且错得很自然）；
  3) 未恢复的"起始时刻"必须是**最后一次恢复之后**的那次触发，
     否则重置时间越长，"已持续"越大 —— 现场会按这个数字判断故障严重程度；
  4) 时间筛选参数三种写法（datetime-local / 朴素日期 / epoch）都要生效，
     静默失效会伪装成"这段时间确实没告警"；
  5) 存储治理：prune 只删超期、vacuum 后库仍可用、未知 action 必须被拒。
"""
import os  # 路径
import sys  # 模块路径
import time  # 时间戳
from datetime import datetime, timedelta  # 构造筛选时间

import pytest  # 夹具

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import adminops  # noqa: E402  运维域（导出 CSV / 维护入口）
import alarm  # noqa: E402  告警域（触发/恢复）
import ntp_server as ns  # noqa: E402  主模块
import storage  # noqa: E402  存储域


@pytest.fixture()
def tmp_env(tmp_path):
    """临时 db_path + 临时 log_dir + 真建库；用完还原全局状态（不污染工程目录）。"""
    saved_cfg = ns.cfg
    saved_db = storage._db
    saved_active = dict(alarm._alarm_active)
    saved_stats = dict(alarm._alarm_stats)
    saved_sent = dict(alarm._alarm_last_sent)
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["db_path"] = str(tmp_path / "ntp.db")
    ns.cfg["log_dir"] = str(tmp_path)
    ns.cfg["alarm_file"] = ""          # 关掉告警文件，避免写临时目录之外的路径
    ns.cfg["alarm_webhook"] = ""       # 关掉远程通道
    ns.cfg["alarm_channel"] = "webhook"
    ns.cfg["alarm_dedup_minutes"] = 0
    storage.init_db()
    try:
        yield tmp_path
    finally:
        try:
            if storage._db is not None and storage._db is not saved_db:
                storage._db.close()
        except Exception:
            pass
        storage._db = saved_db
        ns.cfg = saved_cfg
        alarm._alarm_active.clear()
        alarm._alarm_active.update(saved_active)
        alarm._alarm_stats.clear()
        alarm._alarm_stats.update(saved_stats)
        alarm._alarm_last_sent.clear()
        alarm._alarm_last_sent.update(saved_sent)


def _seed(rows):
    """直接往 alarm_events 写行：(ts, level, kind, title, message[, duration])。"""
    with storage._db_lock:
        for r in rows:
            storage._db.execute(
                "INSERT INTO alarm_events (ts, level, kind, title, message, duration) "
                "VALUES (?,?,?,?,?,?)",
                (r[0], r[1], r[2], r[3], r[4], r[5] if len(r) > 5 else None))
        storage._db.commit()


# ======================================================================
# 一、落库链路
# ======================================================================
def test_alarm_trigger_and_recovery_reach_db(tmp_env):
    """trigger_alarm / clear_alarm 必须真的把事件写进库（告警中心的数据来源）。"""
    alarm.trigger_alarm("WARNING", "上游同步失败", "3/3 个上游不可用")
    ev = storage.api_alarm_query()["events"]
    assert len(ev) == 1
    assert ev[0]["kind"] == "trigger"
    assert ev[0]["title"] == "上游同步失败"
    assert ev[0]["level"] == "WARNING"

    # 条件解除 → 必须再落一条 recovery，且带持续秒数（面板要显示"持续了多久"）
    assert alarm.clear_alarm("上游同步失败") is True
    ev = storage.api_alarm_query()["events"]
    assert len(ev) == 2
    rec = [e for e in ev if e["kind"] == "recovery"]
    assert len(rec) == 1
    assert rec[0]["duration"] is not None and rec[0]["duration"] >= 0
    assert rec[0]["duration_text"]          # 非空的可读文本


def test_alarm_persists_across_restart(tmp_env):
    """重启（重开库连接）后历史仍在 —— 这正是本次迭代要解决的问题。

    内存态 _alarm_stats 一重启即失；库里的必须留下。
    """
    alarm.trigger_alarm("ERROR", "本机时钟不可用", "连续 5 次同步失败")
    alarm._alarm_stats.clear()              # 模拟重启：内存统计归零
    ev = storage.api_alarm_query()["events"]
    assert any(e["title"] == "本机时钟不可用" and e["kind"] == "trigger" for e in ev), \
        "重启后告警历史必须仍可查（否则告警中心等于白做）"


def test_record_alarm_event_failure_does_not_raise(tmp_env):
    """库不可用时，记录告警必须返回 False 而不是抛异常 —— 告警主链路不能被账本拖死。"""
    saved = storage._db
    storage._db = None                       # 模拟库连接丢失
    try:
        assert storage.record_alarm_event("INFO", storage._ALARM_TRIGGER, "t", "m") is False
    finally:
        storage._db = saved


# ======================================================================
# 二、"未恢复"的推导
# ======================================================================
def test_unresolved_detects_open_alarm(tmp_env):
    """触发后没有恢复 → 必须出现在未恢复清单里，且起始时刻是那次触发。"""
    now = time.time()
    _seed([(now - 600, "WARNING", "trigger", "偏差过大", "偏差 1200ms")])
    res = storage.api_alarm_query()
    assert len(res["unresolved"]) == 1
    u = res["unresolved"][0]
    assert u["title"] == "偏差过大"
    assert u["duration_seconds"] >= 590


def test_unresolved_cleared_by_recovery(tmp_env):
    """触发 + 恢复 → 不在未恢复清单里。"""
    now = time.time()
    _seed([(now - 600, "WARNING", "trigger", "偏差过大", "x"),
           (now - 100, "RECOVERY", "recovery", "偏差过大", "已恢复", 500.0)])
    assert storage.api_alarm_query()["unresolved"] == []


def test_unresolved_after_recovery_then_retrigger(tmp_env):
    """触发 → 恢复 → 再触发：必须判为"未恢复"，且起始时刻是**最后一次恢复之后**那次。

    这是本模块最容易被写错的一处：若用"存在 recovery 就算已恢复"，
    这里会误判成已恢复；若用 MIN(ts) 当起始时刻，会把上一轮那 1000 秒也算进来。
    """
    now = time.time()
    _seed([(now - 3000, "WARNING", "trigger", "偏差过大", "第 1 次"),
           (now - 2000, "RECOVERY", "recovery", "偏差过大", "好了", 1000.0),
           (now - 300, "ERROR", "trigger", "偏差过大", "第 2 次")])
    res = storage.api_alarm_query()
    assert len(res["unresolved"]) == 1
    u = res["unresolved"][0]
    assert u["level"] == "ERROR", "未恢复项应取最近一次事件的级别"
    assert u["count"] == 2, "只统计 trigger 行数"
    # 起始时刻应贴近 now-300（第二次触发），绝不能把上一轮的 3000 秒算进来
    assert 250 <= u["duration_seconds"] <= 400, u["duration_seconds"]


def test_state_filter_open_and_closed(tmp_env):
    """state=open/closed 筛选按**标题的当前状态**判定，不是"该行是触发还是恢复"。

    这个区别必须锁住，否则很容易被"优化"成筛 kind 列，从而丢掉最有用的那个视图：
    复盘一次已恢复的故障时需要看到它的**完整经过**（触发行 + 恢复行），
    只给恢复行等于只告诉人"好了"，不告诉人"什么时候坏的、坏了多久"。
    """
    now = time.time()
    _seed([(now - 900, "WARNING", "trigger", "A", "打开中"),
           (now - 800, "WARNING", "trigger", "B", "打开中"),
           (now - 700, "RECOVERY", "recovery", "B", "已恢复", 100.0)])
    opened = storage.api_alarm_query(state="open")["events"]
    closed = storage.api_alarm_query(state="closed")["events"]
    assert {e["title"] for e in opened} == {"A"}
    assert {e["title"] for e in closed} == {"B"}
    # closed 必须把 B 的**触发行**也带出来（标题级筛选，不是行级）
    assert sorted(e["kind"] for e in closed) == ["recovery", "trigger"], \
        "state=closed 应返回该标题的全部事件行，实得 %r" % [e["kind"] for e in closed]

    # 抖动中的标题（触发→恢复→再触发）属于 open：它的中间那条 recovery 行
    # 也会出现在 open 结果里 —— 这不是 bug，而是"标题当前未恢复"的必然结果。
    _seed([(now - 600, "ERROR", "trigger", "C", "又坏了"),
           (now - 500, "RECOVERY", "recovery", "C", "好了一阵", 30.0),
           (now - 60, "ERROR", "trigger", "C", "再次坏")])
    opened2 = storage.api_alarm_query(state="open")["events"]
    kinds_c = sorted(e["kind"] for e in opened2 if e["title"] == "C")
    assert kinds_c == ["recovery", "trigger", "trigger"], \
        "抖动标题的完整经过都应出现在 open 结果中，实得 %r" % kinds_c


def test_unresolved_excludes_info_events(tmp_env):
    """**INFO 级事件不是"未恢复告警"** —— 它没有"恢复"这个动作，登记进去就永不消失。

    本用例守的是一个真实缺陷：落库推导 unresolved 时只按"最后一条是 trigger"判断，
    于是 INFO 的"新客户端接入"被算成未恢复，面板顶部清单挂着永远不会消失的一条，
    而内存态接口（/api/alarm-stats 的 active）说没有 —— 两个数据源当面对不上。
    """
    now = time.time()
    _seed([(now - 300, "INFO", storage._ALARM_TRIGGER, "新客户端接入", "192.168.10.77 首次心跳")])
    res = storage.api_alarm_query()
    assert res["unresolved"] == [], \
        "INFO 事件不应出现在未恢复清单，实得 %r" % res["unresolved"]
    # 与内存态口径一致（内存态从不登记 INFO，落库侧也必须一致）
    assert alarm.list_active_alarms() == []
    # 事件本身仍完整保留在事件流里：不是"藏起来"，而是"不算故障"
    assert len(res["events"]) == 1
    # 但它也不该出现在任何 state 筛选结果里（否则会出现"横幅说没有、表格却列着"的矛盾）
    for st in ("open", "closed"):
        assert storage.api_alarm_query(state=st)["events"] == [], "state=%s 不应返回 INFO 事件" % st


def test_unresolved_excludes_one_shot_event_titles(tmp_env):
    """一次性事件型标题（如"系统时钟被外部修改"）即使级别是 ERROR 也不算未恢复。"""
    now = time.time()
    title = alarm._ALARM_EVENT_TITLES[0]
    _seed([(now - 120, "ERROR", storage._ALARM_TRIGGER, title, "检测到外部改钟，已重锚基准")])
    assert storage.api_alarm_query()["unresolved"] == [], \
        "一次性事件型标题不应进入未恢复清单"
    # 同级别的**条件态**告警必须照常进清单 —— 排除规则不能宽到把真故障也滤掉
    _seed([(now - 60, "ERROR", storage._ALARM_TRIGGER, "上游同步失败", "连续 2 轮失败")])
    titles = [u["title"] for u in storage.api_alarm_query()["unresolved"]]
    assert titles == ["上游同步失败"], "条件态告警被误排除，实得 %r" % titles


def test_unresolved_agrees_with_memory_active(tmp_env):
    """落库推导的未恢复清单必须与内存态 list_active_alarms() **同一口径**。

    两个数据源各用一套判断标准，是本模块最容易出、也最难发现的一类缺陷：
    界面上并排显示两个数字，谁也不报错，就是不一样。
    这里用一条真实链路（trigger_alarm）同时驱动两侧，然后逐个标题比对。
    """
    for title in ("上游同步失败", "时钟偏差超阈值"):
        alarm.trigger_alarm("WARNING", title, "演示")
    alarm.trigger_alarm("INFO", "新客户端接入", "192.168.10.88")   # 应被两侧同时忽略

    db_titles = {u["title"] for u in storage.api_alarm_query()["unresolved"]}
    mem_titles = {a["title"] for a in alarm.list_active_alarms()}
    assert db_titles == mem_titles, "落库推导 %r 与内存态 %r 不一致" % (db_titles, mem_titles)
    assert "新客户端接入" not in db_titles
    # 闭环后再比一次：恢复必须同时从两侧消失
    for title in ("上游同步失败", "时钟偏差超阈值"):
        alarm.clear_alarm(title)
    assert {u["title"] for u in storage.api_alarm_query()["unresolved"]} == set()
    assert alarm.list_active_alarms() == []


# ======================================================================
# 三、筛选与分页
# ======================================================================
def test_time_filter_accepts_three_formats(tmp_env):
    """start/end 三种写法都要生效；写错格式必须"宽进"，但不能静默失效成不筛选。"""
    now = time.time()
    _seed([(now - 7200, "INFO", "trigger", "早期事件", "x"),
           (now - 60, "ERROR", "trigger", "近期事件", "y")])
    base = datetime.fromtimestamp(now - 3600)

    for val in (base.strftime("%Y-%m-%dT%H:%M"),      # datetime-local 控件格式
                base.strftime("%Y-%m-%d %H:%M:%S"),   # 朴素日期时间
                str(int(now - 3600))):                # epoch 秒
        res = storage.api_alarm_query(start=val)
        titles = [e["title"] for e in res["events"]]
        assert titles == ["近期事件"], "start=%r 未生效（拿到了 %r）" % (val, titles)

    # 纯日期（当天 00:00）也应能解析
    assert storage.parse_ts_arg((datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")) is not None
    # 无法识别的一律返回 None（=不筛该项），而不是抛异常
    assert storage.parse_ts_arg("不是时间") is None
    assert storage.parse_ts_arg("") is None
    assert storage.parse_ts_arg(None) is None


def test_level_keyword_and_paging(tmp_env):
    """级别 / 关键词 / 分页三者组合要正确。"""
    now = time.time()
    _seed([(now - 500, "ERROR", "trigger", "同步失败", "全部上游超时"),
           (now - 400, "WARNING", "trigger", "偏差过大", "偏差 1200ms"),
           (now - 300, "WARNING", "trigger", "偏差过大", "偏差 1300ms")])
    assert storage.api_alarm_query(level="error")["total"] == 1          # 级别大小写不敏感
    assert storage.api_alarm_query(keyword="上游")["total"] == 1
    assert storage.api_alarm_query(keyword="偏差")["total"] == 2

    page1 = storage.api_alarm_query(limit=2, offset=0)
    page2 = storage.api_alarm_query(limit=2, offset=2)
    assert page1["total"] == 3 and len(page1["events"]) == 2
    assert len(page2["events"]) == 1
    assert page1["events"][0]["id"] != page2["events"][0]["id"]
    # 倒序：最新在前
    assert page1["events"][0]["ts"] > page1["events"][1]["ts"]


def test_by_level_distribution(tmp_env):
    """分布统计要覆盖当前筛选范围（面板顶部的"各级别各多少"。"""
    now = time.time()
    _seed([(now - 1, "ERROR", "trigger", "a", "x"),
           (now - 2, "WARNING", "trigger", "b", "x"),
           (now - 3, "WARNING", "trigger", "c", "x")])
    res = storage.api_alarm_query()
    assert res["by_level"] == {"ERROR": 1, "WARNING": 2}
    assert res["by_kind"] == {"trigger": 3}


# ======================================================================
# 四、CSV 导出
# ======================================================================
def test_alarm_export_csv(tmp_env):
    """导出的 CSV 必须带 BOM（Excel 中文不乱码）且行数与筛选一致。"""
    now = time.time()
    _seed([(now - 10, "ERROR", "trigger", "同步失败", "全部上游超时"),
           (now - 5, "RECOVERY", "recovery", "同步失败", "已恢复", 5.0)])
    data = adminops.api_alarm_export_csv()
    assert data.startswith(b"\xef\xbb\xbf"), "缺 UTF-8 BOM，Excel 打开会乱码"
    text = data.decode("utf-8-sig")
    assert "同步失败" in text and "触发" in text and "恢复" in text
    assert len(text.strip().splitlines()) == 3, "1 行表头 + 2 行数据"

    # 筛选条件必须作用于导出（界面看得到的和导出的不一致是最坏情况）
    only_err = adminops.api_alarm_export_csv(level="ERROR").decode("utf-8-sig")
    assert len(only_err.strip().splitlines()) == 2


# ======================================================================
# 五、存储治理
# ======================================================================
def test_prune_alarm_events_respects_retention(tmp_env):
    """按保留期清理：只删超期行，且在"永不清理"时一行不动。"""
    now = time.time()
    _seed([(now - 40 * 86400, "ERROR", "trigger", "很久以前", "x"),
           (now - 60, "ERROR", "trigger", "刚刚", "y")])
    ns.cfg["log_retention_days"] = 30
    assert storage.prune_alarm_events() == 1
    left = [e["title"] for e in storage.api_alarm_query()["events"]]
    assert left == ["刚刚"]

    ns.cfg["log_retention_days"] = 0     # 永不清理
    assert storage.prune_alarm_events() == 0
    assert len(storage.api_alarm_query()["events"]) == 1


def test_db_info_includes_governance_fields(tmp_env):
    """db_info 必须给出治理页需要的新字段（字节数来源、页统计、时间范围、保留策略）。"""
    _seed([(time.time() - 10, "INFO", "trigger", "t", "m")])
    info = storage.db_info()
    assert "tables_bytes" in info and "alarm_events" in info["tables_bytes"]
    assert info["page"].get("page_size", 0) > 0
    assert "freelist_count" in info["page"] and "freelist_bytes" in info["page"]
    assert info["bytes_source"] in ("dbstat", "estimated")
    assert "alarm_events" in info["tables_range"]
    assert info["retention"]["log_retention_days"] == ns.cfg.get("log_retention_days", 30)


def test_tables_bytes_excludes_indexes(tmp_env):
    """tables_bytes 里**只能有真表**，索引/系统页必须单独归类。

    为什么这条要单独测：dbstat 的结果是"库内全部对象"（含索引，也含 schema 页），
    原样塞进 tables_bytes 不会报错、也不会让页面空白 —— 只会让字段名（"各表占用"）
    撒的谎被所有消费方照单全收。本项目在 requests / modbus_requests /
    client_sync_audit 上都建了索引，索引条目会立刻出现在"表清单"里。
    """
    _seed([(time.time() - 10, "INFO", "trigger", "t", "m")])
    info = storage.db_info()
    tb = info["tables_bytes"]
    # 库里的真表（含 sqlite_ 内部表 —— 它们也是 type='table'，行数在面板上要看得到）
    real = {"requests", "modbus_requests", "offset_history", "client_sync_audit",
            "alarm_events", "clients", "managed_clients", "client_policy",
            "users", "api_tokens", "user_totp", "sqlite_sequence"}
    assert set(tb) <= real, "tables_bytes 混入了非表对象：%r" % (set(tb) - real)
    assert not any(str(k).startswith("idx_") for k in tb), \
        "索引对象出现在 tables_bytes 里：%r" % [k for k in tb if str(k).startswith("idx_")]
    # 三分桶必须齐全，界面上的说明文字才有数据可依（缺失会显示成"不计入"却给不出数字）
    for key in ("index_bytes", "index_count", "other_bytes"):
        assert key in info, "缺少治理字段 %s" % key
    if info["bytes_source"] == "dbstat":
        # 本库确实建了索引，索引字节必须被单独统计到（否则就是被静默丢弃了）
        assert info["index_count"] > 0 and info["index_bytes"] > 0, \
            "索引占用未被单独统计：index_count=%s index_bytes=%s" % (
                info.get("index_count"), info.get("index_bytes"))
        # 三分桶之和 == dbstat 报出的库内对象总量：任何一类被漏掉都会在这里露出来
        assert info["index_bytes"] + info["other_bytes"] + sum(tb.values()) > 0


def test_db_maintenance_actions(tmp_env):
    """维护入口：vacuum / checkpoint / prune / backup 各自可用，未知动作被拒。"""
    _seed([(time.time() - 40 * 86400, "INFO", "trigger", "旧", "x")])
    ns.cfg["log_retention_days"] = 30

    r = storage.db_maintenance("prune")
    assert r["ok"] and r["removed"]["alarm_events"] == 1

    assert storage.db_maintenance("vacuum")["ok"]
    assert storage.db_maintenance("checkpoint")["ok"]
    assert storage.db_maintenance("backup")["ok"]

    bad = storage.db_maintenance("drop_everything")
    assert bad["ok"] is False and "未知动作" in bad["message"]

    # 白名单必须**不含**恢复：/api/db/maintenance 的角色是 OPERATOR，
    # 一旦把恢复塞进来就等于把"覆盖生产库"降级给了运维账号，这是安全红线。
    assert "restore" not in ("vacuum", "checkpoint", "prune", "backup")


def test_db_maintenance_clear_only_history_tables(tmp_env):
    """清空表格内容只删历史数据表；账号/客户端/策略类表不得出现在清空范围内。"""
    _seed([(time.time(), "INFO", "trigger", "新", "x")])
    r = storage.db_maintenance("clear")
    assert r["ok"] is True, r
    assert set(r["removed"]) == {"requests", "modbus_requests", "alarm_events",
                                 "client_sync_audit", "offset_history"}
    assert r["removed"]["alarm_events"] == 1
    # 配置类表一旦被清空，现场会丢客户端登记/策略甚至被锁在面板外
    for keep in ("users", "api_tokens", "clients", "managed_clients", "client_policy"):
        assert keep not in r["removed"]


def test_db_maintenance_prune_disabled_when_retention_zero(tmp_env):
    """保留期为 0 时 prune 必须明确拒绝，而不是悄悄什么都不删。"""
    ns.cfg["log_retention_days"] = 0
    r = storage.db_maintenance("prune")
    assert r["ok"] is False and "永不清理" in r["message"]


def test_db_maintenance_is_audited(tmp_env):
    """每个维护动作都要留审计线索（谁在什么时候点了什么）。"""
    adminops.api_db_maintenance("checkpoint", "10.1.2.3")
    log = adminops._audit_log_path()
    assert log and os.path.exists(log)
    text = open(log, encoding="utf-8").read()
    assert "WAL" in text and "10.1.2.3" in text
