# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】面板上"看数据"和"导出报告"的那部分
# ======================================================================
# 这个文件基本只读不写：把数据库里的记录、当前运行状态整理成网页能显示
# 的内容，或者打成文件供下载。
# 什么时候用到：打开面板看统计数字、客户端列表、网络结构图；点"日报 /
# 周报""下载诊断包""手动测试某个上游钟能不能连上"。
# 大致流程：接口收到请求 → 从数据库或运行状态里取数 → 按需要的时间范围
# 筛选、汇总 → 变成网页要的格式，或打包成文件返回。
# 几个主要零件：名字带 stats / clients / topology 的函数对应面板各处的
# 数据接口；带 report / diagnose 的负责报表和诊断包；start_report_push
# 是可选的"定时把报表发到指定地方"的后台线程。
# 关键判断：时间范围填了才筛，没填就给全部；填的格式认不出来也按没填处理。
# ======================================================================
"""运行报表与诊断域（P3 拆分）：日报/周报、一键诊断包、手动对时测试、面板只读查询 API。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

■ 本域负责什么（面板的**读侧**）
  · 运行报表 —— 按天/周统计授时请求、客户端在线、告警、上游可用率，输出 HTML；
  · 一键诊断包 —— 把配置（脱敏）、日志、状态快照打成一个 zip 供现场回传；
  · 手动对时测试 —— 面板上指定上游测一次，返回偏差与连通性诊断，可选按结果校时；
  · 面板只读查询 —— /api/stats、/api/clients、/api/topology、/api/modbus-clients。

■ 与其它域的关系
  本域是**读侧**，所以读取面最宽：同步状态（_time_offset / _last_sync / _synced / _upstream）、
  Holdover、授权信息、上游状态，以及 storage / clients / modbus 三个域模块，都要读。
  全部按属性访问：`ns.xxx`（主模块的东西）或直接 `import`（域模块）。

■ 与主模块的约定（详见 alarm.py 文件头的完整说明）
  1) 本域状态（_MANUAL_HOST_RE）在本文件内是普通模块级全局；**域外一律以 `report.xxx` 访问**；
  2) 仍留在主模块的东西一律按属性写 `ns.xxx` —— 尤其注意 `_apply_manual_test_sync` 里的
     `global _time_offset, _last_sync, ...`：这些状态**留在主模块**，若把 global 原样搬来，
     本模块会凭空多出一份同名的模块级状态，主模块读到的永远不变（面板同步状态不刷新、零报错）；
  3) `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
     **不得在导入期访问 ns 的任何属性**。
"""
import util_time  # 共享时间格式化工具（fmt_dt/fmt_stamp/parse_ts_arg），替代散落 strftime
import hashlib  # 报表里机器码摘要
import ipaddress  # 手动测试目标地址的合法性校验
import json  # 报表/诊断数据的序列化
import logging
import os  # 诊断包与报表的文件路径处理
import re  # 手动测试目标地址解析
import csv_export  # CSV 字节流生成（单一数据源，与审计/告警导出共用，BOM 约定只有一份真源）
import socket  # 手动测试的 DNS/连通性探测
import sys  # 运行环境信息（诊断包）
import threading  # 报表定时推送的后台线程与状态锁
import time  # 报表时间窗口计算
import zipfile  # 诊断包打包
from datetime import datetime, timezone, timedelta  # 报表时间窗口与格式化

import adminops  # 诊断包要导出「当前真正在用的那份配置」（路径归配置域）
import alarm  # 报表推送复用告警域的通道配置与投递实现（单一数据源，避免 SMTP 密码填两遍）
import clients as clients_mod  # 受管客户端台账（拓扑第四层：客户端 → 下游设备）
import modbus  # 读取 Modbus 客户端台账（面板「Modbus 客户端」页）
import netdisc  # 网络发现域：IP → MAC（面板客户端表显示 MAC 地址；跨网段查不到属物理限制）
import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）
import ntp_udp  # 读 NTP 授时域的运行状态（面板状态与 /metrics）
import relay  # 读转发域的计数（面板状态与 /metrics）
import licensing  # 该域的状态/函数已搬到域模块
import holdover  # 该域的状态/函数已搬到域模块
import upstream  # 该域的状态/函数已搬到域模块
import storage  # 读取偏移历史 / 同步审计 / 请求日志（报表与拓扑页要用）
import tamper  # 手动校准系统时钟后重锚防篡改基准（双锚点状态归时钟防篡改域）
from ziputil import _writestr  # 写入 zip 条目的公共实现（与 adminops 共用，单一数据源）


def _percentile(sorted_vals: list, pct: float) -> float:
    """计算已排序列表的百分位数（线性插值，纯函数便于单测）。"""
    if not sorted_vals:
        return 0.0
    if pct < 0 or pct > 100:
        pct = max(0.0, min(100.0, pct))  # 越界百分比钳制到 [0,100]，防索引越界
    k = (len(sorted_vals) - 1) * pct / 100.0
    lo = min(int(k), len(sorted_vals) - 1)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)

# ======================================================================
# 运行报表的数据层（v1.5.0 起）
# ----------------------------------------------------------------------
# 报表正文（HTML）、结构化导出（CSV / JSON）、推送摘要三处**只允许有一个数据源**。
# 历史实现是各处自己写一遍 SQL，于是同一份周报在正文里 P95 = 3.1ms、
# 在推送摘要里却是另一组数（而且"可用率多少算达标"的阈值写死在代码里）——
# 读者拿两份材料一对不上，就会开始怀疑整份报表都不准。
# 现在全部由 _window_metrics() → report_metrics() 派生。
# ======================================================================

# 报表周期登记表：键 → (窗口秒数, 完整名称, 简称)
# 新增周期只需在这里加一行：面板下拉、导出文件名、HTML 页脚链接都从它派生。
_REPORT_PERIODS = {
    "daily": (86400, "日报（近 24 小时）", "日报"),
    "weekly": (604800, "周报（近 7 天）", "周报"),
    "monthly": (2592000, "月报（近 30 天）", "月报"),
}

# 环比对比的指标定义：(键, 中文名, 单位, 极性, 数字格式)
#   极性 "lower" = 越小越好；"higher" = 越大越好；"neutral" = 无好坏之分
# 为什么极性必须显式登记：环比只给出一个"+3"是没有意义的 —— 运维要的是
# "这一期到底是好了还是坏了"。但也不能一律"涨红跌绿"：授时请求数、活跃客户端
# 变多既不是好事也不是坏事，硬给颜色就是替读者编故事。故 neutral 只报差值、不判好坏。
_COMPARE_METRICS = (
    ("avg_abs_ms", "平均绝对偏差", "ms", "lower", "ms"),
    ("p95_abs_ms", "P95 绝对偏差", "ms", "lower", "ms"),
    ("max_abs_ms", "绝对偏差峰值", "ms", "lower", "ms"),
    ("availability_pct", "同步可用率", "%", "higher", "pct"),
    ("samples", "同步样本数", "条", "neutral", "int"),
    ("requests", "授时请求数", "次", "neutral", "int"),
    ("active_clients", "活跃客户端", "台", "neutral", "int"),
    ("alarm_total", "告警次数", "次", "lower", "int"),
)

# 环比结论的中文说法（HTML / CSV / 摘要共用，避免三处各写一套措辞）
_VERDICT_TEXT = {"better": "变好", "worse": "变差", "flat": "持平", "neutral": "—"}


def normalize_report_period(period, default: str = "daily") -> str:
    """把外部传入的周期名收敛到已登记值；非法值回退默认（面板传错不能让报表 500）。"""
    p = str(period or "").strip().lower()
    return p if p in _REPORT_PERIODS else default


def _fmt_ts(ts: float) -> str:
    """时间戳 → "YYYY-MM-DD HH:MM:SS"（报表内所有时刻共用一种写法）。"""
    return util_time.fmt_dt(ts)


def _fmt_metric(value: float, fmt: str, signed: bool = False) -> str:
    """按指标格式渲染数值（HTML 表格 / CSV / 摘要三处共用，避免同一个数字两种写法）。"""
    if fmt == "int":
        return ("%+d" if signed else "%d") % int(round(value or 0.0))
    return ("%+.1f" if signed else "%.1f") % (value or 0.0)


def _window_alarms(since: float, until: float) -> dict:
    """解析 alarm.log 中落在 [since, until) 的告警行，返回分组计数与明细。

    为什么仍读日志文件而不是查 alarm_events 表：告警事件落库表是 v1.5.0 才有的，
    升级前的历史现场只有 alarm.log。报表要覆盖"这台机器从装到现在"的全部历史，
    故数据源保持日志文件（新表服务于告警中心页的查询与导出）。
    """
    counts = {}
    recent = []
    path = str(ns.cfg.get("alarm_file", "") or "")
    if not path:
        return {"counts": [], "recent": []}
    if not os.path.isabs(path):
        path = os.path.join(ns.BASE_DIR, path)
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                # 格式：[YYYY-MM-DD HH:MM:SS] [LEVEL] 标题: 内容
                if len(line) < 22 or not line.startswith("["):
                    continue
                try:
                    ts = datetime.strptime(line[1:20], "%Y-%m-%d %H:%M:%S").timestamp()
                except ValueError:
                    continue
                if ts < since or ts >= until:
                    continue
                recent.append(line.strip())
                title = (line.split("]", 2)[-1].split(":", 1)[0].strip()
                         if line.count("]") >= 2 else "其他")
                counts[title] = counts.get(title, 0) + 1
    except OSError:
        pass  # 告警文件不存在/不可读时报表照常生成，只是告警区块为空
    return {"counts": [{"title": t, "count": n}
                       for t, n in sorted(counts.items(), key=lambda x: -x[1])],
            "recent": recent}


def _window_metrics(since: float, until: float) -> dict:
    """统计 [since, until) 窗口内的核心指标。

    参数是**区间**而不是"周期名"：环比需要拿上一期同长度窗口的同一批指标，
    只有把窗口抽象成两个时间点，同一段代码才能既算本期又算上期；
    否则就得复制一遍 SQL，两处口径迟早分叉。
    """
    span = max(1.0, float(until) - float(since))
    with storage._db_conn() as c:
        offsets = [r[0] for r in c.execute(
            "SELECT offset_ms FROM offset_history WHERE ts >= ? AND ts < ?",
            (since, until)).fetchall()]
        upstream_rows = c.execute(
            "SELECT upstream, COUNT(*) FROM offset_history WHERE ts >= ? AND ts < ? "
            "GROUP BY upstream ORDER BY 2 DESC", (since, until)).fetchall()
        client_rows = c.execute(
            "SELECT client_ip, COUNT(*) AS cnt FROM requests WHERE ts >= ? AND ts < ? "
            "GROUP BY client_ip ORDER BY cnt DESC LIMIT 10", (since, until)).fetchall()
        total_req = c.execute("SELECT COUNT(*) FROM requests WHERE ts >= ? AND ts < ?",
                              (since, until)).fetchone()[0]
        active_clients = c.execute(
            "SELECT COUNT(DISTINCT client_ip) FROM requests WHERE ts >= ? AND ts < ?",
            (since, until)).fetchone()[0]

    abs_offsets = sorted(abs(v) for v in offsets if v is not None)  # DB 列可能为 NULL，过滤避免 abs(None) 抛错
    threshold = storage.offset_anomaly_threshold_ms()
    # 可用率 = 实际记录周期数 / 理论周期数（按 sync_interval 推算，封顶 100%）
    # fallback 900 必须与 DEFAULTS 的 sync_interval 一致，否则配置读不到时会算出假可用率
    expected = max(1, int(span // max(30, int(ns.cfg.get("sync_interval", 900) or 900))))
    alarms = _window_alarms(since, until)
    return {
        "since": float(since), "until": float(until), "span_s": span,
        "samples": len(offsets),
        "avg_ms": (sum(offsets) / len(offsets)) if offsets else 0.0,
        "avg_abs_ms": (sum(abs_offsets) / len(abs_offsets)) if abs_offsets else 0.0,
        "p95_abs_ms": _percentile(abs_offsets, 95),
        "max_abs_ms": abs_offsets[-1] if abs_offsets else 0.0,
        # 超阈值样本数：与面板趋势图用同一把尺子（阈值来自 max_accept_offset）
        "anomalies": (sum(1 for v in abs_offsets if v >= threshold)
                      if threshold > 0 else 0),
        "threshold_ms": threshold,
        "expected": expected,
        "availability_pct": min(100.0, len(offsets) / expected * 100.0),
        "requests": int(total_req or 0),
        "active_clients": int(active_clients or 0),
        "upstreams": [{"name": u, "count": n,
                       "pct": (n / len(offsets) * 100.0) if offsets else 0.0}
                      for u, n in upstream_rows],
        "top_clients": [{"ip": ip, "count": n} for ip, n in client_rows],
        "alarm_total": len(alarms["recent"]),
        "alarm_counts": alarms["counts"],
        "alarm_recent": alarms["recent"],
    }


def _compare_rows(cur: dict, prev: dict) -> list:
    """构造「本期 vs 上期」对比行（HTML 表格 / CSV / JSON 共用同一实现）。"""
    rows = []
    for key, name, unit, polarity, fmt in _COMPARE_METRICS:
        c_val, p_val = cur.get(key), prev.get(key)
        if c_val is None or p_val is None:
            continue
        delta = float(c_val) - float(p_val)
        # 上期为 0 时变化率没有定义（既不是无穷大也不是 0）→ 留 None，显示"—"
        pct = None if not p_val else (delta / abs(float(p_val)) * 100.0)
        if abs(delta) < 1e-9:
            verdict = "flat"
        elif polarity == "neutral":
            verdict = "neutral"
        else:
            good = (delta < 0) if polarity == "lower" else (delta > 0)
            verdict = "better" if good else "worse"
        rows.append({
            "key": key, "name": name, "unit": unit, "polarity": polarity, "fmt": fmt,
            "current": round(float(c_val), 3), "previous": round(float(p_val), 3),
            "delta": round(delta, 3),
            "delta_pct": None if pct is None else round(pct, 2),
            "verdict": verdict,
        })
    return rows


def report_metrics(period: str = "daily") -> dict:
    """生成报表的结构化指标 —— **唯一数据源**，HTML 正文 / CSV / JSON / 推送摘要都由它派生。"""
    period = normalize_report_period(period)
    span, period_name, period_short = _REPORT_PERIODS[period]
    now = time.time()
    since = now - span
    cur = _window_metrics(since, now)
    prev = _window_metrics(since - span, since)  # 上一期同长度窗口（紧邻本期之前）
    days_left = licensing.license_days_left()
    if days_left == -1:
        lic_text = "永久授权"
    elif days_left is not None:
        lic_text = "授权剩余 %d 天（%s）" % (
            days_left, licensing._activation_info.get("expire_date", "?"))
    else:
        lic_text = licensing._activation_info.get("message", "未激活")
    clock_local = ns.cfg.get("clock_source") == "local"
    return {
        "period": period,
        "period_name": period_name,
        "period_short": period_short,
        "span_s": span,
        "generated_at": _fmt_ts(now),
        "version": ns.VERSION,
        "machine_code": licensing.get_machine_code(),
        "clock_source": "local" if clock_local else "upstream",
        "clock_source_text": "本地时钟" if clock_local else "上游校准",
        "synced": bool(getattr(ns, "_synced", False)),
        "sync_interval_s": int(ns.cfg.get("sync_interval", 900) or 900),
        "window": {"since": since, "until": now,
                   "since_str": _fmt_ts(since), "until_str": _fmt_ts(now)},
        "prev_window": {"since": since - span, "until": since,
                        "since_str": _fmt_ts(since - span), "until_str": _fmt_ts(since)},
        "current": cur,
        "previous": prev,
        "compare": _compare_rows(cur, prev),
        "license_text": lic_text,
        "license_days_left": days_left,
    }


def build_run_report(period: str = "daily") -> str:
    """生成自包含 HTML 运行报告（日报 / 周报 / 月报）。

    报告内容：概览 → 偏差统计 → **与上期对比（环比）** → 上游同步 → 客户端 →
    告警摘要 → 最近告警 → 授权信息；页脚给出周期切换与结构化导出（CSV / JSON）入口。

    全部数字来自 report_metrics()，正文不再自己查库 —— 理由见该节开头的说明。
    """
    m = report_metrics(period)
    cur = m["current"]

    def esc(s):
        return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    up_rows_html = "".join(
        "<tr><td>%s</td><td>%d</td><td>%.1f%%</td></tr>"
        % (esc(u["name"]), u["count"], u["pct"])
        for u in cur["upstreams"]) or '<tr><td colspan="3" class="muted">周期内无同步记录</td></tr>'
    cli_rows_html = "".join(
        "<tr><td>%d</td><td>%s</td><td>%d</td></tr>" % (i + 1, esc(c["ip"]), c["count"])
        for i, c in enumerate(cur["top_clients"])) or '<tr><td colspan="3" class="muted">周期内无客户端请求</td></tr>'
    alarm_rows_html = "".join(
        "<tr><td>%s</td><td>%d</td></tr>" % (esc(a["title"]), a["count"])
        for a in cur["alarm_counts"]) or '<tr><td colspan="2" class="muted">周期内无告警</td></tr>'
    recent_html = "".join(
        "<li>%s</li>" % esc(a) for a in cur["alarm_recent"][-15:]) or '<li class="muted">无</li>'
    cmp_rows_html = "".join(
        '<tr><td>%s</td><td>%s %s</td><td>%s %s</td><td>%s %s</td><td>%s</td>'
        '<td class="v-%s">%s</td></tr>' % (
            esc(r["name"]),
            _fmt_metric(r["current"], r["fmt"]), r["unit"],
            _fmt_metric(r["previous"], r["fmt"]), r["unit"],
            _fmt_metric(r["delta"], r["fmt"], True), r["unit"],
            "—" if r["delta_pct"] is None else "%+.1f%%" % r["delta_pct"],
            r["verdict"], _VERDICT_TEXT[r["verdict"]])
        for r in m["compare"]) or '<tr><td colspan="6" class="muted">上一期无数据，暂无可对比项</td></tr>'

    period_links = " | ".join(
        ("<b>%s</b>" % _REPORT_PERIODS[k][2]) if k == m["period"]
        else ('<a href="?period=%s">%s</a>' % (k, _REPORT_PERIODS[k][2]))
        for k in ("daily", "weekly", "monthly"))
    export_links = ('<a href="/api/report/export?period=%s&amp;format=csv">导出 CSV</a> | '
                    '<a href="/api/report/export?period=%s&amp;format=json">导出 JSON</a>'
                    % (m["period"], m["period"]))
    thr_note = (("超阈值样本按「可接受偏差 ±%s ms」判定，与面板趋势图同一把尺子"
                 % _fmt_metric(cur["threshold_ms"], "ms")) if cur["threshold_ms"] > 0
                else "未设置「可接受偏差」（值为 0），不判超阈值样本")

    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>NTP_Server 运行{m['period_short']}</title>
<style>
  body{{font-family:"Microsoft YaHei",-apple-system,sans-serif;background:#f4f6f9;color:#1c2532;margin:0;padding:32px;font-size:14px;line-height:1.6}}
  .page{{max-width:860px;margin:0 auto;background:#fff;border:1px solid #dde3ea;border-radius:12px;padding:32px 36px}}
  h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:15px;margin:26px 0 10px;border-bottom:2px solid #2f6df6;padding-bottom:6px}}
  .muted{{color:#6b7787;font-size:12px}}
  .kpi{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:14px 0}}
  .kpi div{{background:#f8fafc;border:1px solid #e3e8ef;border-radius:8px;padding:12px}}
  .kpi b{{display:block;font-size:20px;margin-top:2px}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  td,th{{text-align:left;padding:7px 10px;border-bottom:1px solid #eef1f5}}
  th{{color:#6b7787;font-size:12px}}
  ul{{margin:6px 0;padding-left:20px;font-size:12px;color:#4a5568}}
  /* 环比结论配色：与面板令牌取同一批值（成功 #006c3c / 危险 #8e1217 / 弱化 #6b7787）。
     本报告是**自包含单页**（可打印、可另存、可作邮件正文），不能依赖面板注入的 CSS 变量，
     故此处按《设计规范》的令牌值直接落字面量 —— 改令牌时要同步这里。 */
  .v-better{{color:#006c3c;font-weight:700}} .v-worse{{color:#8e1217;font-weight:700}}
  .v-flat,.v-neutral{{color:#6b7787}}
  .note{{font-size:12px;color:#6b7787;margin:8px 0 0}}
  .footer{{margin-top:26px;text-align:center}}
  @media print{{body{{background:#fff;padding:0}}.page{{border:none}}}}
</style></head><body><div class="page">
<h1>局域网 NTP 授时服务器 · 运行{m['period_name']}</h1>
<div class="muted">统计区间：{m['window']['since_str']} ~ {m['window']['until_str']}　|　版本 v{m['version']}　|　机器码 {esc(m['machine_code'])}　|　生成时间 {m['generated_at']}</div>

<h2>一、偏差统计</h2>
<div class="kpi">
  <div><span class="muted">样本数</span><b>{cur['samples']}</b></div>
  <div><span class="muted">平均偏移</span><b>{_fmt_metric(cur['avg_ms'], 'ms', True)} ms</b></div>
  <div><span class="muted">P95 绝对偏差</span><b>{_fmt_metric(cur['p95_abs_ms'], 'ms')} ms</b></div>
  <div><span class="muted">绝对偏差峰值</span><b>{_fmt_metric(cur['max_abs_ms'], 'ms')} ms</b></div>
</div>
<p class="note">超阈值样本：<b>{cur['anomalies']}</b> 条 —— {thr_note}。</p>

<h2>二、与上期对比（环比）</h2>
<div class="muted">本期 {m['window']['since_str']} ~ {m['window']['until_str']}　|　上期 {m['prev_window']['since_str']} ~ {m['prev_window']['until_str']}（同长度、紧邻本期之前）</div>
<table><thead><tr><th>指标</th><th>本期</th><th>上期</th><th>变化</th><th>变化率</th><th>结论</th></tr></thead><tbody>{cmp_rows_html}</tbody></table>
<p class="note">只有明确"越小越好 / 越大越好"的指标才给出「变好 / 变差」结论；授时请求数、活跃客户端这类**本身没有好坏之分**的指标只报差值，结论列显示"—"，不替读者下判断。上期为 0 时变化率无定义，显示"—"。</p>

<h2>三、上游同步</h2>
<div class="kpi">
  <div><span class="muted">同步可用率（推算）</span><b>{_fmt_metric(cur['availability_pct'], 'pct')}%</b></div>
  <div><span class="muted">理论周期数</span><b>{cur['expected']}</b></div>
  <div><span class="muted">实际记录数</span><b>{cur['samples']}</b></div>
  <div><span class="muted">同步间隔</span><b>{m['sync_interval_s']} s</b></div>
</div>
<table><thead><tr><th>上游服务器</th><th>选用次数</th><th>占比</th></tr></thead><tbody>{up_rows_html}</tbody></table>

<h2>四、客户端</h2>
<div class="kpi">
  <div><span class="muted">周期内请求总数</span><b>{cur['requests']}</b></div>
  <div><span class="muted">活跃客户端</span><b>{cur['active_clients']}</b></div>
  <div><span class="muted">时钟源</span><b>{esc(m['clock_source_text'])}</b></div>
  <div><span class="muted">当前状态</span><b>{'已同步' if m['synced'] else '未同步'}</b></div>
</div>
<table><thead><tr><th>#</th><th>客户端 IP</th><th>请求次数</th></tr></thead><tbody>{cli_rows_html}</tbody></table>

<h2>五、告警摘要</h2>
<table><thead><tr><th>告警类型</th><th>次数</th></tr></thead><tbody>{alarm_rows_html}</tbody></table>
<h2>六、最近告警（15 条）</h2>
<ul>{recent_html}</ul>

<h2>七、授权信息</h2>
<p>{esc(m['license_text'])}</p>

<div class="footer muted">NTP_Server v{m['version']} · 本报告由 /api/report 自动生成<br>
周期：{period_links}　|　导出：{export_links}</div>
</div></body></html>"""


def report_export(period: str = "daily", fmt: str = "csv"):
    """导出报表的结构化数据，返回 (字节流, 文件名)。

    为什么要有结构化导出：甲方 IT 常要把授时质量汇总进自己的周报/月报体系，
    而 HTML 没法二次处理（既不能求和也不能画图）。CSV 给 Excel / BI，JSON 给脚本。

    CSV 带 UTF-8 BOM（BOM / 序列化统一走 csv_export.to_csv，与审计/告警导出同一约定真源）。
    """
    fmt = "json" if str(fmt or "").strip().lower() == "json" else "csv"
    m = report_metrics(period)
    fname = "ntp_report_%s_%s.%s" % (
        m["period"], util_time.fmt_stamp(), fmt)
    if fmt == "json":
        return json.dumps(m, ensure_ascii=False, indent=2).encode("utf-8"), fname

    # 文件头用 "#" 行承载元信息：Excel 里一眼能看出这份表是哪台机器、哪个区间的，
    # 而机器解析时跳过 "#" 行即可 —— 比把元信息塞进表头单元格更不容易被误当数据。
    out = [["# NTP_Server 运行%s（结构化导出）" % m["period_short"]],
           ["# 统计区间", m["window"]["since_str"], m["window"]["until_str"]],
           ["# 上期区间", m["prev_window"]["since_str"], m["prev_window"]["until_str"]],
           ["# 版本", "v%s" % m["version"], "# 机器码", m["machine_code"]],
           ["# 生成时间", m["generated_at"], "# 时钟源", m["clock_source_text"]],
           [],
           ["一、指标环比"],
           ["指标", "本期", "上期", "变化", "变化率(%)", "结论"]]
    for r in m["compare"]:
        out.append([r["name"],
                    _fmt_metric(r["current"], r["fmt"]),
                    _fmt_metric(r["previous"], r["fmt"]),
                    _fmt_metric(r["delta"], r["fmt"], True),
                    "" if r["delta_pct"] is None else "%.2f" % r["delta_pct"],
                    _VERDICT_TEXT[r["verdict"]]])
    out += [[],
            ["二、上游选用分布（本期）"],
            ["上游服务器", "选用次数", "占比(%)"]]
    for u in m["current"]["upstreams"]:
        out.append([u["name"], u["count"], "%.1f" % u["pct"]])
    out += [[],
            ["三、Top 客户端（本期，按请求数）"],
            ["客户端 IP", "请求次数"]]
    for c in m["current"]["top_clients"]:
        out.append([c["ip"], c["count"]])
    out.append([])
    out.append(["说明：本表为结构化导出；含告警清单与授权信息的完整明细见同一周期的 JSON 导出。"])
    return csv_export.to_csv(out), fname

def build_diagnose_zip():
    """构建诊断 zip 包（内存中生成，不落盘）。

    打包内容：
    - system_info.txt：版本、机器码、授权状态（脱敏）、运行时长、平台信息
    - config.ini：脱敏后的配置（admin_password / webhook 替换为 ***）
    - logs/ 下所有 .log 文件（单文件超过 2MB 时只保留末尾 2MB）
    - SQLite 数据库（超过 20MB 时跳过并注明）
    - release_notes.txt（若存在）
    :return: (zip_bytes, filename)
    """
    import io as _io  # 局部导入，避免模块级依赖
    buf = _io.BytesIO()

    # ---- 1. 系统信息 ----
    act_info = dict(licensing._activation_info)  # 复制激活信息（脱敏用）
    if act_info.get("auth_code"):
        act_info["auth_code"] = "***"  # 授权码不回显
    sysinfo = [
        f"NTP_Server 诊断包",
        f"生成时间: {util_time.fmt_dt()}",
        f"版本: {ns.VERSION}",
        f"机器码: {licensing.get_machine_code()}",
        f"运行时长: {int(time.monotonic() - ns._start_mono)} 秒",
        f"平台: {sys.platform} / Python {sys.version.split()[0]}",
        f"已激活: {licensing._activated}  试用期: {licensing._in_grace}",
        f"已同步: {ns._synced}  当前上游: {ns._upstream}",
        f"偏移: {ns.get_offset()*1000:.2f} ms  slew: {upstream._slew_active}  holdover: {holdover._holdover}",
        f"激活信息: {json.dumps(act_info, ensure_ascii=False)}",
        "",
        "---- 运行配置（脱敏）----",
        _mask_config_text(json.dumps(ns.cfg, ensure_ascii=False, indent=2, default=str)),
    ]
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        _writestr(zf, "system_info.txt", "\n".join(sysinfo).encode("utf-8"))
        # ---- 2. 脱敏配置 ----
        cfg_path = adminops._active_config_path()  # 当前生效的配置文件（诊断包要导出真正在用的那份）
        if os.path.exists(cfg_path):
            try:
                with open(cfg_path, "r", encoding="utf-8") as f:
                    _writestr(zf, "config.ini", _mask_config_text(f.read()).encode("utf-8"))
            except Exception:
                pass
        # ---- 3. 日志文件（大文件截尾）----
        log_dir = ns.cfg.get("log_dir", "logs")
        if not os.path.isabs(log_dir):
            log_dir = os.path.join(ns.BASE_DIR, log_dir)
        if os.path.isdir(log_dir):
            for fn in sorted(os.listdir(log_dir)):
                full = os.path.join(log_dir, fn)
                if not os.path.isfile(full):
                    continue
                size = os.path.getsize(full)
                if fn.lower().endswith(".log"):
                    with open(full, "rb") as f:
                        if size > 2 * 1024 * 1024:  # 单文件超 2MB 只取末尾
                            f.seek(-2 * 1024 * 1024, os.SEEK_END)  # 定位到末尾 2MB
                        _writestr(zf, f"logs/{os.path.basename(fn)}", f.read())
                elif fn.lower().endswith(".db"):
                    if size <= 20 * 1024 * 1024:
                        with open(full, "rb") as f:
                            _writestr(zf, f"logs/{os.path.basename(fn)}", f.read())
                    else:
                        _writestr(zf, f"logs/{fn}.SKIPPED.txt",
                                  f"数据库文件过大（{size/1024/1024:.1f}MB），已跳过".encode("utf-8"))
        # ---- 4. release_notes ----
        notes = os.path.join(ns.BASE_DIR, "release_notes.txt")
        if os.path.exists(notes):
            with open(notes, "rb") as f:
                _writestr(zf, "release_notes.txt", f.read())
    fname = f"NTP_Server_诊断_{util_time.fmt_stamp()}.zip"
    return buf.getvalue(), fname

def api_stats():
    """返回统计数据（累计请求数、客户端数、近 1/5 分钟请求数、在线客户端数）"""
    now = time.time()
    with storage._db_conn() as c:  # 使用自定义连接上下文管理器（退出时提交并关闭，修复 Windows 文件锁泄漏）
        total = c.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
        uniq = c.execute("SELECT COUNT(*) FROM clients").fetchone()[0]
        r1 = c.execute("SELECT COUNT(*) FROM requests WHERE ts > ?", (now - 60,)).fetchone()[0]
        r5 = c.execute("SELECT COUNT(*) FROM requests WHERE ts > ?", (now - 300,)).fetchone()[0]
        online = c.execute(
            "SELECT COUNT(*) FROM clients WHERE last_seen > ?",
            (now - ns.cfg.get("client_timeout", 300),),
        ).fetchone()[0]
    return {
        "total_requests": total,
        "unique_clients": uniq,
        "req_last_1m": r1,
        "req_last_5m": r5,
        "online_clients": online,
    }

def _reported_mac_by_ip() -> dict:
    """返回 {IP: MAC}：受管客户端**心跳自报**的 MAC（按最近心跳的那条为准）。

    为什么需要这张表
    ----------------
    中心侧的 ARP 邻居表只覆盖同一二层网段，跨路由的客户端查不到真实 MAC。
    装了 NTPClient 的终端可以自己上报 MAC，于是跨网段也能显示。

    为什么按 IP 索引而不是按机器码
    ----------------------------
    「客户端」页的表是**按 IP 列出**所有发过 NTP 请求的终端（clients 表），
    而受管客户端表（managed_clients）是另一套台账（按机器码）。
    这里把自报的 MAC 按其**最近心跳来源 IP** 关联回 clients 表，
    让同一台设备在两张表里显示同一个 MAC。

    注意：同一 IP 可能有多条受管记录（机器码变了但 IP 没变），取 last_seen 最大的那条。
    """
    try:
        with storage._db_conn() as c:
            rows = c.execute(
                "SELECT ip, mac, last_seen FROM managed_clients "
                "WHERE mac IS NOT NULL AND mac != '' AND ip IS NOT NULL AND ip != '' "
                "ORDER BY last_seen DESC"
            ).fetchall()
    except Exception:
        return {}
    out = {}
    for ip, mac, _last_seen in rows:
        if ip and mac and ip not in out:
            out[ip] = mac   # 已按 last_seen 降序，首次见到的是最新的一条
    return out


def api_clients(with_mac: bool = True):
    """返回客户端列表（按最近请求时间降序，含在线/离线状态）。

    :param with_mac: 是否附带 MAC 地址。默认 True（面板「客户端」页要显示），
        SNMP 代理等高频调用方可传 False 跳过邻居表查询。
    :return: 客户端列表；每项含 ip/first_seen/last_seen/prev_seen/count/online，
        以及 with_mac=True 时的 mac 字段（查不到时为空串 —— 跨网段属物理限制，不伪造）
    """
    now = time.time()
    with storage._db_conn() as c:  # 使用自定义连接上下文管理器（退出时提交并关闭，修复 Windows 文件锁泄漏）
        rows = c.execute(
            "SELECT ip, first_seen, last_seen, prev_seen, request_count FROM clients ORDER BY last_seen DESC"
        ).fetchall()
    out = [
        {
            "ip": r[0],
            "first_seen": r[1],
            "last_seen": r[2],
            "prev_seen": r[3],
            "count": r[4],
            "online": (now - r[2]) <= ns.cfg.get("client_timeout", 300),
        }
        for r in rows
    ]
    if with_mac and out:
        ips = [r["ip"] for r in out]
        # 来源一：客户端心跳自报（跨网段也能显示，最权威）
        reported = _reported_mac_by_ip()
        # 来源二：本机 ARP 邻居表（只覆盖同一网段，未装客户端的设备靠它）
        arp = netdisc.lookup_many(ips)
        for r in out:
            ip = r["ip"]
            mac = reported.get(ip) or arp.get(ip, "")
            r["mac"] = mac
            # 标注 MAC 的来源，便于面板说明"这个 MAC 是怎么来的"
            r["mac_source"] = "reported" if reported.get(ip) else ("arp" if arp.get(ip) else "")
    return out

def ntp_manual_test(host: str, port: int = 123, samples: int = 4, timeout: float = 3.0,  # 定义函数：手动 NTP 连通性与校时测试
                    apply_sync: bool = False, client_ip: str = "-") -> dict:
    """手动测试指定 NTP 服务器（域名或 IP）：验证 NTP 报文能否送达，并可立即用结果校时。

    设计要点：
    - 测试时**不受**「最大拒绝偏差 / 可接受偏差」限制（硬过滤参数传 0=不限制），
      目的是如实报告真实偏差——现场排查恰恰需要看到"偏差有多大"，而不是被阈值二次掩盖。
    - 因此本函数是排查时钟偏差死锁的关键工具：即使自动同步全部失败，也能手动确认链路与偏差。
    - 「是否送达」与「是否可校时」分开表达：reachable 表示至少收到一个合法 NTP 响应，
      ok 表示进一步得到了可用的偏差测量。

    :param host: 目标域名或 IPv4 地址
    :param port: 目标 UDP 端口（默认 123）
    :param samples: 采样次数（1~10，多次采样可判断丢包情况）
    :param timeout: 单次查询超时（秒，1~10）
    :param apply_sync: 是否在测试成功后立即用测量结果校正本机时钟
    :param client_ip: 触发本次测试的面板客户端 IP（写审计日志用）
    :return: 结构化结果字典（字段均可直接展示到面板）
    """
    result = {  # 结果骨架：先给出安全默认值，后续按需覆盖
        "ok": False,  # 是否取得有效测量
        "reachable": False,  # NTP 报文是否送达（收到合法响应）
        "response_count": 0,  # 收到响应的次数
        "reason": None,  # 结论码
        "reason_text": None,  # 结论中文说明
        "advice": "",  # 面向操作员的排查建议
        "apply": None,  # 校时结果（未请求校时时为 None）
    }
    host = (host or "").strip()  # 规范化输入
    if not host or len(host) > 253 or not _MANUAL_HOST_RE.match(host):  # 地址非法
        result["reason"] = "bad_host"  # 结论码
        result["reason_text"] = "地址格式非法"  # 结论说明
        result["advice"] = ("请输入 IPv4 地址（如 192.168.1.10）或域名（如 ntp.aliyun.com）；"
                            "不支持 IPv6 与 http:// 前缀。")
        return result  # 直接返回，不发起查询
    try:  # 端口解析容错
        port = int(port)  # 转整数
    except (TypeError, ValueError):  # 非法端口
        port = 123  # 回退到标准端口
    port = max(1, min(65535, port))  # 钳制到合法范围
    try:  # 采样次数解析容错
        samples = int(samples)  # 转整数
    except (TypeError, ValueError):  # 非法采样数
        samples = 4  # 回退到默认值
    samples = max(1, min(10, samples))  # 钳制 1~10（限制单次测试的最大耗时与网络开销）
    try:  # 超时解析容错
        timeout = float(timeout)  # 转浮点
    except (TypeError, ValueError):  # 非法超时
        timeout = 3.0  # 回退到默认值
    timeout = max(1.0, min(10.0, timeout))  # 钳制 1~10 秒

    spec = host if port == 123 else "%s:%d" % (host, port)  # 组装查询目标（非标准端口才带后缀）
    diag = {}  # 诊断字典（原因码、解析 IP、逐包明细）
    t0 = time.time()  # 测试开始时刻
    res = upstream.query_upstream_samples(spec, samples, timeout, 0.0, diag=diag)  # 硬过滤传 0=不限制
    elapsed_ms = round((time.time() - t0) * 1000, 1)  # 本次测试总耗时

    detail = diag.get("samples_detail") or []  # 逐包明细
    result.update({  # 填充公共字段
        "host": host,  # 输入主机
        "port": port,  # 输入端口
        "spec": spec,  # 规范化目标
        "resolved_ip": diag.get("resolved_ip"),  # DNS 解析结果（DNS 是否正常的直接证据）
        "dns_ms": diag.get("dns_ms"),  # 域名解析耗时
        "samples_detail": detail,  # 逐包明细
        "response_count": sum(1 for d in detail if d.get("rtt_ms") is not None),  # 收到响应的次数
        "total_count": len(detail),  # 实际发出的样本数
        "elapsed_ms": elapsed_ms,  # 总耗时
        "reason": diag.get("reason"),  # 结论码
        "reason_text": diag.get("reason_text"),  # 结论说明
    })
    if res:  # 取得有效测量
        offset = res["offset"]  # 测得偏差（正=本机慢）
        result.update({  # 填充测量字段
            "ok": True,  # 测试成功
            "reachable": True,  # 报文已送达
            "offset_ms": round(offset * 1000, 3),  # 偏差（毫秒）
            "delay_ms": round(res["delay"] * 1000, 3),  # 往返时延（毫秒）
            "stratum": res.get("stratum"),  # 上游层级
            "ref_id": res.get("ref_id"),  # 参考源标识
            "leap": res.get("leap"),  # 闰秒告警位
            "root_delay_ms": round(res.get("root_delay", 0.0) * 1000, 3),  # 根延迟（毫秒）
            "root_dispersion_ms": round(res.get("root_dispersion", 0.0) * 1000, 3),  # 根离散度（毫秒）
            "valid_samples": res.get("samples"),  # 参与滤波的有效样本数
        })
        warn = float(ns.cfg.get("max_accept_offset", 1.0))  # 可接受偏差（仅告警）
        direction = "偏慢" if offset > 0 else "偏快"  # 方向描述
        if warn > 0 and abs(offset) > warn:  # 偏差超过可接受阈值（历史版本会因此丢弃测量）
            result["advice"] = ("NTP 报文可达，往返时延 %.1f ms。测得本机时间%s %.3f 秒，"
                                "已超过「可接受偏差」%.3f 秒 —— 该阈值在 v1.2.5 起仅告警不再丢弃测量，"
                                "自动同步会以步进方式校正；也可点击「用测试结果校时」立即校正。"
                                % (result["delay_ms"], direction, abs(offset), warn))
        else:  # 偏差在可接受范围内
            result["advice"] = ("NTP 报文可达，往返时延 %.1f ms，测得本机时间%s %.1f ms，链路与偏差均正常。"
                                % (result["delay_ms"], direction, abs(offset) * 1000))
    else:  # 未取得有效测量：按原因给出可操作的排查建议
        reason = diag.get("reason")  # 结论码
        if reason == "dns_fail":  # 域名解析失败
            result["advice"] = ("域名无法解析：本机 DNS 不可用、DNS 配置有误或域名拼写错误。"
                                "建议直接填入上游的 IP 地址复测——若 IP 可通，即可确认问题出在 DNS。")
        elif reason == "timeout":  # 报文无响应
            result["advice"] = ("NTP 报文已发出但 %d 次均无响应（每次超时 %.1f s）："
                                "典型原因是防火墙 / 路由器 / ACL 拦截了外发的 UDP %d 端口，"
                                "或目标服务器未在运行。建议先用 IP 直连复测，并让网络管理员放行出向 UDP %d。"
                                % (len(detail) or samples, timeout, port, port))
        elif reason == "invalid":  # 报文非法
            result["advice"] = ("收到了 UDP 响应但报文非法：目标端口上很可能不是标准 NTP 服务"
                                "（或被其他程序占用），请确认地址与端口是否正确。")
        elif reason == "kod":  # KOD 拒绝
            result["advice"] = ("上游返回 Kiss-o'-Death（%s）：服务器拒绝为本站授时。"
                                "常见于请求过于频繁或该服务器不对外开放，建议更换上游授时源。"
                                % (diag.get("kod") or "未知"))
        elif reason == "error":  # 其他异常
            result["advice"] = "查询过程发生异常：%s" % (diag.get("error") or "未知错误")
        else:  # 兜底
            result["advice"] = "未获得任何有效响应，请核对地址、端口与网络连通性。"

    if apply_sync:  # 需要立即用测试结果校时
        result["apply"] = _apply_manual_test_sync(spec, res, diag, client_ip)  # 执行校时
    logging.info("NTP 手动测试 %s：%s（送达 %d/%d，耗时 %.0fms，校时=%s）",
                 spec, result.get("reason_text"), result["response_count"], result["total_count"],
                 elapsed_ms, bool(result["apply"] and result["apply"].get("ok")))
    return result

def _apply_manual_test_sync(spec: str, res, diag: dict, client_ip: str) -> dict:  # 定义函数：用测试结果校正本机时钟
    """用一次手动测试的测量结果校正本机时钟，并同步刷新面板状态。

    策略与自动同步保持一致：偏差超过 clock_step_threshold 用步进（SetSystemTime），
    否则用速率微调（slew）。clock_source=local 时按设计不校时。
    """
    # 原 global _time_offset, _last_sync, _synced, _upstream, _last_sync_attempt, _last_sync_ok —— 这些状态留在主模块，本函数按 ns.xxx 属性访问（详见本文件头约定）
    out = {"requested": True, "ok": False, "method": None, "message": ""}  # 校时结果骨架
    if not res:  # 没有有效测量
        out["message"] = "未取得有效测量，无法校时。请先按上方建议解决连通性问题。"  # 说明原因
        return out  # 返回结果
    if ns.cfg.get("clock_source", "upstream") != "upstream":  # 本机时钟直出模式
        out["message"] = "当前 clock_source=local（本机时钟直出），按设计不校正本机时钟。"  # 说明原因
        return out  # 返回结果
    offset = res["offset"]  # 测得偏差（正=本机慢）
    guard = float(ns.cfg.get("max_reject_offset", 86400.0))  # 最大拒绝偏差（安全护栏）
    if guard > 0 and abs(offset) > guard:  # 偏差大到不合理
        out["message"] = ("测得偏差 %.3f 秒已超过「最大拒绝偏差」%.1f 秒，出于安全考虑未执行校时。"
                          "如确认上游可信，请调大该阈值后重试。" % (offset, guard))
        return out  # 返回结果
    step_threshold = float(ns.cfg.get("clock_step_threshold", 0.5))  # 步进阈值
    if abs(offset) > step_threshold:  # 大偏差：步进校正（会有时间跳变）
        upstream.slew_stop()  # 步进前先停止微调，避免速率叠加
        applied = upstream.step_system_clock(offset)  # 调用 Windows SetSystemTime
        out["method"] = "step"  # 记录方式
        if applied:  # 校时成功
            tamper.reset_tamper_anchor()  # 合法校时后重锚防篡改基准
            out["ok"] = True  # 标记成功
            out["message"] = "已按步进方式校正本机时钟 %.3f 秒（会有时间跳变）。" % offset  # 结果说明
    else:  # 小偏差：速率微调，无跳变
        applied = upstream.slew_system_clock(offset)  # 启用微调
        out["method"] = "slew"  # 记录方式
        out["ok"] = bool(applied)  # 标记结果
        out["message"] = ("已启用速率微调（slew），将在后台平滑收敛 %.1f ms，无时间跳变。" % (offset * 1000)
                          if applied else
                          "启用速率微调失败：通常是没有管理员权限，请以管理员身份运行本程序。")
    if not out["ok"] and out["method"] == "step":  # 步进失败：权限是最常见原因
        out["message"] = ("步进校时失败：通常是没有管理员权限（SeSystemtimePrivilege）。"
                          "请以管理员身份运行本程序或安装为 Windows 服务后重试。")
    if out["ok"]:  # 校时成功：刷新面板状态，使界面立即反映真实情况
        now = time.time()  # 当前时刻
        with ns._offset_lock:  # 加锁更新共享偏移
            ns._time_offset = 0.0 if out["method"] == "step" else offset  # 步进后归零；微调保留待收敛值
        with ns._sync_state_lock:  # 与 sync_loop 共用同一把锁，避免手动校时（HTTP 线程）与同步线程竞争同步态
            ns._last_sync = now  # 上次成功同步时刻
            ns._synced = True  # 已至少成功同步一次
            ns._last_sync_attempt = now  # 上次同步尝试时刻
            ns._last_sync_ok = True  # 上次同步结果
            servers = [s.strip() for s in ns.cfg.get("upstream_servers", "").split(",") if s.strip()]  # 已配置上游
            if spec in servers:  # 被测地址恰为已配置上游：同步更新"当前使用上游"与拓扑状态
                ns._upstream = spec  # 当前使用的上游
                for s in servers:  # 逐个标记选中状态
                    if s in ns._upstream_statuses:  # 已有状态记录
                        ns._upstream_statuses[s]["selected"] = (s == spec)  # 仅被测者选中
                ns._upstream_statuses[spec] = ns._build_upstream_status(  # 刷新该上游状态（含偏差与原因）
                    spec, res, diag, now, float(ns.cfg.get("max_accept_offset", 1.0)))
        try:  # 偏差历史用于趋势图，失败不影响校时结果
            storage.record_offset_history(offset, res.get("delay", 0.0), spec)  # 写入偏差历史
        except Exception as e:
            logging.debug("手动校时写入偏差历史失败: %s", e)
        ns.audit_log("NTP手动测试校时", "对 %s 手动校时 %.3f 秒（%s）" % (spec, offset, out["method"]),
                  client_ip)  # 写审计日志
    return out  # 返回校时结果

def api_topology():
    """返回网络结构三层拓扑：上层授时服务器 / 本机 / 客户端。

    用于「网络结构」面板：
    - 上层：各时钟源地址与探测状态（ok/selected/stratum/delay/offset/last_seen）；
    - 本机：监听地址/端口/运行状态/角色（local 或 synced）；
    - 客户端：向本机请求过 NTP 的客户端，按 IP 数值升序，含在线/离线与备注。
    """
    now = time.time()  # 当前时间戳
    servers = [s.strip() for s in ns.cfg["upstream_servers"].split(",") if s.strip()]  # 上游服务器列表
    upstreams = []  # 上层授时服务器列表
    for s in servers:
        st = ns._upstream_statuses.get(s, {})  # 该上游的探测状态
        upstreams.append({  # 组装上层节点信息
            "host": s,
            "ok": bool(st.get("ok")),
            "selected": bool(st.get("selected", False)),
            "stratum": st.get("stratum"),
            "delay_ms": st.get("delay_ms"),
            "offset_ms": st.get("offset_ms"),
            "last_seen": st.get("last_seen", 0),
            # ---- v1.2.5 新增：失败原因与诊断字段（历史版本仅"未响应"，掩盖真实故障）----
            "reason": st.get("reason"),  # 原因码
            "reason_text": st.get("reason_text"),  # 原因中文说明
            "resolved_ip": st.get("resolved_ip"),  # 解析到的 IP
            "over_accept": bool(st.get("over_accept", False)),  # 偏差是否超「可接受偏差」（仅告警）
            "ok_count": st.get("ok_count"),  # 有效样本数
            "total_count": st.get("total_count"),  # 实发样本数
        })
    self_info = {  # 本机节点信息
        "ip": ns.get_local_ip(),
        "ntp_port": int(ns.cfg.get("ntp_port", 123)),
        "http_port": int(ns.cfg.get("http_port", 18080)),
        "bind_addr": ns.cfg.get("bind_addr", "0.0.0.0"),
        "running": ns._running,
        "uptime": int(time.monotonic() - ns._start_mono),
        # 角色：local 模式为本地时钟；否则已成功同步上游则「已同步」，尚未同步则「等待上游」
        "role": "local" if ns.cfg.get("clock_source", "upstream") == "local"
                else ("synced" if ns._synced else "upstream"),
        "ntp_listen": "%s:%d" % (ns.cfg.get("bind_addr", "0.0.0.0"), int(ns.cfg.get("ntp_port", 123))),
    }
    clients = []  # 客户端节点列表
    with storage._db_conn() as c:  # 使用自定义连接上下文管理器（退出时提交并关闭，修复 Windows 文件锁泄漏）
        rows = c.execute(
            "SELECT ip, first_seen, last_seen, prev_seen, request_count, note FROM clients"
        ).fetchall()
    for r in rows:
        clients.append({  # 组装客户端节点信息
            "ip": r[0],
            "first_seen": r[1],
            "last_seen": r[2],
            "prev_seen": r[3],
            "count": r[4],
            "note": r[5] or "",
            "online": (now - r[2]) <= ns.cfg.get("client_timeout", 300),
        })
    clients.sort(key=lambda x: ns._ip_key(x["ip"]))  # 按 IP 数值升序排列（网络结构面板要求）
    # ---- v2.0.0：第四层「受管客户端 → 下游设备」----
    # 受管客户端自报内置 NTP/Modbus 服务状态与下游请求聚合，中心据此绘制完整链路：
    # 上游时钟 → 中心 → 受管客户端 → 下游设备（PLC/触摸屏等）。
    managed = []
    try:
        for m in clients_mod._clients_snapshot():
            try:
                svc = json.loads(m.get("services_json") or "{}")
            except (ValueError, TypeError):
                svc = {}
            if not isinstance(svc, dict):
                svc = {}
            managed.append({
                "machine_code": m.get("machine_code"),
                "hostname": m.get("hostname"),
                "custom_name": m.get("custom_name") or "",
                "display_name": clients_mod._client_display_name(m),
                "ip": m.get("ip"),
                "online": bool(m.get("online")),
                "client_version": m.get("client_version") or "",
                "last_seen": m.get("last_seen") or 0,
                "ntp": svc.get("ntp") or {},
                "modbus": svc.get("modbus") or {},
            })
    except Exception as e:  # 拓扑接口不能因为一条脏记录整页 500
        logging.warning("读取受管客户端拓扑信息失败：%s", e)
    return {
        "upstreams": upstreams,
        "self": self_info,
        "clients": clients,
        "managed_clients": managed,
        "refresh_seconds": max(5, int(ns.cfg.get("topology_refresh_seconds", 60) or 60)),
        "client_timeout": ns.cfg.get("client_timeout", 300),
    }

def api_modbus_clients():
    """返回 Modbus TCP 客户端列表（按最近请求时间降序，含在线状态）

    每项附带 mac 字段。与 NTP 客户端表同源：**客户端心跳自报优先**，本机 ARP 邻居表兜底；
    两者都取不到时为空串（前端显示「—」），绝不编造。
    """
    with modbus._modbus_stats_lock:
        items = [
            {
                "ip": ip,
                "port": info["port"],
                "count": info["count"],
                "first_seen": info["first_seen"],
                "last_seen": info["last_seen"],
                "online": ip in modbus._modbus_active_conns,
            }
            for ip, info in modbus._modbus_clients.items()
        ]
    items.sort(key=lambda x: x["last_seen"], reverse=True)
    if items:
        ips = [it["ip"] for it in items]
        reported = _reported_mac_by_ip()
        arp = netdisc.lookup_many(ips)  # 一次读整张邻居表
        for it in items:
            ip = it["ip"]
            it["mac"] = reported.get(ip) or arp.get(ip, "")
            it["mac_source"] = "reported" if reported.get(ip) else ("arp" if arp.get(ip) else "")
    return items

# 手动测试的地址格式校验：仅允许 IPv4 字面量与常规主机名
# （本产品授时链路只走 IPv4，故意不接受 IPv6 与带协议的 URL，避免被当作通用探测工具滥用）
_MANUAL_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-\.]{0,251}[A-Za-z0-9])?$")  # 主机名校验正则

# ======================================================================
# 数据库：连接 / 建表 / 写入锁（P3 从 ntp_server.py「数据库」段并入）
# ======================================================================
def api_status():
    """返回服务器状态信息（时间、偏移、同步状态、授权状态等）"""
    # 获取本机局域网 IP（通过 UDP 连接 8.8.8.8 来探测出口 IP，不会真正发包）
    ip = "—"
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))  # 连接到远程地址
        ip = s.getsockname()[0]
    except Exception:
        pass
    finally:
        if s:
            s.close()
    # 降级联动：把"应答里实际宣告的层级 / 时间质量"也告诉面板与上位机。
    # 与配置值 stratum 分开显示 —— 降级时两者不同，运维才看得出本机正在被降权。
    try:
        import redundancy as _red
        _q = _red.time_quality() or {}
        _advertised_stratum = int(_q.get("stratum", ns.cfg["stratum"]))
        _degrade = _red.degrade_level()
    except Exception:
        _advertised_stratum = int(ns.cfg["stratum"])
        _degrade = "normal"
    return {
        "version": ns.VERSION,
        "server_time": ns.served_now(),
        "clock_source": ns.cfg.get("clock_source", "upstream"),
        "stratum": int(ns.cfg.get("stratum", 2)),
        "advertised_stratum": _advertised_stratum,
        "degrade_level": _degrade,
        "last_sync_attempt": ns._last_sync_attempt,  # 上次同步尝试时间戳
        "last_sync_ok": ns._last_sync_ok,            # 上次同步结果（True=成功）
        "syncing": ns._syncing,                      # 是否正在执行一轮同步（面板显示"同步中…"的依据）
        # 下次同步预计时刻：由同步线程在每轮"结束、进入休眠前"写入（已正确计入单轮查询耗时）；
        # 尚未写入时（进程刚启动、首轮未结束）回退为"上次尝试时刻 + 间隔"，避免面板无基准。
        "next_sync_at": ns._next_sync_at or ((ns._last_sync_attempt + int(ns.cfg.get("sync_interval", 900))) if ns._last_sync_attempt else 0),
        "display_tz_offset": float(ns.cfg.get("display_tz_offset", 8.0)),  # 显示时区偏移
        "display_dst": bool(ns.cfg.get("display_dst", False)),             # 夏令时开关
        "synced": ns._synced,
        "upstream": ns._upstream,
        "upstream_servers": [
            {
                "name": s,
                "ok": bool(ns._upstream_statuses.get(s, {}).get("ok")),
                "selected": bool(ns._upstream_statuses.get(s, {}).get("selected", False)),
                "offset_ms": ns._upstream_statuses.get(s, {}).get("offset_ms"),
                "delay_ms": ns._upstream_statuses.get(s, {}).get("delay_ms"),
                "stratum": ns._upstream_statuses.get(s, {}).get("stratum"),
                "last_seen": ns._upstream_statuses.get(s, {}).get("last_seen", 0),
                # ---- v1.2.5 新增：失败原因透出（总览可直接显示"解析失败/无响应/偏差超阈值"）----
                "reason": ns._upstream_statuses.get(s, {}).get("reason"),
                "reason_text": ns._upstream_statuses.get(s, {}).get("reason_text"),
                "resolved_ip": ns._upstream_statuses.get(s, {}).get("resolved_ip"),
                "over_accept": bool(ns._upstream_statuses.get(s, {}).get("over_accept", False)),
            }
            for s in [x.strip() for x in ns.cfg.get("upstream_servers", "").split(",") if x.strip()]
        ],
        "sync_fail_count": ns._sync_fail_count,
        "sync_warn_count": ns._sync_warn_count,
        "leap_indicator": ns._leap_indicator,
        "root_delay": round(ns._root_delay, 6),
        "root_dispersion": round(ns._root_dispersion, 6),
        "ref_id": ns._ref_id,
        "sync_samples": int(ns.cfg.get("sync_samples", 4)),
        "max_accept_offset": float(ns.cfg.get("max_accept_offset", 1.0)),  # 可接受偏差（仅告警）
        "max_reject_offset": float(ns.cfg.get("max_reject_offset", 86400.0)),  # 最大拒绝偏差（硬过滤）
        "sync_timeout": float(ns.cfg.get("sync_timeout", 3.0)),
        "offset": ns.get_offset(),
        "last_sync": ns._last_sync,
        "uptime": time.monotonic() - ns._start_mono,
        "ntp_port": int(ns.cfg.get("ntp_port", 123)),
        "http_port": int(ns.cfg.get("http_port", 8000)),
        "ip": ip,
        "log_retention_days": int(ns.cfg.get("log_retention_days", 30)),
        "activated": licensing._activated,
        "in_grace": licensing._in_grace,
        "grace_started": licensing._grace_started,
        "grace_until": licensing._grace_until,
        "grace_remaining": max(0, int(licensing._grace_until - time.time())) if licensing._in_grace else 0,
        "license_expire": licensing._activation_info.get("expire_date", ""),
        "license_message": licensing._activation_info.get("message", ""),
        "license_days_left": licensing.license_days_left(),
        # ---- slew / holdover 运行态（面板展示时钟校正策略状态）----
        "slew_active": upstream._slew_active,
        "holdover": holdover._holdover,
        "holdover_expired": holdover._holdover_expired,
        "holdover_since": holdover._holdover_since if holdover._holdover else 0,
        "holdover_drift_ppm": round(holdover._holdover_drift * 1_000_000, 2) if holdover._holdover else 0.0,
        "relay": {  # NTP 转发代理（形态一）状态
            "enabled": bool(ns.cfg.get("relay_enabled", False)),
            "port": int(ns.cfg.get("relay_listen_port", 1124)),
            "target": ns.cfg.get("relay_target", ""),
            "relayed": relay._relay_stats["relayed"],
            "timeouts": relay._relay_stats["timeouts"],
            "errors": relay._relay_stats["errors"],
        },
        "relay2": {  # NTP 应用层代理（形态二）状态
            "enabled": bool(ns.cfg.get("relay2_enabled", False)),
            "port": int(ns.cfg.get("relay2_listen_port", 1125)),
            "target": ns.cfg.get("relay2_target", ""),
            "relayed": relay._relay2_stats["relayed"],
            "errors": relay._relay2_stats["errors"],
        },
        "modbus": {
            "enabled": bool(ns.cfg.get("modbus_enabled", False)),
            "bound": modbus._modbus_bound,
            "port": int(ns.cfg.get("modbus_port", 5020)),
            "unit_id": int(ns.cfg.get("modbus_unit_id", 1)),
            "base_addr": int(ns.cfg.get("modbus_base_addr", 0)),
            "max_connections": int(ns.cfg.get("modbus_max_connections", 0)),
            "max_conn_per_ip": int(ns.cfg.get("modbus_max_conn_per_ip", 0)),
            "rate_limit": int(ns.cfg.get("modbus_rate_limit", 0)),
            "rate_window": float(ns.cfg.get("modbus_rate_window", 1.0)),
            "requests": modbus._modbus_stats["requests"],
            "errors": modbus._modbus_stats["errors"],
            "clients": len(modbus._modbus_clients),
            "online_clients": len(modbus._modbus_active_conns),
            "last_error": modbus._modbus_last_error,
        },
    }

def _metrics_escape(value: str) -> str:
    """转义 Prometheus 标签值中的特殊字符（反斜杠、双引号、换行）"""
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

def api_metrics() -> str:
    """生成 Prometheus 文本格式指标（供 Zabbix/Prometheus 直接采集）。

    指标设计原则：
    - counter：单调递增的累计值（请求总数）
    - gauge：瞬时值（偏移、连接数、授权剩余天数）
    - 带标签的 gauge：每个上游服务器一行的状态指标
    """
    # 记下"监控端最近一次来抓"的时刻：体检线程据此发现"监控自己断了"的盲区。
    # 只是运行时属性，不进 config.ini，也不需要动配置门禁。
    ns._metrics_last_collected = time.time()
    lines = []
    # ---- 服务基本信息 ----
    lines.append('# HELP ntp_server_info 服务基本信息')
    lines.append('# TYPE ntp_server_info gauge')
    lines.append(f'ntp_server_info{{version="{ns.VERSION}",machine_code="{_metrics_escape(licensing.get_machine_code())}"}} 1')
    lines.append('# HELP ntp_server_uptime_seconds 服务运行时长（秒）')
    lines.append('# TYPE ntp_server_uptime_seconds gauge')
    lines.append(f'ntp_server_uptime_seconds {time.monotonic() - ns._start_mono:.0f}')
    # ---- 授时核心指标 ----
    lines.append('# HELP ntp_time_offset_ms 本机相对上游的时间偏移（毫秒）')
    lines.append('# TYPE ntp_time_offset_ms gauge')
    lines.append(f'ntp_time_offset_ms {ns.get_offset() * 1000.0:.3f}')
    lines.append('# HELP ntp_synced 是否已成功同步过上游（1=是）')
    lines.append('# TYPE ntp_synced gauge')
    lines.append(f'ntp_synced {1 if ns._synced else 0}')
    lines.append('# HELP ntp_sync_fail_count 连续上游同步失败轮数')
    lines.append('# TYPE ntp_sync_fail_count gauge')
    lines.append(f'ntp_sync_fail_count {ns._sync_fail_count}')
    lines.append('# HELP ntp_slew_active 时钟微调是否进行中（1=是）')
    lines.append('# TYPE ntp_slew_active gauge')
    lines.append(f'ntp_slew_active {1 if upstream._slew_active else 0}')
    lines.append('# HELP ntp_holdover_active holdover 保持模式状态（1=保持中，2=已超时失效）')
    lines.append('# TYPE ntp_holdover_active gauge')
    lines.append(f'ntp_holdover_active {2 if holdover._holdover_expired else (1 if holdover._holdover else 0)}')
    # ---- 补全 RFC 5905 / ntpd 标准指标（v1.2.7 新增，与业界监控体系对齐）----
    # 加 stratum：对外宣称的层级；RFC 5905 定义，从 1(主时钟) 到 15(最深从时钟)，16 表示未同步
    lines.append('# HELP ntp_stratum 对外宣称的 NTP 层级（RFC 5905：1=主时钟，2-15=从时钟，16=未同步）')
    lines.append('# TYPE ntp_stratum gauge')  # gauge：层级是瞬时配置值
    lines.append(f'ntp_stratum {int(ns.cfg.get("stratum", 3))}')  # 直接从 cfg 读，sync_loop 不改 stratum
    # ---- 冗余 / 切换指标：让切换次数、耗时与双主疑似能被监控和验收 ----
    try:
        import redundancy as _red
        _rst = _red.redundancy_status()
        lines.append('# HELP ntp_redundancy_active 本机是否为优选时间源（1=是）')
        lines.append('# TYPE ntp_redundancy_active gauge')
        lines.append(f'ntp_redundancy_active {1 if _rst.get("active") else 0}')
        lines.append('# HELP ntp_redundancy_switches_total 累计角色切换次数')
        lines.append('# TYPE ntp_redundancy_switches_total counter')
        lines.append(f'ntp_redundancy_switches_total {int(_rst.get("switch_count", 0))}')
        lines.append('# HELP ntp_redundancy_last_switch_duration_ms 上次切换耗时（毫秒）')
        lines.append('# TYPE ntp_redundancy_last_switch_duration_ms gauge')
        lines.append(f'ntp_redundancy_last_switch_duration_ms {float(_rst.get("last_switch_duration_ms", 0.0)):.1f}')
        lines.append('# HELP ntp_redundancy_split_brain 是否疑似双主（1=是）')
        lines.append('# TYPE ntp_redundancy_split_brain gauge')
        lines.append(f'ntp_redundancy_split_brain {1 if _rst.get("split_brain_suspected") else 0}')
        lines.append('# HELP ntp_redundancy_thread_stalled 互检线程是否停滞（1=是）')
        lines.append('# TYPE ntp_redundancy_thread_stalled gauge')
        lines.append(f'ntp_redundancy_thread_stalled {1 if _rst.get("thread_stalled") else 0}')
        lines.append('# HELP ntp_time_quality 时间质量等级（0=正常，1=降级，2=不可同步）')
        lines.append('# TYPE ntp_time_quality gauge')
        _lvl = {"normal": 0, "degraded": 1, "unsynchronized": 2}.get(
            _rst.get("degrade_level"), 0)
        lines.append(f'ntp_time_quality {_lvl}')
        _acc = _red.acceptance_report()
        lines.append('# HELP ntp_redundancy_rto_target_ms 切换耗时目标（毫秒，可在面板调整）')
        lines.append('# TYPE ntp_redundancy_rto_target_ms gauge')
        lines.append(f'ntp_redundancy_rto_target_ms {float(_acc["rto_target_ms"]):.1f}')
        lines.append('# HELP ntp_redundancy_last_rto_ms 上次实测切换耗时（毫秒）')
        lines.append('# TYPE ntp_redundancy_last_rto_ms gauge')
        lines.append(f'ntp_redundancy_last_rto_ms {float(_acc["last_rto_ms"]):.1f}')
        lines.append('# HELP ntp_redundancy_rto_ok 实测切换耗时是否达标（1=达标）')
        lines.append('# TYPE ntp_redundancy_rto_ok gauge')
        lines.append(f'ntp_redundancy_rto_ok {1 if _acc["rto_ok"] else 0}')
        lines.append('# HELP ntp_redundancy_rpo_data_replicated 已可跨机复制的运行时状态项数（0=未启用 replica，RPO 部分达标）')
        lines.append('# TYPE ntp_redundancy_rpo_data_replicated gauge')
        lines.append(f'ntp_redundancy_rpo_data_replicated {int(_acc["rpo_data_replicated"])}')
        lines.append('# HELP ntp_availability_ratio 运行期可用性百分比（体检轮次样本）')
        lines.append('# TYPE ntp_availability_ratio gauge')
        lines.append(f'ntp_availability_ratio {float(_acc["availability"]["ratio"]):.3f}')
    except Exception as e:
        logging.warning("metrics 冗余指标采集失败: %s", e)
        lines.append('ntp_metrics_error{section="redundancy"} 1')
    # ---- 关键基础设施故障：写库失败 / 端口没绑上 / 队列丢包也要能被外部监控直接告警 ----
    try:
        _infra = alarm.infra_status()
        lines.append('# HELP ntp_infra_failing 当前仍处于故障中的基础设施项数')
        lines.append('# TYPE ntp_infra_failing gauge')
        lines.append(f'ntp_infra_failing {len(_infra["failing"])}')
        lines.append('# HELP ntp_infra_failures_total 基础设施故障累计报告次数')
        lines.append('# TYPE ntp_infra_failures_total counter')
        lines.append(f'ntp_infra_failures_total {int(_infra["total"])}')
        for _kind in _infra["failing"]:
            lines.append(f'ntp_infra_failure{{kind="{_metrics_escape(_kind)}"}} 1')
    except Exception as e:
        logging.warning("metrics 基础设施故障指标采集失败: %s", e)
        lines.append('ntp_metrics_error{section="infra"} 1')
    # 加 root_delay / root_dispersion：这两个是 ntpd 核心输出，指到主参考源的累计延迟与误差
    # 面板也在展示，metrics 必须有才能让外部告警用这两个值
    lines.append('# HELP ntp_root_delay_seconds 到主参考源的近似总往返延迟（秒）')
    lines.append('# TYPE ntp_root_delay_seconds gauge')
    lines.append(f'ntp_root_delay_seconds {ns._root_delay:.6f}')  # 保留 6 位小数，毫秒级精度足够
    lines.append('# HELP ntp_root_dispersion_seconds 相对于主参考源的最大误差（秒）')
    lines.append('# TYPE ntp_root_dispersion_seconds gauge')
    lines.append(f'ntp_root_dispersion_seconds {ns._root_dispersion:.6f}')  # 同上
    # 加 leap_indicator：闰秒告警位，0=无，1=正闰秒(6月30日/12月31日加1秒)，2=负闰秒，3=未同步告警
    # 监控系统可以对 leap_indicator != 0 做针对性运维提醒
    lines.append('# HELP ntp_leap_indicator 闰秒告警指示（0=无告警，1=正闰秒，2=负闰秒，3=未同步告警）')
    lines.append('# TYPE ntp_leap_indicator gauge')
    lines.append(f'ntp_leap_indicator {ns._leap_indicator}')  # sync_loop 在解析到闰秒位时更新此变量
    # 加 sync_warn_count：连续同步警告轮数（偏移过大/KOD/闰秒），与 sync_fail_count 区分
    # 一个是"还能同步但有问题"，一个是"完全同步失败"，运维关心的是前者
    lines.append('# HELP ntp_sync_warn_count 上游同步警告计数（偏移超阈值/KOD/闰秒等非致命警告）')
    lines.append('# TYPE ntp_sync_warn_count gauge')
    lines.append(f'ntp_sync_warn_count {ns._sync_warn_count}')  # sync_loop 内部自增，面板也用到
    # 加 holdover 持续秒数：holdover_active 只给 0/1/2 状态，持续时长能让 Prometheus 画出趋势
    lines.append('# HELP ntp_holdover_duration_seconds holdover 已持续的秒数（非 holdover 状态为 0）')
    lines.append('# TYPE ntp_holdover_duration_seconds gauge')
    # 进入 holdover 时 _holdover_since 记录墙上时间戳，用 time.time() - _holdover_since 即持续时长
    # 这里用 max(0.0, ...) 保证负值（_holdover_since 未初始化）被钳到 0
    lines.append(f'ntp_holdover_duration_seconds {max(0.0, time.time() - holdover._holdover_since) if holdover._holdover else 0.0:.0f}')
    # 加 drift_rate：估算的本地时钟漂移率（秒/秒），holdover 外推精度直接取决于这个值
    # 正值=本机越走越慢（和 offset 定义一致），0 表示还没采够样本
    lines.append('# HELP ntp_local_drift_seconds_per_second 估算的本地时钟漂移率（正值=本机越走越慢）')
    lines.append('# TYPE ntp_local_drift_seconds_per_second gauge')
    lines.append(f'ntp_local_drift_seconds_per_second {holdover._holdover_drift:.9f}')  # 9 位小数 = ns/s 精度，足够了
    # 加 ref_id：上游参考源标识（GPS/PPS/LOCL 等），字符串做标签塞到 gauge 里
    lines.append('# HELP ntp_ref_id 上游参考源标识（如 GPS、PPS、LOCL、HARDW、ATOMIC）')
    lines.append('# TYPE ntp_ref_id gauge')
    # ref_id 为字符串，按 Prometheus 规范用 label 承载，值恒为 1
    # 加 label 后监控面板可以按 ref_id 分组或过滤
    lines.append(f'ntp_ref_id{{ref_id="{_metrics_escape(ns._ref_id or "-")}"}} 1')
    # 加 current_upstream：当前选中的上游服务器名（字符串同样走 label）
    lines.append('# HELP ntp_current_upstream 当前选中的上游服务器（用于面板或 Prometheus 识别"跟谁同步"）')
    lines.append('# TYPE ntp_current_upstream gauge')
    lines.append(f'ntp_current_upstream{{server="{_metrics_escape(ns._upstream or "-")}"}} 1')
    # ---- 上游状态（每上游一行，带 server 标签）----
    lines.append('# HELP ntp_upstream_ok 上游服务器可达状态（1=正常）')
    lines.append('# TYPE ntp_upstream_ok gauge')
    lines.append('# HELP ntp_upstream_delay_ms 上游往返延迟（毫秒）')
    lines.append('# TYPE ntp_upstream_delay_ms gauge')
    lines.append('# HELP ntp_upstream_offset_ms 上游测得偏移（毫秒）')
    lines.append('# TYPE ntp_upstream_offset_ms gauge')
    for srv, st in ns._upstream_statuses.items():
        label = _metrics_escape(srv)
        lines.append(f'ntp_upstream_ok{{server="{label}"}} {1 if st.get("ok") else 0}')
        if st.get("delay_ms") is not None:
            lines.append(f'ntp_upstream_delay_ms{{server="{label}"}} {st["delay_ms"]:.3f}')
        if st.get("offset_ms") is not None:
            lines.append(f'ntp_upstream_offset_ms{{server="{label}"}} {st["offset_ms"]:.3f}')
    # ---- 请求计数 ----
    lines.append('# HELP ntp_requests_total NTP 请求累计数')
    lines.append('# TYPE ntp_requests_total counter')
    lines.append(f'ntp_requests_total {storage._ntp_requests_total}')
    lines.append('# HELP ntp_auth_fail_total NTP 认证失败累计数')
    lines.append('# TYPE ntp_auth_fail_total counter')
    lines.append(f'ntp_auth_fail_total {ntp_udp._auth_fail_count}')
    lines.append('# HELP ntp_relay_total NTP 转发代理成功转发累计数')
    lines.append('# TYPE ntp_relay_total counter')
    lines.append(f'ntp_relay_total {relay._relay_stats["relayed"]}')
    lines.append('# HELP ntp_relay2_total NTP 应用层代理成功应答累计数')
    lines.append('# TYPE ntp_relay2_total counter')
    lines.append(f'ntp_relay2_total {relay._relay2_stats["relayed"]}')
    lines.append('# HELP ntp_relay2_error_total NTP 应用层代理目标查询失败累计数')
    lines.append('# TYPE ntp_relay2_error_total counter')
    lines.append(f'ntp_relay2_error_total {relay._relay2_stats["errors"]}')
    lines.append('# HELP ntp_relay_timeout_total NTP 转发代理超时累计数')
    lines.append('# TYPE ntp_relay_timeout_total counter')
    lines.append(f'ntp_relay_timeout_total {relay._relay_stats["timeouts"]}')
    lines.append('# HELP modbus_requests_total Modbus 请求累计数')
    lines.append('# TYPE modbus_requests_total counter')
    lines.append(f'modbus_requests_total {modbus._modbus_requests_total}')
    # ---- Modbus 连接状态 ----
    lines.append('# HELP modbus_active_connections Modbus 当前活跃连接数')
    lines.append('# TYPE modbus_active_connections gauge')
    lines.append(f'modbus_active_connections {len(modbus._modbus_active_conns)}')
    lines.append('# HELP modbus_errors_total Modbus 错误累计数')
    lines.append('# TYPE modbus_errors_total counter')
    lines.append(f'modbus_errors_total {modbus._modbus_stats["errors"]}')
    # ---- 授权状态 ----
    lines.append('# HELP license_activated 授权激活状态（1=已激活/试用期，0=未激活）')
    lines.append('# TYPE license_activated gauge')
    lines.append(f'license_activated {1 if licensing._activated else 0}')
    lines.append('# HELP license_in_grace 是否处于免授权试用期（1=是）')
    lines.append('# TYPE license_in_grace gauge')
    lines.append(f'license_in_grace {1 if licensing._in_grace else 0}')
    lines.append('# HELP license_grace_remaining_seconds 试用期剩余秒数')
    lines.append('# TYPE license_grace_remaining_seconds gauge')
    remaining = max(0, int(licensing._grace_until - time.time())) if licensing._in_grace else 0
    lines.append(f'license_grace_remaining_seconds {remaining}')
    days_left = licensing.license_days_left()
    if days_left is not None and days_left >= 0:
        lines.append('# HELP license_days_left 授权剩余天数')
        lines.append('# TYPE license_days_left gauge')
        lines.append(f'license_days_left {days_left}')
    return "\n".join(lines) + "\n"

# 机密配置键（单一真相源，来自 adminops._SECRET_CFG_KEYS）。诊断包脱敏既要匹配导出的
# JSON cfg 键名，也要匹配 config.ini 里的 ini 别名键（如 snmp_community→community、
# client_mgmt_psk→psk），故由 CONFIG_FIELDS 反查所有别名。为避免 report→config→ntp_server
# 的循环导入，config 在首次调用时惰性导入并缓存结果。
_SECRET_MASK_KEYS = None


def _secret_mask_keys():
    """返回需脱敏的配置键集合（cfg 键名 + config.ini 别名键），惰性构建并缓存。"""
    global _SECRET_MASK_KEYS
    if _SECRET_MASK_KEYS is None:
        keys = set(adminops._SECRET_CFG_KEYS)
        try:
            import config  # 惰性导入，打破循环依赖
            for _row in config.CONFIG_FIELDS:
                if _row[0] in keys:
                    keys.add(_row[0].lower())
                    keys.add(_row[2].lower())
        except Exception:
            logging.warning("构建脱敏键集合失败，仅使用 adminops 基础清单")
        _SECRET_MASK_KEYS = keys
    return _SECRET_MASK_KEYS


def _mask_config_text(text: str) -> str:
    """对配置文件文本脱敏：密码、Webhook、PSK、团体字等敏感字段替换为 ***。

    密钥清单单一源自 adminops._SECRET_CFG_KEYS，精确键名匹配（覆盖 config.ini 的
    ini 别名键与导出的 JSON cfg 键）；新增一类密码只需在那一处登记，这里自动覆盖。
    """
    text = text.strip()
    if text.startswith("{"):  # 可能是 ns.cfg 的 JSON 导出，逐键脱敏
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for k in list(obj.keys()):
                    if k in _secret_mask_keys():
                        obj[k] = "***"
                return json.dumps(obj, ensure_ascii=False, indent=2)
        except Exception:
            pass
    masked = []
    for line in text.splitlines():
        raw = line.strip()
        key = line.split("=", 1)[0].strip().lower() if "=" in line else ""
        if key in _secret_mask_keys() and not raw.startswith(("#", ";")):
            masked.append(f"{line.split('=', 1)[0].rstrip()} = ***")
        else:
            masked.append(line)
    return "\n".join(masked)


# ======================================================================
# 运行报表定时推送（P1-6）
# ======================================================================
# 设计要点：
#  1. **只在后台线程里做"该发了没"的判断，不做任何重活**：报表要查库+生成 HTML+发邮件，
#     整个过程可能几秒到几十秒；把它放进主循环或同步接口会让 NTP 授时出现可感知的抖动。
#  2. 发送失败**必须重试**（按 report_retry_min 间隔），否则一次网络抖动就整天没有报表，
#     而且没人会发现 —— "定时任务静默失效"是运维最讨厌的故障类型。
#  3. 通道默认**沿用告警那套配置**（告警邮箱/群机器人通常就是同一批运维），
#     避免让管理员把 SMTP 密码在两处各填一遍（漏填一处就静默不工作）。
#  4. 进程重启后不补发错过的时段（不做 catch-up）：补发几十封历史报表比漏发一封更糟。
_REPORT_PUSH = {
    "thread": None, "stop": None,
    "last_ts": 0.0, "last_ok": None, "last_error": "", "last_channel": "",
    "last_trigger": "", "sent": 0, "failed": 0, "next_ts": 0.0,
    "consecutive_failures": 0,  # L12：连续失败计数，成功后清零
}
_REPORT_PUSH_LOCK = threading.Lock()
_REPORT_PUSH_TICK_S = 5.0  # 调度轮询间隔（秒）：够快以支持"分钟级"推送，又不至于空转耗 CPU


def _report_period() -> str:
    """当前配置的报表周期（daily / weekly / monthly）；非法值回退 daily。"""
    return normalize_report_period(ns.cfg.get("report_push_period", "daily"))


def _report_channel() -> str:
    """实际生效的推送通道：inherit → 跟随告警通道；否则用显式配置。"""
    ch = str(ns.cfg.get("report_push_channel", "inherit") or "inherit").strip().lower()
    if ch in ("inherit", ""):
        ch = str(ns.cfg.get("alarm_channel", "auto") or "auto").strip().lower()
    return ch


def _parse_hhmm(text: str, default=(8, 30)):
    """解析 "HH:MM"，非法则回退默认值（配置写错不能让定时任务整个停摆）。"""
    try:
        hh, mm = str(text or "").strip().split(":")
        h, m = int(hh), int(mm)
        if 0 <= h <= 23 and 0 <= m <= 59:
            return h, m
    except (ValueError, AttributeError):
        pass
    return default


def report_next_run(now=None) -> float:
    """算出下一次该推送的时间戳。

    优先级：report_push_interval_min > 0 → 按分钟间隔；否则按"每天 / 每周 / 每月 HH:MM"。
    每周模式取 report_push_weekday（1=周一 … 7=周日）。
    """
    now = time.time() if now is None else now
    try:
        every = int(ns.cfg.get("report_push_interval_min", 0) or 0)
    except (TypeError, ValueError):
        every = 0
    if every > 0:
        return now + max(60, every * 60)
    h, m = _parse_hhmm(ns.cfg.get("report_push_time", "08:30"))
    dt = datetime.fromtimestamp(now)
    try:
        wd = int(ns.cfg.get("report_push_weekday", 1) or 1)
    except (TypeError, ValueError):
        wd = 1
    wd = min(7, max(1, wd))
    period = _report_period()
    if period == "weekly":
        # 目标：本周/下周的 wd 那天 HH:MM。datetime.weekday() 是 0=周一，配置里是 1=周一
        delta = (wd - 1 - dt.weekday()) % 7
        cand = dt.replace(hour=h, minute=m, second=0, microsecond=0) + timedelta(days=delta)
        if cand <= dt:
            cand += timedelta(days=7)
    elif period == "monthly":
        # 月报固定在**每月 1 日**同一时刻推送，不引入"每月几号"配置项：
        #   ① 1 日在任何月份都存在，天然绕开"31 日在 2/4/6/9/11 月不存在"这类月末边界；
        #   ② 月报本身就是"近 30 天"的滚动窗口，与自然月并不对齐，
        #      再让用户去纠结"该在 15 号还是 1 号推"没有意义。
        # 跨月用 (year, month) 运算而不是 day+31：后者在 12 月会算出 13 月。
        if dt.day == 1 and (dt.hour, dt.minute) < (h, m):
            cand = dt.replace(hour=h, minute=m, second=0, microsecond=0)
        else:
            ny, nm = (dt.year + 1, 1) if dt.month == 12 else (dt.year, dt.month + 1)
            cand = dt.replace(year=ny, month=nm, day=1, hour=h, minute=m,
                              second=0, microsecond=0)
    else:
        cand = dt.replace(hour=h, minute=m, second=0, microsecond=0)
        if cand <= dt:
            cand += timedelta(days=1)
    return cand.timestamp()


def report_summary_text(period: str = "daily") -> str:
    """生成纯文本报表摘要（邮件正文的纯文本体裁 / 群机器人的正文）。

    与 build_run_report 共用 report_metrics()（理由见该节开头的说明）：
    历史上这里自己写了一套 SQL，于是"邮件里的偏差峰值"与"报表 HTML 里的偏差峰值"
    是两次独立查询的结果 —— 报表区间是滚动的，两次查询之间又写入了新样本，
    两者必然对不上，现场会直接怀疑是系统算错了。
    """
    p = normalize_report_period(period)
    name = _REPORT_PERIODS[p][2]
    try:
        m = report_metrics(p)
    except Exception as e:  # 库读失败也要能发出"报表生成异常"的摘要，而不是彻底静默
        return "%s 生成失败：数据库读取异常 %s" % (name, e)
    cur = m["current"]
    # 可用率与峰值两个判据沿用原口径（可用率 ≥ 90% 且峰值 ≤ 100ms 视为正常）
    ok = "正常" if (cur["availability_pct"] >= 90.0 and cur["max_abs_ms"] <= 100.0) else "需关注"
    av = next((r for r in m["compare"] if r["key"] == "availability_pct"), None)
    trend = ""
    if av is not None:
        trend = "（可用率环比 %+.1f%%，%s）" % (av["delta"], _VERDICT_TEXT[av["verdict"]])
    return (
        "NTP_Server %s · %s\n"
        "统计区间：%s ~ %s\n"
        "样本数：%d　平均偏移：%+.1f ms　绝对偏差峰值：%.1f ms\n"
        "同步可用率（推算）：%.1f%%%s　请求总数：%d　活跃客户端：%d\n"
        "当前状态：%s　版本：v%s　机器码：%s"
        % (name, ok,
           m["window"]["since_str"], m["window"]["until_str"],
           cur["samples"], cur["avg_ms"], cur["max_abs_ms"],
           cur["availability_pct"], trend, cur["requests"], cur["active_clients"],
           "已同步" if m["synced"] else "未同步", m["version"], m["machine_code"]))


def _deliver_report(text: str, html: str, subject: str, channel: str) -> tuple:
    """按通道投递报表，返回 (ok, 说明)。channel 为空时按配置自动判定。"""
    ch = (channel or _report_channel()).strip().lower()
    if ch in ("smtp", "mail", "email"):
        conf = alarm.smtp_conf("report_smtp", fallback_prefix="alarm_smtp")
        if not conf.get("host") or not conf.get("to"):
            return False, "SMTP 未配置（report_smtp_* 与 alarm_smtp_* 均为空）"
        ok = alarm.smtp_send(subject, text, html_body=html, conf=conf)
        return bool(ok), ("已发送至 %s" % ", ".join(conf["to"]) if ok else "SMTP 发送失败")

    # HTTP 类通道（webhook / 企微 / 钉钉 / 飞书 / Teams）
    url = str(ns.cfg.get("report_push_webhook", "") or "").strip() or \
        str(ns.cfg.get("alarm_webhook", "") or "").strip()
    if not url:
        return False, "未配置 Webhook（report_push_webhook 与 alarm_webhook 均为空）"
    kind = alarm.detect_alarm_channel(url)
    if kind == "dingtalk":
        payload = {"msgtype": "markdown", "markdown": {"title": subject, "text": "**%s**\n\n%s" % (subject, text)}}
    elif kind == "wecom":
        payload = {"msgtype": "markdown", "markdown": {"content": "**%s**\n%s" % (subject, text)}}
    elif kind == "feishu":
        payload = {"msg_type": "text", "content": {"text": "%s\n%s" % (subject, text)}}
    elif kind == "teams":
        payload = {"@type": "MessageCard", "@context": "https://schema.org/extensions",
                   "summary": subject, "themeColor": "2F6DF6",
                   "title": subject, "text": text.replace("\n", "\n\n")}
    else:
        payload = {"subject": subject, "text": text, "source": "NTP_Server"}
    ok = alarm._post_json(url, payload)
    return bool(ok), ("已推送至 %s" % kind if ok else "%s 推送失败" % kind)


def send_report_now(period: str = "", channel: str = "", trigger: str = "manual") -> dict:
    """立即生成并推送一次报表（手动触发与定时触发共用）。返回结果 dict。"""
    period = (period or _report_period()).strip().lower()
    period = normalize_report_period(period)
    name = _REPORT_PERIODS[period][2]
    subject = "[NTP_Server] 运行%s %s" % (name, util_time.fmt_dt_min())
    text = report_summary_text(period)
    try:
        html = build_run_report(period)
    except Exception as e:
        html = ""
        logging.warning("报表 HTML 生成失败（改发纯文本）：%s", e)
    ok, detail = _deliver_report(text, html, subject, channel)
    with _REPORT_PUSH_LOCK:
        _REPORT_PUSH["last_ts"] = time.time()
        _REPORT_PUSH["last_ok"] = bool(ok)
        _REPORT_PUSH["last_error"] = "" if ok else detail
        _REPORT_PUSH["last_channel"] = channel or _report_channel()
        _REPORT_PUSH["last_trigger"] = trigger
        _REPORT_PUSH[("sent" if ok else "failed")] += 1
    if ok:
        logging.info("运行报表已推送（%s，触发=%s）：%s", period, trigger, detail)
    else:
        logging.warning("运行报表推送失败（%s，触发=%s）：%s", period, trigger, detail)
        _send_report_failure_alarm(detail)
    return {"ok": bool(ok), "period": period, "detail": detail,
            "channel": channel or _report_channel(), "subject": subject, "text": text}


def _send_report_failure_alarm(detail: str):
    """报表推送失败时通过告警通道吼一声。

    为什么必须吼：定时推送是"没人看着"的功能，失败如果只写日志就等于没有反馈 ——
    现场常见现象是"过了两周才发现一封报表都没收到"。失败告警带 dedup，避免持续故障刷屏。
    """
    try:
        alarm.trigger_alarm("WARNING", "运行报表推送失败", detail)
    except Exception as e:
        logging.debug("报表失败告警发送异常：%s", e)


def _report_retry_interval_s() -> float:
    """推送失败后的重试间隔（秒）。配置非法时兜底 15 分钟。

    为什么要有重试而不是等到下一个周期：日报"一天一次"，若一次网络抖动就放弃，
    运维要再等 24 小时才可能收到 —— 现场最常见的抱怨就是"报表时有时无"。
    """
    try:
        return max(1, int(ns.cfg.get("report_retry_min", 15) or 15)) * 60.0
    except (TypeError, ValueError):
        return 15 * 60.0


_REPORT_PUSH_MAX_RETRIES = 5            # L12：连续推送失败最多重试次数；超过则等到下个计划周期再试
_REPORT_PUSH_BACKOFF_CAP_S = 6 * 3600   # L12：重试退避封顶 6 小时，避免无限高频重试


def _report_push_loop(stop_evt):
    """后台调度线程：到点即推送；失败按指数退避重试，连续失败超限后等到下个计划周期。"""
    # 首次不立即发送：进程刚起来时上游可能还没同步完成，报表数字没有参考价值
    with _REPORT_PUSH_LOCK:
        _REPORT_PUSH["next_ts"] = report_next_run()
        _REPORT_PUSH["consecutive_failures"] = 0
    while not stop_evt.is_set():
        if stop_evt.wait(_REPORT_PUSH_TICK_S):  # 分片等待：stop/reload 能秒级生效
            break
        if not ns.cfg.get("report_push_enabled", False):
            continue
        with _REPORT_PUSH_LOCK:
            due = _REPORT_PUSH["next_ts"]
        now = time.time()
        if now < due:
            continue
        res = send_report_now(trigger="schedule")
        with _REPORT_PUSH_LOCK:
            if res.get("ok"):
                _REPORT_PUSH["next_ts"] = report_next_run()
                _REPORT_PUSH["consecutive_failures"] = 0
            else:
                fails = _REPORT_PUSH.get("consecutive_failures", 0) + 1
                _REPORT_PUSH["consecutive_failures"] = fails
                if fails <= _REPORT_PUSH_MAX_RETRIES:
                    # 指数退避：base * 2^(n-1)，封顶 6h（修复 L12：原每次固定间隔无限重试）
                    base = _report_retry_interval_s()
                    backoff = min(base * (2 ** (fails - 1)), _REPORT_PUSH_BACKOFF_CAP_S)
                    _REPORT_PUSH["next_ts"] = now + backoff
                else:
                    # 连续失败超限：放弃本轮重试，等到下个计划周期再试（重置计数避免卡死）
                    logging.warning("运行报表连续推送失败 %d 次，已暂停重试至下个计划周期", fails)
                    _REPORT_PUSH["next_ts"] = report_next_run()
                    _REPORT_PUSH["consecutive_failures"] = 0
    logging.info("运行报表推送线程已退出")


def test_report_channel(channel: str = "") -> dict:
    """只测通道连通性：发一条极短消息，确认邮箱/群机器人能收到。

    为什么不直接发真报表来测：真报表要查库、生成 HTML（几百毫秒到数秒），
    而"配置到底通不通"是运维点一下就要立刻知道答案的问题。短消息失败原因也更干净。
    """
    now_str = util_time.fmt_dt()
    text = ("NTP_Server 报表通道连通性测试\n"
            "时间：%s\n版本：v%s　机器码：%s\n"
            "若您收到本条消息，说明报表推送通道配置正确。"
            % (now_str, ns.VERSION, licensing.get_machine_code()))
    ch = channel or _report_channel()
    ok, detail = _deliver_report(text, "", "[NTP_Server] 报表通道测试", ch)
    return {"ok": bool(ok), "detail": detail, "channel": ch or _report_channel()}


def report_push_status() -> dict:
    """报表推送运行状态（面板用）。"""
    with _REPORT_PUSH_LOCK:
        snap = dict(_REPORT_PUSH)
    enabled = bool(ns.cfg.get("report_push_enabled", False))
    return {
        "enabled": enabled,
        "running": bool(snap.get("thread") and snap["thread"].is_alive()),
        "channel": _report_channel(),
        "period": _report_period(),
        "interval_min": int(ns.cfg.get("report_push_interval_min", 0) or 0),
        "time": str(ns.cfg.get("report_push_time", "08:30")),
        "weekday": int(ns.cfg.get("report_push_weekday", 1) or 1),
        "next_ts": snap.get("next_ts") or 0.0,
        "next_time": (util_time.fmt_dt(snap["next_ts"])
                      if snap.get("next_ts") else ""),
        "last_ts": snap.get("last_ts") or 0.0,
        "last_time": (util_time.fmt_dt(snap["last_ts"])
                      if snap.get("last_ts") else ""),
        "last_ok": snap.get("last_ok"),
        "last_error": snap.get("last_error", ""),
        "last_channel": snap.get("last_channel", ""),
        "last_trigger": snap.get("last_trigger", ""),
        "sent": snap.get("sent", 0),
        "failed": snap.get("failed", 0),
        "smtp_to": ", ".join(alarm.smtp_conf("report_smtp", fallback_prefix="alarm_smtp").get("to") or []),
        "webhook": str(ns.cfg.get("report_push_webhook", "") or "").strip() or
                   str(ns.cfg.get("alarm_webhook", "") or "").strip(),
    }


def start_report_push():
    """启动报表推送后台线程（幂等：已在跑就不重复起）。"""
    if not ns.cfg.get("report_push_enabled", False):
        logging.info("运行报表推送未启用，跳过启动")
        return False
    with _REPORT_PUSH_LOCK:
        th = _REPORT_PUSH.get("thread")
        if th and th.is_alive():
            return True
        stop_evt = threading.Event()
        _REPORT_PUSH["stop"] = stop_evt
        th = threading.Thread(target=_report_push_loop, args=(stop_evt,),
                              name="report-push", daemon=True)
        _REPORT_PUSH["thread"] = th
    th.start()
    logging.info("运行报表定时推送已启动（%s，下一次 %s）", _report_period(),
                 util_time.fmt_dt(report_next_run()))
    return True


def stop_report_push():
    """停止报表推送线程。"""
    with _REPORT_PUSH_LOCK:
        stop_evt = _REPORT_PUSH.get("stop")
        th = _REPORT_PUSH.get("thread")
    if stop_evt:
        stop_evt.set()
    if th and th.is_alive():
        th.join(timeout=3.0)
    with _REPORT_PUSH_LOCK:
        _REPORT_PUSH["thread"] = None
        _REPORT_PUSH["stop"] = None
        _REPORT_PUSH["next_ts"] = 0.0


def reload_report_push():
    """配置变更后按需启停并重算下次时间（供 /api/reload 与配置保存调用）。"""
    with _REPORT_PUSH_LOCK:
        running = bool(_REPORT_PUSH.get("thread") and _REPORT_PUSH["thread"].is_alive())
    want = bool(ns.cfg.get("report_push_enabled", False))
    if want and not running:
        return start_report_push()
    if not want and running:
        stop_report_push()
        return False
    if want:
        with _REPORT_PUSH_LOCK:
            _REPORT_PUSH["next_ts"] = report_next_run()
    return want
