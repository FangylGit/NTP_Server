# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】断网了也先撑着，别立刻报不准
# ======================================================================
# 正常情况下本程序靠互联网对表。万一所有上游都连不上，电脑自己的钟
# 也会一点点走偏（每天快/慢几秒很正常）。本文件就是记住这个"走偏的
# 速度"，断网期间按速度自己补一点，让报时还能勉强准一阵子。
# 大致流程：联网时不断记下"什么时候、偏了多少" → 用这些记录算出
# 大概每秒偏多少 → 断网时按这个速度推算现在的偏差 → 超过设定的
# 最长保持时间（默认 8 小时）就标记"时间已不可信"并发告警 →
# 网络恢复后退出这个模式，回到正常对表。
# 关键判断：算出的走偏速度会被限制在一个合理上限内，防止某次网络
# 抖动算出一个离谱的速度，几分钟就把时间推得没边了。
# ======================================================================
"""Holdover 保持模式域（P3 拆分）：上游全部失联时，按估算的本地时钟漂移率外推授时。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

■ 本域负责什么
  上游全部不可达时，NTP 服务器的授时精度不能立刻崩掉 —— 本地晶振有稳定的漂移率，
  正常期测得的偏移序列可以回归出这个速率，失联期间据此外推：
    · `_record_drift_sample` —— 正常期持续记录 (墙上时间, 测得偏移) 样本；
    · `_estimate_drift` —— 线性回归出漂移率（秒/秒），并钳制在 `_DRIFT_MAX_PPM` 以内
      （防异常样本导致外推发散）；
    · `_enter_holdover` / `_exit_holdover` —— 进入与退出保持模式；
    · `_update_holdover_offset` —— 保持期间按漂移率外推当前偏移，超过最长保持时长
      置 `_holdover_expired`（下游据此知道精度已不可信）。

■ 为什么漂移率要钳制
  一次异常样本（例如网络抖动导致 offset 跳到 100 秒）若不钳制，回归出的漂移率会大到
  外推几分钟就偏出天际。**上限是安全护栏，不是精度优化**。

■ 与其它域的关系
  · 进入/退出保持时调 `alarm` 域发告警（这是"上游全断"最需要让人知道的事件）。
  · 读主模块的 cfg / `_time_offset` / `_offset_lock`，全部按 `ns.xxx` 属性访问。
  · modbus 域读 `_holdover` / `_holdover_expired` 判断时间质量是否降级；
    api_status 与 /metrics 也读它们 —— 域外一律 `holdover.xxx`。

■ 与主模块的约定（详见 alarm.py 文件头的完整说明）
  1) 本域状态在本文件内是普通模块级全局；**域外一律以 `holdover.xxx` 访问**；
  2) 仍留在主模块的东西一律按属性写 `ns.xxx`；
  3) `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
     **不得在导入期访问 ns 的任何属性**。
"""
import logging
import time  # 漂移样本时间戳与保持时长计算

import alarm  # 进入/退出保持时触发告警
import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）


def _record_drift_sample(offset: float):
    """记录一次成功同步的偏移样本（墙上时间戳 + 偏移），供漂移率估算使用。"""
    now = time.time()
    _drift_samples.append((now, offset))
    # 仅保留窗口内的样本，防止内存无限增长
    cutoff = now - _DRIFT_WINDOW_S
    while _drift_samples and _drift_samples[0][0] < cutoff:
        _drift_samples.pop(0)  # 弹出最旧样本

def _estimate_drift() -> float:
    """用最近样本的最小二乘线性回归估算本地时钟漂移率（秒/秒）。

    原理：相邻两次同步的偏移变化主要来自本地晶振漂移，
    回归斜率即"本地时钟每秒偏离真实时间多少秒"。
    样本不足（<2 个或时间跨度 <300s）时返回 0（按零漂移外推）。
    """
    if len(_drift_samples) < 2:
        return 0.0
    ts = [s[0] for s in _drift_samples]
    os_ = [s[1] for s in _drift_samples]
    span = ts[-1] - ts[0]
    if span < 300.0:
        return 0.0  # 时间跨度太短，回归结果不可靠
    n = len(ts)
    t_mean = sum(ts) / n  # 时间均值
    o_mean = sum(os_) / n  # 偏移均值
    num = sum((t - t_mean) * (o - o_mean) for t, o in zip(ts, os_))  # 协方差分子
    den = sum((t - t_mean) ** 2 for t in ts)  # 方差分母
    if den <= 0:
        return 0.0
    drift = num / den  # 回归斜率 = 漂移率（秒/秒）
    max_drift = _DRIFT_MAX_PPM / 1_000_000.0  # 钳制上限（秒/秒）
    return max(-max_drift, min(max_drift, drift))

def api_drift() -> dict:
    """返回漂移率监控数据（供 Dashboard 小卡片 + /api/drift 端点）。

    指标说明：
    - ppm（parts per million）：秒/秒 × 1e6。±20 ppm 是普通 PC 晶振典型范围，
      ±1 ppm 是 TCXO（温度补偿晶振）水平，±0.01 ppm 是 OCXO（恒温晶振）水平。
    - 漂移率正 = 本地钟偏快，负 = 本地钟偏慢。
    - samples_count：参与回归的样本数（>=2 才有效）。
    - span_seconds：样本时间跨度（>=300s 才有效）。
    """
    drift_s_per_s = _estimate_drift()  # 返回值已经过 ±_DRIFT_MAX_PPM 钳制
    ppm = round(drift_s_per_s * 1_000_000, 3)
    samples = _drift_samples
    if samples:
        span = samples[-1][0] - samples[0][0]
    else:
        span = 0.0
    return {
        "drift_s_per_s": drift_s_per_s,
        "drift_ppm": ppm,
        "samples_count": len(samples),
        "span_seconds": round(span, 1),
        "valid": len(samples) >= 2 and span >= 300.0,  # 有效回归的前提条件
        "holdover_current_drift_ppm": round(_holdover_drift * 1_000_000, 3),  # holdover 状态下用的漂移率
    }

def _enter_holdover(offset: float):
    """进入 holdover 保持状态：冻结基准偏移 + 记录估算漂移率，开始外推授时。

    触发 WARNING 级别告警，供运维实时感知"上游全部失联"事件。
    （与 holdover_expired 的 ERROR 告警区分：WARNING=开始保持，ERROR=保持太久精度不可信）
    """
    global _holdover, _holdover_since, _holdover_base_offset, _holdover_drift, _holdover_expired
    if _holdover:
        return  # 已在 holdover 状态，不重复进入
    _holdover = True  # 标记进入 holdover
    _holdover_since = time.time()  # 记录进入时刻
    _holdover_base_offset = offset  # 以失联前最后一次偏移为外推基准
    _holdover_drift = _estimate_drift()  # 估算漂移率（样本不足时为 0）
    _holdover_expired = False  # 重置过期标志
    logging.warning(
        "上游全部失联，进入 holdover 保持模式：基准偏移 %+.3fs，估算漂移率 %+.2f ppm，"
        "最长保持 %d 小时", offset, _holdover_drift * 1_000_000, int(ns.cfg.get("holdover_max_hours", 8)))
    alarm.trigger_alarm("WARNING", "上游全部失联（进入 holdover）",
                  f"所有上游服务器均同步失败，已进入本地时钟保持模式。"
                  f"基准偏移 {offset:+.3f}s，漂移率 {_holdover_drift*1_000_000:+.2f} ppm，"
                  f"最长保持 {int(ns.cfg.get('holdover_max_hours', 8))} 小时")

def _exit_holdover():
    """退出 holdover 保持状态（上游恢复同步时调用）。

    触发 INFO 级别告警（Webhook/SMTP 会按 level 处理），供运维知道"刚才失联了多久"。
    """
    global _holdover, _holdover_expired
    if not _holdover:
        return
    duration = time.time() - _holdover_since
    _holdover = False  # 清除 holdover 标志
    _holdover_expired = False  # 清除过期标志
    logging.info("上游恢复同步，退出 holdover 保持模式（保持时长 %.1f 分钟）", duration / 60)
    alarm.trigger_alarm("INFO", "上游恢复同步（退出 holdover）",
                  f"保持时长 {duration/60:.1f} 分钟，最后偏移 {ns._time_offset:+.3f}s")
    # 故障闭环：holdover 相关的两条条件态告警此刻都该解除。
    # clear_alarm 在无进行中告警时不发通知，所以这里可以无脑调用两条。
    # 「保持超时」也用同一时刻解除 —— 上游既然回来了，精度不可信的判断随之失效。
    alarm.clear_alarm("上游全部失联（进入 holdover）",
                      f"上游已恢复，保持时长 {duration/60:.1f} 分钟")
    alarm.clear_alarm("holdover 保持超时", "上游已恢复同步，授时精度恢复正常")

# ----------------------------------------------------------------------
# 给新手：断网期间每隔一会儿被调一次，按"本机钟每秒偏多少"把偏差
# 往后推一点，报时就继续用这个推算值。
# 下面那个 if 是安全线：一旦断网超过设定时长（默认 8 小时），就把
# "时间已不可信"标记打开并发一次告警，提醒人来查网络。
# ----------------------------------------------------------------------
def _update_holdover_offset():
    """holdover 期间按漂移率外推当前偏移，并检查保持时长是否超限。

    外推公式：offset(t) = base_offset + drift × (t - holdover_since)
    超出 holdover_max_hours 后标记精度失效并告警一次（不停止授时，
    因为"不太准的时间"通常优于"完全没时间"）。
    """
    global _holdover_expired
    if not _holdover:
        return
    now = time.time()
    elapsed = now - _holdover_since  # 距进入 holdover 的秒数
    with ns._offset_lock:
        ns._time_offset = _holdover_base_offset + _holdover_drift * elapsed  # 外推偏移
    max_s = float(ns.cfg.get("holdover_max_hours", 8)) * 3600  # 最大保持秒数
    if elapsed > max_s and not _holdover_expired:
        _holdover_expired = True  # 标记精度失效
        alarm.trigger_alarm("ERROR", "holdover 保持超时",
                      f"上游失联已超过 {max_s/3600:.0f} 小时，授时精度不再可信，请检查网络/上游配置")

_DRIFT_MAX_PPM = 5000.0     # 漂移率钳制上限（ppm），防止异常样本导致外推发散

_DRIFT_WINDOW_S = 7200.0    # 漂移估算样本窗口（秒），只用最近 2 小时内的样本

# ---- holdover 运行态 ----
_drift_samples = []         # 最近成功同步的 (墙上时间戳, 偏移秒) 样本，用于估算本地时钟漂移率

# 是否处于 holdover 保持模式（上游全部失联后本地保持）
_holdover = False           # 是否处于 holdover（上游全断保持）状态

# 进入 holdover 的 Unix 时间戳
_holdover_since = 0.0       # 进入 holdover 的墙上时间戳

# holdover 基准偏移（失联前最后一次偏移，外推公式的基准）
_holdover_base_offset = 0.0 # 进入 holdover 时的偏移量（外推基准）

# holdover 估算的漂移率（秒/秒，由 _estimate_drift() 回归得出）
_holdover_drift = 0.0       # 估算的本地时钟漂移率（秒/秒，正值=本机越走越慢）

# holdover 是否超过最大保持时长（精度不再可信）
_holdover_expired = False   # holdover 已超过最大保持时长（精度不再可信）
