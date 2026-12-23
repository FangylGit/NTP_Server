# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】专门管"时间怎么写出来"的小工具
# ======================================================================
# 程序里到处要显示时间（日志、面板、导出文件名），如果每个地方各写各的，
# 格式很容易不一致，所以统一放在这里。
# 三个小函数：fmt_dt 把一串数字变成"2026-11-15 09:30:00"这样的文字；
# fmt_stamp 变成"20261115_093000"这种适合放进文件名的写法；
# parse_ts_arg 反过来，把面板上填的日期文字或数字变回程序能算的数。
# 关键判断：遇到空的、看不懂的值，不报错也不乱猜，而是返回空串或 None
# （等于"这一项不筛选"），避免把整个页面弄崩。
# ======================================================================
"""时间格式化与解析（单一数据源）：替代散落在各模块的 strftime 手抄。

纯工具模块，不 `import ntp_server`（无 `ns` 依赖），故不进 DOMAIN_MODULES，
只在 build_release.py 的 EXE_SOURCE_FILES["ntp_server"] 登记（与 ziputil / csv_export 同列）。
"""
import datetime as _dt
import logging  # parse_ts_arg 解析失败时记 debug
import time as _time

_DT_FMT = "%Y-%m-%d %H:%M:%S"
_STAMP_FMT = "%Y%m%d_%H%M%S"


# ----------------------------------------------------------------------
# 给新手：把"从 1970 年起算的秒数"变成人能看懂的日期时间文字。
# 下面第一个 if 专门处理空值和 0，直接返回空串；try 里做真正换算，
# 万一传进来的东西根本不是数字，except 也返回空串，而不是让页面报错。
# ----------------------------------------------------------------------
def fmt_dt(ts=None) -> str:
    """时间戳(秒，int/float/str) -> 'YYYY-MM-DD HH:MM:SS'（本地时区）。缺省取当前时刻。

    空值（"" / 0 / "0"）统一返回空串；None 视为"现在"（便于直接替代
    `datetime.now().strftime("%Y-%m-%d %H:%M:%S")`）。非法值也返回空串而非抛异常，
    调用方无需为每个可能为空的字段加守卫。
    """
    if ts is None:
        ts = _time.time()  # 缺省取当前时刻（与 datetime.now() 等价）
    elif ts in ("", 0, "0"):
        return ""
    try:
        return _dt.datetime.fromtimestamp(float(ts)).strftime(_DT_FMT)
    except (ValueError, OSError, OverflowError, TypeError):
        return ""


def fmt_stamp(ts=None) -> str:
    """'YYYYMMDD_HHMMSS' 文件名时间戳；ts 缺省取当前时刻。

    替代 `datetime.now().strftime("%Y%m%d_%H%M%S")` / `time.strftime("%Y%m%d_%H%M%S")`。
    空值/0 返回空串，与 fmt_dt 的容错语义保持一致（避免 0 被当作"当前时刻"）。
    """
    if ts is None:
        base = _dt.datetime.now()
    elif ts in ("", 0, "0"):
        return ""  # 与 fmt_dt 一致：空值/0 返回空串
    else:
        base = _dt.datetime.fromtimestamp(float(ts))
    return base.strftime(_STAMP_FMT)


# ----------------------------------------------------------------------
# M9：其余散落格式也收敛到单一真源，避免各模块手抄不同 strftime 模板。
# 下面的变体统一做"空值/非法值返回空串"的容错，与 fmt_dt 一致。
# ----------------------------------------------------------------------
def fmt_dt_min(ts=None) -> str:
    """'YYYY-MM-DD HH:MM'（到分钟的日期时间，面板概览用）。None 取当前时刻。"""
    if ts is None:
        ts = _time.time()
    elif ts in ("", 0, "0"):
        return ""
    try:
        return _dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M")
    except (ValueError, OSError, OverflowError, TypeError):
        return ""


def fmt_date(ts=None) -> str:
    """'YYYY-MM-DD' 纯日期。None 取当前时刻。"""
    if ts is None:
        ts = _time.time()
    elif ts in ("", 0, "0"):
        return ""
    try:
        return _dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d")
    except (ValueError, OSError, OverflowError, TypeError):
        return ""


def fmt_iso(ts=None) -> str:
    """'YYYY-MM-DDTHH:MM:SS'（ISO 不含时区，提交记录/审计链头用）。None 取当前时刻。"""
    if ts is None:
        ts = _time.time()
    elif ts in ("", 0, "0"):
        return ""
    try:
        return _dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%dT%H:%M:%S")
    except (ValueError, OSError, OverflowError, TypeError):
        return ""


def fmt_hms(ts=None) -> str:
    """'HH:MM:SS' 纯时刻（安装日志行前缀等用）。None 取当前时刻。"""
    if ts is None:
        ts = _time.time()
    elif ts in ("", 0, "0"):
        return ""
    try:
        return _dt.datetime.fromtimestamp(float(ts)).strftime("%H:%M:%S")
    except (ValueError, OSError, OverflowError, TypeError):
        return ""


def parse_ts_arg(v):
    """把面板/接口传来的时间筛选参数解析成时间戳；无法识别时返回 None（=不筛该项）。

    为什么容忍多种写法而不是只收一种：
      · 面板的 datetime-local 控件给 "2026-09-30T14:30"
      · 手写 URL / 脚本通常给 "2026-09-30 14:30:00" 或 "2026-09-30"
      · 自动化集成给 epoch 秒
    只认其中一种，另外两种就会**静默失效**（返回未筛选的全量数据），
    而"筛选没生效"看起来和"这段时间确实没告警"一模一样，是最难发现的一类错觉。
    故这里一律宽松解析，解析失败也返回 None 而非抛异常。
    """
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip().replace("T", " ")
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
                "%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M", "%Y/%m/%d"):
        try:
            return _dt.datetime.strptime(s, fmt).timestamp()
        except ValueError:
            continue
    try:  # 最后再试 epoch 字符串
        return float(s)
    except (TypeError, ValueError):
        logging.debug("无法解析时间参数: %r（该项筛选将被忽略）", v)
        return None
