# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】从 GPS / 北斗接收机直接拿时间
# ======================================================================
# 默认时间来源是互联网上的标准钟。如果现场接了 GPS/北斗模块（通过串口
# 连到电脑），就可以不依赖网络，直接从卫星信号里读时间，精度更高。
# 大致流程：按设置打开那个串口 → 不停读模块发来的文本行 → 只认带时间、
# 且"定位有效"的那几行 → 把年 / 月 / 日 / 时 / 分 / 秒解析出来 →
# 交给上层去校准本机时钟。
# 默认关闭；没接设备、串口打不开、信号还没定位好时，程序继续用原来的
# 网络对时，不会因此报错退出。
# 关键判断：只有读到"定位有效"的语句才采信时间，否则宁可跳过这一行。
# ======================================================================
"""参考源域（P3 拆分）：Stratum-1 参考源接入（GPS/北斗 NMEA 串口）。

本模块由 ntp_server.py 预留的"参考源"职责而来，是**同一个进程内的一个域**，不是独立服务。
它负责从 GPS/北斗模块的串口读取 NMEA 语句（如 $GNRMC / $GPGGA / $GPRMC / $BDGGA），
解析出最近一次**有效定位**的 UTC 时间，供上层把本机时钟直接校正成 Stratum-1 授时源
（不再依赖上游网络 NTP，断网也能保持高精度本地时间）。

与主模块的约定（详见 alarm.py / modbus.py 文件头的完整说明，这里复述关键三条）
----------------------------------------------------------------------------
1) 本模块顶部 `import ntp_server as ns` 是循环引用，靠 ntp_server.py 顶部的
   模块别名守卫（`sys.modules["ntp_server"] = sys.modules["__main__"]`）成立；
   **不得在导入期访问 ns 的任何属性**——那时主模块还没执行完，`ns.cfg` 尚不存在，
   顶层访问会直接 AttributeError 把整套导入打挂。所以本文件顶层只定义函数/常量/
   模块级全局变量（带默认值），所有 `ns.cfg.get(...)` 一律发生在**函数调用期**。
2) 仍留在主模块的东西（cfg / 时钟查询函数等）一律写 `ns.xxx` 且按属性访问：
   测试与运行期都会整体替换 `cfg`（`ns.cfg = dict(ns.DEFAULTS)`），
   `from ntp_server import cfg` 拿到的是当时的对象快照，之后主模块换字典就失联。
3) 需要访问其它域（storage / licensing / alarm …）时，在本模块**函数内部**写
   `import storage` 这类局部导入，不要在这里文件头导入其它域。本域目前不依赖其它域，
   故未出现此类局部导入，但约定保留。

设计要点（为什么这么写）
------------------------
- 串口库 `pyserial` 可能没装：因此 `import serial` 只放在**读取线程内部**，导入失败
  时记 error 日志、保持禁用、绝不抛异常打挂主流程（兜底原则见各 except）。
- 读取线程 daemon=True；`serial.readline()` 配超时，循环里异常只记日志、线程不退出，
  保证"单个组件异常不应该让主流程崩掉"。
- NMEA 只给 UTC 时分秒，日期在 RMC 的 `ddmmyy` 字段里、GGA 里没有日期；
  组合 POSIX 秒统一用 `datetime.timezone.utc`，**绝不**用本地时区（否则会差时区偏移，
  把授时基准带偏）。GGA 缺日期时用"系统当天的 UTC 日期"凑——这是纯软件授时，
  日期错一天也只影响 GGA 这条，RMC 自带日期不受影响。
- 关于 PPS：Windows 下没有内核 PPS 接口（不像 Linux 的 /dev/pps0 + RFC 2783），
  本实现只能做到"串口报文到达时刻"级别的软件时间戳，精度远达不到硬件 PPS 的微秒级。
  所以 `refclock_pps=True` 时我们**诚实**地只在状态里标记 `pps_requested=True`
  并记一条 warning 说明当前不支持，不假装实现了硬件 PPS。

状态字典（refclock_status 返回值）字段说明见该函数文档字符串。
"""
import logging  # 运行日志（ERROR/WARNING 可被 Windows 事件日志捕获）
import threading  # 读取线程 + 校验计数锁
import time  # 定位时间戳与超龄判定
from datetime import datetime  # UTC 时间组合（timezone.utc）
from datetime import timezone  # 明确使用 UTC，避免本地时区偏差

import ntp_server as ns  # 主模块（配置与状态按属性访问；详见文件头约定第 1、2 条）


# ======================================================================
# 模块级全局状态（带默认值；顶层禁止访问 ns.*，见文件头）
# 这些是本域自己的状态，正常读写即可，不需要 ns. 前缀（约定第 1 条）。
# ======================================================================
_refclock_running = False          # 读取线程是否处于活动态（最终以 _thread.is_alive() 为准）
_thread = None             # 读取线程对象（None 表示未启动）
_ser = None                # 已打开的串口对象（供 stop 时关闭）
_stop_event = threading.Event()  # 停止信号：置位后读取循环优雅退出
_lock = threading.Lock()   # 保护下面几个计数/状态字段的互斥锁

# ---- 定位/运行状态（面板与 get_reference_time 的取值来源）----
_has_fix = False           # 当前是否持有有效定位
_ref_utc = None            # 最近一次有效定位的 UTC POSIX 秒（float）；无定位为 None
_last_fix_ts = 0.0         # 收到最近一次有效定位时的 time.time()（墙上时钟）
_satellites = 0            # 最近一次 GGA 报告的使用卫星数
_last_sentence = ""        # 最近一条收到的原始 NMEA 语句（便于排查串口噪声）
_sentences_ok = 0          # 校验和通过且被识别的语句计数（RMC/GGA）
_sentences_bad = 0         # 校验和失败或无法识别的语句计数
_error = ""                # 最近一次错误文本（串口打不开、pyserial 缺失等）
_pps_requested = False     # 配置是否要求 PPS（仅标记，本实现不支持硬件 PPS）


# ======================================================================
# NMEA 解析（纯函数部分：不依赖串口、不依赖 ns，方便单测）
# ======================================================================
def nmea_checksum_ok(line: str) -> bool:
    """校验 NMEA 语句的异或校验和。

    NMEA 格式：`$<body>*<XX>`，其中 XX 是 body 部分（不含 `$` 与 `*`）逐字节异或的
    十六进制结果。这里用 rfind('*') 而不用 split，是因为 body 内部可能含有逗号之外的
    字符，且要兼容行尾带 \\r\\n 的情况（先 strip）。校验和不通过一律返回 False，
    调用方据此把这条语句计入 sentences_bad。
    """
    line = line.strip()
    if not line.startswith("$"):
        return False
    star = line.rfind("*")
    if star == -1 or star + 2 >= len(line):
        # 没有 *XX 校验段：非法语句
        return False
    body = line[1:star]
    try:
        expected = int(line[star + 1:star + 3], 16)
    except ValueError:
        return False
    calc = 0
    for ch in body:
        calc ^= ord(ch)
    return calc == expected


def nmea_lat_lon(raw: str, hemi: str) -> float | None:
    """把 NMEA 的 `ddmm.mmmm`（经度可能是 `dddmm.mmmm`）+ 半球字母转成十进制度。

    NMEA 纬度是 ddmm.mmmm（度+分，各 2 位分），经度是 dddmm.mmmm（3 位度）。
    做法：小数点前的整段，前 `len-2` 位是度，最后 2 位是分；分再带上小数部分。
    南纬(S)/西经(W) 取负，其余为正。任何字段为空或格式非法都返回 None
    （解析不到坐标时不瞎填 0.0，避免把"无定位"伪装成"赤道定位"）。
    """
    if not raw or not hemi:
        return None
    if "." not in raw:
        return None
    try:
        deg_str, min_str = raw.split(".", 1)
        if len(deg_str) < 3:
            # 度+分至少要有 3 位整数字（如 "4807"），否则不是合法 NMEA 坐标
            return None
        deg = int(deg_str[:-2])
        minutes = float(deg_str[-2:] + "." + min_str)
    except (ValueError, IndexError):
        return None
    value = deg + minutes / 60.0
    if hemi.upper() in ("S", "W"):
        value = -value
    elif hemi.upper() not in ("N", "E"):
        # 半球字母非法（既不是 N/E/S/W）：坐标不可信，返回 None
        return None
    return value


def _nmea_time_to_posix(time_str: str, date_str: str | None = None) -> float | None:
    """把 NMEA 的 UTC 时分秒（+ 可选 ddmmyy 日期）组合成 POSIX 秒（UTC）。

    time_str 形如 `hhmmss.sss`；date_str 形如 `ddmmyy`（RMC 才有，GGA 没有）。
    没有日期时用"系统当前的 UTC 日期"凑——这是纯软件授时，日期精度有限，
    但主授时走 RMC（自带日期）不受影响。统一用 timezone.utc，**不用本地时区**，
    否则会差一个时区偏移，把 Stratum-1 基准整体带偏。返回 None 表示时间字段非法。
    """
    if not time_str or len(time_str) < 6:
        return None
    try:
        hh = int(time_str[0:2])
        mm = int(time_str[2:4])
        ss = float(time_str[4:])  # 可能带小数秒
    except ValueError:
        return None
    try:
        if date_str and len(date_str) == 6:
            dd = int(date_str[0:2])
            mo = int(date_str[2:4])
            yy = 2000 + int(date_str[4:6])  # NMEA 用两位年，默认 2000~2099
            dt = datetime(yy, mo, dd, hh, mm, int(ss),
                          int((ss - int(ss)) * 1_000_000), tzinfo=timezone.utc)
        else:
            # GGA 没有日期：用今天（UTC）的日期兜底
            now = datetime.now(timezone.utc)
            dt = datetime(now.year, now.month, now.day, hh, mm, int(ss),
                          int((ss - int(ss)) * 1_000_000), tzinfo=timezone.utc)
    except ValueError:
        return None
    return dt.timestamp()


def parse_nmea_sentence(line: str) -> dict | None:
    """解析一条 NMEA 语句，返回结构化 dict；非 RMC/GGA 或校验和不过则返回 None。

    返回的 dict：
      RMC（$..RMC）：{"type":"RMC","utc":<POSIX秒>,"date":"YYYY-MM-DD",
                      "time":"HH:MM:SS","status":"A"|"V","lat":..,"lon":..}
                    status != "A" 表示无效定位（接收机给了时间但没锁定）。
      GGA（$..GGA）：{"type":"GGA","utc":<POSIX秒>,"sats":<int>,
                      "fix_quality":<int>,"alt":..,"lat":..,"lon":..}
                    fix_quality == 0 表示无定位。
      其它语句（GSV/GSV/VTG/…）返回 None——本域只关心能给出定位与时间的两类。
    注意这是纯函数：不碰串口、不碰 ns、不改任何模块全局，方便单测与复用。
    """
    line = line.strip()
    if not line.startswith("$"):
        return None
    if not nmea_checksum_ok(line):
        # 校验和不过：直接丢，调用方会把它计入 sentences_bad
        return None
    star = line.rfind("*")
    body = line[1:star]
    parts = body.split(",")
    if not parts:
        return None
    talker = parts[0]  # 形如 GNRMC / GPGGA / BDGGA
    # 话题前缀可能是 GN/GP/BD… 第 3 个字符起才是语句类型（RMC/GGA）
    if len(talker) < 3:
        return None
    sentence_type = talker[2:]
    if sentence_type == "RMC":
        return _parse_rmc(parts)
    if sentence_type == "GGA":
        return _parse_gga(parts)
    # 其它语句类型：本域不关心
    return None


def _parse_rmc(parts: list) -> dict | None:
    """解析 RMC：parts[0]=G?RMC，1=UTC时间，2=状态A/V，3=纬度，4=半球，
    5=经度，6=半球，9=日期(ddmmyy)。缺字段直接返回 None（不瞎填）。"""
    # RMC 至少需要到日期字段（索引 9），否则视为截断/非法
    if len(parts) < 10:
        return None
    time_str = parts[1]
    status = parts[2]
    lat = nmea_lat_lon(parts[3], parts[4])
    lon = nmea_lat_lon(parts[5], parts[6])
    date_str = parts[9]
    utc = _nmea_time_to_posix(time_str, date_str)
    if utc is None:
        return None
    date_human = ""
    time_human = ""
    if date_str and len(date_str) == 6:
        try:
            date_human = "20%02d-%02d-%02d" % (
                int(date_str[4:6]), int(date_str[2:4]), int(date_str[0:2]))
        except ValueError:
            date_human = ""
    if time_str and len(time_str) >= 6:
        time_human = "%s:%s:%s" % (time_str[0:2], time_str[2:4], time_str[4:6])
    return {
        "type": "RMC",
        "utc": utc,
        "date": date_human,
        "time": time_human,
        "status": status,   # "A"=有效定位，"V"=无效
        "lat": lat,         # None 表示坐标字段为空
        "lon": lon,
    }


def _parse_gga(parts: list) -> dict | None:
    """解析 GGA：parts[0]=G?GGA，1=UTC时间，2=纬度，3=半球，4=经度，5=半球，
    6=定位质量，7=卫星数，9=海拔高度。GGA 无日期，_nmea_time_to_posix 用当天 UTC 兜底。"""
    if len(parts) < 10:
        return None
    time_str = parts[1]
    lat = nmea_lat_lon(parts[2], parts[3])
    lon = nmea_lat_lon(parts[4], parts[5])
    try:
        fix_quality = int(parts[6]) if parts[6] else 0
        sats = int(parts[7]) if parts[7] else 0
        alt = float(parts[9]) if parts[9] else 0.0
    except ValueError:
        return None
    utc = _nmea_time_to_posix(time_str)  # 无日期：用当天 UTC
    if utc is None:
        return None
    return {
        "type": "GGA",
        "utc": utc,
        "sats": sats,
        "fix_quality": fix_quality,  # 0=无定位
        "alt": alt,
        "lat": lat,
        "lon": lon,
    }


# ======================================================================
# 解析结果落库（写入模块级定位状态）——只在读取线程里调用
# ======================================================================
def _handle_line(line: str) -> None:
    """处理一条从串口读到的原始行：解析、计数、按需刷新定位状态。

    计数用 _lock 保护（sentences_ok/bad 会被读取线程写、被状态接口读）。
    解析失败计入 bad；成功计入 ok，并进一步判断是否构成"有效定位"以刷新 _ref_utc。
    """
    global _last_sentence, _sentences_ok, _sentences_bad
    _last_sentence = line
    parsed = parse_nmea_sentence(line)
    if parsed is None:
        with _lock:
            _sentences_bad += 1
        return
    with _lock:
        _sentences_ok += 1
    _update_fix(parsed)


def _update_fix(parsed: dict) -> None:
    """根据一条解析后的 RMC/GGA 刷新定位状态。

    设计取舍：只有"有效定位"才刷新 _ref_utc / _has_fix / _last_fix_ts；
    遇到无效帧（RMC status=V 或 GGA fix_quality=0）**不**把已有定位清零，
    避免一帧噪声就让 Stratum-1 授时基准瞬间丢失（授时抖动比短暂无效更糟）。
    超龄判定交给 get_reference_time()，那里按 max_age 决定当前还能不能拿这个时间授时。
    """
    global _has_fix, _ref_utc, _last_fix_ts, _satellites
    if parsed["type"] == "RMC":
        valid = (parsed.get("status") == "A")
        if valid:
            _ref_utc = parsed["utc"]
    elif parsed["type"] == "GGA":
        valid = (parsed.get("fix_quality", 0) != 0)
        if valid:
            _ref_utc = parsed["utc"]
            _satellites = parsed.get("sats", 0)
    else:
        return
    if valid:
        _has_fix = True
        _last_fix_ts = time.time()


# ======================================================================
# 读取线程
# ======================================================================
def _read_loop() -> None:
    """参考源读取线程主体。

    `import serial` 放在线程内部而非文件头：pyserial 可能未安装，若放文件头，
    整个模块导入期就会抛 ImportError 打挂主流程。这里导入失败就记日志、保持禁用、
    线程直接结束（_refclock_running 随之变 False），不影响别的域。
    串口用 timeout=1.0 的阻塞读，循环检查 _stop_event，异常只记日志不退出。
    """
    global _refclock_running, _ser, _error
    try:
        import serial  # 局部导入：未安装时降级而非崩溃
    except Exception as exc:
        _error = "pyserial 未安装：%s" % exc
        logging.error("参考源：无法导入 pyserial（%s），参考源不可用；请先 pip install pyserial",
                      exc)
        return

    port = ns.cfg.get("refclock_port", "")
    try:
        baud = int(ns.cfg.get("refclock_baud", 9600))
    except (ValueError, TypeError):
        baud = 9600
    if not port:
        _error = "未配置串口端口（refclock_port 为空）"
        logging.error("参考源：refclock_port 为空，无法打开串口")
        return
    try:
        _ser = serial.Serial(port, baud, timeout=1.0)
    except Exception as exc:  # 兜底：串口被占用/不存在都不能打挂主流程
        _error = "打开串口失败：%s" % exc
        logging.error("参考源：打开串口 %s @ %d 失败：%s", port, baud, exc)
        return

    logging.info("参考源：已打开串口 %s @ %d，开始读取 NMEA", port, baud)
    try:
        while not _stop_event.is_set():
            try:
                raw = _ser.readline()
            except Exception as exc:  # 兜底：读串口异常只记日志，继续读下一帧
                logging.warning("参考源：读取串口异常：%s", exc)
                if _stop_event.is_set():
                    break
                continue
            if not raw:
                # 超时返回空行：继续循环（同时顺带检查停止信号）
                continue
            try:
                line = raw.decode("ascii", "replace").strip()
            except Exception:
                line = ""
            if not line:
                continue
            try:
                _handle_line(line)
            except Exception as exc:  # 兜底：单条语句解析异常不影响整体读取
                logging.debug("参考源：处理语句异常：%s", exc)
    finally:
        # 无论正常退出还是异常，确保串口被关掉，避免句柄泄漏
        try:
            if _ser is not None:
                _ser.close()
        except Exception:  # 兜底：关闭失败无所谓，不能在这里再抛
            pass
        _ser = None


def _maybe_warn_pps() -> None:
    """若配置要求 PPS，诚实标记并记 warning。

    Windows 没有内核 PPS 接口（不像 Linux 的 /dev/pps0 + RFC 2783），
    本实现只能做到"串口报文到达时刻"级别的软件时间戳，精度远达不到硬件 PPS 的微秒级。
    所以这里只置位 _pps_requested 并警告，绝不假装实现了硬件 PPS。
    """
    global _pps_requested
    if ns.cfg.get("refclock_pps", False):
        _pps_requested = True
        logging.warning(
            "参考源：refclock_pps=True 已请求，但 Windows 下无内核 PPS 接口，"
            "本实现仅提供串口报文到达时刻的软件时间戳，精度远不达硬件 PPS 微秒级；"
            "PPS 目前仅为标记，未做硬件级实现")


# ======================================================================
# 公开 API（函数名严格对齐，供 ntp_server.py 接线）
# ======================================================================
def start_refclock() -> None:
    """启动参考源读取线程；未启用时**什么都不做**（零开销）。

    判定"启用"必须发生在调用期读 ns.cfg（顶层不能碰 ns）。线程已活动时也直接返回，
    保证重复调用安全。启用且端口为空/库缺失等情况由 _read_loop 内部降级处理。
    """
    global _refclock_running, _thread
    if not ns.cfg.get("refclock_enabled", False):
        # 未启用：零开销空操作，连线程都不起
        return
    if _thread is not None and _thread.is_alive():
        # 已经在跑：不重复启动
        return
    _maybe_warn_pps()
    _stop_event.clear()
    _refclock_running = True
    _thread = threading.Thread(target=_read_loop, daemon=True)
    _thread.start()


def stop_refclock() -> None:
    """停止并释放串口。幂等：可重复调用，无副作用。

    置位 _stop_event 让读取循环退出；若串口开着，readline 带超时会在 1s 内返回并走到
    退出路径（finally 里关串口）。join 带超时避免主流程卡死。重复调用时线程已 None/已死，
    直接放行。
    """
    global _refclock_running, _thread, _ser
    _stop_event.set()
    t = _thread
    if t is not None and t.is_alive():
        try:
            t.join(timeout=2.0)
        except Exception:  # 兜底：join 不应抛，但保险起见
            pass
    _thread = None
    _refclock_running = False
    # 线程已退出，其 finally 会关串口；这里再兜底清一次引用
    try:
        if _ser is not None:
            _ser.close()
    except Exception:
        pass
    _ser = None


def reload_refclock() -> None:
    """配置热重载后按需重启：启用了就确保在跑，没启用就确保停下。

    主模块改完 ns.cfg 后调用本函数即可，不需要关心之前的状态。
    """
    enabled = ns.cfg.get("refclock_enabled", False)
    if enabled:
        if not (_thread is not None and _thread.is_alive()):
            start_refclock()
    else:
        if _thread is not None and _thread.is_alive():
            stop_refclock()


def refclock_status() -> dict:
    """返回参考源运行状态字典（供 Web 面板 /status 接口展示）。

    字段：
      enabled      配置是否启用
      type         参考源类型（默认 "nmea"）
      port         串口端口（如 "COM3"）
      baud         波特率
      running      读取线程是否仍在活动（以 is_alive 为准，最真实）
      has_fix      当前是否持有有效定位
      last_fix_ts  最近一次有效定位的 time.time()（0 表示从未）
      satellites   最近一次 GGA 报告的卫星数
      last_sentence 最近一条原始语句
      sentences_ok / sentences_bad  校验通过 / 失败的语句计数
      fix_age_s    当前距最近有效定位的秒数（无定位为 None）
      error         最近一次错误文本
      pps_requested 是否请求了 PPS（仅标记，见 _maybe_warn_pps）
    """
    global _last_fix_ts
    age = None
    if _last_fix_ts > 0:
        age = time.time() - _last_fix_ts
    return {
        "enabled": bool(ns.cfg.get("refclock_enabled", False)),
        "type": ns.cfg.get("refclock_type", "nmea"),
        "port": ns.cfg.get("refclock_port", ""),
        "baud": ns.cfg.get("refclock_baud", 9600),
        "running": bool(_thread is not None and _thread.is_alive()),
        "has_fix": _has_fix,
        "last_fix_ts": _last_fix_ts,
        "satellites": _satellites,
        "last_sentence": _last_sentence,
        "sentences_ok": _sentences_ok,
        "sentences_bad": _sentences_bad,
        "fix_age_s": age,
        "error": _error,
        "pps_requested": _pps_requested,
    }


def get_reference_time() -> float | None:
    """返回最近一次**有效定位**的 UTC POSIX 时间戳；无定位或超龄返回 None。

    上层拿它直接校正本机时钟（Stratum-1 授时）。超龄判定读 refclock_max_age_s：
    超过该秒数没收到新有效定位，就认为这个基准已不可信，返回 None（上层应回退到
    holdover / 上游 NTP）。注意：返回的是定位本身的 UTC 时刻，不是"现在"的时刻。
    """
    if not _has_fix or _ref_utc is None:
        return None
    age = time.time() - _last_fix_ts
    if age > ns.cfg.get("refclock_max_age_s", 5.0):
        # 超龄：基准过期，不能拿去授时
        return None
    return _ref_utc
