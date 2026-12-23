# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】把日志顺手抄送一份到别的机器
# ======================================================================
# 程序自己会把日志写在本地 logs 文件夹。有些单位要求日志必须集中存到
# 专门的日志服务器，便于审计，也防止本机出事后日志一起丢。
# 大致流程：程序里每写一条日志 → 这里先塞进一个"待发送队列"就立刻返回
# → 后台线程慢慢把队列里的消息发到设置好的日志服务器。
# 为什么要绕一圈用队列：万一对端机器卡了或网络不通，也绝不能拖慢
# 正在给人报时的主程序；队列满了就丢掉新日志，优先保证授时不卡。
# 关键判断：设置里没启用、或者这条日志不够重要（比如调试信息）时，
# 不会被转发。
# ======================================================================
"""Syslog 转发域（v1.2.15 新增）：把本机日志实时投递到集中日志平台（SIEM / 日志服务器）。

本模块是**同一个进程内的一个域**，不是独立服务。

■ 为什么要有这个域
    工业现场与政企客户的等保/审计要求往往是"设备日志必须集中留存、且留存期内
    不可篡改"。只把日志写在被监控主机本地的文件里，等于让被审计方自己保管证据 ——
    这在等保测评里是明确的扣分项。Syslog 是最通用的集中日志通道，几乎所有 SIEM
    （Splunk / 日志易 / 绿盟 / Graylog / rsyslog）都收它。

■ 本域提供什么
    · RFC 5424（推荐，带结构化数据与 APP-NAME）与 RFC 3164（BSD syslog，老平台兼容）
      两种格式，二选一。
    · 传输：UDP（默认，无连接、丢了不重试，符合 syslog 惯例）或 TCP（长连接、
      断线自动重连，适合不可丢的审计场景）。
    · 等级过滤：只转发 >= syslog_min_level 的日志，避免 DEBUG 刷爆日志平台。
    · **非阻塞**：日志调用点只把消息塞进有界队列，由后台线程真正发网络 ——
      本进程是授时服务器，绝不能因为日志平台不可达而卡住授时主循环。

■ 明确**不**实现的部分（不要误以为有）
    · TLS（RFC 5425 syslog-over-TLS）与 TCP 侧的可靠性重传。
    · 本地磁盘缓冲（日志平台长时间不可达时，超出队列的消息会被丢弃并计数，
      见 `_syslog_stats["dropped"]`；这是"宁可丢日志也不拖慢授时"的刻意取舍）。

■ 与主模块的约定（详见 alarm.py 文件头的完整说明）
    1) 本域状态（_syslog_*）在本文件内是普通模块级全局；域外一律以 syslog_fwd.xxx 访问。
    2) 主模块的东西一律按属性写 ns.xxx，且**不得在导入期访问** ns 的任何属性
       —— 配置快照全部发生在 start/reload 的调用期。
    3) `import ntp_server as ns` 是循环引用，靠主模块顶部的模块别名守卫成立。
"""
import logging  # 本域是 logging.Handler 的实现者
import os  # 取主机名
import queue  # 有界队列：日志调用点与发送线程解耦（非阻塞的关键）
import socket  # UDP/TCP 外发
import threading  # 发送线程
import time  # RFC 3164 的时间戳格式

import ntp_server as ns  # 主模块（配置按属性访问；详见文件头约定第 2 条）

# ======================================================================
# 常量
# ======================================================================

# Python logging 等级 → syslog severity（RFC 5424 §6.2.1）
#   0=EMERG 1=ALERT 2=CRIT 3=ERR 4=WARNING 5=NOTICE 6=INFO 7=DEBUG
_LEVEL_TO_SEVERITY = {
    logging.CRITICAL: 2,
    logging.ERROR: 3,
    logging.WARNING: 4,
    logging.INFO: 6,
    logging.DEBUG: 7,
}

# 允许的 facility：syslog 标准里 local0..local7 = 16..23（现场惯例用这几个）
_MIN_FACILITY = 16
_MAX_FACILITY = 23

_VALID_PROTO = ("udp", "tcp")
_VALID_FORMAT = ("rfc5424", "rfc3164")

_DEFAULT_PORT = 514  # syslog 标准端口

# 队列上限：满则丢弃并计数。为什么是 2000：一条 syslog 约 200 字节，2000 条约 400KB，
# 足够扛住日志平台抖动几秒的峰值，又不会让内存随故障时长无限增长。
_QUEUE_MAX = 2000

# ---- 运行态 ----
_syslog_handler = None          # 挂在 root logger 上的 Handler（stop 时摘除）
_syslog_thread = None           # 发送线程句柄
_syslog_queue = None            # 有界队列
_syslog_running = False         # 线程退出标志
_syslog_config = {}             # 启动时的配置快照（避免每条日志都读 ns.cfg）
_syslog_sock = None             # TCP 长连接（udp 模式为 None）
_syslog_sock_lock = threading.Lock()
_syslog_stats = {"sent": 0, "dropped": 0, "errors": 0, "reconnects": 0}
_syslog_stats_lock = threading.Lock()
_syslog_last_error = ""


def syslog_status() -> dict:
    """返回 Syslog 转发运行状态（供面板 / /metrics 展示）。"""
    return {
        "enabled": bool(ns.cfg.get("syslog_enabled", False)),
        "server": ns.cfg.get("syslog_server", ""),
        "proto": ns.cfg.get("syslog_proto", "udp"),
        "format": ns.cfg.get("syslog_format", "rfc5424"),
        "facility": int(ns.cfg.get("syslog_facility", 23)),
        "min_level": ns.cfg.get("syslog_min_level", "INFO"),
        "appname": ns.cfg.get("syslog_appname", "win-ntp-server"),
        "running": _syslog_running,
        "attached": _syslog_handler is not None,
        "queue_size": _syslog_queue.qsize() if _syslog_queue is not None else 0,
        "last_error": _syslog_last_error,
        "stats": dict(_syslog_stats),
    }


# ======================================================================
# 报文构造（纯函数，便于单测）
# ======================================================================

def severity_of(levelno: int) -> int:
    """把 Python 日志等级映射为 syslog severity；未知等级按 INFO(6) 处理。"""
    return _LEVEL_TO_SEVERITY.get(levelno, 6)


def build_rfc5424(severity: int, timestamp: str, hostname: str, appname: str,
                  procid: str, msgid: str, message: str,
                  facility: int = 23, structured_data: str = "-") -> str:
    """构造一条 RFC 5424 syslog 报文（不含长度前缀）。

    格式：<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
      · PRI = facility * 8 + severity
      · VERSION 固定为 1（这就是 RFC 5424 与 3164 最显眼的区别）
      · STRUCTURED-DATA 无内容时写 "-"（不是空串，空串会被解析器判为非法）
    """
    pri = max(0, min(191, int(facility) * 8 + int(severity)))
    return "<%d>1 %s %s %s %s %s %s %s" % (
        pri, timestamp, hostname or "-", appname or "-",
        procid or "-", msgid or "-", structured_data or "-", message)


def build_rfc3164(severity: int, timestamp: str, hostname: str,
                  message: str, facility: int = 23, tag: str = "win-ntp-server") -> str:
    """构造一条 RFC 3164（BSD syslog）报文，兼容只认老格式的平台。

    格式：<PRI>Mmm dd hh:mm:ss HOSTNAME TAG: MSG
    """
    pri = max(0, min(191, int(facility) * 8 + int(severity)))
    return "<%d>%s %s %s: %s" % (pri, timestamp, hostname or "-", tag, message)


def rfc5424_timestamp(ts: float | None = None) -> str:
    """RFC 5424 时间戳：ISO8601 + 毫秒 + 时区（如 2026-09-22T00:15:03.123+08:00）。

    为什么必须带时区：集中日志平台要跨设备对齐时间线，无时区的时间戳是"半个数据"，
    在跨时区排查时会直接把人带沟里。
    """
    t = time.time() if ts is None else float(ts)
    lt = time.localtime(t)
    off = time.altzone if lt.tm_isdst else time.timezone
    sign = "-" if off > 0 else "+"
    off = abs(off)
    hh, rem = divmod(off, 3600)
    mm = rem // 60
    ms = int((t - int(t)) * 1000)
    return "%04d-%02d-%02dT%02d:%02d:%02d.%03d%s%02d:%02d" % (
        lt.tm_year, lt.tm_mon, lt.tm_mday, lt.tm_hour, lt.tm_min, lt.tm_sec,
        ms, sign, hh, mm)


def rfc3164_timestamp(ts: float | None = None) -> str:
    """RFC 3164 时间戳：'Mmm dd hh:mm:ss'（注意日不足两位时标准要求用空格补齐）。"""
    lt = time.localtime(time.time() if ts is None else float(ts))
    mon = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")[lt.tm_mon - 1]
    return "%s %2d %02d:%02d:%02d" % (mon, lt.tm_mday, lt.tm_hour, lt.tm_min, lt.tm_sec)


def _hostname() -> str:
    """取主机名（带缓存意义的轻量兜底：取不到就用固定名，不让日志链路断掉）。"""
    try:
        return socket.gethostname()
    except Exception:
        return "win-ntp-server"


def format_record(levelno: int, msg: str, cfg: dict) -> str:
    """按配置把一条日志格式化为最终要发送的字符串。"""
    facility = int(cfg.get("facility", 23))
    host = _hostname()
    severity = severity_of(levelno)
    if cfg.get("format", "rfc5424") == "rfc3164":
        return build_rfc3164(severity, rfc3164_timestamp(),
                             host, msg, facility, cfg.get("appname", "win-ntp-server"))
    return build_rfc5424(severity, rfc5424_timestamp(), host,
                         cfg.get("appname", "win-ntp-server"),
                         str(os.getpid()), "-", msg, facility)


# ======================================================================
# 配置解析
# ======================================================================

def parse_server(raw: str):
    """解析 "主机" / "主机:端口" / "[IPv6]:端口"；缺省端口 514。空串返回 None。

    与 snmp 的 Trap 目标解析同源：现场填 IPv6 地址是常态，不能切成 "fe80:" + 端口。
    """
    s = (raw or "").strip()
    if not s:
        return None
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:  # 预期：外部输入（配置/参数/报文）格式错误
                return host, _DEFAULT_PORT
        return host, _DEFAULT_PORT
    if s.count(":") > 1:  # 裸 IPv6
        return s, _DEFAULT_PORT
    if ":" in s:
        host, _, port_s = s.rpartition(":")
        try:
            return host.strip(), int(port_s)
        except ValueError:  # 预期：外部输入（配置/参数/报文）格式错误
            return host.strip(), _DEFAULT_PORT
    return s, _DEFAULT_PORT


def _snapshot_cfg() -> dict:
    """把 ns.cfg 里本域关心的键快照成一个普通 dict（供发送线程读，避免每条日志都碰 ns.cfg）。"""
    return {
        "server": ns.cfg.get("syslog_server", ""),
        "proto": (ns.cfg.get("syslog_proto", "udp") or "udp").strip().lower(),
        "format": (ns.cfg.get("syslog_format", "rfc5424") or "rfc5424").strip().lower(),
        "facility": int(ns.cfg.get("syslog_facility", 23) or 23),
        "min_level": (ns.cfg.get("syslog_min_level", "INFO") or "INFO").strip().upper(),
        "appname": ns.cfg.get("syslog_appname", "win-ntp-server") or "win-ntp-server",
    }


def _min_levelno(min_level: str) -> int:
    """把配置里的等级名换成 logging 数值；非法值退回 INFO。"""
    return getattr(logging, str(min_level).upper(), logging.INFO)


# ======================================================================
# Handler：日志调用点只入队，绝不发网络
# ======================================================================

class _SyslogHandler(logging.Handler):
    """把日志塞进有界队列的 Handler（真正的网络发送在 _send_loop 里）。

    为什么不让 Handler 直接发网络：`logging.info()` 可能出现在 NTP 主循环、
    worker 线程、HTTP 处理线程里。如果日志平台不可达而 socket 又要等超时，
    整条授时链路都会被一个"日志问题"拖慢 —— 这是本域最核心的设计约束。
    """

    def __init__(self, cfg: dict, q: "queue.Queue"):
        super().__init__()
        self._cfg = cfg
        self._q = q
        self._min = _min_levelno(cfg.get("min_level", "INFO"))

    def emit(self, record: logging.LogRecord):
        """入队；队列满则丢弃并计数（宁丢日志，不拖慢授时）。"""
        if record.levelno < self._min:
            return
        try:
            msg = self.format(record) if self.formatter else record.getMessage()
            line = format_record(record.levelno, msg, self._cfg)
            self._q.put_nowait(line)
        except queue.Full:
            with _syslog_stats_lock:
                _syslog_stats["dropped"] += 1
            # 告警交给 redundancy 的体检线程统一发：在这里发会自激 ——
            # 告警本身又是一条日志，队列还是满的，于是再触发一次，计数被放大。
        except Exception:
            # 日志链路自身出错时绝不能抛回业务代码，否则一条日志就能打挂授时循环
            with _syslog_stats_lock:
                _syslog_stats["errors"] += 1


# ======================================================================
# 发送线程
# ======================================================================

def _open_socket(cfg: dict):
    """建立发送 socket：UDP 无连接；TCP 建长连接（失败返回 None，由调用方重试）。"""
    target = parse_server(cfg.get("server", ""))
    if target is None:
        return None
    host, port = target
    if cfg.get("proto") == "tcp":
        s = socket.create_connection((host, port), timeout=3.0)
        return s
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((host, port))  # UDP connect：只是绑定对端，便于用 send 且能收到 ICMP 错误
    return s


def _send_loop():
    """发送线程主循环：从队列取消息 → 按协议发出；异常只记日志，线程不退出。"""
    global _syslog_sock, _syslog_running, _syslog_last_error
    cfg = _syslog_config
    while _syslog_running:
        try:
            line = _syslog_queue.get(timeout=0.5)
        except queue.Empty:
            continue
        if line is None:  # 停止哨兵
            break
        data = line.encode("utf-8", "replace")
        try:
            if cfg.get("proto") == "tcp":
                with _syslog_sock_lock:
                    if _syslog_sock is None:
                        _syslog_sock = _open_socket(cfg)
                        if _syslog_sock is not None:
                            with _syslog_stats_lock:
                                _syslog_stats["reconnects"] += 1
                    sock = _syslog_sock
                if sock is None:
                    raise OSError("TCP 连接不可用")
                # RFC 6587 octet-counting：TCP 上必须给每帧加长度前缀，否则接收端无法定界
                sock.sendall(("%d " % len(data)).encode() + data)
            else:
                if _syslog_sock is None:
                    _syslog_sock = _open_socket(cfg)
                if _syslog_sock is None:
                    raise OSError("UDP 目标未配置")
                _syslog_sock.send(data)
            with _syslog_stats_lock:
                _syslog_stats["sent"] += 1
        except Exception as e:
            _syslog_last_error = str(e)
            with _syslog_stats_lock:
                _syslog_stats["errors"] += 1
            # TCP 断链：丢弃连接，下一条消息会触发重连
            if cfg.get("proto") == "tcp":
                with _syslog_sock_lock:
                    if _syslog_sock is not None:
                        try:
                            _syslog_sock.close()
                        except Exception:
                            pass
                        _syslog_sock = None
            time.sleep(0.5)  # 退避，避免对端不可达时空转烧 CPU
    logging.info("Syslog 转发线程已退出")


# ======================================================================
# 启停 / 热重载
# ======================================================================

def start_syslog_forwarding():
    """按配置挂载 Syslog Handler 并启动发送线程；未启用则空操作。"""
    global _syslog_handler, _syslog_thread, _syslog_queue, _syslog_running, _syslog_config
    if not ns.cfg.get("syslog_enabled", False):
        return
    if _syslog_running:
        return  # 已在运行，避免热重载时挂两份 Handler（日志会被重复转发）
    cfg = _snapshot_cfg()
    if parse_server(cfg.get("server", "")) is None:
        logging.warning("Syslog 已启用但未配置服务器地址，跳过")
        return
    if cfg["proto"] not in _VALID_PROTO:
        logging.warning("Syslog 协议 %r 不识别（应用 udp/tcp），按 udp 处理", cfg["proto"])
        cfg["proto"] = "udp"
    if cfg["facility"] < _MIN_FACILITY or cfg["facility"] > _MAX_FACILITY:
        logging.warning("Syslog facility %s 超出 local0..local7(16..23)，按 local7(23) 处理",
                        cfg["facility"])
        cfg["facility"] = 23
    _syslog_config = cfg
    _syslog_queue = queue.Queue(maxsize=_QUEUE_MAX)
    _syslog_running = True
    _syslog_thread = threading.Thread(target=_send_loop, daemon=True)
    _syslog_thread.start()

    handler = _SyslogHandler(cfg, _syslog_queue)
    # 不设 formatter：让 format_record 决定最终格式（RFC5424/3164 差异较大，交给本域处理）
    logging.getLogger().addHandler(handler)
    _syslog_handler = handler
    logging.info("Syslog 转发已启动：%s %s://%s（格式 %s，最低等级 %s）",
                 cfg["appname"], cfg["proto"], cfg["server"], cfg["format"], cfg["min_level"])


def stop_syslog_forwarding():
    """摘除 Handler 并停止发送线程（幂等，可重复调用）。"""
    global _syslog_handler, _syslog_running, _syslog_sock, _syslog_thread
    if _syslog_handler is not None:
        try:
            logging.getLogger().removeHandler(_syslog_handler)
        except Exception:
            pass
        _syslog_handler = None
    _syslog_running = False
    if _syslog_queue is not None:
        try:
            _syslog_queue.put_nowait(None)  # 停止哨兵，让线程立即从 get 返回
        except Exception:
            pass
    with _syslog_sock_lock:
        if _syslog_sock is not None:
            try:
                _syslog_sock.close()
            except Exception:
                pass
            _syslog_sock = None
    _syslog_thread = None


def reload_syslog():
    """配置热重载后按需重启（开关 / 目标 / 协议 / 格式 / 等级任一变化才动）。"""
    was = _syslog_running
    want = bool(ns.cfg.get("syslog_enabled", False))
    if not was and not want:
        return
    if not was and want:
        start_syslog_forwarding()
        return
    # 已运行：比对快照，配置没变就不折腾（重启会丢队列里的日志，也有短暂盲区）
    new_cfg = _snapshot_cfg()
    if want and new_cfg == _syslog_config:
        return
    if was and not want:
        stop_syslog_forwarding()
        logging.info("配置已关闭 Syslog 转发")
        return
    stop_syslog_forwarding()
    start_syslog_forwarding()


def send_test_message(text: str = "Syslog 转发连通性测试") -> bool:
    """发一条测试日志（供面板"测试"按钮使用）。返回是否已入队。"""
    if not _syslog_running or _syslog_queue is None:
        return False
    try:
        line = format_record(logging.INFO, text, _syslog_config)
        _syslog_queue.put_nowait(line)
        return True
    except Exception:
        return False
