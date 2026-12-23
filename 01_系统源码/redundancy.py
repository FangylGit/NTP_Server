# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】两台授时服务器互相盯着对方
# ======================================================================
# 重要场合会放两台服务器做备份。本文件负责让它们每隔一会儿互相问一句
# "你还在吗、你的时间准吗"，发现对方连续几次不回答就发告警。
# 默认模式是"单机运行"，这时整个功能什么都不做；改成双活（两台都授时、
# 互相盯）或热备（分主备）才会真正开始检查。
# 大致流程：读设置里的对端地址 → 定时逐个探测 → 连续失败到设定次数
# 就发告警、对方恢复后清除 → 把每台对端的最新状态整理好供面板显示。
# 关键判断：本机若也连不上互联网、且所有对端都失联，会发一条更严重的
# "两台都失联"告警。热备模式下还会选出"优选源"：不抢 IP、不停端口，
# 而是在 NTP 应答里把时间质量写清楚，让下游设备自己挑更好的那台。
# ======================================================================
# 冗余对端健康互检域（双机双活冗余，v1.4.0 新增）。
# 职责：
#   1) 周期探测每个冗余对端（复用 upstream.query_upstream，NTP 报文测可达 + 时钟偏差 + stratum）；
#   2) 连续 fail_threshold 次不可达 → 触发「冗余对端不可达」告警；恢复 → 清除告警；
#   3) 本机进入 holdover 且所有对端均不可达 → 触发「双机均失联」高级别告警；
#   4) 热备模式（hot_standby）下按主备角色做「接管」判定、告警与优选源宣告；
#   5) redundancy_status() 供面板 / 接口展示对端状态与运行模式。
#
# 运行模式（v1.4.1 新增 redundancy_mode，三选一）：
#   - standalone    单机运行：不互检、不产生任何冗余告警（出厂默认，升级后行为不变）
#   - active_active 双活互检：两台平等授时、互相盯对方，故障告警（v1.4.0 的唯一形态）
#   - hot_standby   热备：在双活基础上分主(primary)/备(secondary)角色；
#                   备机发现主机确认失联 → 触发「已接管授时」告警，主机恢复自动闭环。
#                   接管不做 VIP / ARP 漂移，也不停掉任何一台的端口 —— 两台仍同时授时，
#                   但只有"上游见证通过 + 对端没有同时宣告优选"的一台会在 NTP 应答里
#                   宣称更好的层级（stratum）与配置指纹，下游据此主动选优、无需等超时。
#                   这是刻意取舍：不做服务端主备状态机，改用协议层质量信号 + 上游仲裁防双主。
# 约定（P3 拆域）：
#   - 本域状态（_STATE / _PEER_STATUS / _PEER_LOCK）是模块级全局，域外一律 redundancy.xxx 访问；
#   - 不在 import 时访问 ns.xxx（只在函数内访问），顶部 `import ntp_server as ns` 属循环引用，
#     靠主模块的模块别名守卫成立。
import hashlib  # 配置指纹：把两台必须一致的设置算成短标识
import json     # 切换记录落盘（重启后仍能看到上次切换与耗时）
import logging
import os       # 状态文件路径
import threading
import time

import alarm      # 告警域：对端故障 / 恢复通知（复用 trigger_alarm / clear_alarm）
import config     # 配置域：apply 时把差异配置落盘 config.ini（M6，避免重启即丢）
import holdover   # 保持域：判断本机是否已进入 holdover（双机失联判定用）
import ntp_server as ns  # 主模块（遗留状态与函数按属性访问）
import upstream   # 上游域：复用 NTP 查询能力做对端探测


# ---- 运行模式与角色常量 ----
MODE_STANDALONE = "standalone"        # 单机运行
MODE_ACTIVE_ACTIVE = "active_active"  # 双活互检
MODE_HOT_STANDBY = "hot_standby"      # 热备（分主备角色）
_MODES = (MODE_STANDALONE, MODE_ACTIVE_ACTIVE, MODE_HOT_STANDBY)
ROLE_PRIMARY = "primary"      # 主机
ROLE_SECONDARY = "secondary"  # 备机
_ROLES = (ROLE_PRIMARY, ROLE_SECONDARY)

TAKEOVER_TITLE = "冗余切换：本机已接管授时"  # 热备备机接管告警标题（闭环清除也用这个 key）

# ---- 工业级补强用的常量（不新增配置键，避免五处同步与面板门禁）----
WITNESS_MAX_AGE = 900.0        # 上游见证有效期的出厂默认值（可在面板改）
OFFSET_ALARM_THRESHOLD = 0.5   # 对端偏差告警阈值的出厂默认值（秒，可在面板改）
RTO_TARGET_MS = 120000.0       # 切换耗时目标的出厂默认值（毫秒，可在面板改）
SPLIT_BRAIN_TITLE = "冗余：疑似双主（脑裂风险）"
OFFSET_TITLE = "冗余：对端时钟偏差超限"
DRIFT_TITLE = "冗余：双机配置漂移"
SWITCH_SLOW_TITLE = "冗余：切换耗时超出目标"
_STATE_FILE = "redundancy_state.json"


def _cfg_float(key: str, fallback: float) -> float:
    """读一个可配置数值；没配、填错或填了负数时回退到出厂默认值。

    配置面板允许现场改阈值，但不能因为手滑填了 "abc" 就让互检线程报错。
    """
    try:
        value = float(ns.cfg.get(key, fallback) or fallback)
        return value if value > 0 else fallback
    except (TypeError, ValueError):
        return fallback


def _offset_threshold() -> float:
    """当前生效的对端偏差告警阈值（秒）。"""
    return _cfg_float("redundancy_offset_threshold", OFFSET_ALARM_THRESHOLD)


def _witness_max_age() -> float:
    """当前生效的上游见证有效期（秒）。"""
    return _cfg_float("redundancy_witness_max_age", WITNESS_MAX_AGE)


def _rto_target_ms() -> float:
    """当前生效的切换耗时目标（毫秒）。"""
    return _cfg_float("redundancy_rto_target_ms", RTO_TARGET_MS)


def acceptance_report() -> dict:
    """把"能不能验收"算成一张表，给 /metrics、验收脚本和面板读。

    RTO（恢复时间目标）= 从发现对端失联到完成角色切换花了多久；
    RPO（恢复点目标）= 切换后丢了多少数据。当前没有跨机复制，
    所以明确报 0（不达标），不能假装"零丢失"。
    """
    target = _rto_target_ms()
    with _PEER_LOCK:
        last = float(_STATE.get("last_switch_duration_ms", 0.0) or 0.0)
        switches = int(_STATE.get("switch_count", 0) or 0)
    return {
        "rto_target_ms": target,
        "last_rto_ms": last,
        "rto_ok": switches == 0 or (0 < last <= target),
        "switches_total": switches,
        "rpo_data_replicated": rpo_replicated_count(),
        "rpo_note": ("部分复制：告警静默 + 切换历史/状态（需 replica_enabled；"
                     "客户端台账、授权仍需架构级数据面改造"),
        "availability": availability_report(),
        "quorum": quorum_vote(),
    }
# 两台"必须一致"的设置；角色、对端地址、端口等天然不同的项不参与
_FINGERPRINT_KEYS = (
    "upstream_servers", "clock_source", "stratum", "sync_interval",
    "holdover_enabled", "holdover_max_hours", "ntp_port",
    "alarm_drift_ppm", "alarm_sync_fail_threshold", "dedup_minutes",
)

# ---- 本域状态（模块级全局，域外 redundancy.xxx 访问）----
_PEER_LOCK = threading.RLock()  # 保护 _PEER_STATUS 与 _STATE 的并发读写（互检/体检写、接口线程读；RLock 以支持读侧嵌套调用）  # 保护 _PEER_STATUS 的并发读写（互检线程写、接口线程读）
_STATE = {
    "running": False,        # 互检线程是否在跑
    "enabled": False,        # 是否启用互检（由 mode 推导：mode != standalone）
    "mode": "",              # 运行模式（见上；空=未配置，按 redundancy_enabled 兼容推导）
    "role": ROLE_PRIMARY,    # 本机角色（仅 hot_standby 生效）
    "takeover": False,       # 备机是否已接管（仅 hot_standby + secondary）
    "active": False,         # 本机是否作为「优选源」对外宣告（热备模式下才有意义）
    "peers": [],             # 对端地址列表（host[:port]，逗号分隔解析后）
    "check_interval": 30,    # 互检周期（秒）
    "fail_threshold": 3,     # 连续失败 N 次触发告警
    "alarm_on_fail": True,   # 对端故障是否告警
    "last_check": 0.0,       # 上次检查时刻
    "dual_alarm_fired": False,  # 「双机均失联」告警是否已触发（避免重复刷）
    "takeover_alarm_fired": False,  # 接管告警是否已触发（避免重复刷）
    "switch_count": 0,              # 累计角色切换次数
    "started_ts": 0.0,              # 互检线程启动时刻（判断是否卡住时当兜底基准）
    "first_failure_ts": 0.0,        # 本轮对端首次失联时刻（用于算切换耗时）
    "last_switch_ts": 0.0,          # 上次切换完成时刻
    "last_switch_duration_ms": 0.0, # 从首次失联到切换完成的耗时（毫秒）
    "last_switch_reason": "",       # 上次切换原因
    "quorum_ok": False,             # 上游见证是否通过
    "split_brain_suspected": False, # 是否疑似两台同时宣告优选
    "config_drift": False,          # 是否与对端的设置指纹不一致
    "alarmed_offsets": set(),       # 已发过偏差告警的对端
    "switch_history": [],           # 逐次切换记录（重启后可从状态文件读回）
}
_SWITCH_HISTORY_MAX = 50            # 最多留 50 条，避免状态文件无限变大
_PEER_STATUS = {}  # {peer: {reachable, offset, delay, stratum, ref_id, last_ok, last_attempt, fail_count, last_error, alarm_fired}}

_RED_THREAD = None   # 互检线程句柄
_RED_STOP = threading.Event()  # 停止事件（可中断的 wait）


def _timeout() -> float:
    """单次对端探测的超时（秒），与上游同步超时保持一致，夹取安全范围。"""
    return max(1.0, min(5.0, float(ns.cfg.get("sync_timeout", 3.0) or 3.0)))


def _normalize_mode(mode, enabled=False) -> str:
    """把配置里的 mode 归一成三种模式之一。

    mode 为空（旧版 config.ini 没这个键）时按冗余老开关 redundancy_enabled 推导：
    true → active_active、false → standalone。这样 1.4.0 已部署的机器升级后行为不变。
    """
    mode = str(mode or "").strip().lower()
    if mode in _MODES:
        return mode
    return MODE_ACTIVE_ACTIVE if enabled else MODE_STANDALONE


def effective_mode() -> str:
    """返回当前生效的运行模式（供面板回填下拉框：未配置时给出推导结果而非空值）。"""
    return _normalize_mode(ns.cfg.get("redundancy_mode", ""),
                           ns.cfg.get("redundancy_enabled", False))


def _reset_alarms(reason: str):
    """清除本域已触发的全部告警并复位状态（运行模式变更 / 关闭冗余时调用）。

    不这么做的话：从热备切回单机后，「冗余对端不可达」「已接管授时」会一直是"已触发"
    状态留在告警列表里，运维看到的是过期信息。
    """
    with _PEER_LOCK:
        fired_peers = [p for p, st in _PEER_STATUS.items() if st.get("alarm_fired")]
        _PEER_STATUS.clear()
        dual = _STATE.get("dual_alarm_fired", False)
        takeover = _STATE.get("takeover_alarm_fired", False)
        _STATE["dual_alarm_fired"] = False
        _STATE["takeover_alarm_fired"] = False
        _STATE["takeover"] = False
    for p in fired_peers:
        try:
            alarm.clear_alarm("冗余对端不可达：%s" % p, reason)
        except Exception as e:  # 清告警失败不能影响模式切换本身
            logging.debug("清除对端告警失败（可忽略）：%s", e)
    if dual:
        try:
            alarm.clear_alarm("双机均失联", reason)
        except Exception as e:
            logging.debug("清除双机失联告警失败（可忽略）：%s", e)
    if takeover:
        try:
            alarm.clear_alarm(TAKEOVER_TITLE, reason)
        except Exception as e:
            logging.debug("清除接管告警失败（可忽略）：%s", e)


def reload_redundancy():
    """从 ns.cfg 重新载入冗余配置（运行中改配置后由 reload 钩子或每轮循环调用）。"""
    cfg = ns.cfg
    raw = str(cfg.get("redundancy_peers", "") or "")
    peers = [p.strip() for p in raw.split(",") if p.strip()]
    mode = _normalize_mode(cfg.get("redundancy_mode", ""), cfg.get("redundancy_enabled", False))
    role = str(cfg.get("redundancy_role", ROLE_PRIMARY) or ROLE_PRIMARY).strip().lower()
    if role not in _ROLES:
        role = ROLE_PRIMARY
    with _PEER_LOCK:
        prev_mode = _STATE["mode"]
        _STATE["mode"] = mode
        _STATE["role"] = role
        _STATE["enabled"] = mode != MODE_STANDALONE
        _STATE["peers"] = peers
        _STATE["check_interval"] = max(5, int(cfg.get("redundancy_check_interval", 30) or 30))
        _STATE["fail_threshold"] = max(1, int(cfg.get("redundancy_fail_threshold", 3) or 3))
        _STATE["alarm_on_fail"] = bool(cfg.get("redundancy_alarm_on_fail", True))
    if prev_mode != mode:
        # 模式变了：旧模式下产生的告警与对端状态已不适用，全部复位
        logging.info("冗余运行模式变更：%s → %s", prev_mode or "(未配置)", mode)
        _reset_alarms("冗余运行模式已变更为 %s" % mode)
    # 清理已不在配置里的对端状态（避免配置删掉某对端后面板仍显示旧状态）
    for p in list(_PEER_STATUS):
        if p not in peers:
            with _PEER_LOCK:
                _PEER_STATUS.pop(p, None)


def _check_peer(peer: str) -> bool:
    """探测单个对端，更新 _PEER_STATUS，返回是否可达。"""
    diag = {}
    res = upstream.query_upstream(peer, timeout=_timeout(), diag=diag)
    now = time.time()
    with _PEER_LOCK:
        st = _PEER_STATUS.setdefault(peer, {
            "reachable": False, "offset": None, "delay": None, "stratum": None,
            "ref_id": None, "last_ok": None, "last_attempt": 0.0,
            "fail_count": 0, "last_error": "", "alarm_fired": False,
        })
        st["last_attempt"] = now
        if res is not None:
            st["reachable"] = True
            st["offset"] = round(float(res.get("offset", 0.0)), 6)
            st["delay"] = round(float(res.get("delay", 0.0)), 6)
            st["stratum"] = int(res.get("stratum", 0))
            st["ref_id"] = str(res.get("ref_id", ""))
            st["last_ok"] = now
            st["fail_count"] = 0
            st["last_error"] = ""  # 可达后清掉上次的失败原因，避免面板残留过期错误
            # 对端恢复：清掉"首次失联时刻"，避免下次进入优选时切换耗时统计用陈旧起点（RTO 失真）
            if _STATE.get("first_failure_ts"):
                _STATE["first_failure_ts"] = 0
            was_fired = st["alarm_fired"]
            st["alarm_fired"] = False
        else:
            st["reachable"] = False
            st["fail_count"] = int(st.get("fail_count", 0)) + 1
            st["last_error"] = str(diag.get("reason_text", "未知"))
            if not _STATE.get("first_failure_ts"):
                _STATE["first_failure_ts"] = now  # 首次失联时刻，用于算切换耗时
            was_fired = st.get("alarm_fired", False)
        threshold = _STATE["fail_threshold"]
        alarm_on = _STATE["alarm_on_fail"]
        fail_count = st["fail_count"]
    # 告警在锁外触发，避免持锁调用远程通道（会拖慢后续探测）
    if res is not None:
        if was_fired:
            alarm.clear_alarm("冗余对端不可达：%s" % peer, "对端 %s 已恢复可达" % peer)
        return True
    if threshold > 0 and fail_count >= threshold and not was_fired:
        with _PEER_LOCK:
            _PEER_STATUS.setdefault(peer, {})["alarm_fired"] = True
        if alarm_on:
            alarm.trigger_alarm("ERROR", "冗余对端不可达：%s" % peer,
                                "连续 %d 次探测不可达（%s）" % (fail_count, st["last_error"]))
    return False


def _check_dual_failure():
    """双机均失联判定：本机已进入 holdover 且所有对端均不可达 → 触发高级别告警。"""
    with _PEER_LOCK:
        peers = list(_STATE["peers"])
    if not peers:
        return
    in_holdover = bool(getattr(holdover, "_holdover", False))
    if not in_holdover:
        # 本机不在保持模式：解除双机失联告警（若曾触发）
        if _STATE.get("dual_alarm_fired"):
            _STATE["dual_alarm_fired"] = False
            alarm.clear_alarm("双机均失联", "本机已恢复上游同步")
        return
    with _PEER_LOCK:
        all_down = all(not _PEER_STATUS.get(p, {}).get("reachable", False) for p in peers)
    if all_down:
        if not _STATE.get("dual_alarm_fired"):
            _STATE["dual_alarm_fired"] = True
            alarm.trigger_alarm("ERROR", "双机均失联",
                                "本机已进入 holdover 且所有冗余对端均不可达，当前授时为单点无冗余")
    else:
        if _STATE.get("dual_alarm_fired"):
            _STATE["dual_alarm_fired"] = False
            alarm.clear_alarm("双机均失联", "至少一个冗余对端已恢复可达")


def _check_takeover():
    """热备接管判定（仅备机执行）。

    备机（role=secondary）确认主机失联（所有对端均不可达且都已连续失败到阈值）
    → 标记本机已接管并告警；主机恢复可达 → 告警闭环。
    主机（primary）与双活模式不产生接管告警，但仍要在模式/角色变更时复位残留状态。
    """
    with _PEER_LOCK:
        mode = _STATE["mode"]
        role = _STATE["role"]
        peers = list(_STATE["peers"])
        threshold = _STATE["fail_threshold"]
        alarm_on = _STATE["alarm_on_fail"]
    if mode != MODE_HOT_STANDBY or role != ROLE_SECONDARY or not peers:
        if _STATE.get("takeover_alarm_fired"):  # 曾经接管过，但现在不是热备备机 → 复位
            _STATE["takeover_alarm_fired"] = False
            _STATE["takeover"] = False
            try:
                alarm.clear_alarm(TAKEOVER_TITLE, "本机已不是热备备机角色")
            except Exception as e:
                logging.debug("清除接管告警失败（可忽略）：%s", e)
        _apply_activation()
        return
    with _PEER_LOCK:
        primary_up = any(_PEER_STATUS.get(p, {}).get("reachable", False) for p in peers)
        # 「确认失联」要求每个对端都失败到阈值：单次丢包不该让备机宣称接管
        primary_down = all(
            (not _PEER_STATUS.get(p, {}).get("reachable", False))
            and int(_PEER_STATUS.get(p, {}).get("fail_count", 0)) >= threshold
            for p in peers)
    if primary_down and not primary_up:
        if not _STATE.get("takeover_alarm_fired"):
            _STATE["takeover_alarm_fired"] = True
            _STATE["takeover"] = True
            logging.warning("热备接管：主机 %s 已确认失联，本机（备机）接管授时", ",".join(peers))
            if alarm_on:
                alarm.trigger_alarm("ERROR", TAKEOVER_TITLE,
                                    "主机 %s 已连续失联，备机已接管授时；下游设备由自身多源选优自动切换"
                                    % ",".join(peers))
    elif _STATE.get("takeover_alarm_fired"):
        _STATE["takeover_alarm_fired"] = False
        _STATE["takeover"] = False
        try:
            alarm.clear_alarm(TAKEOVER_TITLE, "主机 %s 已恢复可达" % ",".join(peers))
        except Exception as e:
            logging.debug("清除接管告警失败（可忽略）：%s", e)
    _apply_activation()


# ======================================================================
# 【给新手】下面这一段把"互相盯着"升级成"能分主备、能算出切换耗时"
# ======================================================================
# 1) 上游见证：只有自己刚和标准钟对上过表，才允许提升为优选源。
#    两台都断网时不提升，避免网络一断、两边都自称主机（脑裂）。
# 2) 提升 / 回退会记下时刻、次数和耗时，写进小文件，重启后仍查得到。
# 3) time_quality() 把时间好坏写进 NTP 应答（由 ntp_udp 调用），
#    下游设备据此挑质量更好的那台，不必等超时才切换。
# 4) 把关键设置算成 4 位短指纹放进应答，对端互检时比对，不一致就告警。
# 默认单机模式一律不干预，升级后对外报文保持原样。
# ======================================================================


def config_fingerprint() -> str:
    """把本机关键设置算成 4 位短指纹（两台一致时这串字应完全相同）。"""
    parts = ["%s=%s" % (k, ns.cfg.get(k, "")) for k in _FINGERPRINT_KEYS]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:4].upper()


def peer_ref_id() -> int:
    """把指纹变成 NTP 应答里能放的 4 字节参考标识（仅冗余模式使用）。"""
    return int.from_bytes(config_fingerprint().encode("ascii"), "big")


def _local_witness_ok() -> bool:
    """只看本机：最近是否真的和上游对过表（原来的 witness_ok 逻辑）。"""
    try:
        if not getattr(ns, "_synced", False):
            return False
        if getattr(ns, "_upstream", ""):
            return True
        last = float(getattr(ns, "_last_sync", 0.0) or 0.0)
        return last > 0 and (time.time() - last) <= _witness_max_age()
    except Exception:
        return False


def _probe_witness(host: str) -> bool:
    """给第三方见证发一个 NTP 请求，能收到可用应答就算它投一票。"""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(1.0)
        req = bytearray(48)
        req[0] = 0x23
        s.sendto(bytes(req), (host, 123))
        data, _ = s.recvfrom(1024)
        return len(data) >= 48 and (data[0] & 0xC0) != 0xC0
    except Exception:
        return False
    finally:
        s.close()  # 异常路径也要关 socket，避免长期运行句柄泄漏


_QUORUM_CACHE = {"ts": 0.0, "result": None}
_QUORUM_TTL = 5.0   # 第三方探测最多每 5 秒一次：NTP 应答是每个包都要判定的热路径
_QUORUM_LOCK = threading.Lock()  # L8：保护 _QUORUM_CACHE 的并发读写


def quorum_vote() -> dict:
    """仲裁：本机上游 + 第三方见证，简单多数才允许提升为优选源。

    没配第三方时只有一票、本机见证成立即通过，与旧行为完全一致（零网络开销）。
    """
    witnesses = [x.strip() for x in str(
        ns.cfg.get("redundancy_quorum_witnesses", "") or "").split(",") if x.strip()]
    if not witnesses:
        local = _local_witness_ok()
        return {"ok": local, "votes": 1 if local else 0, "total": 1,
                "detail": {"本机上游": local}}
    now = time.time()
    with _QUORUM_LOCK:
        if (_QUORUM_CACHE["result"] is not None
                and now - _QUORUM_CACHE["ts"] < _QUORUM_TTL):
            return _QUORUM_CACHE["result"]
    detail = {"本机上游": _local_witness_ok()}
    for host in witnesses:
        detail[host] = _probe_witness(host)
    votes = sum(1 for v in detail.values() if v)
    result = {"ok": votes * 2 > len(detail), "votes": votes,
              "total": len(detail), "detail": detail}
    with _QUORUM_LOCK:
        _QUORUM_CACHE.update({"ts": now, "result": result})
    return result


def witness_ok() -> bool:
    """对外沿用原名：配了第三方见证就走仲裁，没配时与旧判定等价。"""
    return quorum_vote()["ok"]


# ======================================================================
# 【给新手】集群增强：VIP 漂移 / 跨机同步 / 可用性
# 全部默认关闭；开启前请确认两台配置一致，并做过现场演练。
# ======================================================================
_REPLICA_KEYS = (
    "stratum", "upstream_servers", "sync_interval", "alarm_infra_repeat_seconds",
    "redundancy_mode", "redundancy_role", "redundancy_check_interval",
    "redundancy_fail_threshold", "redundancy_offset_threshold",
    "redundancy_witness_max_age", "redundancy_rto_target_ms",
    "redundancy_reject_new_clients", "redundancy_availability_target",
)
# 运行时状态白名单：RPO 只能复制这些"非敏感、可重放"的状态。
# 客户端台账 / 授权文件刻意排除——它们体量巨大且涉及安全，需独立数据面通道，
# 属架构级改造（见评估报告 §9.2 #1）。
_REPLICA_STATE_KEYS = (
    "switch_count", "switch_history", "last_switch_duration_ms",
    "last_switch_reason", "config_drift",
)
_avail_samples = {"total": 0, "good": 0}


def _vip_apply(active: bool):
    """可选 VIP 漂移：成为优选源时把对外地址挂到本机，失去地位就摘掉。"""
    if not ns.cfg.get("redundancy_vip_enabled", False):
        return
    addr = str(ns.cfg.get("redundancy_vip_address", "") or "").strip()
    iface = str(ns.cfg.get("redundancy_vip_interface", "") or "").strip()
    if not addr or not iface:
        alarm.infra_failure("VIP 漂移配置", "已启用 VIP 但地址或网卡名为空")
        return
    # 校验地址/网卡名格式，避免把非法值直接丢给 netsh 产生难以排查的失败
    try:
        import ipaddress
        ipaddress.ip_address(addr)
    except ValueError:
        alarm.infra_failure("VIP 漂移配置", "VIP 地址不是合法 IP：%s" % addr)
        return
    if any(ch.isspace() for ch in iface):
        alarm.infra_failure("VIP 漂移配置", "网卡名含空白字符：%r" % iface)
        return
    try:
        import subprocess
        import sys
        if sys.platform != "win32":
            # Linux：使用 iproute2 的 ip addr 增删 VIP（/24 掩码与 Windows 分支保持一致）
            verb = "add" if active else "del"
            cmd = ["ip", "addr", verb, "%s/24" % addr, "dev", iface]
            tool = "ip"
        else:
            verb = "add" if active else "delete"
            cmd = ["netsh", "interface", "ipv4", verb, "address",
                   "name=" + iface, "address=" + addr]
            if active:
                cmd += ["mask=255.255.255.0", "skipassource=true"]
            tool = "netsh"
        r = subprocess.run(cmd, capture_output=True, timeout=10)
        if r.returncode == 0:
            alarm.infra_recovered("VIP 漂移", "%s %s %s 成功" % (tool, verb, addr))
        else:
            raw = r.stderr or r.stdout or b""
            err = raw.decode("utf-8", "ignore")[:200] if sys.platform != "win32" else raw.decode("gbk", "ignore")[:200]
            alarm.infra_failure("VIP 漂移", "%s %s 失败：%s" % (tool, verb, err))
    except Exception as exc:
        alarm.infra_failure("VIP 漂移", "执行 VIP 命令异常：%s" % exc)


def export_replica() -> dict:
    """导出可对账/同步的关键配置与运行时状态（不含 IP、端口、密钥、授权、台账）。"""
    payload = {"version": 1, "ts": time.time(),
               "keys": {k: ns.cfg.get(k) for k in _REPLICA_KEYS},
               "fingerprint": config_fingerprint(),
               "switch_count": int(_STATE.get("switch_count", 0) or 0),
               "runtime_state": {k: _STATE.get(k) for k in _REPLICA_STATE_KEYS},
               "alarm_silence": {"until": float(getattr(alarm, "_alarm_silent_until", 0.0)),
                                 "reason": str(getattr(alarm, "_alarm_silent_reason", ""))}}
    key = str(ns.cfg.get("redundancy_replica_key", "") or "").encode("utf-8")
    body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    import hmac
    payload["signature"] = (hmac.new(key, body, hashlib.sha256).hexdigest()
                            if key else "")
    return payload


def import_replica(payload: dict, apply: bool = False) -> dict:
    """校验 HMAC 后比对/应用对端配置与运行时状态。

    默认只比对告警，不擅自改本机。apply=True 时：
      · 配置差异（_REPLICA_KEYS）写回本机内存并落盘 config.ini，重启不丢（M6）；
      · 运行时状态差异写回内存（切换历史等由 _save_state 周期性落盘）。
    这是刻意设计：两台同时授时，自动互灌运行时状态会造成状态抖动，
    必须由运维在接管/演练时显式触发。
    """
    if not ns.cfg.get("redundancy_replica_enabled", False):
        return {"ok": False, "reason": "跨机同步未启用"}
    key = str(ns.cfg.get("redundancy_replica_key", "") or "").encode("utf-8")
    if not key:
        return {"ok": False, "reason": "未配置共享密钥"}
    body_obj = {k: v for k, v in payload.items() if k != "signature"}
    body = json.dumps(body_obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
    import hmac
    if not hmac.compare_digest(hmac.new(key, body, hashlib.sha256).hexdigest(),
                               str(payload.get("signature", "") or "")):
        return {"ok": False, "reason": "签名校验失败"}
    diff = {k: {"local": ns.cfg.get(k), "remote": v}
            for k, v in (payload.get("keys") or {}).items()
            if k in _REPLICA_KEYS and ns.cfg.get(k) != v}
    if diff:
        alarm.infra_failure("双机配置漂移", "跨机同步发现 %d 项不一致：%s"
                            % (len(diff), ", ".join(sorted(diff))))
    else:
        alarm.infra_recovered("双机配置漂移", "跨机同步确认配置一致")
    # 运行时状态差异只比对、不告警（与配置漂移区分），供运维在 apply 前审阅
    remote_state = payload.get("runtime_state") or {}
    state_diff = {k: {"local": _STATE.get(k), "remote": v}
                  for k, v in remote_state.items() if k in _REPLICA_STATE_KEYS
                  and _STATE.get(k) != v}
    remote_silence = payload.get("alarm_silence") or {}
    applied = []
    if apply:
        for k, v in diff.items():
            ns.cfg[k] = v["remote"]
            # M6：把差异配置写回 config.ini，避免重启即丢。
            # 仅当已加载真实配置文件（ns._config_path 有值）时写盘；测试环境
            # _config_path 为 None，跳过写盘只改内存，与既有测试行为一致，避免污染仓库 config.ini。
            try:
                if ns._config_path:
                    config.persist_value(k, v["remote"])
            except Exception:
                pass
            applied.append(k)
        with _PEER_LOCK:  # 与互检/体检/状态读侧共用同一把锁，避免 _STATE 被并发写"撕开"
            for k, v in state_diff.items():
                _STATE[k] = v["remote"]
                applied.append("state:" + k)
            if remote_silence.get("until"):
                try:
                    alarm._alarm_silent_until = float(remote_silence["until"])
                    alarm._alarm_silent_reason = str(remote_silence.get("reason", ""))
                    applied.append("alarm_silence")
                except Exception:
                    pass
        if applied:
            try:
                ns.audit_log("跨机状态同步",
                             "应用 %d 项：%s" % (len(applied), ",".join(applied)), "replica")
            except Exception:
                pass
    return {"ok": True, "diff": diff, "state_diff": state_diff,
            "applied": applied, "fingerprint": payload.get("fingerprint")}


def rpo_replicated_count() -> int:
    """已具备跨机复制能力的运行时状态项数（0 = 未启用 replica）。"""
    if not ns.cfg.get("redundancy_replica_enabled", False):
        return 0
    return len(_REPLICA_STATE_KEYS) + 1  # +1 为告警静默


_REPLICA_SYNC_LAST = 0.0          # 上次自动拉取对端的时间戳
_REPLICA_SYNC_INTERVAL = 30.0     # 自动比对最小间隔（秒）


def replica_sync_tick():
    """后台周期拉取对端导出的配置并比对（只告警差异，不改本机）。

    默认不触发；需 `redundancy_replica_enabled` + `redundancy_replica_auto` +
    配对端 `redundancy_replica_peer_url` 三者齐备。这是把 §9.2 第 4 条
    “跨机同步不自动触发” 落地：能力、接口、签名、差异对账早就有，这里补上
    “由本机后台定时去拉” 的触发逻辑。拉取失败（对端宕机/网络断）进告警，
    但不影响本机授时——双机互为备份，谁先挂都不该把另一台带停。
    """
    global _REPLICA_SYNC_LAST
    if not (ns.cfg.get("redundancy_replica_enabled", False)
            and ns.cfg.get("redundancy_replica_auto", False)):
        return
    url = str(ns.cfg.get("redundancy_replica_peer_url", "") or "").strip()
    if not url:
        return
    now = time.time()
    if now - _REPLICA_SYNC_LAST < _REPLICA_SYNC_INTERVAL:
        return
    _REPLICA_SYNC_LAST = now
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            # 只允许 http(s)，杜绝 file:// 等本地/内网探测面（SSRF 收敛）
            alarm.infra_failure("跨机同步", "对端 URL 协议不受支持：%s" % parsed.scheme)
            return
        import urllib.request
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read()  # 读全部响应体
            if len(raw) > 1024 * 1024:  # 限制响应体大小，避免超大响应撑爆内存
                raise ValueError("跨机同步响应过大（>1MB），已拒绝")
            payload = json.loads(raw.decode("utf-8"))
        res = import_replica(payload, apply=False)
        if res.get("ok"):
            logging.debug("跨机自动比对完成：%d 项差异", len(res.get("diff", {})))
    except Exception as exc:
        alarm.infra_failure("跨机同步", "周期拉取对端配置失败：%s" % exc)


def _avail_tick():
    """每轮体检记一个可用性样本：时间正常且没有配置漂移才算「可用」。"""
    with _PEER_LOCK:  # 与 _STATE/_avail_samples 的其它读写共用同一把锁
        _avail_samples["total"] = int(_avail_samples["total"]) + 1
        if degrade_level() == "normal" and not _STATE.get("config_drift", False):
            _avail_samples["good"] = int(_avail_samples["good"]) + 1


def availability_report() -> dict:
    """运行期可用性统计（百分比），供验收脚本与 /metrics 使用。"""
    with _PEER_LOCK:
        total = max(1, int(_avail_samples["total"]))
        ratio = round(100.0 * int(_avail_samples["good"]) / total, 3)
    target = _cfg_float("redundancy_availability_target", 99.9)
    return {"ratio": ratio, "target": target, "ok": ratio >= target,
            "samples": total,
            "note": "以体检轮次为样本；进程重启后重新计数，长期验收请读 /metrics"}


def decide_activation(mode, role, takeover, witness, peer_active_seen=False):
    """纯函数：判断本机此刻是否应作为「优选源」对外宣告（方便单测覆盖）。"""
    if mode != MODE_HOT_STANDBY or not witness:
        return False
    if role == ROLE_SECONDARY:
        return bool(takeover) and not peer_active_seen
    return not peer_active_seen


def _peer_stratum(st) -> int:
    """安全读取对端层级（探测失败 / 值异常时按 0 处理）。"""
    try:
        return int((st or {}).get("stratum") or 0)
    except (TypeError, ValueError):
        return 0


def degrade_level() -> str:
    """当前时间质量等级：normal / degraded / unsynchronized。"""
    if getattr(holdover, "_holdover_expired", False):
        return "unsynchronized"
    if getattr(holdover, "_holdover", False):
        return "degraded"
    return "normal"


def _quality_dispersion(level: str) -> int:
    """把"现在的时间大概能差多少"换算成 NTP 应答里的 16.16 定点数。

    正常时返回 1（与改造前一致）。保持模式按"已经撑了多久 × 本机时钟漂移速度"
    估算误差上界，撑得越久给下游的离散度越大；已经超时直接给 16 秒，
    让标准客户端立刻把这台判为不可信。
    """
    if level == "unsynchronized":
        seconds = 16.0
    elif level == "degraded":
        try:
            since = float(getattr(holdover, "_holdover_since", 0.0) or 0.0)
            elapsed = max(0.0, min(86400.0, time.time() - since)) if since > 0 else 0.0
            drift = abs(float(getattr(holdover, "_holdover_drift", 0.0) or 0.0))
        except (TypeError, ValueError):
            elapsed, drift = 0.0, 0.0
        seconds = min(16.0, 0.001 + elapsed * (drift + 1e-5))
    else:
        return 1
    return max(1, min(0xFFFFFFFF, int(seconds * 65536.0)))


def time_quality():
    """给 ntp_udp 用的时间质量标记；返回 None 表示沿用原来的固定值。

    单机模式且没有保持 / 保持超时时一律返回 None —— 这是"升级后行为不变"的护栏。
    """
    mode = effective_mode()
    expired = bool(getattr(holdover, "_holdover_expired", False))
    holding = bool(getattr(holdover, "_holdover", False))
    if mode == MODE_STANDALONE and not expired and not holding:
        return None
    try:
        base = int(ns.cfg.get("stratum", 3) or 3)
    except (TypeError, ValueError):
        base = 3
    if expired or (mode == MODE_HOT_STANDBY and not witness_ok()
                   and not getattr(ns, "_synced", False)):
        return {"li": 3, "stratum": 16, "level": "unsynchronized", "ref_id": None,
                "root_delay": 1, "root_dispersion": _quality_dispersion("unsynchronized")}
    level, stratum = "normal", base
    if holding:
        level, stratum = "degraded", min(15, base + 1)
    if mode == MODE_HOT_STANDBY and _STATE.get("active") and witness_ok():
        level, stratum = "normal", max(1, base - 1)  # 优选源：层级更好一级
    return {"li": ns.LI_NO_WARNING, "stratum": stratum, "level": level,
            "ref_id": peer_ref_id() if mode != MODE_STANDALONE else None,
            "root_delay": 1, "root_dispersion": _quality_dispersion(level)}


def _state_path():
    """切换记录的落盘位置（与日志同目录）；取不到配置时返回 None。"""
    try:
        log_dir = ns.cfg.get("log_dir", "logs") or "logs"
        if not os.path.isabs(log_dir):
            log_dir = os.path.join(ns.BASE_DIR, log_dir)
        return os.path.join(log_dir, _STATE_FILE)
    except Exception:
        return None


def _load_state():
    """开机时读回上次的切换记录；文件不存在或损坏就当第一次启动。"""
    path = _state_path()
    if not path or not os.path.exists(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as fh:
            saved = json.load(fh)
        for key in ("switch_count", "last_switch_ts", "last_switch_duration_ms",
                    "last_switch_reason"):
            if key in saved:
                _STATE[key] = saved[key]
        hist = saved.get("switch_history")
        if isinstance(hist, list):
            _STATE["switch_history"] = hist[-_SWITCH_HISTORY_MAX:]
    except Exception as exc:
        logging.debug("冗余状态读取失败（按首次启动处理）：%s", exc)


def _save_state():
    """原子写盘：先写临时文件再改名，避免写一半留下坏文件。"""
    path = _state_path()
    if not path:
        return
    snapshot = {k: _STATE.get(k) for k in
                ("switch_count", "last_switch_ts", "last_switch_duration_ms",
                 "last_switch_reason", "active")}
    snapshot["switch_history"] = list(
        _STATE.get("switch_history", []))[-_SWITCH_HISTORY_MAX:]
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception as exc:
        logging.debug("冗余状态写盘失败（不影响授时）：%s", exc)


def _apply_activation():
    """按互检结果更新"谁是优选源"，记录切换事件（不在这里发告警）。"""
    mode = effective_mode()
    try:
        base = int(ns.cfg.get("stratum", 3) or 3)
    except (TypeError, ValueError):
        base = 3
    with _PEER_LOCK:
        role = _STATE["role"]
        takeover = _STATE["takeover"]
        peers = list(_STATE["peers"])
        peer_active_seen = any(
            _PEER_STATUS.get(p, {}).get("reachable", False)
            and 0 < _peer_stratum(_PEER_STATUS.get(p, {})) < base
            for p in peers)
    want = decide_activation(mode, role, takeover, witness_ok(), peer_active_seen)
    now = time.time()
    with _PEER_LOCK:
        if bool(_STATE.get("active", False)) == want:
            return
        _STATE["active"] = want
        _STATE["quorum_ok"] = witness_ok()
        if want:
            _STATE["switch_count"] = int(_STATE.get("switch_count", 0)) + 1
            first = float(_STATE.get("first_failure_ts", 0.0) or 0.0)
            _STATE["last_switch_duration_ms"] = (
                round(max(0.0, now - first) * 1000.0, 1) if first else 0.0)
            _STATE["last_switch_reason"] = (
                "主机确认失联，备机提升为优选源" if role == ROLE_SECONDARY
                else "上游见证通过，主机保持优选")
        else:
            _STATE["first_failure_ts"] = 0.0
            _STATE["last_switch_reason"] = "对端恢复或上游见证失效，退出优选"
        _STATE["last_switch_ts"] = now
        reason = _STATE["last_switch_reason"]
        duration = _STATE["last_switch_duration_ms"]
        # 逐次留痕：只存最后一次的话，事后无法回答"上周切了几次、各花了多久"
        hist = _STATE.setdefault("switch_history", [])
        hist.append({"ts": now, "active": want, "reason": reason,
                     "duration_ms": duration, "mode": mode, "role": role,
                     "level": degrade_level()})
        if len(hist) > _SWITCH_HISTORY_MAX:
            del hist[:-_SWITCH_HISTORY_MAX]
    _save_state()
    logging.info("冗余角色切换：active=%s，原因=%s，耗时=%sms", want, reason, duration)
    _vip_apply(want)  # 可选 VIP 漂移：默认关闭时是空操作，旧部署行为完全不变
    # 切换是运维关键动作，必须进审计日志：以前只有面板状态和告警，
    # 事后想查"哪天几点因为什么切过"根本无从下手。
    try:
        ns.audit_log("冗余角色切换",
                     "active=%s 原因=%s 耗时=%.0fms 模式=%s 角色=%s"
                     % (want, reason, duration, mode, role),
                     "system")  # 后台自动切换没有操作人 IP，标成 system 便于按来源检索
    except Exception as exc:
        logging.debug("冗余切换审计留痕失败（可忽略）：%s", exc)
    # 切换太慢就告警：RTO 目标可在面板调整，这是"能不能验收"的硬指标
    if want and duration > _rto_target_ms():
        _safe_alarm("WARNING", SWITCH_SLOW_TITLE,
                    "本次切换耗时 %.0f ms，超过目标 %.0f ms"
                    % (duration, _rto_target_ms()))
    else:
        _safe_clear(SWITCH_SLOW_TITLE, "切换耗时已回到目标内")


def _safe_alarm(level, title, message):
    """告警通道出问题时只记日志，绝不影响互检与授时。"""
    try:
        alarm.trigger_alarm(level, title, message)
    except Exception as exc:
        logging.debug("冗余告警发送失败（可忽略）：%s", exc)


def _safe_clear(title, message):
    try:
        alarm.clear_alarm(title, message)
    except Exception as exc:
        logging.debug("冗余告警清除失败（可忽略）：%s", exc)


def thread_health() -> dict:
    """互检线程有没有卡住：标记在跑、却超过 3 个检查周期没更新时刻就算卡住。

    为什么需要一个外部函数来判断：线程自己卡死时不可能再主动上报，只能靠
    面板或监控每次来读状态时顺便体检（见 _health_check_alarms）。
    """
    if not _STATE.get("running") or not _STATE.get("enabled"):
        return {"stalled": False, "reason": "", "age_seconds": 0.0}
    last = float(_STATE.get("last_check", 0.0) or 0.0)
    started = float(_STATE.get("started_ts", 0.0) or 0.0)
    interval = max(5, int(_STATE.get("check_interval", 30) or 30))
    grace = max(60.0, interval * 3.0)
    baseline = max(last, started)
    age = max(0.0, time.time() - baseline) if baseline else 0.0
    stalled = bool(baseline) and age > grace
    return {"stalled": stalled,
            "reason": "互检线程已 %.0f 秒没有更新检查时刻" % age if stalled else "",
            "age_seconds": round(age, 1)}


def _health_check_alarms():
    """被动体检：互检线程卡住、时间降级/不可信，统一在这里上报与闭环。

    /metrics 与面板会定期读 redundancy_status()，是"即使后台线程全挂也一定
    还会被调到"的稳定心跳点，所以把体检放在读侧入口，而不是塞进可能已经
    卡死的互检循环里。单机模式同样受覆盖（时间质量降级与冗余开关无关）。
    """
    health = thread_health()
    level = degrade_level()
    try:
        if health["stalled"]:
            alarm.infra_failure("冗余互检线程", health["reason"])
        else:
            alarm.infra_recovered("冗余互检线程", "互检轮次已恢复更新")
        if level == "unsynchronized":
            alarm.infra_failure("时间质量不可信",
                                "保持模式已超时，NTP 应答已标记 LI=3 / stratum=16")
        else:
            alarm.infra_recovered("时间质量不可信", "本机已重新对上标准钟")
        if level == "degraded":
            alarm.infra_failure("时间质量降级", "上游失联，NTP 应答层级已下调一级")
        else:
            alarm.infra_recovered("时间质量降级", "时间质量已恢复或已升级为不可同步")
    except Exception as exc:
        logging.debug("冗余体检告警失败（可忽略）：%s", exc)


# ======================================================================
# 【给新手】独立体检线程：不靠"有人来看面板"也能主动发现问题
# ======================================================================
_WATCHDOG_INTERVAL = 30.0       # 每 30 秒体检一轮
_WATCHDOG_STOP = threading.Event()
_WATCHDOG_THREAD = None
_DISK_FREE_MIN_MB = 200.0       # 剩余空间低于 200 MB 就告警（写库/日志/审计链都会失效）
_METRICS_IDLE_MAX = 600.0       # 曾经被采集过、却 10 分钟没再来 → 监控链路可能断了


def _restart_peer_thread_if_dead() -> bool:
    """互检线程真的挂了就重新拉起；还活着但卡住时不强杀，只保留告警。"""
    global _RED_THREAD
    if not _STATE.get("running") or not _STATE.get("enabled"):
        return False
    if _RED_THREAD is not None and _RED_THREAD.is_alive():
        return False
    _RED_STOP.clear()
    _STATE["started_ts"] = time.time()
    _RED_THREAD = threading.Thread(target=redundancy_loop, daemon=True)
    _RED_THREAD.start()
    logging.warning("冗余互检线程已意外退出，健康检查线程已把它重新拉起")
    return True


def _watchdog_check_disk():
    """磁盘快满时告警：所有记账、日志、审计链会一起失效。"""
    try:
        import shutil
        free_mb = shutil.disk_usage(getattr(ns, "BASE_DIR", "") or os.getcwd()).free / (1024.0 * 1024.0)
    except Exception:
        return
    try:
        if free_mb < _DISK_FREE_MIN_MB:
            alarm.infra_failure("磁盘空间",
                                "程序所在盘剩余 %.0f MB，低于 %.0f MB 下限"
                                % (free_mb, _DISK_FREE_MIN_MB))
        else:
            alarm.infra_recovered("磁盘空间", "剩余空间恢复到下限以上")
    except Exception:
        pass


def _watchdog_check_cert():
    """HTTPS 证书快过期时告警（授权到期早有提醒，证书一直没有）。"""
    try:
        import webauth
        info = webauth.cert_info()
        if info.get("expiring_soon"):
            alarm.infra_failure("HTTPS 证书临期",
                                "证书剩余 %s 天，请尽快更换" % info.get("days_left"))
        else:
            alarm.infra_recovered("HTTPS 证书临期", "证书有效期已恢复正常")
    except Exception:
        pass


def _watchdog_check_metrics():
    """监控端不再来抓 /metrics 时告警 —— 别让"监控自己坏了"变成盲区。

    只在**曾经被采集过**之后才开始计时：没部署 Prometheus 的现场不该被误报。
    """
    try:
        if not ns.cfg.get("metrics_enabled", True):
            return
        last = float(getattr(ns, "_metrics_last_collected", 0.0) or 0.0)
        if last <= 0:
            return
        idle = time.time() - last
        if idle > _METRICS_IDLE_MAX:
            alarm.infra_failure("外部监控停采",
                                "/metrics 已 %.0f 秒没有被访问，监控链路可能已断" % idle)
        else:
            alarm.infra_recovered("外部监控停采", "/metrics 采集已恢复")
    except Exception:
        pass


_syslog_dropped_baseline = 0   # 上一轮体检时看到的 Syslog 丢日志总数


def _watchdog_check_syslog():
    """远程日志队列丢包：由体检线程判断，不在日志 handler 里发告警，避免自激。"""
    global _syslog_dropped_baseline
    try:
        import syslog_fwd
        dropped = int(syslog_fwd._syslog_stats.get("dropped", 0))
        if dropped > _syslog_dropped_baseline:
            alarm.infra_failure("Syslog 队列积压",
                                "远程日志队列已满，累计丢弃 %d 条（本轮新增 %d 条）"
                                % (dropped, dropped - _syslog_dropped_baseline))
        else:
            alarm.infra_recovered("Syslog 队列积压", "远程日志队列已不再丢日志")
        _syslog_dropped_baseline = dropped
    except Exception:
        pass


def _watchdog_tick():
    """一轮体检：判定逻辑全部复用已有函数，这里只负责"主动定时去做"。"""
    _avail_tick()  # 每轮记一个可用性样本，供 M4 验收统计
    _health_check_alarms()
    if thread_health()["stalled"]:
        _restart_peer_thread_if_dead()
    _watchdog_check_disk()
    _watchdog_check_cert()
    _watchdog_check_metrics()
    _watchdog_check_syslog()
    replica_sync_tick()  # 后台周期拉对端配置并比对（默认关闭，见 replica_sync_tick）


def _watchdog_loop():
    logging.info("冗余健康体检线程启动")
    while not _WATCHDOG_STOP.is_set():
        try:
            _watchdog_tick()
        except Exception as exc:
            logging.debug("健康体检轮次异常：%s", exc)
        if _WATCHDOG_STOP.wait(_WATCHDOG_INTERVAL):
            break
    logging.info("冗余健康体检线程退出")


def start_health_watchdog():
    """启动独立体检线程（幂等）；由主模块在服务编排里显式调用。"""
    global _WATCHDOG_THREAD
    if _WATCHDOG_THREAD is not None and _WATCHDOG_THREAD.is_alive():
        return
    _WATCHDOG_STOP.clear()
    _WATCHDOG_THREAD = threading.Thread(target=_watchdog_loop, daemon=True)
    _WATCHDOG_THREAD.start()


def _check_quality_alarms():
    """互检线程每轮调用：偏差超限 / 疑似双主 / 配置漂移。

    新增告警只在这里发，原有的对端失联、双机失联、接管告警逻辑保持不变，
    这样已有的告警断言不会被多出来的告警打乱。
    """
    if effective_mode() == MODE_STANDALONE:
        return
    with _PEER_LOCK:
        snapshot = {p: dict(_PEER_STATUS.get(p, {})) for p in _STATE["peers"]}
        active = bool(_STATE.get("active", False))
    expected = config_fingerprint()
    threshold = _offset_threshold()  # 可在面板调整；旧部署不配时用出厂默认 0.5 秒
    try:
        base = int(ns.cfg.get("stratum", 3) or 3)
    except (TypeError, ValueError):
        base = 3
    split = False
    drift = False
    for peer, st in snapshot.items():
        if not st.get("reachable"):
            continue
        ref = str(st.get("ref_id") or "").upper()
        # 只有 4 位十六进制的 ref_id 才是指纹；旧版 / 未启用冗余的机器是 "LOCL"，跳过
        if (len(ref) == 4 and all(ch in "0123456789ABCDEF" for ch in ref)
                and ref != expected):
            drift = True
        try:
            off = abs(float(st.get("offset"))) if st.get("offset") is not None else 0.0
        except (TypeError, ValueError):
            off = 0.0
        fired = peer in _STATE["alarmed_offsets"]
        if off > threshold and not fired:
            _STATE["alarmed_offsets"].add(peer)
            _safe_alarm("WARNING", OFFSET_TITLE + "：" + peer,
                        "与对端 %s 的时间偏差 %.3f 秒，超过 %.2f 秒阈值"
                        % (peer, off, threshold))
        elif off <= threshold and fired:
            _STATE["alarmed_offsets"].discard(peer)
            _safe_clear(OFFSET_TITLE + "：" + peer, "与对端 %s 的偏差已回到阈值内" % peer)
        if active and 0 < _peer_stratum(st) < base:
            split = True
    _STATE["split_brain_suspected"] = split
    _STATE["config_drift"] = drift
    if split and not _STATE.get("_split_alarm_fired"):
        _STATE["_split_alarm_fired"] = True
        _safe_alarm("ERROR", SPLIT_BRAIN_TITLE,
                    "本机处于优选状态，但对端也在宣告优选层级，可能出现双主")
        # 自我隔离（fencing 的可落地形式）：备机主动退出优选源并摘掉 VIP。
        # 不声称能远程关掉对方机器（STONITH），但至少不会两台同时自称主。
        if (ns.cfg.get("redundancy_fencing_enabled", False)
                and _STATE.get("role") == ROLE_SECONDARY):
            with _PEER_LOCK:  # 与 _apply_activation 共用临界区，避免 active/VIP 状态撕裂
                _STATE["active"] = False
                _vip_apply(False)
            _safe_alarm("WARNING", "冗余：已自我隔离",
                        "疑似双主，本机（备）已退出优选源并摘除 VIP")
    elif not split and _STATE.get("_split_alarm_fired"):
        _STATE["_split_alarm_fired"] = False
        _safe_clear(SPLIT_BRAIN_TITLE, "双主疑似已解除")
    if drift and not _STATE.get("_drift_alarm_fired"):
        _STATE["_drift_alarm_fired"] = True
        _safe_alarm("WARNING", DRIFT_TITLE,
                    "对端配置指纹与本机不一致（本机 %s），两台设置可能不同步" % expected)
    elif not drift and _STATE.get("_drift_alarm_fired"):
        _STATE["_drift_alarm_fired"] = False
        _safe_clear(DRIFT_TITLE, "双机配置指纹已恢复一致")


def redundancy_loop():
    """互检主循环：每 check_interval 秒探测一轮所有对端（可被 stop 中断）。"""
    logging.info("冗余互检线程启动")
    while not _RED_STOP.is_set():
        try:
            reload_redundancy()  # 每轮读最新配置（运行中改配置即时生效）
            if _STATE["enabled"] and _STATE["peers"]:
                for peer in _STATE["peers"]:
                    try:
                        _check_peer(peer)
                    except Exception as e:  # 单个对端探测异常不拖垮整轮
                        logging.debug("冗余对端 %s 探测异常：%s", peer, e)
                _check_dual_failure()
                _check_takeover()
                _check_quality_alarms()
                _STATE["last_check"] = time.time()
        except Exception as e:  # 兜底：单轮异常不让线程退出
            logging.warning("冗余互检轮次异常：%s", e)
        _RED_STOP.wait(_STATE["check_interval"])
    logging.info("冗余互检线程退出")


def start_redundancy():
    """启动互检线程（幂等：已在跑则直接返回）。"""
    global _RED_THREAD
    if _RED_THREAD is not None and _RED_THREAD.is_alive():
        return
    _RED_STOP.clear()
    _load_state()
    _STATE["started_ts"] = time.time()
    _STATE["running"] = True
    _RED_THREAD = threading.Thread(target=redundancy_loop, daemon=True)
    _RED_THREAD.start()


def stop_redundancy():
    """停止互检线程与体检线程（进程退出前调用）。"""
    _RED_STOP.set()
    _WATCHDOG_STOP.set()
    _STATE["running"] = False


def redundancy_status() -> dict:
    """返回冗余互检状态（供面板 / 接口展示）。"""
    _health_check_alarms()  # 顺带做一次线程与时间质量体检（说明见该函数）
    health = thread_health()
    with _PEER_LOCK:
        peer_status = {}
        for p, st in _PEER_STATUS.items():
            peer_status[p] = {
                "reachable": st.get("reachable", False),
                "offset": st.get("offset"),
                "delay": st.get("delay"),
                "stratum": st.get("stratum"),
                "ref_id": st.get("ref_id"),
                "last_ok": st.get("last_ok"),
                "last_attempt": st.get("last_attempt"),
                "fail_count": st.get("fail_count", 0),
                "last_error": st.get("last_error", ""),
                "alarm_fired": st.get("alarm_fired", False),
            }
        return {
            "enabled": _STATE["enabled"],
            "mode": _STATE["mode"],
            "role": _STATE["role"],
            "takeover": _STATE["takeover"],
            "peers": list(_STATE["peers"]),
            "check_interval": _STATE["check_interval"],
            "fail_threshold": _STATE["fail_threshold"],
            "alarm_on_fail": _STATE["alarm_on_fail"],
            "last_check": _STATE["last_check"],
            "running": _STATE["running"],
            "thread_stalled": health["stalled"],
            "thread_age_seconds": health["age_seconds"],
            "active": bool(_STATE.get("active", False)),
            "degrade_level": degrade_level(),
            "quorum_ok": bool(_STATE.get("quorum_ok", False)),
            "split_brain_suspected": bool(_STATE.get("split_brain_suspected", False)),
            "config_drift": bool(_STATE.get("config_drift", False)),
            "config_fingerprint": config_fingerprint(),
            "switch_count": int(_STATE.get("switch_count", 0)),
            "last_switch_ts": _STATE.get("last_switch_ts", 0.0),
            "last_switch_duration_ms": _STATE.get("last_switch_duration_ms", 0.0),
            "last_switch_reason": _STATE.get("last_switch_reason", ""),
            "switch_history": list(_STATE.get("switch_history", []))[-20:],
            "acceptance": acceptance_report(),
            "peer_status": peer_status,
        }
