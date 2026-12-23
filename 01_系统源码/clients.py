# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】管理装了专用客户端的那些电脑
# ======================================================================
# 和"只来问时间的设备"不同，装了我方客户端的电脑会定期主动报到（心跳），
# 本文件负责接待它们：
#   1. 收到报到：记下它是谁、什么版本、IP 是多少，判断在不在线。
#   2. 对照中心保存的设置：版本或设置不一致，就把该用的配置/升级包
#      告诉它，让它自己下载更新。
#   3. 面板上的设备台账：给纯授时设备加备注、设允许/拒绝访问。
# 为什么用"目标版本"而不是"下发一次命令"：报到可能重复或丢失，用版本
# 号对照，客户端每次来都能自己发现该不该升级，不会漏掉。
# 关键判断：面板上改了允许/拒绝后，会立刻通知 ntp_udp 刷新名单，不用等
# 缓存过期；客户端自己上报的网卡编号比系统查到的更可信。
# ======================================================================
"""受管客户端域（P3 拆分）：受管终端的心跳注册 / 配置下发 / 远程升级 / 设备访问控制。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

■ 本域负责什么
  把安装了我方客户端的 Windows 终端纳入中心统一管理：
    · 心跳注册 —— 终端定期上报机器码/版本/IP，中心据此判断在线与版本分布；
    · 配置下发 —— 中心保存策略 JSON 与版本号，终端上报版本与之不符即下发升级包；
    · 设备台账 —— 只取时间、不装客户端的"纯设备"单独记账，可逐台设置 allow/deny；
    · 远程升级 —— 用"目标版本"而非一次性指令，天然幂等（心跳重发也不会丢指令）。

■ 本域与其它域的关系
  · **读取**主模块的 _db / _db_lock（SQLite 连接与其锁）、cfg、VERSION、
    get_local_ip / _ip_key —— 全部按 `ns.xxx` 属性访问（原因见 alarm.py 文件头）。
  · **通知** NTP 域刷新 ACL 缓存（`ntp_udp._ntp_acl_refresh`）：面板改完设备标记要立即生效，
    不能等 5 秒 TTL。故本模块直接 `import ntp_udp`，属域间正向依赖。
  · 通信复用面板的 http_port，鉴权用预共享密钥 PSK（详见原段设计要点注释）。

与主模块的约定（详见 alarm.py 文件头的完整说明）
--------------------------------------------------------------
1) 本域状态（_CLIENT_PKG_CACHE）在本文件内是普通模块级全局；**域外一律以 `clients.xxx`
   访问** —— 写在主模块里就是第二个副本，两边各自漂移（面板永远显示 0 且零报错）。
2) 仍留在主模块的东西（_db / _db_lock / cfg / VERSION / get_local_ip / _ip_key）
   一律按属性写 `ns.xxx`。
3) 本模块顶部 `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
   **不得在导入期访问 ns 的任何属性**。
"""
import hashlib  # PSK 常量时间比较 / 升级包摘要
import hmac  # PSK 校验（compare_digest）
import io  # 下载时在内存中重写 zip（不落临时文件）
import json  # 策略 JSON 的序列化与反序列化
import logging
import os  # 升级包路径拼接
import re  # 客户端上报 MAC 的格式校验
import shutil  # 升级包归档（覆盖前把旧包移入历史目录）
import sqlite3  # 捕获数据库异常
import struct  # 解析 PE 头（校验上传的确是 Windows 可执行文件）
import time  # 心跳时间戳
import zipfile  # 下载包内 System.ini 的按需改写（v2.0.0 免配置下载）

import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）
import storage  # 该域的状态/函数已搬到域模块
import ntp_udp  # 改设备 ACL 后要立刻刷新 NTP 域的 ACL 缓存（面板改完即生效）
import win_version  # 共享：读 exe 版本资源（与两个构建脚本同源，避免三处读法漂移）

# 受管客户端表的列清单（单一数据源）：_client_get / _clients_snapshot / 心跳 upsert 共用，
# 避免"改了 SELECT 列却漏改 rows→dict 的 keys 元组"造成字段静默错位。
_MANAGED_CLIENT_COLS = (
    "machine_code", "hostname", "ip", "client_version", "os_info", "first_seen", "last_seen",
    "last_offset", "last_delay", "applied_rev", "autostart", "target_version",
    "upgrade_state", "upgrade_msg", "upgrade_ts", "note", "mac",
    "custom_name", "display_name", "services_json", "services_ts",
)
_MANAGED_CLIENT_SELECT = "SELECT " + ", ".join(_MANAGED_CLIENT_COLS) + " FROM managed_clients"


def _row_to_dict(row):
    """把一行 managed_clients 记录按列清单转成 dict。"""
    return dict(zip(_MANAGED_CLIENT_COLS, row))


# 客户端自报 MAC 的合法形态：6 段十六进制（AA:BB:CC:DD:EE:FF），允许 - 或空格分隔
_MAC_RE = re.compile(r"^[0-9A-F]{2}(?:[:-][0-9A-F]{2}){5}$")


def _normalize_mac(raw) -> str:
    """校验并归一化客户端上报的 MAC；不合法一律返回空串。

    为什么必须严格校验
    ----------------
    心跳是**外部输入**（任何能拿到 PSK 的终端都能发），MAC 最终会显示在面板上。
    不校验就等于让任意字符串进设备台账：既可能被用来伪造别人的设备身份，
    也可能把带 HTML 的内容塞进页面（虽然前端已转义，但数据本身就不该脏）。

    归一化：统一成大写冒号分隔（AA:BB:CC:DD:EE:FF）。
    """
    if not raw:
        return ""
    s = str(raw).strip().upper()
    if not _MAC_RE.match(s):
        return ""
    return s.replace("-", ":")


# ======================================================================
# 受管客户端集中管理（心跳注册 / 配置下发 / 远程升级）
# ======================================================================
# 设计要点：
#  1. 通信复用面板的 http_port，不新开端口 —— 现场只需放行一个端口，且天然复用既有的
#     IP 白名单与 TLS 能力。
#  2. 鉴权用预共享密钥(PSK)：客户端在 System.ini 的 [Center] 段保存 key，心跳与下载时带上。
#     不用登录会话的原因：终端无人值守，无法保存管理员口令。必须有鉴权的原因：本通道能
#     让中心向终端推送可执行文件，一旦裸奔，内网任何人都能向全场终端分发任意程序 ——
#     危害远大于"未加密的 NTP"。
#  3. 升级用"目标版本"而非一次性指令：库中记录 target_version，客户端上报版本与之不符即下发。
#     因此天然幂等 —— 心跳重发、客户端重启、漏掉一次心跳都不会丢指令；客户端升完上报新版本，
#     中心一看一致即自动停止下发，无需额外握手确认。
_CLIENT_PKG_CACHE = {"key": None, "info": None}  # 升级包信息缓存（缓存键 = 路径+mtime+大小）


def _win_file_version(path: str):
    """读升级包 exe 的文件版本（薄封装，真正实现在 win_version.py）。

    保留这个本地名字是因为本域调用点与测试都认它；实现收敛到共享模块后，
    服务端运行时与两个打包脚本看到的版本读法完全一致，不会再各读各的。
    """
    return win_version.read_pe_version_quad(path)


def _pkg_dir_abs():
    """返回升级包目录的绝对路径（服务端自身升级包，即下发给受管终端的 NTPClient.exe）。

    单一数据源：_client_pkg_info / install_upgrade_package / list_upgrade_packages 共用。
    配置里允许写相对路径（默认 "升级包"），相对路径一律相对于 BASE_DIR 解析 ——
    这样"源码运行"与"打包 exe 运行"两种形态各自锚定到自己的根，不会互相串目录。
    """
    d = ns.cfg.get("client_upgrade_dir", "升级包")
    return d if os.path.isabs(d) else os.path.join(ns.BASE_DIR, d)


def _pkg_history_dir():
    """升级包历史归档目录（同级 历史/ 子目录）。

    为什么必须归档而不是直接覆盖：灰度下发期间发现新版有问题时，现场要求"能立刻把
    上一版重新发下去"。只留当前包就无法回退，只能让运维到处找旧文件。
    """
    return os.path.join(_pkg_dir_abs(), "历史")


def _client_pkg_info():
    """返回升级包信息 dict（version/version_full/path/size/sha256/mtime）；无包或读不到版本返回 None。

    带缓存的原因：心跳是高频调用（现场几十台终端每分钟一次），不能每次都重算 10MB 文件的
    SHA256。缓存键取 (路径, mtime, 大小) —— 管理员替换升级包后 mtime 必变，缓存自然失效。
    """
    path = os.path.join(_pkg_dir_abs(), "NTPClient.exe")
    if not os.path.isfile(path):
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (path, st.st_mtime, st.st_size)
    if _CLIENT_PKG_CACHE["key"] == key:  # 命中缓存
        return _CLIENT_PKG_CACHE["info"]
    ver = _win_file_version(path)
    if not ver:
        return None  # 无版本资源的包不能用于升级：无法与客户端上报的版本做比对
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    info = {
        "version": "%d.%d.%d" % (ver[0], ver[1], ver[2]),  # 展示用三段式
        "version_full": "%d.%d.%d.%d" % ver,               # 完整四段式（与 exe 资源一致）
        "path": path, "size": st.st_size, "sha256": h.hexdigest(), "mtime": st.st_mtime,
    }
    _CLIENT_PKG_CACHE["key"], _CLIENT_PKG_CACHE["info"] = key, info
    return info


def _client_psk_ok(supplied) -> bool:
    """校验客户端提交的预共享密钥是否与中心一致。

    必须用 compare_digest 做常数时间比较：普通 == 会在首个不同字节处提前返回，
    攻击者可借响应时间差逐字节试探出密钥。
    未配置密钥（空串）时一律拒绝 —— 否则"忘了设密钥"会静默退化成"谁都能推升级包"。
    """
    expect = str(ns.cfg.get("client_mgmt_psk", "") or "")
    if not expect:
        return False
    return hmac.compare_digest(str(supplied or ""), expect)


def _client_policy_get():
    """读取全局下发策略，返回 (配置字典, 版本号)。读失败时返回 ({}, 0)。"""
    try:
        row = storage._db.execute("SELECT config_json, config_rev FROM client_policy WHERE id = 1").fetchone()
    except sqlite3.Error:
        return {}, 0
    if not row:
        return {}, 0
    try:
        data = json.loads(row[0] or "{}")
    except (ValueError, TypeError):
        data = {}
    return (data if isinstance(data, dict) else {}), int(row[1] or 0)


def _client_policy_set(config_dict: dict) -> int:
    """写入全局下发策略并把版本号 +1，返回新的版本号。"""
    rev = _client_policy_get()[1] + 1  # 版本号单调递增，客户端据此判断是否需要追平
    with storage._db_lock:
        storage._db.execute("UPDATE client_policy SET config_json = ?, config_rev = ?, updated_at = ? WHERE id = 1",
                    (json.dumps(config_dict, ensure_ascii=False), rev, time.time()))
        storage._db.commit()
    return rev


def _as_int(value, default=0) -> int:
    """把外部输入安全转成整数（非法值回退默认，绝不因脏数据抛异常）。"""
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _as_float(value, default=0.0) -> float:
    """把外部输入安全转成浮点数。"""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _normalize_services(raw):
    """校验并压缩客户端上报的内置服务状态（v2.0.0）。

    心跳是外部输入：只保留约定字段，列表截断到 50 条，避免任意内容进库/进面板。
    """
    if not isinstance(raw, dict):
        return None
    out = {}
    for kind in ("ntp", "modbus"):
        svc = raw.get(kind)
        if not isinstance(svc, dict):
            continue
        stats = svc.get("stats") if isinstance(svc.get("stats"), dict) else {}
        clients_raw = stats.get("clients") if isinstance(stats.get("clients"), list) else []
        items = []
        for c in clients_raw[:50]:
            if not isinstance(c, dict):
                continue
            ip = str(c.get("ip") or "")[:64]
            if not ip:
                continue
            items.append({
                "ip": ip,
                "port": max(0, min(65535, _as_int(c.get("port")))),
                "count": max(0, _as_int(c.get("count"))),
                "first": _as_float(c.get("first")),
                "last": _as_float(c.get("last")),
            })
        out[kind] = {
            "enabled": bool(svc.get("enabled")),
            "port": max(0, min(65535, _as_int(svc.get("port")))),
            "listening": bool(svc.get("listening")),
            "error": str(svc.get("error") or "")[:200],
            # 保持与客户端上报一致的嵌套结构：stats.total / stats.clients
            "stats": {"total": max(0, _as_int(stats.get("total"))), "clients": items},
        }
    return out or None


def _client_display_name(rec) -> str:
    """计算客户端在面板上的显示名称：中心命名 > 自定义名称 > 主机名。"""
    if not rec:
        return ""
    for key in ("display_name", "custom_name", "hostname"):
        val = str(rec.get(key) or "").strip()
        if val:
            return val
    return str(rec.get("machine_code") or "")


def _client_upsert(hb: dict) -> dict:
    """按机器码写入或更新客户端记录（由心跳调用），返回更新后的记录字典。"""
    now = time.time()
    mc = str(hb.get("machine_code") or "").strip()
    # 客户端自报的 MAC（v1.6.6 新增）。做严格校验：只接受 6 段十六进制，
    # 其余一律当"没上报"处理 —— 宁可留空，也不能把垃圾数据写进设备台账。
    mac = _normalize_mac(hb.get("mac"))
    custom_name = str(hb.get("custom_name") or "").strip()[:64]
    services = _normalize_services(hb.get("services"))
    fields = {
        "hostname": str(hb.get("hostname") or "")[:128],
        "ip": str(hb.get("_src_ip") or "")[:64],
        "client_version": str(hb.get("client_version") or "")[:32],
        "os_info": str(hb.get("os") or "")[:128],
        "last_seen": now,
        "last_offset": hb.get("last_offset") if isinstance(hb.get("last_offset"), (int, float)) else None,
        "last_delay": hb.get("last_delay") if isinstance(hb.get("last_delay"), (int, float)) else None,
        "applied_rev": _as_int(hb.get("applied_rev")),
        "autostart": (1 if hb.get("autostart") else 0) if hb.get("autostart") is not None else None,
    }
    with storage._db_lock:
        row = storage._db.execute("SELECT machine_code FROM managed_clients WHERE machine_code = ?", (mc,)).fetchone()
        if row:  # 已有记录：只更新本次确实上报的字段
            sets = ["hostname=?", "ip=?", "client_version=?", "os_info=?",
                    "last_seen=?", "last_offset=?", "last_delay=?", "applied_rev=?", "autostart=?"]
            params = [fields["hostname"], fields["ip"], fields["client_version"], fields["os_info"],
                      fields["last_seen"], fields["last_offset"], fields["last_delay"],
                      fields["applied_rev"], fields["autostart"]]
            if mac:
                # 客户端上报了 MAC 才更新；旧版客户端不带该字段时保留原值，
                # 免得"一次没上报就把已知的 MAC 抹成空"
                sets.append("mac=?")
                params.append(mac)
            if "custom_name" in hb:  # 空串是合法值（用户主动清空自定义名称）
                sets.append("custom_name=?")
                params.append(custom_name)
            if services is not None:
                sets.append("services_json=?")
                params.append(json.dumps(services, ensure_ascii=False))
                sets.append("services_ts=?")
                params.append(now)
            params.append(mc)
            storage._db.execute("UPDATE managed_clients SET %s WHERE machine_code=?" % ", ".join(sets),
                                tuple(params))
        else:  # 新终端：首次注册
            storage._db.execute(
                "INSERT INTO managed_clients (machine_code, hostname, ip, client_version, os_info, "
                "first_seen, last_seen, last_offset, last_delay, applied_rev, autostart, mac, "
                "custom_name, services_json, services_ts) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (mc, fields["hostname"], fields["ip"], fields["client_version"], fields["os_info"],
                 now, now, fields["last_offset"], fields["last_delay"], fields["applied_rev"],
                 fields["autostart"], mac, custom_name,
                 json.dumps(services, ensure_ascii=False) if services is not None else None,
                 now if services is not None else None))
        storage._db.commit()
    return _client_get(mc)


def _client_name_set(machine_code: str, name: str) -> bool:
    """设置中心侧显示名称（空串=清除，回退到自定义名称/主机名）。返回是否存在该机器码。"""
    mc = str(machine_code or "").strip()
    if not mc:
        return False
    clean = str(name or "").strip()[:64]
    with storage._db_lock:
        cur = storage._db.execute("UPDATE managed_clients SET display_name=? WHERE machine_code=?",
                                  (clean or None, mc))
        storage._db.commit()
        return cur.rowcount > 0


def _client_get(machine_code: str):
    """按机器码取单条客户端记录（dict）；不存在返回 None。"""
    try:
        cur = storage._db.execute(
            _MANAGED_CLIENT_SELECT + " WHERE machine_code = ?", (machine_code,))
        row = cur.fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    return _row_to_dict(row)


def _clients_snapshot():
    """返回全部受管客户端列表（含在线判定），供面板展示。"""
    try:
        cur = storage._db.execute(
            _MANAGED_CLIENT_SELECT + " ORDER BY last_seen DESC")
        rows = cur.fetchall()
    except sqlite3.Error:
        return []
    now = time.time()
    offline_after = int(ns.cfg.get("client_offline_seconds", 180))
    out = []
    for row in rows:
        d = _row_to_dict(row)
        d["online"] = bool(d.get("last_seen") and (now - d["last_seen"]) <= offline_after)
        out.append(d)
    return out


# ----------------------------------------------------------------------
# 给新手：客户端定期"报到"就落在这个函数。
# 流程：先核对它带的密钥对不对 → 把机器码、版本、IP、网卡编号登记或
# 更新到台账 → 对照中心设定的目标版本/策略 → 把"要不要升级、该用哪份
# 配置"作为答复返回给客户端。
# 关键判断：客户端没上报网卡编号时不许把已有的编号清空，免得老版本
# 客户端把设备台账弄丢。
# ----------------------------------------------------------------------
def _client_heartbeat(hb: dict, src_ip: str):
    """处理一次客户端心跳，返回 (HTTP 状态码, 响应字典)。

    响应中可能携带两类指令，可同时出现：
      upgrade —— 该机目标版本与其当前版本不符，且未处于 failed 状态时下发；
      config  —— 客户端 applied_rev 落后于中心策略版本时下发。
    """
    if not ns.cfg.get("client_mgmt_enabled", True):  # 总开关关闭
        return 403, {"error": "client_mgmt_disabled"}
    if not _client_psk_ok(hb.get("key")):  # 密钥不符
        logging.warning("客户端心跳鉴权失败（来源 %s）", src_ip)
        return 401, {"error": "bad_key"}
    mc = str(hb.get("machine_code") or "").strip()
    if not mc:  # 机器码缺失则无法建立身份
        return 400, {"error": "missing_machine_code"}

    hb["_src_ip"] = src_ip  # 交给 upsert 落库（来源 IP 由服务端判定，不信客户端上报）
    if hb.get("upgrade_result") and isinstance(hb["upgrade_result"], dict):  # 客户端回报升级结果
        r = hb["upgrade_result"]
        now = time.time()
        ok = bool(r.get("ok"))
        with storage._db_lock:
            storage._db.execute("UPDATE managed_clients SET upgrade_state=?, upgrade_msg=?, upgrade_ts=? "
                        "WHERE machine_code=?",
                        ("done" if ok else "failed",
                         str(r.get("msg") or ("升级成功" if ok else "升级失败"))[:500], now, mc))
            if ok:  # 升级成功则清掉目标版本，避免中心反复下发
                storage._db.execute("UPDATE managed_clients SET target_version=NULL WHERE machine_code=?", (mc,))
            storage._db.commit()
        logging.info("客户端 %s 回报升级结果：%s %s", mc, "成功" if ok else "失败", r.get("msg") or "")

    rec = _client_upsert(hb)  # 落库并回读
    policy, rev = _client_policy_get()  # 当前全局策略
    pkg = _client_pkg_info()  # 当前可用升级包

    resp = {"ok": True, "server_version": ns.VERSION,
            "heartbeat_interval": int(ns.cfg.get("client_heartbeat_interval", 60))}
    # 中心侧显示名称随心跳下发：客户端本地保存后作为本机名称显示（优先级最高）。
    # 空串也照发：管理员清除名称后，客户端应立即回退到自定义名称/计算机名。
    if rec is not None:
        resp["display_name"] = str(rec.get("display_name") or "")

    # ---- 配置下发：客户端版本号落后才下发（幂等，重复心跳不会重复应用）----
    if rec and int(rec.get("applied_rev") or 0) < rev:
        resp["config"] = policy
        resp["config_rev"] = rev

    # ---- 升级下发：仅在"目标版本与当前版本不符"且"未处于失败态"时下发 ----
    target = (rec or {}).get("target_version")
    state = (rec or {}).get("upgrade_state") or ""
    cur_ver = str(hb.get("client_version") or "")
    if target and pkg and state != "failed" and cur_ver != target:
        resp["upgrade"] = {"version": pkg["version"], "version_full": pkg["version_full"],
                           "url": "/api/client/pkg", "size": pkg["size"], "sha256": pkg["sha256"]}
    elif target and cur_ver == target and state == "pending":
        # 客户端版本已与目标一致但仍处于 pending（如升级后未及时回报）→ 直接判定完成
        with storage._db_lock:
            storage._db.execute("UPDATE managed_clients SET upgrade_state='done', upgrade_msg='版本已一致', "
                        "upgrade_ts=?, target_version=NULL WHERE machine_code=?", (time.time(), mc))
            storage._db.commit()
    return 200, resp


def _client_set_target(machine_codes, version):
    """对指定客户端下发升级指令：写入目标版本并把状态复位为 pending。返回实际生效的机器码列表。"""
    done = []
    with storage._db_lock:
        for mc in machine_codes:
            row = storage._db.execute("SELECT machine_code FROM managed_clients WHERE machine_code = ?",
                              (mc,)).fetchone()
            if not row:
                continue  # 不存在的机器码跳过，不报错（面板可能提交了过期列表）
            storage._db.execute("UPDATE managed_clients SET target_version=?, upgrade_state='pending', "
                        "upgrade_msg='', upgrade_ts=? WHERE machine_code=?",
                        (version, time.time(), mc))
            done.append(mc)
        storage._db.commit()
    return done


def _client_clear_target(machine_codes):
    """撤销指定客户端的升级指令（清空目标版本）。"""
    with storage._db_lock:
        for mc in machine_codes:
            storage._db.execute("UPDATE managed_clients SET target_version=NULL, upgrade_state='', "
                        "upgrade_msg='', upgrade_ts=? WHERE machine_code=?", (time.time(), mc))
        storage._db.commit()


def _client_delete(machine_codes):
    """删除指定客户端记录（仅移除管理记录，不影响终端上运行的客户端本身）。"""
    with storage._db_lock:
        for mc in machine_codes:
            storage._db.execute("DELETE FROM managed_clients WHERE machine_code = ?", (mc,))
        storage._db.commit()


def _client_stats():
    """统计受管客户端概览：总数 / 在线数 / 待升级数 / 升级失败数。"""
    items = _clients_snapshot()
    return {"total": len(items),
            "online": sum(1 for x in items if x["online"]),
            "pending": sum(1 for x in items if x.get("upgrade_state") == "pending"),
            "failed": sum(1 for x in items if x.get("upgrade_state") == "failed")}


# ============ 纯授时设备台账（v1.2.12）============
# 【要解决的问题】现场终端分两类：
#   ① 装了 NTPClient.exe 的机器 —— 可以下发配置、远程升级，见 _clients_snapshot()；
#   ② 只把 NTP 当时间源用的设备（PLC / 相机 / HMI / 未装客户端的 PC / 网络设备）——
#      终端上没有任何本中心的程序，**下发与升级对它无从下手**，
#      能做的只有：看清楚它是谁、有没有在正常取时间、要不要放行。
# 本函数就是第 ② 类的台账，数据来自 clients 表（任何向本机 NTP 端口发过请求的 IP 都会
# 被记录），因此天然覆盖"什么客户端都没装"的设备 —— 它们同样会被记录在案。
def _pure_devices():
    """返回纯授时设备列表：来过 NTP 请求、但**没有安装受管客户端**的设备。

    去重规则：已装客户端的机器同样会发 NTP 请求，它的 IP 会出现在 clients 表里；
    这类 IP 属于"受管客户端"，在客户端列表中已展示，这里必须排除，否则同一台机器
    会在两个列表里各出现一次，运维无法判断到底装没装客户端。
    本机自身（回环地址与服务器自己的 IP）也排除：它不是"被授时的设备"。
    """
    now = time.time()  # 当前时刻（判断在线用）
    try:
        timeout = float(ns.cfg.get("client_timeout", 900))  # 在线判定阈值（与网络结构面板同一标准；须与 DEFAULTS 一致）
    except (TypeError, ValueError):
        timeout = 900.0
    self_ip = ""  # 本机 IP（取不到就只按回环地址排除）
    try:
        self_ip = ns.get_local_ip()  # 服务器自己的出网地址
    except Exception:
        self_ip = ""
    rows, managed = [], set()
    try:
        with storage._db_lock:  # 只做读取，但与后台 flush 线程共用同一个连接，仍需串行
            rows = storage._db.execute(
                "SELECT ip, first_seen, last_seen, prev_seen, request_count, note, "
                "       acl, COALESCE(denied_count, 0) "
                "FROM clients ORDER BY last_seen DESC").fetchall()
            managed = {r[0] for r in storage._db.execute(
                "SELECT ip FROM managed_clients WHERE ip IS NOT NULL AND ip != ''").fetchall()}
    except sqlite3.Error as e:  # 库不可读：返回空列表（面板显示"暂无数据"比报错更友好）
        logging.warning("读取纯授时设备台账失败：%s", e)
        return []
    out = []
    for ip, first_seen, last_seen, prev_seen, count, note, acl, denied in rows:
        if ip in managed:  # 已装受管客户端：属于另一类，避免重复展示
            continue
        if ip in ("127.0.0.1", "::1") or (self_ip and ip == self_ip):  # 本机自己，不算设备
            continue
        n = int(count or 0)
        # 平均请求间隔：用"首末次时间跨度 ÷ (请求次数-1)"估算。它直接反映设备自己的
        # 轮询周期（如 Windows 域内 w32time 常见 1024 秒），是判断设备是否"按自己节奏
        # 在正常取时间"最直观的依据 —— 间隔突然变短往往意味着设备时钟被重置或在闹脾气。
        avg = None
        if n > 1 and first_seen and last_seen and last_seen > first_seen:
            avg = round((last_seen - first_seen) / float(n - 1), 1)
        out.append({
            "ip": ip,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "prev_seen": prev_seen,
            "request_count": n,
            "avg_interval": avg,
            "note": note or "",
            "acl": acl or "",  # ''=未设置，跟随全局模式；allow/deny=单独指定
            "denied_count": int(denied or 0),
            "online": bool(last_seen and (now - last_seen) < timeout),
        })
    out.sort(key=lambda x: ns._ip_key(x["ip"]))  # 按 IP 数值排序（与网络结构面板一致，便于肉眼找机器）
    return out


def _pure_device_stats(devices=None):
    """纯授时设备概览：总数 / 在线 / 离线 / 有备注（即已识别身份）/ 正被拒绝。

    「被拒绝」的统计必须按**当前模式的实际效果**算，不能只看设备标记：
      · off   模式：名单不生效，一台都没被拒（标记只是预留，别吓唬运维）；
      · deny  模式：只有显式标了 deny 的才算被拒；
      · allow 模式：除显式 allow 以外全部被拒（含从未标记过的）。
    """
    items = _pure_devices() if devices is None else devices
    mode = ntp_udp._ntp_acl_mode()
    denied_now = 0
    for d in items:
        acl = d.get("acl") or ""
        if mode == "deny" and acl == "deny":
            denied_now += 1  # 黑名单：显式拒绝
        elif mode == "allow" and acl != "allow":
            denied_now += 1  # 白名单：未获明确允许＝实际被拒
    return {"total": len(items),
            "online": sum(1 for d in items if d["online"]),
            "offline": sum(1 for d in items if not d["online"]),
            "noted": sum(1 for d in items if d.get("note")),
            "denied": denied_now}


def _device_acl_set(ip: str, acl: str) -> bool:
    """设置某台设备的访问控制标记（''=跟随全局模式 / 'allow' / 'deny'）。返回是否成功。

    只允许对**已存在于 clients 表**的 IP 设置：本面板不做"预填白名单"——
    白名单模式要求人工录入一堆还没出现过的 IP，现场几乎不可能维护正确，
    反而容易把所有设备挡在外面。需要放行时，设备已经敲过一次门、就一定在表里。
    """
    if acl not in ("", "allow", "deny"):
        return False
    try:
        with storage._db_lock:
            cur = storage._db.execute("UPDATE clients SET acl = ? WHERE ip = ?", (acl, ip))
            storage._db.commit()
            changed = cur.rowcount
    except sqlite3.Error as e:
        logging.warning("设置设备访问控制失败 %s=%s：%s", ip, acl, e)
        return False
    ntp_udp._ntp_acl_refresh(force=True)  # 立即刷新缓存，面板点完即生效（不必等 5 秒 TTL）
    return changed > 0


def _client_pkg_path():
    """定位配套 NTP 授时客户端的安装包（zip）；找不到时返回 None。

    为什么需要多候选目录：本服务有"源码运行"与"打包 exe 运行"两种形态，
    两者 BASE_DIR 不同（源码=01_系统源码/，exe=exe 所在目录），且客户端安装包在
    开发工作区与发布包中的位置也不一致，故按优先级逐个探测，命中即返回。
    """
    names = ("NTPClient.zip",)  # 安装包文件名（发布时由构建脚本生成）
    dirs = (
        os.path.join(ns.BASE_DIR, "客户端工具"),  # exe 模式：与 exe 同级的客户端工具目录
        ns.BASE_DIR,  # exe 模式：与 exe 同目录
        os.path.join(os.path.dirname(ns.BASE_DIR), "02_win系统程序", "客户端"),  # 源码模式：工作区 02_win系统程序/客户端
    )
    for d in dirs:  # 按优先级探测各候选目录
        for n in names:  # 兼容可能的多个文件名
            candidate = os.path.join(d, n)  # 组合完整路径
            if os.path.isfile(candidate):  # 命中存在的文件
                return candidate  # 直接返回
    return None  # 全部候选均不存在


def _rewrite_client_ini(data: bytes, address: str, port: int, key: str) -> bytes:
    """把安装包内 System.ini 的中心地址/端口/密钥与 [Time] ntpserver 改成实际值。

    为什么要改写：现场下载客户端后不应再手工编辑 ini（v2.0.0 的"下载即可运行"）。
    只改这 4 个键，其余注释、未知键、服务开关原样保留。
    """
    text = data.decode("gbk", "replace")
    out, seen = [], set()
    section = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip().lower()
            out.append(line)
            continue
        if s and not s.startswith(";") and "=" in line:
            k = line.split("=", 1)[0].strip().lower()
            if section == "time" and k == "ntpserver":
                out.append("ntpserver=%s" % address)
                seen.add("ntpserver")
                continue
            if section == "center" and k in ("address", "port", "key"):
                out.append("%s=%s" % (k, address if k == "address" else (port if k == "port" else key)))
                seen.add(k)
                continue
        out.append(line)
    # 模板被现场改坏、缺少关键键时补在文件末尾（解析器后出现的同名键生效）
    if "ntpserver" not in seen:
        out += ["", "[Time]", "ntpserver=%s" % address]
    missing = [k for k in ("address", "port", "key") if k not in seen]
    if missing:
        out += ["", "[Center]"]
        if "address" in missing:
            out.append("address=%s" % address)
        if "port" in missing:
            out.append("port=%s" % port)
        if "key" in missing:
            out.append("key=%s" % key)
    return ("\r\n".join(out) + "\r\n").encode("gbk", "replace")


def build_configured_client_zip(pkg_path: str, address: str, port: int, key: str) -> bytes:
    """在内存中生成"已预置中心参数"的客户端安装包（不修改磁盘上的原始 zip）。

    磁盘上的 NTPClient.zip 保持出厂模板不变，每次下载按当时的中心地址/端口/密钥生成，
    这样中心换了 IP 或密钥后，后续下载的客户端会自动跟着变。
    """
    out = io.BytesIO()
    with zipfile.ZipFile(pkg_path) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            data = src.read(info.filename)
            if info.filename.lower() == "system.ini":
                data = _rewrite_client_ini(data, address, int(port), str(key))
            dst.writestr(info, data)
    return out.getvalue()


# ======================================================================
# 升级包上传与灰度下发（P1-8）
# ======================================================================
# 设计要点：
#  1. 上传前必须校验"这确实是个 Windows 可执行文件"（PE 头）并**必须能读出文件版本资源**。
#     客户端升级靠"目标版本 vs 上报版本"比对驱动，读不到版本号的包发下去会让客户端永远
#     处于"版本不符"状态、无限重复下载 —— 表现为现场终端反复重启，极难定位。宁可上传被拒。
#  2. 覆盖前把旧包归档到 历史/，为"回滚重发"留出物理可能（灰度出问题时最需要）。
#  3. 灰度按**确定的顺序**取前 N%（按 machine_code 排序）而不是随机抽样：随机会让每次调用
#     命中的机器不同，运维无法复现"上批灰度到底是哪几台"，出问题时对不上账。
_UPGRADE_HISTORY_KEEP = 10  # 历史归档保留个数（超出按时间淘汰最旧的）


def _pe_header_ok(data: bytes) -> bool:
    """判断字节流是否为 Windows PE（.exe/.dll）文件。

    不是靠扩展名：运维把 NTPClient.zip 或配置文件误传到这个入口的概率不低，
    而错误内容一旦落盘为 NTPClient.exe，全场心跳都会把它下发给终端。
    检查 DOS 头 MZ + e_lfanew 指向的 PE\\0\\0 签名，两处都过才算数。
    """
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return False
        (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)  # DOS 头 0x3C 处 = PE 头偏移
        if e_lfanew + 4 > len(data) or e_lfanew < 0x40:
            return False
        return data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"
    except (struct.error, ValueError):
        return False


def _prune_upgrade_history(keep=_UPGRADE_HISTORY_KEEP):
    """把历史归档裁到最近 keep 个（按 mtime 倒序保留）。返回删除的文件名列表。"""
    hd = _pkg_history_dir()
    removed = []
    try:
        entries = [e for e in os.scandir(hd) if e.is_file() and e.name.lower().endswith(".exe")]
    except OSError:
        return removed
    entries.sort(key=lambda e: e.stat().st_mtime, reverse=True)
    for e in entries[keep:]:
        try:
            os.remove(e.path)
            removed.append(e.name)
        except OSError as ex:
            logging.warning("清理历史升级包失败 %s：%s", e.name, ex)
    return removed


def list_upgrade_packages():
    """列出当前升级包与历史归档。

    返回 {"current": info|None, "history": [ {name, size, mtime, version} ], "dir": 目录}。
    历史条目的 version 从文件名解析（写入时已编码），不必再读 PE 资源（每次列表都解 10 个
    exe 版本会明显拖慢面板）。
    """
    cur = _client_pkg_info()
    hist = []
    hd = _pkg_history_dir()
    try:
        entries = [e for e in os.scandir(hd) if e.is_file() and e.name.lower().endswith(".exe")]
    except OSError:
        entries = []
    for e in sorted(entries, key=lambda e: e.stat().st_mtime, reverse=True):
        try:
            st = e.stat()
        except OSError:
            continue
        # 归档名格式：NTPClient_<version>_<YYYYmmdd-HHMMSS>.exe
        parts = e.name.rsplit(".", 1)[0].split("_")
        hist.append({
            "name": e.name, "size": st.st_size, "mtime": st.st_mtime,
            "version": parts[1] if len(parts) >= 3 else "",
        })
    return {"current": cur, "history": hist, "dir": _pkg_dir_abs()}


def install_upgrade_package(data: bytes, filename: str = "NTPClient.exe"):  # 定义函数：安装上传的客户端升级包
    """校验并安装上传的升级包（覆盖 NTPClient.exe），旧包自动归档。

    返回 {"ok": bool, "message": str, "info": {...}}；失败一律返回 ok=False 且 **不改动任何
    现有文件**（先写临时文件、全部校验通过后才 os.replace 原子替换）。
    """
    if not data:
        return {"ok": False, "message": "上传内容为空"}
    if not _pe_header_ok(data):
        return {"ok": False, "message": "不是有效的 Windows 可执行文件（PE 头校验未通过），已拒绝"}
    d = _pkg_dir_abs()
    target = os.path.join(d, "NTPClient.exe")
    try:
        os.makedirs(d, exist_ok=True)
    except OSError as e:
        return {"ok": False, "message": "升级包目录不可用：%s" % e}
    tmp = target + ".uploading"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
    except OSError as e:
        return {"ok": False, "message": "写入临时文件失败：%s" % e}
    ver = _win_file_version(tmp)
    if not ver:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return {"ok": False, "message": "包内读不到文件版本资源，无法用于版本比对驱动升级，已拒绝"}
    new_ver = "%d.%d.%d" % (ver[0], ver[1], ver[2])
    old = _client_pkg_info()  # 覆盖前先记录旧包信息（用于提示"升级还是降级"）
    if not isinstance(old, dict):
        old = None  # 缓存被外部污染时按"无旧包"处理，绝不让上传路径因取键而崩
    # 归档旧包（放入 历史/，文件名带版本与时间戳）
    archived = None
    if old and old.get("version") and os.path.isfile(target):
        try:
            hd = _pkg_history_dir()
            os.makedirs(hd, exist_ok=True)
            archived = "NTPClient_%s_%s.exe" % (old["version"], time.strftime("%Y%m%d-%H%M%S"))
            shutil.move(target, os.path.join(hd, archived))
        except OSError as e:
            logging.warning("归档旧升级包失败（继续安装新包）：%s", e)
            archived = None
    try:
        os.replace(tmp, target)  # 原子替换：客户端心跳即便此刻读到路径，也只会看到旧包或新包
    except OSError as e:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return {"ok": False, "message": "替换升级包失败：%s" % e}
    _CLIENT_PKG_CACHE["key"] = _CLIENT_PKG_CACHE["info"] = None  # 主动失效缓存，避免仍读旧摘要
    info = _client_pkg_info()
    _prune_upgrade_history()
    same = bool(old and old.get("version") == new_ver)
    down = False
    old_ver = (old or {}).get("version") or ""
    try:
        down = bool(old_ver) and tuple(int(x) for x in new_ver.split(".")) < \
            tuple(int(x) for x in old_ver.split("."))
    except (ValueError, TypeError):
        down = False
    return {"ok": True, "message": "升级包已安装", "info": info, "archived": archived,
            "previous_version": old_ver or None, "same_version": same,
            "downgrade": down}


def rollout_upgrade(version: str, ips=None, percent=None, include_uptodate: bool = False):
    """灰度下发指定版本：把匹配到的受管客户端的目标版本置为 version。

    参数：
      version          目标版本（三段式，须与当前升级包版本一致，避免下发中心根本没有的版本）
      ips              限定 IP 名单（None/空 = 不限，即全体）
      percent          灰度比例（1~100，None = 100）。按 machine_code 升序取前 N%，
                       **确定性抽样**：同一次灰度重复调用命中同一批机器，便于复核与对账。
      include_uptodate 是否也把"已在该版本"的机器纳入（默认跳过，避免无意义写库）

    返回 {"ok", "count", "skipped", "machines", "version", "percent"}。
    """
    cur = _client_pkg_info()
    if not cur:
        return {"ok": False, "message": "中心未部署升级包", "count": 0}
    ver = (version or "").strip() or cur["version"]
    if ver != cur["version"]:
        return {"ok": False, "message": "目标版本 %s 与中心当前升级包版本 %s 不一致，拒绝下发"
                                        % (ver, cur["version"]), "count": 0}
    ipset = {str(x).strip() for x in ips or [] if str(x).strip()}
    try:
        rows = storage._db.execute(
            "SELECT machine_code, ip, client_version FROM managed_clients").fetchall()
    except sqlite3.Error as e:
        return {"ok": False, "message": "读取客户端台账失败：%s" % e, "count": 0}
    cand = []
    for mc, ip, cv in rows:
        if ipset and (ip or "") not in ipset:
            continue
        if not include_uptodate and (cv or "") == ver:
            continue
        cand.append(mc)
    cand.sort()  # 确定性顺序，灰度批次可复现
    total_matched = len(cand)
    if percent is not None:
        try:
            p = int(percent)
        except (TypeError, ValueError):
            p = 100
        p = max(1, min(100, p))
        n = max(1, (total_matched * p + 99) // 100) if total_matched else 0  # 向上取整，至少 1 台
        cand = cand[:n]
    done = _client_set_target(cand, ver) if cand else []
    return {"ok": True, "version": ver, "count": len(done), "machines": done,
            "matched": total_matched, "percent": (100 if percent is None else percent)}
