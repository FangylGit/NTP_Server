# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】真正回答"现在几点"的那个窗口
# ======================================================================
# 程序启动后，这里会守在 UDP 123 号端口（可在 config.ini 里改）。每收到
# 一个设备发来的对时请求，就按固定格式把当前时间写进回包发回去。
# 一次请求在这里大致走这几步：
#   1. 先看这个 IP 允不允许问（黑白名单），不允许就丢掉并记一笔。
#   2. 看它问得是不是太频繁，太频繁就先不理，防止把服务器问垮。
#   3. 检查包的长度、格式对不对；需要密码认证时再核对密码。
#   4. 用 ntp_server.py 的 served_now() 取"该报的时间"，填进 48 字节的
#      回包（带认证时是 68 字节），发回设备。
#   5. 把这次访问塞进队列，由 storage.py 慢慢写进数据库，不拖慢回包。
# 主要零件：ntp_server_loop 是收包的常驻循环；带 handle / response 字样
# 的函数负责组包回包；带 acl / rate / auth 字样的负责上面前三道检查。
# 关键开关：_running 变 False 时循环退出；cfg 里能改端口、限流和密码。
# 设备多的时候还能开多个"处理工人"（ntp_workers），收包和组包分开干。
# ======================================================================
"""NTP UDP 授时服务域（P3 拆分）：协议响应 / 对称密钥认证 / 设备访问控制 / worker 池 / 主循环。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。
模块名不叫 ntp_service.py —— 那个名字已被「Windows 服务包装」占用（另一个 exe）。

■ 本域负责什么
  监听 UDP 端口，对每个 NTP 客户端请求做：设备访问控制（ACL）→ 速率限制 → 包合法性
  校验 → 对称密钥认证（RFC 5905 MD5 MAC）→ 构造 48/68 字节响应 → 回包 → 记请求日志与
  同步审计。v1.2.7 起支持 ntp_workers>1 的多 worker 并发（主循环只 recvfrom 入队）。

■ 本域会**读取**其它域的状态
  cfg、_running、_last_sync/_synced、served_now()/get_offset()/unix_to_ntp()、
  log_request()/record_sync_audit()、_db/_db_lock/_db_queue
  —— 全部通过 `ns.xxx` 属性访问取得（原因见 alarm.py 文件头：cfg 会被整体替换）。

与主模块的约定（详见 alarm.py 文件头的完整说明）
--------------------------------------------------------------
1) 本域状态（_auth_fail_count / _ntp_acl_* / _ntp_worker_* / _ntp_server_socket /
   _ntp_rate_records / _ntp_rate_lock）在本文件内是普通模块级全局；
   **域外（/metrics 的 ntp_auth_fail_total、面板改 ACL 后的强制刷新、授权到期停机、
   main 退出时的 socket 关闭）一律以 `ntp_udp.xxx` 访问** —— 写在主模块里就是第二个
   副本，两边各自漂移（面板/指标永远显示 0 且零报错）。
2) 仍留在主模块的东西（cfg / _running / 时钟与授权查询函数 / _db 系列 / NTP 协议常量）
   一律按属性写 `ns.xxx`。
3) 本模块顶部 `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
   **不得在导入期访问 ns 的任何属性**。
4) `_check_ntp_rate_limit()` 与 `_ntp_rate_records/_ntp_rate_lock` 一并下沉到本模块：
   前者唯一调用者是本域的 `_ntp_handle_packet`（"本域的行为"），后者是它专用的状态。
5) **故意留在主模块**、不要搬进来：`_ntp_started` / `_ntp_start_lock` —— 它们的读写方
   100% 是主模块的跨域编排函数 start_ntp_service()/stop_services_on_license_expiry()。
   状态归属看"唯一使用方"，不看名字前缀（modbus 的 _modbus_started 情况不同，故已下沉）。
   `_ntp_requests_total` 同理留在主模块：唯一写者是 DB 域的 log_request()。
"""
import collections  # 速率限制用的 deque（按 IP 记录窗口内请求时刻）
import hashlib  # 对称密钥认证的 MD5 摘要
import logging
import queue  # worker 队列的 Empty/Full/Queue，以及 DB 队列满时的 Full
import select  # 主循环同时等待 IPv4/IPv6 两个监听 socket（P2-11）
import socket  # UDP 监听
import hmac  # 对称密钥 MAC 恒定时间比较，防时序侧信道
import struct  # NTP 报文打包/解包
import threading  # worker 线程
import time  # 时间戳与限流窗口

import alarm    # 关键基础设施故障告警（端口绑定失败、处理队列丢包）
import storage  # 写库入口（请求日志 / 同步审计）在存储域，不走 ns 转发
import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）


# ======================================================================
# 本域运行态（原散落在主模块的三个段里，P3 拆分时一并归位）
# ======================================================================
# NTP UDP socket 句柄（bind_addr + port，recvfrom 主循环）
_ntp_server_socket = None  # NTP UDP 监听 socket（供授权到期时强制关闭）

# ---- NTP 多 worker 并发处理（v1.2.7 新增，ntp_workers > 1 时启用）----
# 当 ntp_workers > 1 时，ntp_server_loop 只做 recvfrom → 入队，N_WORKER 个 worker 线程并发处理
# 当 ntp_workers == 1 时，worker 直接 inline 到主循环里（零额外线程开销），与原行为完全一致
_NTP_WORKER_QUEUE_MAX = 8192  # worker 队列最大容量（8192 条 ~30 秒缓冲；满了 recvfrom 会阻塞，保护内存）
_ntp_worker_queue: "queue.Queue" = queue.Queue(maxsize=_NTP_WORKER_QUEUE_MAX)  # NTP 包处理队列
# NTP 多 worker 线程句柄列表（ntp_workers > 1 时创建）
_ntp_worker_threads = []     # worker 线程句柄列表
# NTP 请求速率记录：ip -> collections.deque([timestamp, ...])
_ntp_rate_records = {}
_ntp_rate_lock = threading.Lock()

# ======================================================================
# NTP UDP 服务
# ======================================================================
def build_response(req_data: bytes, recv_ts: float, sign_key=None) -> bytes:
    """根据客户端 NTP 请求构造 48 字节服务器响应报文（RFC 5905）。

    :param sign_key: 可选 (key_id, key_bytes)；提供时在报文尾部追加
                     RFC 5905 MAC（4 字节 Key ID + 16 字节 MD5 摘要），
                     响应总长 68 字节。
    """
    # 给新手：默认单机模式下面取到的 quality 是 None，应答和以前完全一样；
    # 只有启用冗余 / 保持模式时，才把"时间准不准"写进报文字段
    # （LI / stratum / 参考标识），让下游设备能挑质量更好的那台。
    quality = None
    try:
        import redundancy as _red
        quality = _red.time_quality()
    except Exception as exc:
        logging.debug("读取时间质量失败，沿用原有应答：%s", exc)
    li = quality["li"] if quality else ns.LI_NO_WARNING
    stratum = quality["stratum"] if quality else int(ns.cfg["stratum"])
    ref_id = quality.get("ref_id") if quality else None
    if ref_id is None:
        ref_id = ns.REF_ID

    # 给新手：Root Delay / Root Dispersion 是"这台钟离标准时间可能差多远"的估计值，
    # 用 NTP 的 16.16 定点数存放。单机正常时沿用原来的最小值 1（报文逐字节不变）；
    # 降级 / 保持模式时由 redundancy.time_quality() 给出随时间变大的误差上界，
    # 下游客户端据此在两台之间主动选优，不必等超时。
    root_delay, root_dispersion = 1, 1
    if quality:
        try:
            root_delay = max(1, min(0xFFFFFFFF, int(quality.get("root_delay", 1))))
            root_dispersion = max(1, min(0xFFFFFFFF, int(quality.get("root_dispersion", 1))))
        except (TypeError, ValueError):
            pass
    resp = bytearray(48)
    resp[0] = (li << 6) | (ns.VN_VERSION << 3) | ns.MODE_SERVER
    resp[1] = stratum
    resp[2] = 10          # Poll：2^10 = 1024s
    resp[3] = 0xE9        # Precision：-23（约 119ns）
    struct.pack_into("!I", resp, 4, root_delay)
    struct.pack_into("!I", resp, 8, root_dispersion)
    struct.pack_into("!I", resp, 12, ref_id)
    # Reference Timestamp：上次同步时间
    resp[16:24] = ns.unix_to_ntp(ns._last_sync if ns._synced else recv_ts)
    # Origin Timestamp：回显客户端发送时戳
    if len(req_data) >= 48:
        resp[24:32] = req_data[40:48]
    # Receive Timestamp
    resp[32:40] = ns.unix_to_ntp(recv_ts)
    # Transmit Timestamp
    resp[40:48] = ns.unix_to_ntp(ns.served_now())
    if sign_key:
        key_id, key_bytes = sign_key  # 解包签名密钥
        # RFC 5905：MAC = Key Identifier(4B) + MD5(key || 48字节报文头)
        resp += struct.pack("!I", key_id)  # 追加 Key Identifier
        resp += hashlib.md5(key_bytes + bytes(resp[:48])).digest()  # 追加 MD5 摘要
    return bytes(resp)


# ======================================================================
# NTP 对称密钥认证（RFC 5905，MD5 MAC）
# ======================================================================
_auth_fail_count = 0        # 认证失败累计数（/metrics 指标）


def parse_auth_keys(raw: str) -> dict:
    """解析密钥配置字符串为 {key_id: key_bytes} 字典（纯函数，便于单测）。

    格式："1:secret1, 2:secret2"（Key ID 为 1~4294967295 的整数，
    密钥为任意 ASCII/UTF-8 字符串，建议 ≥8 位）。
    格式错误的条目静默跳过。
    """
    keys = {}
    for part in (raw or "").split(","):
        part = part.strip()
        if ":" not in part:
            continue
        kid_str, secret = part.split(":", 1)  # 按第一个冒号分割
        try:
            kid = int(kid_str.strip())
        except ValueError:
            continue
        secret = secret.strip()
        if kid > 0 and secret:
            keys[kid] = secret.encode("utf-8")  # 密钥转字节
    return keys


_auth_keys_cache = {"": {}}  # M5：密钥串 -> {key_id: key_bytes} 解析结果缓存（配置不变则不重解析）


def _get_auth_keys(raw: str) -> dict:
    """返回解析后的密钥字典；相同密钥串直接走缓存，避免每个认证包都重解析整串。"""
    cached = _auth_keys_cache.get(raw)
    if cached is not None:
        return cached
    parsed = parse_auth_keys(raw)
    if len(_auth_keys_cache) > 16:  # 防止极端情况下缓存无限增长
        _auth_keys_cache.clear()
    _auth_keys_cache[raw] = parsed
    return parsed


def compute_ntp_mac(key_bytes: bytes, packet48: bytes) -> bytes:
    """计算 RFC 5905 MD5 摘要：MD5(key || 48 字节报文头)。"""
    return hashlib.md5(key_bytes + packet48[:48]).digest()


def verify_request_auth(req_data: bytes):
    """验证客户端请求中的 MAC。

    :return: (key_id, key_bytes) 验证通过；None 未携带 MAC 或校验失败。
    认证报文结构：48 字节报文头 + 4 字节 Key ID + 16 字节 MD5 摘要 = 68 字节。
    """
    if len(req_data) < 68:
        return None  # 未携带 MAC（普通 48 字节请求）
    key_id = struct.unpack("!I", req_data[48:52])[0]  # 提取 Key Identifier
    digest = req_data[52:68]  # 提取 MD5 摘要
    key = _get_auth_keys(ns.cfg.get("ntp_auth_keys", "")).get(key_id)  # 查找密钥（带缓存，避免每包重解析）
    if key is None:
        return None  # 未知 Key ID
    if hmac.compare_digest(compute_ntp_mac(key, req_data[:48]), digest):
        return key_id, key  # 校验通过
    return None  # 摘要不匹配（密钥错误或报文被篡改）


# ============ NTP 服务设备访问控制（ACL：按来源 IP 允许/拒绝授时）============
# 【为什么需要】现场并非每台设备都装了客户端：PLC、相机、HMI、未装客户端的 PC 等等只是
# 单纯向本机取时间。对这类设备，"集中管理"能做的只有两件事 —— 允许/拒绝它取时间，
# 以及看清楚它是谁、有没有在正常取时间。
# 【与 trusted_ips 的区别（极易混淆，务必分清）】trusted_ips 是 **Web 面板** 的信任 IP
# 白名单，对 NTP 授时服务完全没有作用；用它来"拒绝设备授时"是无效的。两者不可混用。
# 【名单存在哪里】存在数据库 clients 表的 acl 字段（逐设备一台一行），而不是 config.ini：
# 名单会随设备增删频繁变化，塞进配置文件既难维护，每次改动还会触发配置重载。
# config.ini 只保留一个模式开关 [ntp] acl_mode。
# 【为什么必须有缓存】下面的判定处在每个 UDP 包的必经路径上，逐包查库无法接受。
# 这里用 5 秒 TTL 的进程内缓存，面板改完最迟 5 秒生效。
_NTP_ACL_TTL = 5.0  # 缓存有效期（秒）
_ntp_acl_cache = {"ts": 0.0, "mode": "off", "allow": frozenset(), "deny": frozenset()}
_ntp_acl_log_at = {}  # {ip: 最近一次记日志的时刻}：被拒设备会持续重试，逐包记日志会瞬间刷满
_ntp_acl_lock = threading.Lock()  # L6：保护 ACL 限频字典与已知客户端集合的并发读写


def _ntp_acl_mode() -> str:
    """读取并规范化设备访问控制模式，返回 'off' / 'deny' / 'allow' 之一。

    非法值一律按 'off' 处理：宁可放行（授时不中断），也不要因配置写错把整网设备挡掉。
    """
    mode = str(ns.cfg.get("ntp_acl_mode", "off")).strip().lower()
    return mode if mode in ("deny", "allow") else "off"


def _ntp_acl_refresh(force: bool = False):
    """按 TTL 刷新 ACL 缓存；force=True 时强制刷新（面板改完后立即生效用）。"""
    global _ntp_acl_cache  # L6：构造新字典后整体替换，避免读侧看到半成品快照
    now = time.time()
    if not force and (now - _ntp_acl_cache["ts"]) < _NTP_ACL_TTL:
        return  # 缓存仍在有效期内
    mode = _ntp_acl_mode()
    allow, deny = set(), set()
    try:
        with storage._db_lock:  # _db 是全局单连接，多线程访问必须串行
            rows = storage._db.execute(
                "SELECT ip, acl FROM clients WHERE acl IS NOT NULL AND acl != ''").fetchall()
        for r_ip, r_acl in rows:
            if r_acl == "deny":
                deny.add(r_ip)
            elif r_acl == "allow":
                allow.add(r_ip)
    except Exception as e:
        # 必须捕获**所有**异常，不能只捕 sqlite3.Error：
        # 库句柄为 None（尚未初始化/已被关闭）时抛的是 AttributeError，库文件损坏时还可能抛
        # OSError 等。历史写法只捕 sqlite3.Error，导致这类异常穿透到收包处理函数 ——
        # 结果是**一个包都不回**：NTP 客户端全部超时，而日志里只有一行 worker warning，
        # 与"库不可读就退化为不限制、授时优先"的设计意图完全相反。
        logging.warning("读取设备访问控制名单失败，本次按不限制处理：%s", e)
    # L6：整体替换而非原地 .update —— GIL 下单次赋值为原子，读侧始终看到一致快照
    _ntp_acl_cache = {"ts": now, "mode": mode,
                      "allow": frozenset(allow), "deny": frozenset(deny)}


def _ntp_acl_allows(ip: str) -> bool:
    """判断该来源 IP 是否允许被授时。

    deny 模式（黑名单）：名单内设备不予授时，其余全部放行；
    allow 模式（白名单）：仅名单内设备可授时，其余一律不予授时。
    """
    _ntp_acl_refresh()
    mode = _ntp_acl_cache["mode"]
    if mode == "off":  # 未启用：全部放行
        return True
    if mode == "deny":
        return ip not in _ntp_acl_cache["deny"]
    return ip in _ntp_acl_cache["allow"]


def _ntp_acl_log_denied(ip: str, mode: str):
    """被拒绝的设备按 IP 限频记日志（每 IP 每分钟最多一条）。"""
    now = time.time()
    with _ntp_acl_lock:  # L6：限频字典并发读写保护（避免 clear/赋值期间被并发迭代）
        if now - _ntp_acl_log_at.get(ip, 0) < 60:  # 60 秒内已记过
            return
        if len(_ntp_acl_log_at) > 500:  # 防御：极端情况下（大量不同 IP）避免字典无限增长
            _ntp_acl_log_at.clear()
        _ntp_acl_log_at[ip] = now
    logging.warning("NTP 设备访问控制（%s 模式）拒绝授时：%s", mode, ip)


def _ntp_acl_record_denied(ip: str):
    """把一次"被拒绝的请求"记进库（异步）。

    为什么被拒绝了还要记：只更新 last_seen / denied_count，不写 requests 表（不计入
    "已服务请求数"，报表统计不受污染），但面板能因此显示"该设备仍在线、且正在被拒绝"。
    否则设备被拒后 last_seen 不再更新，界面上会显示成"离线"，运维会误判成设备掉线。
    """
    try:
        ns._db_queue.put_nowait(("ACL", (time.time(), ip)))
    except queue.Full:  # 队列满：这次不记也无妨（面板下一次刷新即可看到）
        pass


def normalize_client_ip(ip: str) -> str:
    """把 IPv4-mapped IPv6 来源地址（::ffff:10.0.0.5）归一回点分十进制写法。

    为什么必须归一（安全相关，不是美观问题）：Windows 上若启用双栈/多播 socket，IPv4 客户端
    的来源地址可能呈现为 `::ffff:10.0.0.5`。若不归一，设备访问控制名单里写的 `10.0.0.5`
    就匹配不上 —— **黑名单会被 IPv6 路径整体绕过**，而面板上一切看起来正常。速率限制同理：
    同一个终端会按两个"IP"各自计数，等于把阈值放大一倍。
    """
    if not ip:
        return ip
    if ip.lower().startswith("::ffff:"):
        tail = ip[7:]
        if "." in tail:  # 只有"IPv4-mapped"才归一；纯 IPv6（::ffff:0:0/96 之外的）不动
            return tail
    return ip


def _ntp_handle_packet(data: bytes, addr: tuple, recv_ts: float, sock=None):
    """处理单个 NTP UDP 包：设备访问控制 → 速率限制 → 解析 → 认证 → 构造响应 → 回包 → 日志。

    从 ntp_server_loop 中抽出，便于：
      - 单 worker 模式（ntp_workers=1）：inline 在主循环调用，零额外开销
      - 多 worker 模式（ntp_workers>1）：worker 线程从队列取包后调用本函数

    :param sock: 收到该包的监听 socket。必须**从哪个 socket 收的就用哪个回**
                 （IPv4 与 IPv6 是两个独立 socket，用错 socket 发包会直接失败）。
                 None 时退回 IPv4 主 socket，兼容既有调用点。

    线程安全说明：
      - 本函数读 ns.cfg（启动后不变），无竞态
      - 写 _auth_fail_count / _ntp_requests_total：Python int 自增在 CPython 是原子的（GIL 保护）
      - 写 ns._db_queue（通过 storage.log_request）：queue.Queue 本身线程安全
      - 写 sock.sendto：UDP sendto 无状态，多线程共享安全
    """
    global _auth_fail_count  # 认证失败计数（CPython GIL 保护的 int 自增原子）
    client_ip = normalize_client_ip(addr[0])  # 客户端 IP（addr 是 (ip_str, port_int)）
    # ---- 设备访问控制（按来源 IP 允许/拒绝授时，v1.2.12）----
    # 放在速率限制之前：被拒设备不应该消耗速率预算，也不该进入"已服务请求"的统计。
    # 拒绝方式为**静默丢弃**：NTP 基于 UDP 无连接，不回包会让客户端自然超时 ——
    # 这正是"拒绝授时"应有的语义（若回 Kiss-o'-Death 报文明示，等于对外宣告本机拒绝服务）。
    if not _ntp_acl_allows(client_ip):
        _ntp_acl_log_denied(client_ip, _ntp_acl_cache["mode"])
        _ntp_acl_record_denied(client_ip)  # 仍记录"它来过"，便于面板显示"在线但被拒"
        return  # 不回包
    # ---- 速率限制 ----
    # 为什么在 worker 里做而不是主循环：如果主循环做了 rate limit 再入队，
    # 多 worker 下仍然是单线程做速率限制（其实也 ok，但放 worker 更对称）
    if _check_ntp_rate_limit(client_ip):  # 超过阈值则静默丢弃（UDP 无连接无法回包）
        # 版本号从包首字节提取：li_vn_mode 的 vn 位（bit 30）
        version = (data[0] >> 3) & 0x07 if len(data) >= 1 else 0  # 防御性防空包
        logging.warning("NTP 客户端 %s 请求频率过高，已丢弃", client_ip)
        return  # 提前返回，不继续处理
    # ---- 解析包基本字段 ----
    li_vn_mode = data[0] if len(data) > 0 else 0  # 包首字节（LI=2bit + VN=3bit + Mode=3bit）
    version = (li_vn_mode >> 3) & 0x07  # 版本号（NTP v3/v4 最常见）
    mode = li_vn_mode & 0x07  # 模式（3=客户端，4=服务器）
    if mode != ns.MODE_CLIENT:  # 只响应客户端模式的请求（防止误处理其他模式的广播/控制包）
        return
    if len(data) < 48:  # RFC 5905: NTP v4 包最小 48 字节
        return  # 包不合法，直接丢弃（不给回包，省资源）
    # ---- 对称密钥认证门控（RFC 5905 MD5 MAC）----
    sign_key = None  # 认证通过时持有 (key_id, key)，响应用同密钥签名
    if ns.cfg.get("ntp_auth_enabled", False):  # 认证开关（默认 false，保持向后兼容）
        sign_key = verify_request_auth(data)  # 验证客户端 MAC（内部查 cfg["ntp_auth_keys"]）
        if sign_key is None and ns.cfg.get("ntp_auth_mode", "optional") == "required":
            # required 模式：未认证/认证失败的请求直接丢弃，不回包
            # optional 模式：认证失败的请求照常服务（sign_key=None → 响应也不签名）
            _auth_fail_count += 1  # 用于 /metrics 和面板显示
            logging.warning("NTP 客户端 %s 认证失败（required 模式），已丢弃", client_ip)
            return  # required 模式下认证失败不回包
    # ---- 构造响应并回包 ----
    # build_response 是纯计算（struct.pack），不涉及 IO，GIL 在系统调用时自动释放
    resp = build_response(data, recv_ts, sign_key=sign_key)
    # UDP sendto：多线程共享同一个 socket 完全安全（内核层无状态，不需要锁）
    # 必须用"收到该包的 socket"回包：v4/v6 是两个独立 socket，用错会直接发不出去。
    (sock or _ntp_server_socket).sendto(resp, addr)
    # ---- 记录请求日志（已改为入队后台批量写，不阻塞）----
    # 用归一后的 client_ip：否则同一台终端在 IPv4/IPv6 两条路径下会被统计成两个客户端，
    # 面板"客户端 Top10"与活跃客户端数会凭空翻倍。
    storage.log_request(client_ip, addr[1], version, mode, ns.get_offset())
    # ---- 记录同步审计（表观偏差追踪，节流 60s）----
    storage.record_sync_audit(client_ip, recv_ts, data)


def _ntp_worker_thread():
    """NTP 处理 worker 线程：从 _ntp_worker_queue 取包，调用 _ntp_handle_packet 处理。

    退出条件：队列里收到 ("__SHUTDOWN__",) 哨兵。
    为什么用哨兵而不是依赖 ns._running：worker 线程和 recvfrom 主循环解耦，
    哨兵能确保 worker 把已经入队的包处理完再退出。
    """
    while ns._running:
        try:
            # 用 get 阻塞等队列，超时 0.5s 让 _running 检查有机会生效
            pkt = _ntp_worker_queue.get(timeout=0.5)
        except queue.Empty:  # 预期：队列超时无数据（非错误，正常退出条件）
            continue  # 超时无包，回到循环检查 _running
        # 收到退出哨兵：处理完就退出
        if isinstance(pkt, tuple) and len(pkt) == 1 and pkt[0] == "__SHUTDOWN__":
            break  # worker 线程退出
        # 正常包：(data_bytes, addr_tuple, recv_ts_float, sock)；兼容旧的 3 元组写法
        try:
            if len(pkt) == 4:
                data, addr, recv_ts, sock = pkt
            else:
                data, addr, recv_ts = pkt
                sock = None  # 旧格式：退回主 socket
            _ntp_handle_packet(data, addr, recv_ts, sock)  # 调用统一的包处理函数
        except Exception as e:  # 单个包处理失败不应该让 worker 线程崩掉
            logging.warning("worker 处理 NTP 包出错 %s -> %s",
                            pkt[1][0] if len(pkt) > 1 and isinstance(pkt[1], tuple) else "?", e)


def _start_ntp_workers(n_workers: int):
    """启动 ntp_workers 个后台处理线程。在 ntp_server_loop 开头调用（bind 成功后）。"""
    global _ntp_worker_threads  # 允许修改线程句柄列表
    for i in range(n_workers):
        t = threading.Thread(
            target=_ntp_worker_thread,  # 线程入口
            name=f"ntp_worker_{i}",  # 线程名（日志/调试时可见）
            daemon=True,  # 守护线程，随主进程退出
        )
        t.start()  # 启动线程
        _ntp_worker_threads.append(t)  # 记录到列表，退出时要发哨兵


def _stop_ntp_workers():
    """退出时给每个 worker 发 __SHUTDOWN__ 哨兵，等它们处理完队列里剩余的包再回收。"""
    global _ntp_worker_threads  # 允许修改线程句柄列表
    for _ in _ntp_worker_threads:  # 每个 worker 线程一个哨兵
        try:
            _ntp_worker_queue.put_nowait(("__SHUTDOWN__",))  # 非阻塞入队
        except queue.Full:  # 预期：队列满了（降级同步写，不丢数据）
            pass  # 队列满了也没关系，_running=False 后 worker 自己会退出
    # 等最多 2 秒让 worker 处理完已入队的包（队列满的时候可能会多等一会）
    for t in _ntp_worker_threads:
        t.join(timeout=2.0)  # 每个 worker 最多等 2s；超时说明队列还有积压，随主进程退出也 OK
    _ntp_worker_threads = []  # 清空句柄列表


# ======================================================================
# IPv6 双栈与多播授时（P2-11）
# ======================================================================
# 设计要点：
#  1. IPv6 与 IPv4 用**两个独立 socket**：分离后 v4 路径与升级前逐字节一致（零回归风险），
#     且 v4/v6 的失败互不牵连 —— IPv6 配错也不能把 IPv4 授时一起搞停。
#  2. 多播必须**先 bind 端口再 IP_ADD_MEMBERSHIP**：在 Windows 上先 bind 多播地址本身会失败。
#  3. 来源地址一律过 normalize_client_ip：否则设备访问控制黑名单会被 IPv6 路径整体绕过。
#  4. 多播/广播默认关闭；开启后既支持"客户端发到多播组、服务器单播回"（客户端求援），
#     也可选周期性发 mode=5 报文（服务器主动播发，供无法配置单播服务器的设备直接跟随）。
MODE_BROADCAST = 5        # NTP 模式：5=广播/多播服务器（RFC 5905 §11.1）
_NTP_MCAST_DEFAULT_V4 = "224.0.1.1"   # RFC 5905 指定的 NTP IPv4 多播组
_NTP_MCAST_DEFAULT_V6 = "ff15::101"   # RFC 5905 指定的 NTP IPv6 多播组（scope 5=站点本地）
_NTP_MCAST_MIN_INTERVAL_S = 8.0       # 主动播发间隔下限（RFC 5905 默认 minpoll=3 → 8 秒）

_ntp_server_socket6 = None    # IPv6 监听 socket（未启用/未绑成功时为 None）
_ntp_multicast_thread = None  # 主动播发线程
_ntp_multicast_stop = None    # 播发线程停止事件


def _multicast_group():
    """解析多播组地址，返回 (group, is_v6)。留空时按 IPv6 开关给缺省值。"""
    raw = str(ns.cfg.get("ntp_multicast_addr", "") or "").strip()
    if not raw:
        raw = _NTP_MCAST_DEFAULT_V6 if ns.cfg.get("ntp_ipv6_enabled", False) else _NTP_MCAST_DEFAULT_V4
    return raw, (":" in raw)


def _join_multicast_v4(sock, group: str, iface_ip: str):
    """在 IPv4 socket 上加入多播组。iface_ip 为空 = 由系统选路。"""
    mreq = socket.inet_aton(group)
    mreq += socket.inet_aton(iface_ip) if iface_ip else struct.pack("=I", socket.INADDR_ANY)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)


def _join_multicast_v6(sock, group: str, iface_index: int):
    """在 IPv6 socket 上加入多播组。iface_index = 网卡索引（0 = 由系统选路）。"""
    mreq = socket.inet_pton(socket.AF_INET6, group) + struct.pack("@I", iface_index)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)


def build_broadcast_packet(now_ts: float = None) -> bytes:
    """构造 mode=5（广播/多播服务器）报文（RFC 5905 §11.1）。

    与 build_response 的差别：没有请求可回显，Origin Timestamp 填 0；
    其余字段（stratum / 参考时戳 / 收-发时戳）语义完全一致。
    """
    ts = ns.served_now() if now_ts is None else now_ts
    resp = bytearray(48)
    resp[0] = (ns.LI_NO_WARNING << 6) | (ns.VN_VERSION << 3) | MODE_BROADCAST
    resp[1] = int(ns.cfg["stratum"])
    resp[2] = 3           # Poll：2^3 = 8s（与 RFC 5905 多播默认 minpoll 一致）
    resp[3] = 0xE9        # Precision：-23
    struct.pack_into("!I", resp, 4, 1)   # Root Delay（最小）
    struct.pack_into("!I", resp, 8, 1)   # Root Dispersion（最小）
    struct.pack_into("!I", resp, 12, ns.REF_ID)
    resp[16:24] = ns.unix_to_ntp(ns._last_sync if ns._synced else ts)  # Reference
    # resp[24:32] 保持全 0：多播报文没有对应的请求（Origin Timestamp = 0）
    resp[32:40] = ns.unix_to_ntp(ts)                # Receive Timestamp
    resp[40:48] = ns.unix_to_ntp(ns.served_now())   # Transmit Timestamp
    return bytes(resp)


def _multicast_interval_s() -> float:
    """主动播发间隔（秒），不小于 RFC 下限（配小了只是徒增网络噪声）。"""
    try:
        v = float(ns.cfg.get("ntp_multicast_interval_s", _NTP_MCAST_MIN_INTERVAL_S))
    except (TypeError, ValueError):
        v = _NTP_MCAST_MIN_INTERVAL_S
    return max(_NTP_MCAST_MIN_INTERVAL_S, v)


def _multicast_loop(stop_evt, sock, target):
    """周期性向多播组播发 mode=5 报文。"""
    logging.info("NTP 多播/广播播发已启动：每 %.1f 秒发往 %s:%d",
                 _multicast_interval_s(), target[0], target[1])
    while not stop_evt.is_set():
        if stop_evt.wait(_multicast_interval_s()):
            break
        try:
            sock.sendto(build_broadcast_packet(), target)
        except OSError as e:  # 网卡变动/组地址失效时只记调试日志，不中断播发线程
            logging.debug("NTP 多播播发失败（%s）：%s", target[0], e)
    logging.info("NTP 多播/广播播发线程已退出")


def _start_multicast_sender():
    """按配置启动多播播发线程（幂等）。返回是否处于播发状态。"""
    global _ntp_multicast_thread, _ntp_multicast_stop
    if not ns.cfg.get("ntp_multicast_enabled", False):
        return False
    if not ns.cfg.get("ntp_multicast_send_enabled", False):
        return False  # 只加入组、不主动播发（仅服务"客户端发到组"的用法）
    if _ntp_multicast_thread and _ntp_multicast_thread.is_alive():
        return True
    group, is_v6 = _multicast_group()
    snd = _ntp_server_socket6 if is_v6 else _ntp_server_socket
    if snd is None:
        logging.warning("NTP 多播播发未启动：%s 监听 socket 不可用",
                        "IPv6" if is_v6 else "IPv4")
        return False
    stop_evt = threading.Event()
    _ntp_multicast_stop = stop_evt
    t = threading.Thread(target=_multicast_loop,
                         args=(stop_evt, snd, (group, int(ns.cfg["ntp_port"]))),
                         name="ntp-multicast", daemon=True)
    _ntp_multicast_thread = t
    t.start()
    return True


def _stop_multicast_sender():
    """停止多播播发线程。"""
    global _ntp_multicast_thread, _ntp_multicast_stop
    if _ntp_multicast_stop:
        _ntp_multicast_stop.set()
    if _ntp_multicast_thread and _ntp_multicast_thread.is_alive():
        _ntp_multicast_thread.join(timeout=2.0)
    _ntp_multicast_thread = None
    _ntp_multicast_stop = None


def _open_listen_sockets():
    """按配置打开 NTP 监听 socket 列表。

    IPv4 是必需项：绑定失败直接向上抛（调用方按原有语义报错并退出）。
    IPv6 / 多播是增强项：失败只记警告，**绝不影响 IPv4 授时** ——
    现场最常见的正是"这台机器没启 IPv6"，不能因此把 NTP 服务整体打停。
    """
    socks = []
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s4.bind((ns.cfg["bind_addr"], int(ns.cfg["ntp_port"])))
    socks.append(s4)
    if ns.cfg.get("ntp_multicast_enabled", False):
        group, is_v6 = _multicast_group()
        if not is_v6:  # IPv4 多播组
            iface = str(ns.cfg.get("ntp_multicast_iface", "") or "").strip()
            try:
                _join_multicast_v4(s4, group, iface)
                logging.info("NTP 已加入 IPv4 多播组 %s（网卡 %s）", group, iface or "自动")
            except OSError as e:
                logging.warning("加入 IPv4 多播组 %s 失败（继续以单播方式服务）：%s", group, e)
    if ns.cfg.get("ntp_ipv6_enabled", False):
        try:
            s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY,
                              1 if ns.cfg.get("ntp_ipv6_only", False) else 0)
            except OSError:  # 某些系统/驱动不支持该选项；不影响 v6 单栈可用性
                pass
            s6.bind((str(ns.cfg.get("ntp_ipv6_addr", "::") or "::"), int(ns.cfg["ntp_port"])))
            socks.append(s6)
            logging.info("NTP 已启用 IPv6 监听 [%s]:%d（v6only=%s）",
                         ns.cfg.get("ntp_ipv6_addr", "::"), ns.cfg["ntp_port"],
                         bool(ns.cfg.get("ntp_ipv6_only", False)))
            group, is_v6 = _multicast_group()
            if ns.cfg.get("ntp_multicast_enabled", False) and is_v6:
                try:
                    iface_idx = int(ns.cfg.get("ntp_multicast_iface", 0) or 0)
                except (TypeError, ValueError):
                    iface_idx = 0
                try:
                    _join_multicast_v6(s6, group, iface_idx)
                    logging.info("NTP 已加入 IPv6 多播组 %s（网卡索引 %d）", group, iface_idx)
                except OSError as e:
                    logging.warning("加入 IPv6 多播组 %s 失败：%s", group, e)
        except OSError as e:
            logging.warning("IPv6 监听未启用（不影响 IPv4 授时）：%s", e)
    return socks


def close_ntp_sockets():
    """关闭全部 NTP 监听 socket（v4/v6）并停止多播播发。授权到期停机与进程退出共用。"""
    global _ntp_server_socket, _ntp_server_socket6
    _stop_multicast_sender()
    for name, s in (("_ntp_server_socket", _ntp_server_socket),
                    ("_ntp_server_socket6", _ntp_server_socket6)):
        if s is None:
            continue
        try:
            s.close()
        except Exception as e:
            logging.debug("关闭 %s 异常（可忽略）：%s", name, e)
    _ntp_server_socket = None
    _ntp_server_socket6 = None


_ntp_known_clients = set()  # 时间可信期间见过的客户端 IP（降级时用来区分老/新客户端）


def _reject_new_client(addr) -> bool:
    """时间已不可信时，按配置拒绝"从未见过"的新客户端；老客户端继续照常授时。

    默认关闭。开启后只影响不可同步期间的新 IP，避免下游被一台已经不准的钟带偏。
    _ntp_known_clients 的 add / in 在 L6 后统一由 _ntp_acl_lock 保护，避免并发迭代/写入冲突。
    """
    try:
        ip = str(addr[0])
        if not ns.cfg.get("redundancy_reject_new_clients", False):
            with _ntp_acl_lock:
                _ntp_known_clients.add(ip)
            return False
        import redundancy
        if redundancy.degrade_level() != "unsynchronized":
            with _ntp_acl_lock:
                _ntp_known_clients.add(ip)
            return False
        with _ntp_acl_lock:
            seen = ip in _ntp_known_clients
        if seen:
            return False
        alarm.infra_failure("降级拒绝新客户端",
                            "时间不可信，已丢弃来自 %s 的新客户端请求" % ip)
        return True
    except Exception:
        return False  # 判定链路出任何问题都按"照常服务"处理，绝不误伤授时


def _dispatch_packet(data, addr, recv_ts, sock, n_workers):
    """把一个刚收到的包交给处理者：单 worker 就地处理，多 worker 入队。"""
    if _reject_new_client(addr):
        return
    if n_workers == 1:
        # inline 意味着直接在 recvfrom 的同一线程里完成包处理，
        # 没有队列、没有额外线程、没有 GIL 切换开销，和 v1.2.6 行为一致
        try:
            _ntp_handle_packet(data, addr, recv_ts, sock)
        except Exception as e:  # 兜底：单个包处理失败不应该让整个主循环崩掉
            logging.warning("处理请求出错 %s -> %s", addr[0], e)
        return
    try:
        # 带超时入队：worker 正常时 put 立即返回；若队列满且 timeout 内仍塞不进去，
        # 说明 worker 处理严重滞后、甚至已全部异常退出 —— 此时**丢弃该包并告警**，
        # 绝不让 recvfrom 主循环被无限阻塞。历史写法用无参 put()（默认无限等待），
        # 使下面的 except queue.Full 成为永远不可达的死分支：一旦 worker 全挂，
        # recvfrom 会永久阻塞，整个 UDP 授时服务静默停摆且不报错、不自愈。
        # NTP 客户端本身容忍丢包重试，丢一个包远好过整个服务停摆。
        _ntp_worker_queue.put((data, addr, recv_ts, sock), timeout=1.0)
        alarm.infra_recovered("NTP 处理队列积压", "worker 队列已消化，不再丢包")
    except queue.Full:  # 队列满且 1s 内仍未消化：按设计丢包并告警（保护主循环）
        logging.warning(
            "NTP worker 队列已满（>1s 未消化，worker 可能严重滞后或已异常退出），"
            "丢弃来自 %s 的包", addr[0])
        alarm.infra_failure("NTP 处理队列积压",
                            "worker 队列满且 1 秒未消化，已丢弃来自 %s 的对时请求" % addr[0])


# ----------------------------------------------------------------------
# 给新手：上面那些检查、组包函数都准备好了，这里才是真正"开门营业"的循环。
# 流程：绑定端口 → 按设置开若干处理线程 → 反复等着收包 → 收到一个包就
# 交给 _dispatch_packet 走"检查 / 回包 / 记账"那一套 → 继续等下一个。
# 关键分支：端口绑定失败（没管理员权限或端口被占）会写日志后直接返回，
# 不让整个程序崩掉；_running 变 False 时循环结束并关掉端口。
# ----------------------------------------------------------------------
def ntp_server_loop():
    """NTP UDP 服务主循环：监听 UDP 端口，接收客户端请求并返回标准 NTP 响应。

    v1.2.7 新增 ntp_workers 多 worker 并发模式：
      ntp_workers=1（默认）：单线程 inline 处理，与原行为完全一致，零额外开销
      ntp_workers>1：主循环只做 recvfrom → 入队；N_WORKER 个 worker 线程并发处理
                    UDP 包在多线程间由内核负载均衡分发，无锁、无竞态。

    v1.2.15 新增 IPv6 / 多播（P2-11）：启用后 v4/v6 各一个监听 socket，
    主循环用 select 同时等两者。未启用 IPv6 时 socks 只有一个元素，
    语义与此前的"单 socket + 1s 超时 recvfrom"完全等价。
    """
    global _ntp_server_socket, _ntp_server_socket6, _auth_fail_count
    try:  # 开启异常捕获块，保护 bind 操作
        socks = _open_listen_sockets()
    except PermissionError:  # 捕获异常：权限不足（123 端口需要管理员）
        logging.error(
            "无法绑定 UDP %d：权限不足。请使用管理员身份运行。", ns.cfg["ntp_port"]
        )
        alarm.infra_failure("NTP 端口绑定",
                            "UDP %d 绑定失败：权限不足，本机当前无法对外授时" % ns.cfg["ntp_port"])
        return
    except OSError as e:  # 捕获异常：其他系统错误（端口被占用、地址不可用等）
        logging.error("无法绑定 UDP %d：%s（端口可能被占用）", ns.cfg["ntp_port"], e)
        alarm.infra_failure("NTP 端口绑定",
                            "UDP %d 绑定失败：%s，本机当前无法对外授时" % (ns.cfg["ntp_port"], e))
        return
    # 绑定成功：把之前可能挂着的"端口没绑上"告警闭环
    alarm.infra_recovered("NTP 端口绑定", "UDP 端口已成功绑定，授时服务恢复")
    _ntp_server_socket = socks[0]  # IPv4 监听 socket（授权到期/退出时按此句柄关闭）
    _ntp_server_socket6 = socks[1] if len(socks) > 1 else None
    # 绑定成功，读取 worker 配置
    n_workers = max(1, int(ns.cfg.get("ntp_workers", 1)))  # 至少 1 个 worker
    logging.info(
        "NTP 服务已启动，监听 UDP %s:%d（worker=%d%s%s）",
        ns.cfg["bind_addr"], ns.cfg["ntp_port"], n_workers,
        " inline" if n_workers == 1 else " threaded",
        " +IPv6" if _ntp_server_socket6 is not None else "",
    )
    # 多 worker 模式：先启动 worker 线程
    if n_workers > 1:
        _start_ntp_workers(n_workers)  # 启动后台处理线程
    for _s in socks:  # 1s 超时兜底：select 已限时，这是防"极端竞态下永久阻塞"的双保险
        _s.settimeout(1.0)
    _start_multicast_sender()  # 多播/广播主动播发（未启用则空操作）
    try:  # 开启异常捕获块，保护 recvfrom 主循环
        while ns._running:
            try:  # 开启异常捕获块，保护 recvfrom
                ready, _, _ = select.select(socks, (), (), 1.0)
            except socket.timeout:  # 1s 超时，_running 检查点
                continue
            except (OSError, ValueError):  # 套接字被其他线程 close / 句柄失效
                break  # 终止当前循环，进入 finally
            for sock in ready:  # 可能有多个 socket 同时可读（v4 与 v6）
                try:
                    data, addr = sock.recvfrom(1024)
                except socket.timeout:  # 极端竞态下仍可能超时：忽略这一个，不退出循环
                    continue
                except OSError:  # 套接字错误（被其他线程 close 等）
                    break  # 跳出内层 for，交回外层按 _running 判定
                recv_ts = ns.served_now()  # 记录到达时刻（修正后的服务器时间）
                _dispatch_packet(data, addr, recv_ts, sock, n_workers)  # 就地处理或入队
    finally:
        # 多 worker 模式：先给 worker 发哨兵让它们处理完剩余的包再退出
        if n_workers > 1:
            _stop_ntp_workers()  # 发哨兵 + wait
        close_ntp_sockets()   # 关闭 v4/v6 监听 socket，并停止多播播发
        logging.info("NTP UDP 服务已关闭")


# ======================================================================
# NTP 请求速率限制（唯一调用者是本域的 _ntp_handle_packet，故随域下沉）
# ======================================================================
def _check_ntp_rate_limit(client_ip: str) -> bool:
    """检查 NTP 客户端是否超过请求速率限制；返回 True 表示应当丢弃"""
    limit = int(ns.cfg.get("ntp_rate_limit", 0))
    if limit <= 0:
        return False
    window = float(ns.cfg.get("ntp_rate_window", 1.0))
    now = time.time()
    cutoff = now - window
    with _ntp_rate_lock:
        dq = _ntp_rate_records.get(client_ip)
        if dq is None:
            dq = collections.deque()
            _ntp_rate_records[client_ip] = dq
        # 移除窗口外的旧记录
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit:
            return True
        dq.append(now)
        return False
